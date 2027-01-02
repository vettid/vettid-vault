package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/vettid/vettid-vault/vms/recovery"
	"sort"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Handshake and request time limits (§6.4, §6.7, 0.10.2, 0.10.3).
const (
	PairingApprovalTTL = 10 * time.Minute    // §6.7
	ConnectionPending  = 7 * 24 * time.Hour  // an incoming request neither approved nor declined
	ApprovedRetention  = 16 * 24 * time.Hour // an approved incoming request awaiting the peer's approval
	OutgoingRequestTTL = 8 * 24 * time.Hour  // an outgoing request not active by then fails
	HandshakeTTL       = 16 * 24 * time.Hour // rekeys and reconnects awaiting hs.resp / hs.fin
	EnrollWindow       = 24 * time.Hour      // provisional window (§11.3)
	// MaxRequests bounds incoming and outgoing connection requests, each
	// (§10.4).
	MaxRequests = 128
)

func policyFor(kind string) handshake.Policy {
	if kind == KindConnection {
		return handshake.PolicyVaultToVault
	}
	return handshake.PolicyVaultToDevice
}

func (m *Manager) ownAddr() handshake.RelayAddr {
	return handshake.RelayAddr{URL: m.st.Relay.URL, Mailbox: m.st.Relay.Mailbox, PK: m.keys.relay.Public().(ed25519.PublicKey)}
}

func peerFromPrincipal(id, kind string, pr handshake.Principal, now time.Time) *Peer {
	return &Peer{ID: id, Kind: kind, State: PeerPending, IK: pr.IK, KEM: pr.KEM.Bytes(),
		Relay: PeerRelay{URL: pr.Relay.URL, Mailbox: pr.Relay.Mailbox, PK: pr.Relay.PK}, CreatedAt: now}
}

func (m *Manager) newID(now time.Time) string {
	id, err := envelope.NewULID(now)
	if err != nil {
		panic("vault: randomness unavailable")
	}
	return id
}

// handleInit processes a sealed hs.init addressed to the vault's static KEM
// key (§6.1): first contact on an open token (pairing, invitation, the
// first app after enrollment) or a reconnect (§6.6).
func (m *Manager) handleInit(ctx context.Context, raw []byte, sender ed25519.PublicKey, p *Peer, onReconnectToken bool, now time.Time) disposition {
	pi, err := handshake.OpenInit(raw, m.lookupKEM, now)
	if err != nil {
		if m.opt.RelayKeyRotation && p != nil && p.Kind == KindConnection && errors.Is(err, handshake.ErrRelayLink) {
			// §3.4.1 rule U, "When it is refused" (§3.4.2 RK8): a fault in a
			// relay link's form, the count, or the last new not the
			// announced key, in an otherwise well-formed reconnect, at parse
			// time: no link is checked or kept.
			m.refusePeerKey(p, "relay_unlinked", now)
			return ackAfterFlush
		}
		m.audit(now, "hs_init_rejected", peerID(p))
		return ackAfterFlush
	}
	// Last, whatever happens to it: the hs.init's plaintext and its parsed
	// secrets (a transfer's app key and unlock secret) are wiped. What is
	// kept of them is copied (respondFirst).
	defer pi.Discard()
	if testPendingInitHook != nil {
		testPendingInitHook(pi)
	}
	body := pi.Init()
	if body.Purpose == handshake.PurposeReconnect && p != nil && m.initAnswered(p.ID, pi.Th1()) {
		// §6.6 "Replay" (0.72.0): a reconnect hs.init already answered is
		// refused first, before anything is done with it: dropped without
		// an answer. An older ctx no longer stops a replay once the epoch
		// moved on; a copy the peer's outbox deposited again is dropped
		// here, and the one hs.resp still reaches its ephemeral key.
		m.audit(now, "reconnect_refused", peerID(p))
		pi.Discard()
		return ackAfterFlush
	}
	if onReconnectToken {
		if err := handshake.CheckReconnectTokenUse(envelope.ModeSealed, pi); err != nil {
			m.audit(now, "reconnect_token_misuse", peerID(p))
			pi.Discard()
			return ackAfterFlush
		}
	}
	if body.Purpose == handshake.PurposeReconnect && m.rk8Applies(p, body.RelayLinks) {
		// §3.4.2 RK8: the relay links connect the sender to from.relay.pk
		// (checked in respondReconnect); the chain's other end, the first
		// old being the deposit key, is a parse-time check.
		if rk8EndRefused(sender, body.RelayLinks) {
			m.refusePeerKey(p, "relay_unlinked", now)
			pi.Discard()
			return ackAfterFlush
		}
	} else if !suite.EqualPublic(sender, body.From.Relay.PK) { // §6.3
		if p == nil && m.mayKeepBack {
			return keptBack // §3.4.1 "Kept back": refused only for its key, before the proof
		}
		m.audit(now, "hs_init_sender_mismatch", peerID(p))
		return ackAfterFlush
	}
	if body.Purpose == handshake.PurposeReconnect {
		if p == nil && m.mayKeepBack {
			return keptBack // §3.4.1 "Kept back": refused only for its key, before the proof
		}
		if p == nil || p.Kind != KindConnection {
			m.audit(now, "reconnect_unknown_peer", "")
			return ackAfterFlush
		}
		m.respondReconnect(pi, p, sender, now)
		return ackAfterFlush
	}
	if p != nil && !(p.Kind == KindConnection && p.replaceable() && body.Purpose == handshake.PurposeConnection) {
		// A stale connection, or one suspended on fork evidence (§6.6,
		// 0.72.0), may be made afresh through a new invitation; the new
		// record replaces it at activation.
		m.audit(now, "hs_init_from_known_peer", p.ID)
		return ackAfterFlush
	}
	if body.Purpose == handshake.PurposeConnection {
		// §6.4 "The inviter's drop" (0.10.2): the identity of an active
		// connection or of a device, whatever relay key it comes from.
		if k := m.knownIdentity(body.From.IK); k != nil {
			m.audit(now, "hs_init_from_known_peer", k.ID)
			return ackAfterFlush
		}
	}
	// Past here p, if any, is a contact that may be made afresh (stale, or
	// suspended on fork evidence): its refusals count in its own share of
	// History (§10.9).
	who := ""
	if p != nil {
		who = p.ID
	}
	if body.Purpose == handshake.PurposeConnection && m.blockedIdentity(body.From.IK, sender) {
		m.audit(now, "blocked", who) // §7.4: a block entry refuses the identity in any later handshake
		return ackAfterFlush
	}
	// §6.7: a re-paired device MUST use a new relay key; a relay key whose
	// sub we denylisted (unlinked device, removed connection) is refused.
	if m.subDenied(sender) {
		m.audit(now, "hs_init_from_revoked_key", who)
		return ackAfterFlush
	}
	inv := m.st.Invites[body.Ctx]
	if inv == nil || inv.Used || !now.Before(inv.Exp) || inv.Kind != string(body.Purpose) {
		m.audit(now, "invite_invalid", who)
		return ackAfterFlush // single use; expired, used or revoked invites are rejected (§6.4)
	}
	if inv.IntroIK != nil && !suite.EqualPublic(body.From.IK, inv.IntroIK) {
		// §10.15: an introduction's invitation is for one identity only;
		// it stays usable by that one.
		m.audit(now, "intro_mismatch", who)
		return ackAfterFlush
	}
	if inv.Kind == KindApp && inv.EnrollIK == nil && !inv.Transfer {
		// One app per vault (§6.7, 0.9.0): only enrollment, recovery and a
		// direct transfer bring an app.
		m.audit(now, "one_app", who)
		return ackAfterFlush
	}
	if inv.EnrollIK != nil {
		// The first app (§11.3): its identity was bound at enrollment.
		if !suite.EqualPublic(body.From.IK, inv.EnrollIK) || !suite.EqualPublic(sender, inv.EnrollRelayPK) {
			m.audit(now, "enroll_identity_mismatch", who)
			return ackAfterFlush
		}
	}
	// §6.2 (0.15.0): api_key is REQUIRED in a transfer's hs.init (its
	// absence drops it like a failed attestation) and absent otherwise.
	if inv.Transfer && body.APIKey == nil {
		m.audit(now, "transfer_api_key_missing", who)
		m.record(Activity{Kind: "device.transfer.attestation_failed", Ref: inv.ID, Audit: true}, now)
		return ackAfterFlush
	}
	if !inv.Transfer && body.APIKey != nil {
		m.audit(now, "api_key_unexpected", who)
		return ackAfterFlush
	}
	var binding json.RawMessage
	switch {
	case inv.EnrollIK != nil:
		binding = inv.EnrollAttest
	case inv.Kind == KindApp && m.opt.DeviceAttest != nil:
		// §6.7: an app pairs with device attestation. The challenge is
		// the §11.7 one with the hs.init's inner id as request_id and an
		// empty vault_id (a pairing device does not know the vault id yet).
		da := body.DeviceAttest
		ch, cerr := altchan.DevattChallenge(pi.Inner().ID, "", envelope.FormatTS(pi.Inner().TS))
		if da == nil || cerr != nil {
			m.audit(now, "pairing_attestation_missing", who)
			return ackAfterFlush
		}
		if binding, err = m.opt.DeviceAttest(da, ch, now); err != nil {
			m.audit(now, "pairing_attestation_failed", who)
			if inv.Transfer {
				m.record(Activity{Kind: "device.transfer.attestation_failed", Ref: inv.ID, Audit: true}, now)
			}
			return ackAfterFlush
		}
	}
	if inv.Transfer && len(body.UnlockSecret) != recovery.SecretSize {
		// Release R (§6.2, §11.14.10): a transfer's hs.init without the
		// new phone's 32-byte secret is dropped like an invalid
		// attestation.
		m.record(Activity{Kind: "device.transfer.attestation_failed", Ref: inv.ID, Audit: true}, now)
		return ackAfterFlush
	}
	if inv.Kind == KindConnection && (!peerwire.ValidHandshakeProfile(body.Profile) || strangerShown(body.Profile) == "") {
		// (§7.5: the kept names must show a name: blank ones are refused
		// as no names are.)
		// §6.2 (0.18.0): a vault's connection hs.init carries the
		// account's first and last name.
		m.audit(now, "profile_malformed", who)
		return ackAfterFlush
	}
	if inv.Kind == KindConnection && m.countRequests(ReqIn) >= MaxRequests {
		m.audit(now, "request_limit", who) // §10.4: at most MaxRequests (128) incoming requests; the invitation stays unused
		return ackAfterFlush
	}
	if inv.Kind == KindConnection && !m.roomForContact() {
		// §7.5: the room went between the invitation and its use. Not
		// answered; the invitation stays unused, and the member is told.
		m.audit(now, "connection_refused_storage", who)
		m.record(Activity{Kind: "storage.connection_refused", Ref: "vault", Feed: true}, now)
		return ackAfterFlush
	}
	inv.Used = true
	if inv.OpenJTI != "" {
		m.queueRevoke("jti", inv.OpenJTI, now)
	}
	m.queueDeleteInviteClaim(inv, now)
	m.respondFirst(pi, inv, sender, binding, now)
	return ackAfterFlush
}

// strangerNameChars: a stranger's name, as kept with its request, at most
// this many characters (§7.5).
const strangerNameChars = 64

// strangerShown is the name a stranger's request shows: its kept first
// and last name (§7.5: never an empty one; its own display name comes with
// the full profile once the connection stands).
func strangerShown(raw json.RawMessage) string {
	kept := strangerNames(raw)
	o, err := strictjson.ParseObject(kept)
	if err != nil {
		return ""
	}
	f, _, _ := o.OptString("first_name")
	l, _, _ := o.OptString("last_name")
	return strings.TrimSpace(strings.TrimSpace(f) + " " + strings.TrimSpace(l))
}

// strangerNames is a stranger's hs.init profile reduced to its names, each
// cut to strangerNameChars characters (§7.5).
func strangerNames(raw json.RawMessage) json.RawMessage {
	o, err := strictjson.ParseObject(raw)
	if err != nil {
		return nil
	}
	b := strictjson.NewBuilder()
	for _, k := range []string{"first_name", "last_name"} {
		v, _, _ := o.OptString(k)
		if r := []rune(v); len(r) > strangerNameChars {
			v = string(r[:strangerNameChars])
		}
		b.String(k, v)
	}
	return b.Bytes()
}

// respondFirst answers a first-contact hs.init at once (§6.4, §6.7,
// 0.10.3): the SAS exists only after hs.fin, so the handshake runs before
// anyone approves. hs.resp carries a request token, except for the
// handshakes answered without approval (enrollment and recovery, §11.3,
// §11.11.5), which get the standing token.
func (m *Manager) respondFirst(pi *handshake.PendingInit, inv *Invite, sender ed25519.PublicKey, binding json.RawMessage, now time.Time) {
	body := pi.Init()
	direct := inv.EnrollIK != nil
	p := peerFromPrincipal(m.newID(now), inv.Kind, body.From, now)
	p.Profile = body.Profile
	if inv.Kind == KindConnection {
		// §7.5: a stranger's request keeps only the names of its profile,
		// each its first 64 characters (at most 384 bytes as stored,
		// escaped); the full profile comes with the first profile.update
		// once the connection stands.
		p.Profile = strangerNames(body.Profile)
	}
	p.Name = profileName(p.Profile)
	if inv.Kind == KindConnection {
		p.Name = strangerShown(body.Profile)
	}
	p.Attestation = binding
	p.APIKey = append([]byte(nil), body.APIKey...) // a transfer's new app (0.15.0); the parsed one is wiped
	if inv.CreatedBy == inviteByRecovery {
		// Release R: the recovered phone's first handshake; it becomes
		// the holder when it completes (§11.14.6).
		p.Recovering = true
	}
	held, err := m.heldToken(body.Token, p, TokStanding)
	if err != nil {
		m.audit(now, "hs_init_bad_token", "")
		pi.Discard()
		return
	}
	p.Standing = held
	// 0.86.0 (§10.8): the hs.init's features count for the new record.
	m.noteFeatures(p, pi.Inner().Features)
	cfg := handshake.ResponderConfig{Identity: m.keys.ik, Policy: policyFor(inv.Kind), CollectSender: sender, Now: now,
		Features: m.featuresFor(p)}
	var issued []IssuedToken
	if direct {
		cfg.Token, issued, err = m.mintStanding(p, now, nil)
	} else {
		cfg.Token, err = m.mintRequest(p, now)
	}
	if err != nil {
		pi.Discard()
		return
	}
	resp, env, err := pi.Respond(cfg)
	if err != nil {
		m.audit(now, "respond_failed", "")
		m.denyPeerTokens(p, now)
		return
	}
	rs, err := resp.Export()
	if err != nil {
		resp.Abort()
		m.denyPeerTokens(p, now)
		return
	}
	id := m.newID(now)
	exp := now.Add(PairingApprovalTTL)
	if inv.Kind == KindConnection {
		exp = now.Add(ConnectionPending)
	} else if direct {
		exp = now.Add(HandshakeTTL)
	}
	m.st.Awaiting[id] = &AwaitingHS{ID: id, PeerID: p.ID, New: p, Purpose: body.Purpose, Created: now, Resp: rs, Issued: issued,
		InviteID: inv.ID, Remote: inv.Remote, IntroBy: inv.IntroBy, Expires: exp, Direct: direct, OwnChain: m.ownChainNow()}
	m.awaiting[id] = resp
	if !m.queueDeposit(&OutboxEntry{Op: OpDeposit, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Token: body.Token, Payload: env, Acct: AcctRequests}, now) {
		// §7.5: no room for the answer in the requests' term: the answer
		// goes, its tokens are denied, and the member is told, as for a
		// first contact refused for room.
		delete(m.st.Awaiting, id)
		delete(m.awaiting, id)
		m.letGoOfAnswers(p) // the link memo lets go of its links (linkmemo.go)
		rs.Wipe()
		resp.Abort()
		m.denyPeerTokens(p, now)
		m.audit(now, "connection_refused_storage", "")
		m.record(Activity{Kind: "storage.connection_refused", Ref: "vault", Feed: true}, now)
		return
	}
	if inv.Transfer {
		m.transferStarted(inv.ID, id, exp, now)
		// Release R: the new phone's secret, in memory only until the
		// approval; a lock before it ends the transfer (§11.14.10).
		m.transferSecret = append([]byte(nil), body.UnlockSecret...)
	}
}

// knownIdentity returns the active connection or device whose identity
// key is ik (§6.4 "The inviter's drop"), or nil. Stale connections are not
// known: a fresh invitation may replace them (§7.4).
func (m *Manager) knownIdentity(ik []byte) *Peer {
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if suite.EqualPublic(p.IK, ik) {
			return p
		}
	}
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if !p.replaceable() && suite.EqualPublic(p.IK, ik) {
			return p
		}
	}
	return nil
}

func profileName(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	o, err := strictjson.ParseObject(raw)
	if err != nil {
		return ""
	}
	n, _, _ := o.OptString("name")
	return truncateUTF8(n, 128)
}

// respondReconnect answers a reconnect hs.init (§6.6): no SAS or approval.
// The th1 replay check ran first (handleInit). The sender must be the relay
// key on record (the reconnect token's sub); a valid second successor of a
// key already followed suspends the connection at once, whatever the ctx
// (0.72.1); the ctx must name the last epoch, or, on a service connection
// only, an epoch of its history within 35 days (0.72.0); from.ik must be the
// stored ik or reached through a valid chain; and sig_I is verified at
// hs.fin. Nothing changes (tokens, rotation chain, state) before sig_I: the
// hs.resp is all that is sent, and what the hs.init brought is held in the
// awaiting record until the hs.fin verified.
func (m *Manager) respondReconnect(pi *handshake.PendingInit, p *Peer, sender ed25519.PublicKey, now time.Time) {
	body := pi.Init()
	rk8 := m.rk8Applies(p, body.RelayLinks)
	// A suspended connection answers nothing (§3.4, §6.6). One paused for
	// storage only has rule C run on the links its hs.init carries, after
	// the sender checks below, and is then refused too (§7.5).
	storagePaused := p.suspended() && p.Conflict == nil && p.Fork != nil && p.Fork.Reason == "storage"
	if p.suspended() && !storagePaused {
		if rk8 {
			// acceptFrom step 1 with §3.4.2 RK12: the relay links that pass
			// rule C are kept as seen.
			m.relayLinksEvidence(p, sender, body.From.Relay.PK, body.RelayLinks, now)
		}
		m.audit(now, "reconnect_refused", p.ID)
		pi.Discard()
		return
	}
	// §3.4.1 Table A: the relay key on record, or (with relay-key
	// rotation) an earlier one; any other sender is foreign.
	rstate := m.relayStateOf(p, sender)
	if rstate == relayForeign {
		m.audit(now, "reconnect_refused", p.ID)
		pi.Discard()
		return
	}
	if storagePaused {
		if rk8 {
			// acceptFrom step 1 with §3.4.2 RK12, as for any suspended
			// record: the relay links that pass rule C are kept as seen.
			m.relayLinksEvidence(p, sender, body.From.Relay.PK, body.RelayLinks, now)
		}
		m.storageEvidence(p, body.Rotations, now) // evidence replaces the reason storage (§7.5)
		m.audit(now, "reconnect_refused", p.ID)
		pi.Discard()
		return
	}
	// §6.6 "Replay" (0.72.1): a valid statement whose old_ik already has an
	// accepted successor suspends at once, before hs.fin, and is not
	// answered. It comes after the replay and sender checks and does not
	// depend on ctx. A statement the holder dropped is refused, not a new
	// conflict.
	for _, r := range body.Rotations {
		if m.rotationConflict(p, r, now) {
			if p.Conflict == nil {
				m.audit(now, "reconnect_refused", p.ID)
			}
			pi.Discard()
			return
		}
	}
	if rk8 {
		// Step 3 for the relay links (rule C), then rule U's checks of the
		// chain: a refused chain is relay_unlinked, and the message passes
		// Table A only with a valid one (§3.4.2 RK8 "When Q accepts it").
		ok, ev := m.relayLinksEvidence(p, sender, body.From.Relay.PK, body.RelayLinks, now)
		if ev != relayEvNone {
			m.audit(now, "reconnect_refused", p.ID) // a relay fork: suspended
			pi.Discard()
			return
		}
		if !ok {
			m.refusePeerKey(p, "relay_unlinked", now)
			pi.Discard()
			return
		}
		// Rule U's checks that do not depend on the ik, here at the hs.init
		// and again at its hs.fin (none can pass later once it fails).
		if _, reason := m.rk8Checks(p, body.RelayLinks, body.From.Relay.PK); reason != "" {
			m.refusePeerKey(p, reason, now)
			pi.Discard()
			return
		}
	} else if rstate == relayEarlierAfter {
		// §3.4.1 Table A, after step 3: an earlier key after its cut-off,
		// without relay links (§3.4.2 RK8: "stays refused").
		m.refusePeerKey(p, "superseded_relay", now)
		pi.Discard()
		return
	}
	// The identity-link gate (idLinksAllowed): from an earlier key after
	// its cut-off, links not all followed are refused before anything else
	// can apply them (the answer at hs.fin, or §6.6 "The links of a refused
	// reconnect" below).
	if ok, reason := m.idLinksAllowed(p, sender, body.Rotations); !ok {
		m.refusePeerKey(p, reason, now)
		pi.Discard()
		return
	}
	// §3.4.1 Table B (step 5, after the evidence and Table A above), the
	// Rejected row: from.ik a key the member rejected, or links that pass
	// through one, is refused (rejected_ik) before anything is answered,
	// taken or issued. Here it comes before rule T's token check below
	// (RK8), so a rejected key is refused by its key whatever its tokens.
	// The hs.resp and hs.fin paths judge their tokens and the Rejected row
	// in their own orders; the order only decides which reason is audited
	// and, for an hs.resp, whether a handshake pinned to a superseded key
	// is started again, never whether anything of the message is taken.
	// Every carried link is judged, followed or not: a key reached only
	// through a rejected one is Rejected (§3.4.1 Terms) also when its
	// links do not resolve from the stored ik (the rejected copy's own).
	// The Ancestor row (initRefused): from.ik an ancestor of the current ik,
	// with or without links leading back to it, is refused (ancestor_ik)
	// and the reconnect also reconnect_refused (§6.6), here, before its
	// features are noted and before any token is minted or answer sent.
	// Then the Unknown row (§6.6, 0.100.3): from.ik neither the stored ik
	// nor reached from it through the carried links is refused
	// (unknown_ik), and only that, at the hs.init, likewise.
	reason := p.initRefused(body.From.IK, body.Rotations)
	if reason == "" && !p.knownIK(body.From.IK, body.Rotations) {
		reason = "unknown_ik"
	}
	if reason != "" {
		m.refusePeerKey(p, reason, now)
		if reason == "ancestor_ik" {
			m.audit(now, "reconnect_refused", p.ID)
		}
		pi.Discard()
		return
	}
	if rk8 {
		// §3.4.2 RK8: rule T on the hs.init's tokens, for the announced
		// key's mailbox, before the ctx is classified (and so before §6.6's
		// refused-reconnect links).
		a := relayOf(body.From.Relay)
		_, err1 := m.carriedTokenFrom(body.Token, p, a, TokStanding)
		_, err2 := m.carriedTokenFrom(body.ReconnectToken, p, a, TokReconnect)
		if err1 != nil || err2 != nil {
			// Rule U's reason (token_unusable). That a failing
			// reconnect_token is refused too, as for any reconnect, is a
			// reading of this release; the spec should confirm.
			m.refusePeerKey(p, "token_unusable", now)
			pi.Discard()
			return
		}
	}
	m.noteFeatures(p, pi.Inner().Features) // 0.86.0, §10.8: steps 1-4 passed
	var named86 []byte
	var namedConf, forkEp, refuse bool
	named86, namedConf, forkEp, refuse = m.classifyCtx086(p, body.Ctx, p.reachedLinks(body.Rotations))
	if refuse {
		if pe := p.Pending; pe != nil && pe.Purpose == handshake.PurposeReconnect {
			m.refusedReconnectLinks(p, body, now)
		}
		m.audit(now, "reconnect_refused", p.ID)
		pi.Discard()
		return
	}
	kind, idx := ctxCurrent, -1
	if named86 == nil {
		kind, idx = classifyCtx(p, body.Ctx, now)
	}
	ownChain := p.OwnChainAtEpoch
	if e := p.epochMeta(named86); e != nil && e.OwnChain < ownChain {
		ownChain = e.OwnChain
	}
	switch kind {
	case ctxNone:
		m.audit(now, "reconnect_refused", p.ID)
		pi.Discard()
		return
	case ctxFork:
		// A replaced-line epoch is never accepted as a restore: it is a
		// fork sign when its ts is later than the accepted reconnect's,
		// decided from the hs.init (§6.6 "Fork detection"), and judged at
		// hs.fin.
		if !pi.Inner().TS.After(p.Watch.TS) {
			m.audit(now, "reconnect_refused", p.ID)
			pi.Discard()
			return
		}
		ownChain = p.History[idx].OwnChain
	case ctxOlder:
		ownChain = p.History[idx].OwnChain // §6.6 "Responder rotations"
	}
	named := []byte(nil)
	switch {
	case named86 != nil:
		named = append(named, named86...)
	case idx >= 0:
		named = append(named, p.History[idx].ID...)
	default:
		named = append(named, p.LastEpochID...)
	}
	// §3.4.1 rule T: a reconnect hs.init's tokens are minted by the mailbox
	// its from.relay names, used only to deposit this handshake's answer.
	// From an earlier relay key before its cut-off that is the earlier
	// key's mailbox (the library checks that from.relay.pk is the sender),
	// not the one on record; otherwise the one on record, as before.
	// The address must be the one the vault keeps for that earlier key
	// (its URL as it was on record): an hs.init cannot send the answer
	// elsewhere. Any other is refused as a bad token. This is defence in
	// depth: answerTo is the kept address whatever the hs.init names, and
	// the tokens' aud must be its URL (heldTokenFrom), so a from.relay
	// naming another URL could not move the answer even without it.
	answerTo := p.Relay
	if rk8 {
		// §3.4.1 rule T, §3.4.2 RK8: a reconnect message that announces a
		// key with relay_links brings tokens minted by that key's mailbox,
		// and the answer goes there.
		answerTo = relayOf(body.From.Relay)
	} else if rstate == relayEarlierBefore {
		answerTo = PeerRelay{}
		if e := p.earlierRelay(sender); e != nil && suite.EqualPublic(body.From.Relay.PK, sender) &&
			body.From.Relay.URL == e.Relay.URL && body.From.Relay.Mailbox == e.Relay.Mailbox {
			answerTo = e.Relay
		}
	}
	st, err1 := m.carriedTokenFrom(body.Token, p, answerTo, TokStanding)
	rt, err2 := m.carriedTokenFrom(body.ReconnectToken, p, answerTo, TokReconnect)
	if err1 != nil || err2 != nil {
		if rk8 {
			m.refusePeerKey(p, "token_unusable", now) // cannot occur: checked above
			pi.Discard()
			return
		}
		m.audit(now, "reconnect_bad_token", p.ID)
		pi.Discard()
		return
	}
	record := m.recordRelayKey(p, sender)
	if rk8 {
		// Table A's preamble and §6.3's sender check give way to the links
		// (RK8): the deposit key, one the vault keeps for p, is the key the
		// hs.init is checked against, and its hs.fin's expected sender.
		record = sender
	}
	cfg := handshake.ResponderConfig{
		Identity: m.keys.ik, Policy: policyFor(p.Kind), PinnedSuite: p.Suite,
		CollectSender: sender, RecordRelayKey: record, KnownInitiatorIK: p.IK,
		KnownInitiatorChain: p.chainRotations(),
		ExpectedCtx:         body.Ctx, Now: now, LinkedSender: rk8,
		Rotations: m.ownRotationsSince(ownChain), Features: m.featuresFor(p),
	}
	// §3.4.2 RK8: deposited with an earlier key of the vault's (the carried
	// token's sub), the answer announces the current key with the links.
	cfg.Relay, cfg.RelayLinks = m.rk8Announce(m.depositSub(st.Token))
	var issued []IssuedToken
	var err error
	if cfg.Token, issued, err = m.mintStanding(p, now, issued); err != nil {
		pi.Discard()
		return
	}
	if cfg.ReconnectToken, issued, err = m.mintReconnect(p, now, issued); err != nil {
		for _, t := range issued {
			m.denyJTI(t.JTI, now)
		}
		pi.Discard()
		return
	}
	deny := func() {
		for _, t := range issued {
			m.denyJTI(t.JTI, now)
		}
	}
	th1 := pi.Th1()
	resp, env, err := pi.Respond(cfg) // checks the sender, the ctx and the chain
	if err != nil {
		m.audit(now, "reconnect_refused", p.ID)
		deny()
		return
	}
	m.heard(p, now) // §7.5: a reconnect of theirs opened
	rs, err := resp.Export()
	if err != nil {
		resp.Abort()
		deny()
		return
	}
	pend := &PendingReconnect{Standing: st, Reconnect: rt, Named: named, Older: kind == ctxOlder, Fork: kind == ctxFork || forkEp,
		TS: pi.Inner().TS}
	if forkEp {
		pend.ForkRef = "epoch" // §3.4.1 F2: judged at hs.fin (H5's exemption)
	}
	if rk8 {
		pend.RelayLinks = marshalRelayLinks(body.RelayLinks)
		a := relayOf(body.From.Relay)
		pend.Announced = &a
	}
	// Links already followed (from identity.rotate) are not added again;
	// the rest are followed at hs.fin, once sig_I verified.
	if len(body.Rotations) > 0 {
		pend.IK = body.From.IK
		for _, r := range body.Rotations {
			pend.Rotations = append(pend.Rotations, r.Marshal())
		}
	}
	id := m.newID(now)
	oe := &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: answerTo.URL, Mailbox: answerTo.Mailbox,
		Token:   st.Token, // the standing token the hs.init brought: ours may have expired
		Payload: env, Handshake: true, CarriedTok: true, Acct: AcctContent, For: p.ID, ID: m.newID(now)}
	aw := &AwaitingHS{ID: id, PeerID: p.ID, Purpose: handshake.PurposeReconnect, Created: now, Resp: rs, Issued: issued,
		OwnChain: m.ownChainNow(), RespOutbox: oe.ID, Reconnect: pend, Th1: th1[:],
		NamedConfirmed: namedConf, InitTS: pi.Inner().TS,
		Signer: append([]byte(nil), body.From.IK...), Acct: AcctContent, For: p.ID}
	// §7.5: the contact's answer goes into its reservation (the door), as a
	// whole, before anything of it is kept. With content full, the newest
	// takes the place of the oldest answers (H5's 4 while there is room).
	// The answer, its queued hs.resp and its hs.init's mark (§7.5).
	size := awaitingSize(aw) + m.outboxCost(len(oe.Payload)) + 6*(len(oe.Token)+len(oe.RelayURL)) +
		m.markSize(AcctEvidence, p.ID, th1, now)
	if m.relayBlocked(p.ID) {
		// Not queued whatever the room: decided before any door evicts or
		// frees anything for it.
		m.audit(now, "reconnect_not_taken", p.ID)
		rs.Wipe()
		resp.Abort()
		deny()
		return
	}
	taken := false
	if pend.Fork {
		// Fork evidence (a reconnect naming a forked epoch): the evidence
		// term, so that a full vault still notices a copy.
		aw.Acct, oe.Acct = AcctEvidence, AcctEvidence
		taken = m.takeEvidence(p, size, now)
	}
	for !taken && !pend.Fork {
		if taken = m.takeReserved(p, size); !taken && !m.freeOldestReconnectAnswer(p, now) {
			break
		}
	}
	if !taken && !pend.Fork {
		// Past its reservation (a chain longer than reserved): the newest
		// answer may take the spare term, one contact at a time (§7.5).
		if taken = m.takeSpare(p, size, now); taken {
			aw.Acct, aw.For, oe.Acct, oe.For = AcctSpare, p.ID, AcctSpare, p.ID
		}
	}
	if !taken || !m.enqueueTaken(oe, now) {
		m.audit(now, "reconnect_not_taken", p.ID)
		rs.Wipe()
		resp.Abort()
		deny() // the tokens minted for it are never sent
		return
	}
	m.markInit(aw.Acct, p.ID, th1, now)
	m.st.Awaiting[id] = aw
	m.awaiting[id] = resp
	m.capReconnectAnswers(p, now)
	// §6.6 "Between two persons" (0.74.0): with our own reconnect open as
	// well, the lower th1 wins; a higher one of ours is abandoned now.
	if !p.isService() {
		m.crossingPersons(p, now)
	}
}

// refusedReconnectLinks is §6.6 "The links of a refused reconnect"
// (0.88.2 as revised, owner decision a): a reconnect hs.init refused only
// because the vault's own reconnect with p is pending (from its hs.fin
// until confirmed or abandoned) still has its identity links applied, in
// the write that refuses it. The caller has made the replay, sender and
// second-successor checks; here: the whole chain resolves from the stored
// ik to from.ik with from.kem its last new_kem, its ctx would otherwise
// be accepted (and is not a replaced line's), and no link is one Table B
// would refuse (ik_rollback, rejected_ik: then none is followed). The
// links are followed as an identity.rotate's would be: H5, "Pending
// epochs at a link", "Epochs after an ik link" (this hs.init as the
// position) and strict F1 with E the epoch the ctx names. Nothing
// restarts beside the vault's own pending reconnect, nothing is answered,
// and neither R29-K9 nor "Fork by ctx" is run.
func (m *Manager) refusedReconnectLinks(p *Peer, body *handshake.Init, now time.Time) {
	pe := p.Pending
	if pe == nil || pe.Purpose != handshake.PurposeReconnect || len(body.Rotations) == 0 {
		return
	}
	final, kem, n, err := handshake.ResolveChainKnown(p.IK, p.chainRotations(), body.Rotations)
	if err != nil || !suite.EqualPublic(final, body.From.IK) || kem == nil || body.From.KEM == nil || !kem.Equal(body.From.KEM) ||
		n >= len(body.Rotations) {
		return
	}
	links := body.Rotations[n:]
	if p.linksRefused(final, links) != "" {
		// Table B would refuse it (ik_rollback, rejected_ik): none of the
		// links is followed (all or nothing).
		m.note(now, "refused_reconnect_links_none", p.ID)
		return
	}
	// Its ctx would otherwise be accepted, and is not fork evidence:
	// judged as if the vault's own reconnect were not pending (the
	// current, the confirmed or an abandoned-while-pending epoch; a
	// service's older epoch); a fork-evidence epoch ("Fork by ctx", with
	// the ik the links reach) or a replaced line's is not.
	p.Pending = nil
	named, _, forkEp, refuse := m.classifyCtx086(p, body.Ctx, links)
	p.Pending = pe
	if refuse || forkEp {
		return
	}
	if named == nil {
		if kind, _ := classifyCtx(p, body.Ctx, now); kind == ctxNone || kind == ctxFork {
			return
		}
	}
	var e []byte
	for _, x := range p.Epochs {
		if !x.Pending && body.Ctx == handshake.EpochCtx(epochIDOf(x.ID)) {
			e = x.ID
		}
	}
	prev := m.noLinkRestart
	m.noLinkRestart = true
	m.followLinks(p, links, e, now)
	m.noLinkRestart = prev
	m.note(now, "refused_reconnect_links", p.ID)
	if p.Pending == nil && !p.suspended() && p.State == PeerActive {
		// H5 / "Pending epochs at a link" ended the vault's own pending
		// reconnect: it is started again (under the new links; after a
		// demotion naming as K5 says), and no other handshake is.
		m.note(now, "refused_reconnect_links_restart", p.ID)
		m.startReconnect(p, now)
	}
}

// MaxReconnectAnswers is how many answers to a peer's reconnects the
// vault keeps awaiting hs.fin (§3.4.1 H5, 0.88.2 owner decision a): a new
// answer does not end an earlier one pinned to the same ik; the first
// hs.fin whose sig_I verifies is established and the others are dropped
// then (finishReconnect).
const MaxReconnectAnswers = 4

// capReconnectAnswers drops the oldest answers to p's reconnects beyond
// MaxReconnectAnswers, revoking their tokens.
func (m *Manager) capReconnectAnswers(p *Peer, now time.Time) {
	for {
		var oldest string
		n := 0
		for _, id := range sortedKeys(m.st.Awaiting) {
			aw, sortedOK := m.st.Awaiting[id]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if aw.New != nil || aw.PeerID != p.ID || aw.Purpose != handshake.PurposeReconnect {
				continue
			}
			n++
			if o := m.st.Awaiting[oldest]; oldest == "" || aw.Created.Before(o.Created) || aw.Created.Equal(o.Created) && id < oldest {
				oldest = id
			}
		}
		if n <= MaxReconnectAnswers {
			return
		}
		m.note(now, "reconnect_answer_capped", p.ID)
		m.abandonAwaiting(oldest, now)
	}
}

// ownThHigher reports whether th1 of our own reconnect og is higher than
// that of an answer aw (big-endian bytes, §6.6 "Between two persons"). A
// record without a th1 (written before 0.74.0) compares as not higher.
func ownThHigher(og *OutgoingHS, aw *AwaitingHS) bool {
	return len(og.Th1) == 32 && len(aw.Th1) == 32 && bytes.Compare(og.Th1, aw.Th1) > 0
}

// answeredReconnects returns the ids of the reconnect answers p has
// awaiting hs.fin.
func (m *Manager) answeredReconnects(p *Peer) []string {
	var ids []string
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.New == nil && aw.PeerID == p.ID && aw.Purpose == handshake.PurposeReconnect {
			ids = append(ids, id)
		}
	}
	return ids
}

// crossingPersons compares our own open reconnect to p with the answers
// awaiting hs.fin (§6.6 "Between two persons", 0.74.0). When our th1 is
// higher than that of an answer, our own is abandoned: no hs.fin, the tokens
// its hs.init carried revoked, a later hs.resp to it dropped and audited,
// and the peer's reconnect is established at the peer's hs.fin. When it is
// lower, nothing happens yet: our own completes at the peer's hs.resp. It
// reports whether our own was abandoned.
func (m *Manager) crossingPersons(p *Peer, now time.Time) bool {
	ids := m.answeredReconnects(p)
	if len(ids) == 0 {
		return false
	}
	abandoned := false
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New != nil || og.PeerID != p.ID || og.Purpose != handshake.PurposeReconnect || og.Replaced {
			continue
		}
		for _, aid := range ids {
			if ownThHigher(og, m.st.Awaiting[aid]) {
				m.audit(now, "reconnect_crossing_abandoned", p.ID)
				m.abandonOutgoing(id, now)
				abandoned = abandoned || m.st.Outgoing[id] == nil
				break
			}
		}
	}
	return abandoned
}

func epochIDOf(b []byte) [suite.EpochIDSize]byte {
	var id [suite.EpochIDSize]byte
	copy(id[:], b)
	return id
}

// handleRekeyInit handles a rekey hs.init that arrived in session mode
// (§6.2, §6.5). 0.86.0 (§6.3.1): one under the confirmed epoch while it is
// not current is accepted as if current (rule E applies at its hs.fin);
// with a pending epoch of the vault's own, a rekey under the current epoch
// whose ts is not later than the hs.resp the vault processed crosses it
// and is dropped, a later one abandons the pending epoch; an answer the
// vault could not deposit (no valid standing token) is not made (rule J).
func (m *Manager) handleRekeyInit(ctx context.Context, p *Peer, in *envelope.Inner, ep *handshake.Epoch, raw []byte, sender ed25519.PublicKey, now time.Time) disposition {
	if p.Kind != KindConnection {
		// §6.3.1 "Devices and agents" (R29-D3): the vault is always the
		// initiator toward its device or agent; a rekey hs.init from one
		// is acked, dropped and audited drop.peer_key (ref unexpected),
		// and answered by none.
		m.refusePeerKey(p, "unexpected", now)
		m.deviceUpdateNeeded(p, now) // R29-D4
		return ackAfterFlush
	}
	kr := m.sessions[p.ID]
	if kr == nil || ep == nil {
		m.audit(now, "rekey_not_current_epoch", p.ID)
		return ackAfterFlush
	}
	epID := ep.ID()
	namedConf := false
	precheck := m.rekeyPrecheck(p, in, ep, sender, now)
	// §10.8: a connection's rekey hs.init gives its features (left here by
	// inbound) unless Table B's Rejected or Ancestor row refused it (an
	// unknown_ik one still gives them); a device's were taken in inbound.
	if p.Kind == KindConnection && !errors.Is(precheck, errPeerKeyRefused) {
		m.noteFeatures(p, in.Features)
	}
	if err := precheck; err != nil {
		// Refused before anything changes: a malformed or forged hs.init
		// (no opening under ep alone vouches for its body) moves nothing.
		// One refused by Table B is audited once, as drop.peer_key.
		if !peerKeyAudited(err) {
			m.audit(now, "rekey_rejected", p.ID)
		}
		return ackAfterFlush
	}
	if b, err := handshake.ParseInit(in.Body); err == nil {
		for _, r := range b.Rotations {
			m.rotationConflict(p, r, now) // recorded as seen now that it passed (rule C)
		}
		dropParsedInit(b)
	}
	m.splitProof(p, ep, in, now) // 0.100.4 §6.3.1: refused rekey_not_current_epoch below or not
	if kr.Current() != ep {
		if bytes.Equal(epID[:], p.confirmedID()) && ep.HasRK() {
			namedConf = true
		} else {
			var rots []*handshake.Rotation
			if b, err := handshake.ParseInit(in.Body); err == nil {
				rots = b.Rotations
				dropParsedInit(b) // the rotations are kept
			}
			m.rekeyOtherEpoch(p, ep, rots, now)
			m.audit(now, "rekey_not_current_epoch", p.ID)
			return ackAfterFlush
		}
	}
	// Not reached with an error after a passed precheck: AcceptRekey repeats
	// rekeyPrecheck's checks on the same input and now, and the epoch's rk
	// is nil only once it is not current or destroyed, which leaves this
	// point only through namedConf (ep.HasRK). Kept fail-closed.
	pi, err := handshake.AcceptRekey(raw, in, ep, now)
	if err != nil {
		m.audit(now, "rekey_rejected", p.ID)
		return ackAfterFlush
	}
	defer pi.Discard() // last: the hs.init's plaintext (in, now pi's) and parsed body
	if testPendingInitHook != nil {
		testPendingInitHook(pi)
	}
	if m.initAnswered(p.ID, pi.Th1()) {
		// (0.88.2, the final review's F2) The same rekey hs.init again (I
		// re-deposited it after a crash, under a new msg_id): answered once
		// only, as a reconnect's (§6.6 "Replay"); a second answer would wait
		// L for an hs.fin that never comes and hold R's rekeys back.
		m.audit(now, "rekey_init_replayed", p.ID)
		pi.Discard()
		return ackAfterFlush
	}
	if pe := p.Pending; pe != nil && kr.Current() == ep {
		if !in.TS.After(pe.RespTS) {
			// §6.3.1 "Crossing": the peer establishes ours at its hs.fin.
			m.audit(now, "rekey_crossing_pending", p.ID)
			pi.Discard()
			return ackAfterFlush
		}
		// The peer's answer to ours ended without hs.fin (§6.5).
		m.abandonPending(p, "later_rekey", false, now)
	}
	if p.Standing.Token == "" || !now.Before(p.Standing.Exp) {
		// Rule J (§6.3.1 "Lifetimes"): no standing token valid by its exp,
		// so no answer could be deposited: none is made, and neither the
		// rekey block nor §6.6's holds the vault back from reconnecting.
		m.audit(now, "rekey_undepositable", p.ID)
		pi.Discard()
		if p.Kind == KindConnection {
			m.noStandingReconnect(p, now)
		}
		return ackAfterFlush
	}
	if namedConf {
		// §6.3.1: the vault abandons its own open rekey for it.
		for _, id := range sortedKeys(m.st.Outgoing) {
			og, sortedOK := m.st.Outgoing[id]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey && !og.Replaced {
				m.abandonOutgoing(id, now)
			}
		}
	}
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect && !bytes.Equal(og.Named, p.LastEpochID) {
			// A reconnect naming an epoch (after a demotion, or by strict
			// F1) is open: it replaces this rekey, which the peer cannot
			// finish with the vault's current ik (the trust model's r8,
			// point 2).
			m.audit(now, "rekey_replaced_by_reconnect", p.ID)
			pi.Discard()
			return ackAfterFlush
		}
	}
	// Crossing handshakes: the lower th1 wins (§6.5; 0.86.0: whatever
	// their purposes).
	if m.crossingRekeyLoses(p, pi.Th1(), now) {
		pi.Discard()
		return ackAfterFlush
	}
	// §7.5: one open rekey answer per line (the hs.init's signer and the
	// epoch it rekeys): a later hs.init replaces only within its line; an
	// older or equal one is not answered. At most maxRekeyAnswers per
	// contact, maxOtherLineAnswer of them on other lines than its current
	// one: the oldest of the other lines goes first.
	initIK := pi.Init().From.IK
	current := suite.EqualPublic(initIK, p.IK) && bytes.Equal(epID[:], curID(m.sessions[p.ID]))
	var same string
	var others []string
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw := m.st.Awaiting[id]
		if aw.New != nil || aw.PeerID != p.ID || aw.Purpose != handshake.PurposeRekey {
			continue
		}
		if suite.EqualPublic(aw.Signer, initIK) && bytes.Equal(aw.InitEpoch, epID[:]) {
			if !in.TS.After(aw.InitTS) {
				m.audit(now, "rekey_init_not_later", p.ID)
				pi.Discard()
				return ackAfterFlush
			}
			same = id
			continue
		}
		if aw.Acct == AcctEvidence {
			others = append(others, id)
		}
	}
	if same != "" {
		m.freeAnswer(p, same, now)
	}
	if !current {
		sort.SliceStable(others, func(i, j int) bool { return m.st.Awaiting[others[i]].Created.Before(m.st.Awaiting[others[j]].Created) })
		for len(others) >= maxOtherLineAnswer {
			m.freeAnswer(p, others[0], now)
			m.audit(now, "rekey_line_dropped", p.ID) // §7.5: the oldest other line, for the cap
			others = others[1:]
		}
	}
	cfg := handshake.ResponderConfig{
		Identity: m.keys.ik, Policy: policyFor(p.Kind), PinnedSuite: p.Suite,
		CollectSender: sender, RecordRelayKey: m.recordRelayKey(p, sender), KnownInitiatorIK: p.IK,
		KnownInitiatorChain: p.chainRotations(), Now: now, Features: m.featuresFor(p),
	}
	// S8: the vault's links since the signer of the epoch rekeyed.
	chain := p.OwnChainAtEpoch
	if e := p.epochMeta(epID[:]); e != nil && e.OwnChain < chain {
		chain = e.OwnChain
	}
	cfg.Rotations = m.ownRotationsSince(chain)
	body := pi.Init()
	resp, env, err := pi.Respond(cfg)
	if err != nil {
		m.audit(now, "rekey_refused", p.ID)
		return ackAfterFlush
	}
	m.heard(p, now) // §7.5: a rekey of theirs opened
	rs, err := resp.Export()
	if err != nil {
		return ackAfterFlush
	}
	id := m.newID(now)
	aw := &AwaitingHS{ID: id, PeerID: p.ID, Purpose: handshake.PurposeRekey, Created: now, Resp: rs, OwnChain: m.ownChainNow(),
		NamedConfirmed: namedConf, InitTS: in.TS, InitEpoch: append([]byte(nil), epID[:]...),
		Signer: append([]byte(nil), body.From.IK...), Th1: func() []byte { t := pi.Th1(); return t[:] }(),
		Acct: AcctContent, For: p.ID}
	for _, r := range body.Rotations {
		aw.Links = append(aw.Links, r.Marshal())
	}
	oe := &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: env, Handshake: true,
		Acct: AcctContent, For: p.ID, ID: m.newID(now)}
	aw.RespOutbox = oe.ID // set before it is measured, as it is stored
	// §7.5: the contact's answer, as a whole, before anything of it is
	// kept: its current line's in its reservation, another line's (fork
	// evidence) in the evidence term.
	size := awaitingSize(aw) + m.outboxCost(len(oe.Payload)) + 6*(len(oe.Token)+len(oe.RelayURL)) +
		m.markSize(AcctEvidence, p.ID, pi.Th1(), now)
	if m.relayBlocked(p.ID) {
		m.audit(now, "rekey_not_taken", p.ID) // decided before any door evicts for it
		rs.Wipe()
		resp.Abort()
		return ackAfterFlush
	}
	var taken bool
	if current {
		taken = m.takeReserved(p, size)
	} else {
		aw.Acct, aw.For, oe.Acct, oe.For = AcctEvidence, p.ID, AcctEvidence, p.ID
		taken = m.takeEvidence(p, size, now)
	}
	if !taken || !m.enqueueTaken(oe, now) {
		m.audit(now, "rekey_not_taken", p.ID)
		rs.Wipe()
		resp.Abort()
		return ackAfterFlush
	}
	m.markInit(aw.Acct, p.ID, pi.Th1(), now) // answered once (the final review's F2)
	m.st.Awaiting[id] = aw
	m.awaiting[id] = resp
	return ackAfterFlush
}

// awaitingByKids finds the handshake awaiting this hs.fin by its new-epoch
// kids and the expected sender.
func (m *Manager) awaitingByKids(env *envelope.Envelope, sender ed25519.PublicKey) string {
	for _, id := range sortedKeys(m.awaiting) {
		r, sortedOK := m.awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		rk, sk := r.Kids()
		if !env.RecipientKid().Equal(rk) || !env.SenderKid().Equal(sk) {
			continue
		}
		aw := m.st.Awaiting[id]
		var pk []byte
		if aw.New != nil {
			pk = aw.New.Relay.PK
		} else if p := m.peer(aw.PeerID); p != nil {
			pk = p.Relay.PK
			if m.relayStateOf(p, sender) != relayForeign {
				pk = sender // §3.4.1: an earlier key of p's, judged by Table A (handleFin)
			}
		}
		if suite.EqualPublic(pk, sender) {
			return id
		}
	}
	return ""
}

func (m *Manager) peer(id string) *Peer {
	if p, ok := m.st.Devices[id]; ok {
		return p
	}
	return m.st.Connections[id]
}

// handleFin completes a handshake the vault responded to. The epoch is
// established only after sig_I and, where the purpose has a SAS, the
// commitment check (§6.3); a bad hs.fin is dropped and the handshake stays
// pending until it expires, while a commitment mismatch aborts it. Rekeys,
// reconnects and direct handshakes become active at once; the others
// become a request that awaits approval (0.10.3).
func (m *Manager) handleFin(ctx context.Context, id string, raw []byte, sender ed25519.PublicKey, now time.Time) disposition {
	aw, r := m.st.Awaiting[id], m.awaiting[id]
	// §3.4.2 RK7: an hs.fin to this open answer from an earlier key after
	// its cut-off passes to Table B when the answer's pinned ik is the
	// current one and its pass is not closed; sig_I must then verify.
	rk7 := m.rk7FinPasses(m.peer(aw.PeerID), aw, sender)
	if aw.New == nil && !rk7 && m.tableAHandshake(m.peer(aw.PeerID), sender, now) {
		return ackAfterFlush // §3.4.1 Table A: refused, the answer kept (S2)
	}
	if aw.New == nil && !(aw.Reconnect != nil && aw.Reconnect.Fork) {
		// The identity-link gate (idLinksAllowed) for the links this hs.fin
		// would apply (its rekey's, or its reconnect hs.init's), judged by
		// the hs.fin's sender: refused, the answer kept. (An answer kept as
		// fork evidence applies none: finishReconnect suspends first.)
		rots := parseRotations(aw.Links)
		if aw.Reconnect != nil {
			rots = parseRotations(aw.Reconnect.Rotations)
		}
		if ok, reason := m.idLinksAllowed(m.peer(aw.PeerID), sender, rots); !ok {
			m.refusePeerKey(m.peer(aw.PeerID), reason, now)
			return ackAfterFlush
		}
	}
	if rk7 && !m.peer(aw.PeerID).keepsRelayKey(r.CollectSender()) {
		m.refusePeerKey(m.peer(aw.PeerID), "superseded_relay", now)
		return ackAfterFlush
	}
	from := m.unpinnedSender(aw.New == nil, aw.PeerID, r.CollectSender(), sender)
	if rk7 {
		from = r.CollectSender() // both keys the vault keeps for the peer; acceptFrom judged the sender
	}
	fr, err := r.HandleFin(raw, from, now)
	switch {
	case rk7 && err != nil && !errors.Is(err, handshake.ErrType) && !errors.Is(err, handshake.ErrSASCommit):
		// sig_I does not verify (or the hs.fin is otherwise bad): RK7's
		// condition fails, so Table A's row refuses it, the answer kept.
		m.refusePeerKey(m.peer(aw.PeerID), "superseded_relay", now)
		return ackAfterFlush
	case errors.Is(err, handshake.ErrType):
		// A message in the new epoch that arrived before hs.fin: the epoch
		// is not established yet, so leave it unacked for redelivery
		// (within 0.100.7's cap: past it, acked and dropped).
		conn := awaitingConn(m, aw)
		if !m.leaveForRedelivery(leftRule{answer: id, epoch: conn && aw.New == nil}, aw.PeerID, conn, now) {
			return ackAfterFlush
		}
		if conn && aw.New == nil {
			return openNewEpoch
		}
		return openFirstContact
	case errors.Is(err, handshake.ErrSASCommit):
		// Signed by the initiator, yet n_I does not open its commitment:
		// abort and drop the request it belonged to (§6.3, §6.4, §6.7).
		m.audit(now, "sas_commit_mismatch", aw.PeerID)
		m.dropAwaiting(id, "failed", now)
		return ackAfterFlush
	case err != nil:
		m.audit(now, "hs_fin_rejected", aw.PeerID)
		return ackAfterFlush
	}
	defer wipeInner(fr.Inner) // only its ts and features are read below
	m.forgetAwaiting(id)
	delete(m.awaiting, id)
	if aw.New != nil && !aw.Direct {
		m.newRequest(aw, fr, now)
		return ackAfterFlush
	}
	p := aw.New
	if p == nil {
		p = m.peer(aw.PeerID)
	}
	if p == nil {
		fr.Epoch.Destroy()
		return ackAfterFlush
	}
	m.heard(p, now) // §7.5: an hs.fin of theirs opened
	finRefused := oldOrRejected(p, aw.Resp.VerifyIK)
	finLinks := parseRotations(aw.Links)
	if aw.Reconnect != nil {
		finLinks = parseRotations(aw.Reconnect.Rotations)
	}
	// Nor from an answer whose fresh links the backstops below refuse
	// (rejected_ik, ik_rollback); the links already followed are not
	// judged.
	finFresh := finLinks[handshake.KnownPrefix(p.chainRotations(), finLinks):]
	if !p.suspended() && finRefused == "" && p.linksRefused(aw.Resp.VerifyIK, finFresh) == "" {
		m.noteFeatures(p, fr.Inner.Features) // 0.86.0, §10.8; not an old copy's (refused below, ancestor_ik, rejected_ik)
	}
	fid := fr.Epoch.ID()
	exempt := finRefused == "ancestor_ik" && (aw.Replaced || (aw.Reconnect != nil && aw.Reconnect.Fork))
	if aw.New == nil && !exempt && finRefused != "" {
		// §3.4.1 Table B: an hs.fin to an answer made from a key the
		// connection has since rotated away from is refused (ancestor_ik),
		// whatever path the rotation came by: an old copy that still holds
		// that key would otherwise get the epoch; so is one to an answer
		// made from a key the member has since rejected (rejected_ik).
		// Judged after sig_I verifies. An answer of the replaced line, or
		// one kept as fork evidence, from an ancestor goes on to its own
		// handling below (the Ancestor row's fork-evidence case); the
		// Rejected row has no such case, so one from a rejected key is
		// refused here too (a resolve abandons every answer, so only a
		// state put in by hand reaches it today).
		fr.Epoch.Destroy()
		for _, t := range aw.Issued {
			m.revokeIssued(t, p.ID, now)
		}
		m.refusePeerKey(p, finRefused, now)
		return ackAfterFlush
	}
	if aw.Reconnect != nil {
		m.finishReconnect(p, aw, fr, now)
		m.rk7Established(p, fid[:], sender)
		return ackAfterFlush
	}
	if aw.Replaced {
		fr.Epoch.Destroy() // a rekey answered on the replaced line (§6.6): see handleResp
		m.replacedRekeyAnswered(p, fr.Inner.TS, now)
		return ackAfterFlush
	}
	if p.suspended() {
		// §3.4, §6.6: a suspended connection accepts nothing.
		fr.Epoch.Destroy()
		m.audit(now, "hs_fin_dropped", p.ID)
		return ackAfterFlush
	}
	if aw.New != nil {
		// A direct handshake (enrollment, recovery): a new device.
		m.activate(p, fr.Epoch, aw.Purpose, aw.Issued, "", chainOr(aw.OwnChain, len(m.st.Rotations)), actOpts{signer: p.IK}, now)
		return ackAfterFlush
	}
	m.responderEstablish(p, aw, fr, now, func(o actOpts) {
		m.activate(p, fr.Epoch, aw.Purpose, aw.Issued, "", chainOr(aw.OwnChain, len(m.st.Rotations)), o, now)
	})
	m.rk7Established(p, fid[:], sender)
	return ackAfterFlush
}

// responderEstablish is the responder's write at a verified hs.fin of a
// rekey or reconnect (0.86.0, §6.3.1 "Responder"): the vault's own pending
// epoch with the peer is abandoned, rule E applies if the handshake named
// the confirmed epoch while it was not current, the epoch activates (the
// confirmed one keeping its rk), and hs.confirm is queued.
func (m *Manager) responderEstablish(p *Peer, aw *AwaitingHS, fr *handshake.FinResult, now time.Time, activate func(actOpts)) {
	if aw.Reconnect == nil && len(aw.Links) > 0 {
		// Table B "Reached" (S8): the rekey's links, applied at hs.fin, then
		// H5. They are worked out again against what was followed since.
		all := parseRotations(aw.Links)
		final, _, n, err := handshake.ResolveChainKnown(p.IK, p.chainRotations(), all)
		if err != nil || len(all) != len(aw.Links) || !bytes.Equal(final, aw.Signer) {
			fr.Epoch.Destroy()
			m.audit(now, "hs_fin_dropped", p.ID)
			return
		}
		for _, r := range all[n:] {
			// §7.5: rule C again before the first is followed: a second
			// successor may have arrived since the hs.init.
			if rejectedLink(p, r) || p.rejected(r.OldIK) {
				continue // refused below by Table B (rejected_ik)
			}
			if m.rotationConflictRec(p, r, false, now) {
				fr.Epoch.Destroy()
				for _, t := range aw.Issued {
					m.revokeIssued(t, p.ID, now)
				}
				if p.Conflict == nil {
					m.audit(now, "hs_fin_dropped", p.ID)
				}
				return
			}
		}
		// Nothing is restarted beside the epoch this hs.fin establishes
		// (the vault's own open handshakes are abandoned below). Strict F1
		// runs with E the epoch the hs.init traveled under (§3.4.1
		// invariant I3, owner decision 2026-11-12): an epoch of P after E
		// signed by the link's old_ik, established at Q before this hs.fin
		// (so not demoted by position), was a copy's, as P sent the rekey
		// under E holding the link. This hs.fin's own epoch is not yet
		// recorded and is not judged. A record without InitEpoch (written
		// before it) runs none, as before.
		if reason := p.linksRefused(final, all[n:]); reason != "" {
			// Table B at the hs.fin: for links through a rejected key a
			// backstop (the hs.init was judged against the keys rejected then;
			// one rejected since is caught here); for links that reach an
			// ancestor or come back to a key left, the only check.
			fr.Epoch.Destroy()
			for _, t := range aw.Issued {
				m.revokeIssued(t, p.ID, now)
			}
			m.refusePeerKey(p, reason, now)
			return
		}
		prev := m.noLinkRestart
		m.noLinkRestart = true
		m.followLinksF1(p, all[n:], nil, aw.InitEpoch, now)
		m.noLinkRestart = prev
		if p.suspended() {
			// Following them suspended the connection (as finishReconnect
			// and handleResp): the new epoch is not established.
			fr.Epoch.Destroy()
			return
		}
	}
	if p.Pending != nil {
		m.abandonPending(p, "peer_activated", false, now)
	}
	if aw.NamedConfirmed {
		m.ruleE(p, aw.InitTS, now)
	}
	signer := aw.Signer
	if signer == nil {
		signer = p.IK
	}
	activate(m.responderActivation(p, signer, now))
	m.queueConfirm(p, now)
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		// A verified hs.fin comes first, whatever the two purposes (0.86.6
		// S6): the vault's own open handshake is abandoned.
		if og.New == nil && og.PeerID == p.ID && !og.Replaced {
			m.abandonOutgoing(id, now)
		}
	}
}

// finishReconnect applies a reconnect once its hs.fin verified (sig_I
// checked by HandleFin): only now do the tokens, the rotation chain and the
// epoch change (§6.6 "Replay"). An hs.fin that names a replaced line is the
// evidence of two copies and suspends instead of activating (§6.6 "Fork
// detection"). A verified hs.fin settles the connection's other open
// reconnects: the vault's own is abandoned, as are other answers (§6.6
// "Crossing reconnects", 0.72.1).
func (m *Manager) finishReconnect(p *Peer, aw *AwaitingHS, fr *handshake.FinResult, now time.Time) {
	pend := aw.Reconnect
	denyIssued := func() {
		for _, t := range aw.Issued {
			m.denyJTI(t.JTI, now)
		}
	}
	if p.suspended() {
		fr.Epoch.Destroy()
		denyIssued()
		m.audit(now, "hs_fin_dropped", p.ID)
		return
	}
	if pend.Fork {
		fr.Epoch.Destroy()
		denyIssued()
		m.suspendForkRef(p, pend.ForkRef, now)
		return
	}
	// The chain is worked out again against what the connection followed
	// since the hs.init (§3.4, §6.6): links followed meanwhile (from
	// identity.rotate) are skipped, and a stale reconnect must not roll the
	// identity back or fork it.
	var fresh []*handshake.Rotation
	var kem *suite.PublicKey
	if len(pend.Rotations) > 0 {
		all := parseRotations(pend.Rotations)
		if len(all) != len(pend.Rotations) {
			fr.Epoch.Destroy()
			denyIssued()
			m.audit(now, "reconnect_refused", p.ID)
			return
		}
		final, k, n, err := handshake.ResolveChainKnown(p.IK, p.chainRotations(), all)
		if err != nil || !suite.EqualPublic(final, pend.IK) {
			fr.Epoch.Destroy()
			denyIssued()
			m.audit(now, "reconnect_refused", p.ID)
			return
		}
		fresh, kem = all[n:], k
		for _, r := range fresh {
			// §7.5: rule C again before the first is followed: a second
			// successor may have arrived since the hs.init (one the member
			// dropped is refused).
			if rejectedLink(p, r) || p.rejected(r.OldIK) {
				continue // refused below by Table B (rejected_ik)
			}
			if m.rotationConflictRec(p, r, false, now) {
				fr.Epoch.Destroy()
				denyIssued()
				if p.Conflict == nil {
					m.audit(now, "reconnect_refused", p.ID)
				}
				return
			}
		}
	}
	// §3.4.2 RK8: rule U's checks that do not depend on the ik, rule T on
	// the hs.init's token for the announced key's mailbox, and RK5's ik
	// requirement, before any link is applied (RK10): on a failure the
	// reconnect does not complete and nothing is followed.
	var rk8Rest []*handshake.RelayLink
	rk8 := m.opt.RelayKeyRotation && len(pend.RelayLinks) > 0 && pend.Announced != nil
	if rk8 {
		reason := ""
		links, ok := parseRelayLinksStored(pend.RelayLinks)
		if !ok {
			reason = "relay_unlinked"
		} else if rk8Rest, reason = m.rk8Checks(p, links, pend.Announced.PK); reason == "" {
			if _, err := m.carriedTokenFrom(pend.Standing.Token, p, *pend.Announced, TokStanding); err != nil {
				reason = "token_unusable"
			} else if _, err := m.keyForTokenFrom(pend.Standing.Token, p, *pend.Announced, TokStanding); err != nil && len(rk8Rest) > 0 {
				// (0.100.2 §3.4.2 RK17) the follow's standing token: rule U's check, when
				// links remain to follow; with every link followed already nothing is
				// followed, the handshake goes on and rule T takes its tokens (RK8).
				reason = "token_unusable"
			} else if !rk8IKOK(p, aw.Signer, parseRotations(pend.Rotations)) {
				reason = ikReason(p, aw.Signer)
			}
		}
		if reason != "" {
			fr.Epoch.Destroy()
			denyIssued()
			m.refusePeerKey(p, reason, now)
			return
		}
	}
	if reason := p.linksRefused(aw.Signer, fresh); len(fresh) > 0 && reason != "" {
		// Table B at the hs.fin: for links through a rejected key a backstop
		// (the hs.init was judged against the keys rejected then; one rejected
		// since is caught here); for links that reach an ancestor or come back
		// to a key left, the only check. None of them is followed.
		fr.Epoch.Destroy()
		denyIssued()
		m.refusePeerKey(p, reason, now)
		return
	}
	if pend.Older {
		m.setWatch(p, pend.Named, pend.TS, now)
	}
	ref := p.activatedAt(pend.Named)
	// 0.88.2 (R29-T1): the tokens the hs.init carried are not adopted at
	// hs.fin: they are kept for this epoch and adopted when the confirmed
	// epoch reaches it (setConfirmed). Recorded before the links are
	// followed, so that nothing they set off reconnects for want of a token
	// (carriedWait) once the epoch is current.
	fid := fr.Epoch.ID()
	m.supersedeCarried(p) // this reconnect supersedes earlier carried tokens
	p.Carried = append(p.Carried, CarriedTokens{Epoch: append([]byte(nil), fid[:]...), Standing: pend.Standing,
		Reconnect: pend.Reconnect, Since: now})
	if len(fresh) > 0 && kem != nil {
		// Table B "Reached": the links are applied, then H5 (answers
		// pinned to an ik no longer current are dropped), with "Epochs
		// after an ik link" and "Pending epochs at a link"; nothing is
		// restarted beside the epoch this reconnect establishes. Strict F1
		// runs with E the epoch the hs.init named (§3.4.1 invariant I3,
		// owner decision 2026-11-12), as for a refused reconnect's links
		// (refusedReconnectLinks), the ctx now authenticated by sig_I: an
		// epoch of P after it signed by the link's old_ik, established at Q
		// before this hs.fin, was a copy's. An answer recorded without
		// Named runs none, as before.
		m.noLinkRestart = true
		m.followLinksF1(p, fresh, nil, pend.Named, now)
		m.noLinkRestart = false
		if p.suspended() {
			fr.Epoch.Destroy()
			denyIssued()
			// (Release 29 final review, item 2) The epoch is not established: its carried record goes with it,
			// so that no later sweep audits a discard (carried_discarded) of tokens never held for a usable epoch.
			m.dropCarried(p, fid[:])
			return
		}
	}
	// §3.4.2 RK8: the relay links after the identity links, in this write;
	// this hs.fin is the cut-off and counts as before it.
	var rk8Passed []ed25519.PublicKey
	rk8Old := p.Relay
	if rk8 {
		var ok bool
		if rk8Passed, rk8Old, ok = m.rk8Follow(p, rk8Rest, addrOf(*pend.Announced), aw.Signer, now); !ok {
			fr.Epoch.Destroy()
			denyIssued()
			m.dropCarried(p, fid[:])
			m.refusePeerKey(p, "unexpected", now) // cannot occur after rk8Checks
			return
		}
	}
	// Both ends settle on this epoch: a service yields (§6.6 "Crossing
	// reconnects", 0.72.1) and between two persons a verified hs.fin
	// comes first whatever the th1 (§6.6 "Between two persons", 0.74.0),
	// so our own reconnect is abandoned, and any other answer with it.
	for _, id := range sortedKeys(m.st.Awaiting) {
		o, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if id == aw.ID || o.New != nil || o.PeerID != p.ID {
			continue
		}
		// (0.88.2) R's open rekey answers to I go too: a verified reconnect
		// from I means I abandoned its pending epoch and its rekeys and
		// starts none while a reconnect is open (as I drops its rekey
		// answers at its own reconnect's hs.resp). An hs.fin for one,
		// redelivered after this epoch is confirmed, would otherwise make
		// rule E destroy this epoch: a false fork. Release 29's rekey
		// answers carry no tokens, so nothing is revoked. Not at a
		// restore's reconnect (pend.Older): its open rekey answers stay,
		// marked, as evidence against a second copy (markRekeysReplaced).
		if o.Purpose == handshake.PurposeReconnect || o.Purpose == handshake.PurposeRekey && !o.Replaced && !pend.Older {
			m.abandonAwaiting(id, now)
		}
	}
	m.abandonHandshakes(p, false, false, now)
	if pend.Older {
		// Rekeys open now were made on epochs of the line the restore
		// replaced. They stay, marked, so that a hs.resp or hs.fin from a
		// second copy is caught as fork evidence and a late one from the
		// restored peer activates nothing; they block no new rekey.
		m.markRekeysReplaced(p)
	}
	m.restoring = pend.Older
	m.responderEstablish(p, aw, fr, now, func(o actOpts) {
		m.activate(p, fr.Epoch, aw.Purpose, aw.Issued, "", chainOr(aw.OwnChain, len(m.st.Rotations)), o, now)
	})
	m.restoring = false
	m.rk8After(p, rk8Passed, rk8Old, now) // RK6 after the establishment
	if pend.Older {
		// §6.6 "Told to the member": audited, shown in History as "<name>
		// reconnected after restoring its data."; no feed item.
		m.record(Activity{Kind: "connection.restored_reconnect", ConnectionID: p.ID, Ref: envelope.FormatTS(ref), Audit: true}, now)
	}
}

// activate installs a new epoch for p and finishes the bookkeeping of a
// completed handshake, or of an approved request (pendingID: the incoming
// connection request it came from, for connection.event{added}).
//
// o says how the keyring installs it (0.86.0, §6.3.1: a responder's
// confirmed epoch keeps its rk, a confirmed pending epoch is installed
// already) and what the
// epoch record says (§3.4.1: its signer, who began it).
func (m *Manager) activate(p *Peer, ep *handshake.Epoch, purpose handshake.Purpose, issued []IssuedToken, pendingID string, ownChain int, o actOpts, now time.Time) {
	if m.opt.RelayKeyRotation && p.RelayRestart != nil {
		// §3.4.2 RK6: an epoch established after the follow ends a restart
		// still owed (the peer's reconnect or rekey made one current). That
		// any establishment ends it, whoever began the handshake, is a
		// reading of this release (RK6 names P's reconnect); the spec
		// should confirm.
		p.RelayRestart = nil
	}
	isNew := m.peer(p.ID) == nil
	// A reconnect that named an older epoch is told as
	// connection.restored_reconnect (the caller), in place of
	// connection.reconnected: History shows one line.
	restored := m.restoring
	// §10.8 (0.18.0): the first epoch under the vault's new ik carries
	// the profile.update with it.
	rotated := !isNew && m.rotationPending(p)
	if isNew {
		if p.Kind == KindConnection {
			m.dropRemovalNotices(p, now)
			m.st.Connections[p.ID] = p
		} else {
			m.st.Devices[p.ID] = p
		}
		m.sessions[p.ID] = &handshake.Keyring{}
	}
	kr := m.sessions[p.ID]
	if kr == nil {
		kr = &handshake.Keyring{}
		m.sessions[p.ID] = kr
	}
	if o.how != actInstalled {
		// 0.88.7 §8.3 "Re-sealed at a key change" (GC #7160 cause 2): the
		// entries waiting under the epoch being replaced go back to held;
		// sealHeld below seals them under ep (a confirmed pending epoch's
		// were, by confirmPending, before the keyring switched).
		m.resealAtKeyChange(p, kr)
	}
	// 0.88.7 §3.4.1 "The reconnect bound" (owner decision b, GC #7213 Q1):
	// stale is not final; the peer's rekey or reconnect makes it active
	// again, its held messages are sent (sealHeld) and the member is told.
	revived := !isNew && p.Kind == KindConnection && p.State == PeerStale
	switch o.how {
	case actKeepRK:
		kr.ActivateKeeping(ep, now, o.until, handshake.KeepRK)
	case actInstalled:
	default:
		kr.Activate(ep, now)
	}
	if p.Owed&(owedRekey|owedReconnect) != 0 {
		p.Owed &^= owedRekey | owedReconnect // §7.5: a new epoch is what they were owed for
		if p.Owed == 0 {
			p.OwedAt = time.Time{}
		}
	}
	id := ep.ID()
	if !isNew && !m.restoring { // 0ee0078 handshakes.go:712: no such step
		// 0.86.0: a rekey of the vault's own still open was made from an
		// earlier epoch, which no longer moves on: it is abandoned (it
		// would otherwise hold the next rekey back until it expires).
		for _, oid := range sortedKeys(m.st.Outgoing) {
			og, sortedOK := m.st.Outgoing[oid]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey && !og.Replaced {
				m.abandonOutgoing(oid, now)
			}
		}
	}
	o.ownChain = ownChain
	m.recordActivated(p, id[:], o, now)
	p.LastEpochID = id[:]
	// The count whose key signed the epoch's handshake (§6.6, 0.72.0), not
	// the count now: a rotation between hs.resp and hs.fin is not lost. Set
	// before sealHeld: a held relay.address.update made again there carries
	// the identity links since the signer of this epoch (RK5).
	p.OwnChainAtEpoch = ownChain
	m.sealHeld(p) // messages held while the previous epoch was demoted (§3.4.1)
	if p.Kind == KindConnection {
		m.recordEpoch(p, id[:], ownChain, now) // a service connection's history (§6.6)
	}
	if ep.Suite() > p.Suite {
		p.Suite = ep.Suite() // §13.4 pin
	}
	p.State = PeerActive
	if revived {
		// The feed item: "Your connection with <name> works again." (app
		// text, owner-approved 2026-11-10, GC #7229). After a restore
		// reconnect the caller's connection.restored_reconnect is the one
		// History line (it names the restored epoch, §6.6): the feed item
		// alone here.
		m.record(Activity{Kind: "connection.active_again", ConnectionID: p.ID, Ref: p.ID, Audit: !restored, Feed: true}, now)
	}
	for _, t := range issued {
		if m.opt.RelayKeyRotation && m.issuedRecorded(t.JTI) {
			continue // revoked before activation (rule U's follow): it stays denied
		}
		t.PeerID = p.ID
		t.Handshake = true // 0.88.2 §7.2: the quota refresh spares the newest
		m.st.Issued = append(m.st.Issued, t)
		m.noteSent(p, t.JTI) // §7.5: brought by the handshake, confirmed now
	}
	if isNew && p.Kind == KindConnection {
		m.replaceOlderConnections(p, now)
	}
	switch {
	case isNew && p.Kind == KindConnection:
		ev := strictjson.NewBuilder().String("connection_id", p.ID).String("event", "added")
		if pendingID != "" {
			ev.String("pending_id", pendingID) // §10.4 (0.10.2)
		}
		m.notifyDevices("connection.event", ev.Bytes(), "", now)
		m.record(Activity{Kind: "connection.added", ConnectionID: p.ID, Audit: true, Feed: true}, now)
		m.connectionAdded(p.ID, now)
	case isNew:
		pb := strictjson.NewBuilder().String("device_id", p.ID).String("role", p.Kind).String("vault_id", m.st.VaultID).
			String("release", m.opt.Release.PCR0).Uint("release_number", m.opt.Release.Number)
		// The device's standing token (§10.3, 0.10.3): it replaces the
		// request token of a pairing's hs.resp.
		if tok, iss, err := m.mintStanding(p, now, nil); err == nil {
			m.st.Issued = append(m.st.Issued, iss...)
			pb.String("token", tok)
			m.noteSentTok(p, tok)
		}
		if p.Access != nil {
			pb.String("session_expires_at", envelope.FormatTS(p.Access.Expires))
		}
		if m.isTransferPeer(p) {
			// §6.7.1: the new app takes over in this flush.
			m.completeTransfer(p, now)
			m.transferPairedBody(pb)
			m.sendTo(p, "device.paired", pb.Bytes(), now)
			break
		}
		recovered := p.Recovering
		if p.Recovering {
			// Release R (§11.14.6): the recovered phone's pairing hands
			// it the credential and the signer binding.
			m.recoveredPhonePaired(p, now)
			m.transferPairedBody(pb)
		}
		m.sendTo(p, "device.paired", pb.Bytes(), now)
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "device.paired").String("device_id", p.ID).
			String("role", p.Kind).Bytes(), p.ID, now)
		m.record(Activity{Kind: "device.paired", DeviceID: p.ID, Audit: true, Feed: true}, now)
		if recovered {
			// §11.14.10: a rotation owed since the recovery, now that the
			// recovered phone has paired with the keys it was given.
			m.retryOwedRotation(now)
		}
		if p.Kind == KindAgent {
			// The agent's initial LEASH grants (with none, the set is the
			// empty one) take effect with the pairing, after device.paired,
			// and the set takes its grant_seq then (§6.7, §10.11).
			if g := m.agentGrantor(); g != nil {
				g.AgentPaired(m.session(now), p.ID, p.IK, p.PairGrants)
			}
			p.PairGrants = nil
		}
	case purpose == handshake.PurposeReconnect:
		m.notifyDevices("connection.event", connEvent(p.ID, "reconnected"), "", now)
		if !restored {
			m.record(Activity{Kind: "connection.reconnected", ConnectionID: p.ID, Audit: true}, now)
		}
		m.retryPeer(p.ID)
	case purpose == handshake.PurposeRekey && p.Kind == KindConnection:
		m.notifyDevices("connection.event", connEvent(p.ID, "rekeyed"), "", now)
	}
	if rotated && p.State == PeerActive {
		m.connectionRotated(p.ID, now)
	}
}

func connEvent(id, ev string) json.RawMessage {
	return strictjson.NewBuilder().String("connection_id", id).String("event", ev).Bytes()
}

// handleResp processes hs.resp for a handshake the vault initiated.
func (m *Manager) handleResp(ctx context.Context, id string, raw []byte, sender ed25519.PublicKey, now time.Time) disposition {
	og, ini := m.st.Outgoing[id], m.outgoing[id]
	if og.New == nil {
		// §3.4: a suspended connection sends and accepts nothing, so a
		// reply cannot activate it.
		if sp := m.peer(og.PeerID); sp != nil && sp.suspended() {
			m.audit(now, "hs_resp_dropped", og.PeerID)
			m.dropOutgoing(id)
			return ackAfterFlush
		}
	}
	if og.New == nil && og.Purpose == handshake.PurposeReconnect {
		if sp := m.peer(og.PeerID); sp != nil && !sp.isService() && m.crossingPersons(sp, now) {
			// §6.6 "Between two persons": our th1 is higher than that of an
			// answer we hold, so our own was abandoned and this hs.resp is
			// dropped, audited, before it takes tokens, the identity or
			// rotations.
			m.audit(now, "hs_resp_dropped", og.PeerID)
			return ackAfterFlush
		}
	}
	if m.mayKeepBack && !suite.EqualPublic(sender, ini.ResponderRelayKey()) && m.peerByRelayKey(sender) == nil {
		return keptBack // §3.4.1 "Kept back": refused only for its key (the handshake kept), before the proof
	}
	from := m.unpinnedSender(og.New == nil, og.PeerID, ini.ResponderRelayKey(), sender)
	prechecked := false // step 3 already ran on the earlier key's answer (below)
	if og.New == nil && m.relayStateOf(m.peer(og.PeerID), sender) == relayEarlierAfter {
		// §3.4.1 step 3, then Table A: the answer's identity links are
		// checked by rule C, then it is refused and the handshake kept (S2),
		// unless §3.4.2 RK8 passes it: an answer to the vault's reconnect
		// whose relay links connect its sender to the key it announces.
		sp := m.peer(og.PeerID)
		peek := m.peekResp(sp, ini, raw, sender, now)
		defer peek.Wipe() // the copy's hs.resp plaintext
		rk8 := peek != nil && og.Purpose == handshake.PurposeReconnect && m.rk8Applies(sp, peek.Resp.RelayLinks) && peek.Resp.Relay != nil
		if rk8 && rk8EndRefused(sender, peek.Resp.RelayLinks) {
			m.refusePeerKey(sp, "relay_unlinked", now) // parse time: no link checked or kept
			return ackAfterFlush
		}
		if peek != nil {
			for _, r := range peek.Resp.Rotations {
				if m.rotationConflict(sp, r, now) {
					return ackAfterFlush
				}
			}
		}
		if !rk8 {
			m.tableAHandshake(sp, sender, now)
			return ackAfterFlush
		}
		if reason := m.rk8RespEvidence(sp, peek, sender, now); reason != "" {
			if reason != "-" {
				m.refusePeerKey(sp, reason, now)
			}
			return ackAfterFlush // refused, the handshake kept (an earlier key's answer)
		}
		// The identity-link gate (idLinksAllowed): the only path on which an
		// hs.resp's sender is an earlier key after its cut-off. Refused,
		// the handshake kept; no link applied.
		if ok, reason := m.idLinksAllowed(sp, sender, peek.Resp.Rotations); !ok {
			m.refusePeerKey(sp, reason, now)
			return ackAfterFlush
		}
		prechecked = true
		if !sp.keepsRelayKey(ini.ResponderRelayKey()) {
			m.tableAHandshake(sp, sender, now)
			return ackAfterFlush
		}
		from = ini.ResponderRelayKey() // acceptFrom judged the sender
	}
	res, err := ini.HandleResp(raw, from, now)
	if err == nil {
		defer res.Wipe() // last: the hs.resp's plaintext, its tokens taken
		if testRespResultHook != nil {
			testRespResultHook(res)
		}
		m.s1Heard(m.peer(og.PeerID), now) // §3.4.2 RK13: sig_R verified
		m.heard(m.peer(og.PeerID), now)   // §7.5: an hs.resp of theirs opened
	}
	if err != nil {
		if ini.Done() { // Export would marshal the hs.init again
			// Aborted (§6.3): the handshake is gone.
			m.audit(now, "hs_resp_aborted", og.PeerID)
			m.forgetOutgoing(id)
			delete(m.outgoing, id)
			for _, t := range og.Issued {
				m.revokeIssued(t, og.PeerID, now) // always (review 3)
			}
			if og.New != nil {
				m.denyPeerTokens(og.New, now)
				m.notifyDevices("connection.event", connEvent(og.PeerID, "failed"), "", now)
			}
			// (0.86.6 S5: a refused reconnect after a demotion does not
			// make the connection stale: a try fails only when it expires
			// or at B.)
		} else {
			m.audit(now, "hs_resp_dropped", og.PeerID)
		}
		return ackAfterFlush
	}
	ogAcct, ogFor := m.outgoingAcct(og)
	ogCost := outgoingCost(id, og) // before the record goes: its hs.fin takes its room
	m.forgetOutgoing(id)
	delete(m.outgoing, id)
	if og.New != nil {
		m.outgoingEstablished(og, res, ogAcct, ogFor, ogCost, now)
		return ackAfterFlush
	}
	p := m.peer(og.PeerID)
	if p == nil {
		res.Epoch.Destroy()
		return ackAfterFlush
	}
	freshLinks := res.Resp.Rotations[handshake.KnownPrefix(p.chainRotations(), res.Resp.Rotations):]
	// The refusal's own condition (below): fresh links are judged only for
	// an answer from another key than the current one.
	linksOK := suite.EqualPublic(res.ResponderIK, p.IK) || p.linksRefused(res.ResponderIK, freshLinks) == ""
	if oldOrRejected(p, res.ResponderIK) == "" && linksOK {
		// 0.86.0, §10.8: even from a handshake then dropped, but not from an
		// old copy's answer, nor one from a rejected key, nor one whose fresh
		// links Table B refuses (refused below: ancestor_ik, rejected_ik,
		// ik_rollback).
		m.noteFeatures(p, res.Inner.Features)
	}
	if og.Replaced {
		// A rekey made on the replaced line (§6.6): the answer verified, so
		// it is authenticated. From a second copy (a later ts) it is fork
		// evidence; otherwise it is dropped and nothing activates. Its
		// hs.fin, if any was made, is never sent. It is judged before the
		// Rejected row below, unlike handleFin (which refuses first): both
		// end with nothing activated, and a rejected key's answer on the
		// replaced line is still the copy's, so its evidence is kept (a
		// resolve abandons every handshake, so none is reached today).
		res.Epoch.Destroy()
		m.replacedRekeyAnswered(p, res.Inner.TS, now)
		return ackAfterFlush
	}
	if res.Fin == nil {
		// A verify-only initiator (restoreLive, or a replaced rekey's after
		// DropIdentity) is never used beyond the replaced line's evidence
		// above.
		res.Epoch.Destroy()
		m.audit(now, "hs_resp_dropped", og.PeerID)
		return ackAfterFlush
	}
	// A reconnect's links, or (S8, 0.85.0) a rekey's: sig_R verified under
	// the key they lead to. Rule C first, then they are followed with
	// "Epochs after an ik link" and H5 (Table B "Reached"; review M5).
	revokeOwn := func() {
		// The handshake was already taken out of Outgoing: its tokens are
		// revoked here (review RR2-4).
		for _, t := range og.Issued {
			m.revokeIssued(t, p.ID, now)
		}
	}
	// §3.4.2 RK8: an answer to the vault's reconnect deposited with a key
	// earlier than the one it announces. The chain's first old must be the
	// deposit key (parse time: no link is checked or kept); rule C on its
	// identity and relay links; then rule U's checks that do not depend on
	// the ik, rule T on its token for the announced key's mailbox and RK5's
	// ik requirement, before any link is applied (RK10). A failure refuses
	// it with nothing followed, and the reconnect does not complete.
	var rk8Rest []*handshake.RelayLink
	rk8 := og.Purpose == handshake.PurposeReconnect && m.rk8Applies(p, res.Resp.RelayLinks) && res.Resp.Relay != nil
	if rk8 {
		reason := ""
		if rk8EndRefused(sender, res.Resp.RelayLinks) {
			reason = "relay_unlinked"
		} else if !prechecked {
			for _, r := range res.Resp.Rotations {
				if m.rotationConflict(p, r, now) && p.Conflict != nil {
					res.Epoch.Destroy()
					revokeOwn()
					return ackAfterFlush
				}
			}
			reason = m.rk8RespEvidence(p, res, sender, now)
		}
		if reason == "" {
			if rk8Rest, reason = m.rk8Checks(p, res.Resp.RelayLinks, res.Resp.Relay.PK); reason == "" {
				if _, err := m.carriedTokenFrom(res.Resp.Token, p, relayOf(*res.Resp.Relay), TokStanding); err != nil {
					reason = "token_unusable"
				} else if _, err := m.keyForTokenFrom(res.Resp.Token, p, relayOf(*res.Resp.Relay), TokStanding); err != nil && len(rk8Rest) > 0 {
					// (0.100.2 §3.4.2 RK17, §7.1) the follow's standing token: rule U's check,
					// when links remain to follow (as at the hs.init's hs.fin).
					reason = "token_unusable"
				} else if !rk8IKOK(p, res.ResponderIK, res.Resp.Rotations) {
					reason = ikReason(p, res.ResponderIK)
				}
			}
		}
		if reason != "" {
			if reason != "-" {
				m.refusePeerKey(p, reason, now)
			}
			res.Epoch.Destroy()
			revokeOwn()
			return ackAfterFlush
		}
	}
	for _, r := range res.Resp.Rotations {
		if m.rotationConflict(p, r, now) && p.Conflict != nil {
			res.Epoch.Destroy()
			revokeOwn()
			return ackAfterFlush
		}
	}
	if reason := oldOrRejected(p, res.ResponderIK); reason != "" {
		// §3.4.1 Table B: sig_R verified under a key the connection has
		// since rotated away from (our hs.init was pinned to it before the
		// rotation, or its links lead back to one): an old copy of the
		// peer; or under a key the member rejected at
		// connection.rotation.resolve (its links lead to it): the Rejected
		// row. Its links have had rule C (above); nothing else of it is
		// taken (not its features either), no hs.fin is made, and the
		// tokens our hs.init carried are revoked (ancestor_ik, rejected_ik). A handshake
		// pinned to a superseded key is started again under the current
		// one, as H5 does; one pinned to the current key is not (H5: at
		// most once per change of the current ik), so the same answer
		// cannot make it start over and over.
		res.Epoch.Destroy()
		revokeOwn()
		m.refusePeerKey(p, reason, now)
		if !m.noLinkRestart && !suite.EqualPublic(og.Init.ResponderIK, p.IK) {
			switch og.Purpose {
			case handshake.PurposeReconnect:
				m.startReconnect(p, now)
			case handshake.PurposeRekey:
				m.startRekey(p, now)
			}
		}
		return ackAfterFlush
	}
	if !suite.EqualPublic(res.ResponderIK, p.IK) {
		known := p.chainRotations()
		fresh := res.Resp.Rotations[handshake.KnownPrefix(known, res.Resp.Rotations):]
		if reason := p.linksRefused(res.ResponderIK, fresh); reason != "" {
			// Table B: links that pass through a rejected key
			// (rejected_ik), or reach an ancestor or come back to a key
			// left (ik_rollback), are not followed.
			res.Epoch.Destroy()
			revokeOwn()
			m.refusePeerKey(p, reason, now)
			return ackAfterFlush
		}
		m.noLinkRestart = true // no restart beside this handshake's own epoch (review RR2-5)
		m.followLinks(p, fresh, nil, now)
		m.noLinkRestart = false
		if p.suspended() {
			res.Epoch.Destroy()
			revokeOwn()
			return ackAfterFlush
		}
	}
	// §3.4.2 RK8: the relay links after the identity links, in this
	// write; this hs.resp is the cut-off and counts as before it.
	var rk8Passed []ed25519.PublicKey
	rk8Old := p.Relay
	if rk8 {
		var ok bool
		if rk8Passed, rk8Old, ok = m.rk8Follow(p, rk8Rest, *res.Resp.Relay, res.ResponderIK, now); !ok {
			m.refusePeerKey(p, "unexpected", now) // cannot occur after rk8Checks
			res.Epoch.Destroy()
			revokeOwn()
			return ackAfterFlush
		}
	}
	// 0.88.2 (R29-T1): the tokens the hs.resp carried are kept with the
	// pending epoch and adopted only at its confirmation; hs.fin goes on the
	// carried standing token.
	var carried *CarriedTokens
	if res.Resp.Token != "" || res.Resp.ReconnectToken != "" {
		carried = &CarriedTokens{}
		// May name a key the vault still holds (a peer in S1 toward it):
		// deposited with that key (RK3), adopted only for the current one.
		if t, err := m.carriedTokenFrom(res.Resp.Token, p, p.Relay, TokStanding); err == nil && res.Resp.Token != "" {
			carried.Standing = t
		}
		if t, err := m.carriedTokenFrom(res.Resp.ReconnectToken, p, p.Relay, TokReconnect); err == nil && res.Resp.ReconnectToken != "" {
			carried.Reconnect = t
		}
	}
	// hs.fin goes first: what activation sends in the new epoch (the
	// profile.update after an ik rotation, §10.8) follows it.
	newID := res.Epoch.ID()
	fin := &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: res.Fin,
		Handshake: true, FinEpoch: newID[:], Acct: ogAcct, For: ogFor}
	if carried != nil && carried.Standing.Token != "" {
		fin.Token, fin.CarriedTok = carried.Standing.Token, true
	}
	// §7.5: hs.fin takes the room of the outgoing record it replaces, in
	// the same write, in its account: completing a handshake is never
	// refused (and the epoch is made pending only with its hs.fin queued).
	if !m.finInRecordRoom(fin, ogAcct, ogFor, ogCost, now) {
		res.Epoch.Destroy() // no hs.fin, no pending epoch
		m.audit(now, "hs_fin_not_queued", p.ID)
		return ackAfterFlush
	}
	if og.Purpose == handshake.PurposeReconnect {
		// §6.6 "Crossing reconnects" (0.72.1; between two persons 0.74.0,
		// where our th1 was the lower): our reconnect completed first
		// (sig_R verified, hs.fin sent). A pending answer to the peer's own
		// hs.init is dropped and its tokens revoked (not sent if not yet
		// deposited); a later hs.fin for it finds nothing, is acked and
		// dropped, and is not evidence for fork detection.
		for _, id := range sortedKeys(m.st.Awaiting) {
			o, sortedOK := m.st.Awaiting[id]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			// An answer stored before 0.74.0 has no th1 to compare: between
			// persons it is kept, so that its hs.fin still establishes (the
			// release-23 outcome, readable) instead of both sides dropping
			// theirs and ending on different epochs.
			if o.New == nil && o.PeerID == p.ID && o.Purpose == handshake.PurposeReconnect && (p.isService() || len(o.Th1) == 32) {
				m.abandonAwaiting(id, now)
			}
		}
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		o, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		// 0.86.0 (§6.5: the lower th1 across purposes): the vault's own
		// handshake completed first, so a crossing rekey answer it kept is
		// dropped (0ee0078 handshakes.go:912: reconnect answers only).
		if o.New == nil && o.PeerID == p.ID && o.Purpose == handshake.PurposeRekey && !o.Replaced {
			m.abandonAwaiting(id, now)
		}
	}
	// §6.3.1 "Initiator": the new epoch is pending until a message from
	// the peer opens under it.
	if og.Purpose == handshake.PurposeReconnect {
		// (0.88.2, §6.3.1 Initiator) I abandons its own open rekeys to the
		// peer at its reconnect's hs.resp, before the reconnect's epoch is
		// pending: R drops its answers to them when it establishes the
		// reconnect, so a rekey's hs.resp processed after this one would make
		// a pending epoch R no longer answers (the sides would differ until
		// I's keys lapse). Mirrors the drop of I's rekey answers above.
		for _, oid := range sortedKeys(m.st.Outgoing) {
			o, sortedOK := m.st.Outgoing[oid]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if o.New == nil && o.PeerID == p.ID && o.Purpose == handshake.PurposeRekey && !o.Replaced {
				m.abandonOutgoing(oid, now)
			}
		}
	}
	m.makePending(p, og, res, now)
	if p.Pending != nil {
		p.Pending.Carried = carried
	}
	m.rk8After(p, rk8Passed, rk8Old, now) // RK6 after the establishment
	return ackAfterFlush
}

// dropParsedInit wipes the secrets of an hs.init body the vault parsed only
// to read its links (a session-mode one, whose purpose may not be checked
// yet: an app hs.init sent so would carry its app key and unlock secret).
func dropParsedInit(b *handshake.Init) {
	if testParsedInitHook != nil {
		testParsedInitHook(b)
	}
	b.Wipe()
}

// testParsedInitHook, set only by tests, sees each body dropParsedInit
// drops, before it is wiped.
var testParsedInitHook func(*handshake.Init)

// testPendingInitHook and testRespResultHook, set only by tests, see each
// hs.init a handler opened and each hs.resp result it read (also a peek's).
var (
	testPendingInitHook func(*handshake.PendingInit)
	testRespResultHook  func(*handshake.Result)
)

func (m *Manager) dropOutgoing(id string) {
	if i := m.outgoing[id]; i != nil {
		i.Abort()
	}
	// Its hs.init is not sent if it has not been deposited yet. Once the
	// record is gone, nothing would take the hs.resp it brings back, and a
	// withdrawn or expired request's hs.init would still reach the inviter,
	// whom the member may just have blocked. This covers every outgoing
	// handshake dropped here: a request, a reconnect and a rekey.
	if og := m.st.Outgoing[id]; og != nil && og.InitOutbox != "" {
		m.dropOutboxEntry(og.InitOutbox)
		m.dirty = true
	}
	delete(m.outgoing, id)
	m.forgetOutgoing(id)
}

// forgetOutgoing deletes an outgoing handshake's record, its snapshot (the
// ephemeral seed, K_s, n_I and the hs.init body) wiped first. Every delete
// of such a record goes through it, as of the two kinds below.
func (m *Manager) forgetOutgoing(id string) {
	if og := m.st.Outgoing[id]; og != nil {
		og.Init.Wipe()
	}
	delete(m.st.Outgoing, id)
}

// forgetAwaiting deletes an awaiting handshake's record, its responder
// snapshot wiped first.
func (m *Manager) forgetAwaiting(id string) {
	aw := m.st.Awaiting[id]
	if aw != nil {
		m.keepAnswerLinks(aw) // §7.5: its links are kept as seen when it ends without its hs.fin
		aw.Resp.Wipe()
		m.dropTermMark(aw) // §7.5: a mark in the evidence or spare term goes with its answer, however it ends
	}
	delete(m.st.Awaiting, id)
	if aw != nil {
		if p := m.peer(aw.PeerID); p != nil {
			m.letGoOfAnswers(p) // the link memo lets go of its links (linkmemo.go)
		}
	}
}

// forgetRequestRecord deletes a request's record, its epoch snapshot wiped
// first.
func (m *Manager) forgetRequestRecord(id string) {
	if r := m.st.Requests[id]; r != nil {
		r.Epoch.Wipe()
	}
	delete(m.st.Requests, id)
}

func (m *Manager) recordOutgoing(ini *handshake.Initiator, peerID string, newPeer *Peer, purpose handshake.Purpose, issued []IssuedToken, now time.Time) (*OutgoingHS, error) {
	s, err := ini.Export()
	if err != nil {
		return nil, err
	}
	id := m.newID(now)
	kid := ini.EphKid()
	th1 := ini.Th1()
	og := &OutgoingHS{ID: id, PeerID: peerID, New: newPeer, Purpose: purpose,
		EphKid: kid[:], Th1: th1[:], Created: now, Init: s, Issued: issued, OwnChain: m.ownChainNow()}
	// §7.5: the record store is a door too: a stranger's request in the
	// requests' term, the vault's own handshake in own work (its class).
	og.Acct, og.For = m.class.acct, m.class.peer
	if newPeer != nil {
		og.Acct, og.For = AcctRequests, ""
	} else if og.Acct == "" {
		m.unclassed++
		m.unclassedTypes = append(m.unclassedTypes, "outgoing/"+string(purpose))
		og.Acct, og.For = AcctOwn, peerID
	}
	b, _ := json.Marshal(og)
	n := len(b)
	suite.Wipe(b) // it holds the handshake's secrets
	if !m.take(og.Acct, og.For, n) {
		m.notTaken = true
		s.Wipe()
		return nil, errNotTaken
	}
	m.stateCharge(n)
	m.st.Outgoing[id] = og
	m.outgoing[id] = ini
	return og, nil
}

// errNotTaken: the door did not take what was to be stored (§7.5).
var errNotTaken = errors.New("vault: not taken")

func (m *Manager) hasOutgoing(peerID string, purpose handshake.Purpose) bool {
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.PeerID == peerID && og.Purpose == purpose && !og.Replaced {
			return true
		}
	}
	return false
}

// startRekey initiates a rekey of p's session (§6.5). None starts while
// an answer of the vault's to p awaits hs.fin or its own new epoch awaits
// confirmation (§6.5, §6.3.1). The hs.init carries the vault's links since
// the epoch's signer (S8, 0.85.0: the whole chain).
func (m *Manager) startRekey(p *Peer, now time.Time) {
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil || m.hasOutgoing(p.ID, handshake.PurposeRekey) || p.Standing.Token == "" || p.suspended() || m.rekeyHeld(p) ||
		m.fallbackBlocksRekey(p, kr.Current()) || // 0.100.4 §6.3.1: no rekey under an epoch the fallback is for
		(m.rekeyBlocked(p) || m.hasOutgoing(p.ID, handshake.PurposeReconnect)) { // 0ee0078 handshakes.go:966: neither
		// An open reconnect of the vault's own makes the new epoch: a rekey
		// beside it would only cross it (and replace its pending epoch).
		return
	}
	if e := p.epochMeta(curID(kr)); p.Kind == KindConnection && e != nil && e.held() {
		// A rekey hs.init is sealed under the current epoch; one that is
		// held (demoted, or rejected or unseated at a resolve, §3.4.1) is
		// never rekeyed: Q reconnects (restartAfterDemotion).
		return
	}
	if !m.admit(p, owedRekey, costRekey, now) {
		return // §7.5: owed, served when there is room
	}
	defer m.admitted(p)()
	cfg := handshake.InitiatorConfig{
		Purpose: handshake.PurposeRekey, Identity: m.keys.ik, StaticKEM: m.keys.kem.Public(), Relay: m.rekeyAddr(p),
		ResponderIK: p.IK, KnownResponderChain: p.chainRotations(), ResponderRelayKey: p.Relay.PK, Current: kr.Current(),
		PinnedSuite: p.Suite, Policy: policyFor(p.Kind), Now: now, Features: m.featuresFor(p),
		Rotations: m.ownRotationsSince(p.OwnChainAtEpoch),
	}
	ini, err := handshake.NewInitiator(cfg)
	if err != nil {
		return
	}
	og, err := m.recordOutgoing(ini, p.ID, nil, handshake.PurposeRekey, nil, now)
	if err != nil {
		if errors.Is(err, errNotTaken) {
			m.oweWork(p, owedRekey, now) // §7.5: its real bytes did not fit
		}
		return
	}
	oe := &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope(), Handshake: true}
	if !m.queueDeposit(oe, now) {
		m.dropOutgoing(og.ID)
		m.oweWork(p, owedRekey, now)
		return
	}
	og.InitOutbox = oe.ID // so a rekey abandoned before the deposit sends nothing (restoreLive)
	if m.relayRotation() {
		og.RelaySub = encodeRelayKey(cfg.Relay.PK) // §3.4.1 S2: the key this hs.init announced
	}
}

// startReconnect initiates a reconnect to connection p with its reconnect
// token (§6.6), naming its current epoch.
func (m *Manager) startReconnect(p *Peer, now time.Time) {
	if m.currentDemoted(p) {
		// Never naming a demoted epoch (0.86.5): the reconnect after a
		// demotion names the newest usable one, or the connection is stale.
		if !m.hasOutgoing(p.ID, handshake.PurposeReconnect) && p.Pending == nil {
			m.restartAfterDemotion(p, now)
		}
		return
	}
	m.startReconnectCtx(p, p.LastEpochID, now)
}

// startReconnectCtx initiates a reconnect naming epoch ctx (after a
// demotion or by strict F1 another than the current one, §3.4.1). A pending epoch of
// the vault's own is abandoned first (§6.3.1: a reconnect names the
// current epoch, never a pending one). It carries the vault's links since
// the named epoch's signer.
func (m *Manager) startReconnectCtx(p *Peer, ctx []byte, now time.Time) *OutgoingHS {
	if p.Kind != KindConnection || p.suspended() || m.hasOutgoing(p.ID, handshake.PurposeReconnect) || len(ctx) == 0 {
		return nil
	}
	if !p.isService() && len(m.answeredReconnects(p)) > 0 {
		// §6.6 "Between two persons" (0.74.0): no reconnect of our own
		// while an answer of ours awaits hs.fin.
		return nil
	}
	if p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect {
		// The vault's own reconnect awaits confirmation: an open handshake
		// (§6.3.1); it ends only by confirmation or abandonment.
		return nil
	}
	if m.rk10Waits(p, now) {
		return nil // §3.4.2 RK10: the next try waits, with or without a token (lead, #20889)
	}
	if noReconnectToken(p, now) {
		// §3.4.1 "The reconnect bound": Q cannot start a try because it
		// holds no reconnect token for P; (0.88.2) not judged while
		// carried tokens wait (§6.3.1), nor (§3.4.2 RK6) while a token for
		// P's new mailbox is awaited after a follow.
		if m.relayAwaitsRC(p, ctx, now) {
			return nil
		}
		if p.State == PeerActive && !m.carriedWait(p, now) && !m.noRCWait(p, now) {
			m.markStale(p, now) // not judged while RK9 or RK11 waits (§3.4.2)
		}
		return nil
	}
	kem, err := suite.ParsePublicKey(p.KEM)
	if err != nil {
		return nil
	}
	if !m.admit(p, owedReconnect, costReconnect, now) {
		return nil // §7.5: owed, served when there is room (reconnects first)
	}
	defer m.admitted(p)()
	// §3.4.2 RK8: deposited with an earlier key of the vault's (the
	// reconnect token's sub), the hs.init carries the links to the current
	// key it announces. Without links that chain, it would announce the
	// current key unlinked and be refused (foreign_sender): none is
	// started, before anything is abandoned or minted.
	var links []*handshake.RelayLink
	if dep := m.depositSub(p.Reconnect.Token); m.relayRotation() && dep != m.ownRelaySub() {
		if _, links = m.rk8Announce(dep); links == nil {
			return nil
		}
	}
	if p.Pending != nil {
		m.abandonPending(p, "reconnect", false, now)
	}
	chain := p.OwnChainAtEpoch
	if e := p.epochMeta(ctx); e != nil && e.OwnChain < chain {
		chain = e.OwnChain
	}
	var issued []IssuedToken
	cfg := handshake.InitiatorConfig{
		Purpose: handshake.PurposeReconnect, Ctx: handshake.EpochCtx(epochIDOf(ctx)),
		Identity: m.keys.ik, StaticKEM: m.keys.kem.Public(), Relay: m.ownAddr(),
		Rotations:   m.ownRotationsSince(chain),
		ResponderIK: p.IK, KnownResponderChain: p.chainRotations(), ResponderEK: kem, ResponderRelayKey: p.Relay.PK, PinnedSuite: p.Suite,
		Policy: policyFor(p.Kind), Now: now, Features: m.featuresFor(p),
	}
	cfg.RelayLinks = links
	if cfg.Token, issued, err = m.mintStanding(p, now, issued); err != nil {
		return nil
	}
	if cfg.ReconnectToken, issued, err = m.mintReconnect(p, now, issued); err != nil {
		return nil
	}
	ini, err := handshake.NewInitiator(cfg)
	if err != nil {
		return nil
	}
	og, err := m.recordOutgoing(ini, p.ID, nil, handshake.PurposeReconnect, issued, now)
	if err != nil {
		if errors.Is(err, errNotTaken) {
			m.oweWork(p, owedReconnect, now) // §7.5: its real bytes did not fit
		}
		return nil // its tokens never left the vault
	}
	oe := &OutboxEntry{Op: OpDeposit, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox,
		Token: p.Reconnect.Token, Payload: ini.Envelope(), Handshake: true}
	if !m.queueDeposit(oe, now) {
		m.dropOutgoing(og.ID) // its tokens never left the vault
		m.oweWork(p, owedReconnect, now)
		return nil
	}
	og.InitOutbox = oe.ID // so a reconnect abandoned before the deposit sends nothing (§6.6, 0.72.1)
	og.Named = append([]byte(nil), ctx...)
	if m.relayRotation() {
		og.RelaySub = m.ownRelaySub() // §3.4.1 S2 (a): the key cfg.Relay announced
	}
	return og
}

// reconnectExpired starts reconnects for connections whose standing token
// we hold has expired (§7.2 step 3).
func (m *Manager) reconnectExpired(now time.Time) {
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State != PeerPending && handshake.ShouldUseReconnect(false, p.Standing.Exp, now) {
			// 0.88.2: not while carried tokens wait (§6.3.1), nor during
			// §3.4.2 RK11; §7.5: admitted, or owed.
			m.noStandingReconnect(p, now)
		}
	}
}

// parseRotations parses a stored rotation chain; a statement that does not
// parse is skipped.
func parseRotations(raw []json.RawMessage) []*handshake.Rotation {
	var out []*handshake.Rotation
	for _, x := range raw {
		if r, err := handshake.ParseKnown(x); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func (m *Manager) ownRotationsSince(n int) []*handshake.Rotation {
	var out []*handshake.Rotation
	for i := n; i < len(m.st.Rotations); i++ {
		if r, err := handshake.ParseRotation(m.st.Rotations[i]); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// createInvite makes a connection invitation or a pairing (§6.4, §6.7): an
// open token, an encrypted bundle left as a claim, and the QR / link.
func (m *Manager) createInvite(ctx context.Context, kind string, ttl time.Duration, by string, now time.Time) (*Invite, string, error) {
	remote := kind == KindConnection && invite.IsRemote(ttl)
	limits := invite.RelayLimits{
		OpenTokenMaxLifetime: time.Duration(m.limits.OpenTokenMaxLifetimeSeconds) * time.Second,
		ClaimTTL:             time.Duration(m.limits.ClaimTTLSeconds) * time.Second,
	}
	if err := invite.CheckTTL(ttl, limits); err != nil {
		return nil, "", err
	}
	id := m.newID(now)
	jti := m.newID(now)
	tok, err := m.relay.MintOpenToken(ttl, jti)
	if err != nil {
		return nil, "", err
	}
	// The bundle exp equals the open token's exp (§7.1): relayclient
	// backdates iat by min(60 s, ttl/2) and sets exp = iat + ttl.
	exp := now.UTC().Truncate(time.Second).Add(-min(tokenBackdate, ttl/2)).Add(ttl)
	b := &invite.Bundle{Kind: kind, InviteID: id, Remote: remote,
		Vault: handshake.Principal{IK: m.keys.ik.Public().(ed25519.PublicKey), KEM: m.keys.kem.Public(), Relay: m.ownAddr()},
		Token: tok, Exp: exp}
	if kind == KindConnection {
		b.HintName = truncateUTF8(m.displayName(), invite.MaxHintName)
	}
	if kind == KindApp {
		// A transfer's new phone chooses its hs.init from these (0.34.0,
		// release R, §6.4, §11.10.9); the QR's hash binds them.
		b.Capabilities = altchan.ReleaseCapabilities(!m.opt.RecoveryNotOffered)
		// 0.43.0 (§11.10.9): and the time scale, which the new phone
		// takes its own timers from.
		b.TimeScale = m.opt.timeScale()
	}
	bj, err := b.Marshal()
	if err != nil {
		return nil, "", err
	}
	blob, kb, h, err := invite.SealBundle(bj)
	if err != nil {
		return nil, "", err
	}
	claimID, _, err := m.relay.PutClaim(ctx, blob, ttl)
	if err != nil {
		return nil, "", err
	}
	qk := map[string]invite.Kind{"connection": invite.KindConnection, "app": invite.KindApp, "desktop": invite.KindDesktop, "agent": invite.KindAgent}[kind]
	q := &invite.QR{Kind: qk, Relay: m.st.Relay.URL, ClaimID: claimID, Hash: h, Key: kb, Exp: exp.Unix()}
	link, err := q.Link()
	if err != nil {
		return nil, "", err
	}
	inv := &Invite{ID: id, Kind: kind, Remote: remote, Exp: exp, OpenJTI: jti, ClaimID: claimID, CreatedBy: by, Mailbox: m.issuingMailbox()}
	m.st.Invites[id] = inv
	m.st.Issued = append(m.st.Issued, IssuedToken{JTI: jti, Kind: TokOpen, Sub: "*", Exp: exp, Iss: m.issuingMailbox()})
	return inv, link, nil
}

// acceptInvite starts a connection from an invitation link (§6.4): fetch
// the claim, check the commitment, decrypt the bundle, answer exists for a
// vault already connected or requested (0.10.2), and send hs.init on the
// open token with a request token (0.10.3). introBy is the introducer's
// connection id for an introduction's link (§10.15).
func (m *Manager) acceptInvite(ctx context.Context, link, introBy string, now time.Time) (*OutgoingHS, error) {
	q, err := invite.ParseLink(link)
	if err != nil || q.Kind != invite.KindConnection {
		return nil, errBadRequest
	}
	if m.countRequests(ReqOut) >= MaxRequests {
		return nil, LimitError("connection_requests", MaxRequests)
	}
	blob, err := m.relay.GetClaim(ctx, q.Relay, q.ClaimID)
	if err != nil {
		return nil, errClaim
	}
	b, err := invite.OpenBundle(blob, q, now)
	if err != nil {
		return nil, errBadRequest
	}
	if suite.EqualPublic(b.Vault.IK, m.keys.ik.Public().(ed25519.PublicKey)) {
		return nil, errBadRequest // our own invitation
	}
	if m.blockedIdentity(b.Vault.IK, b.Vault.Relay.PK) {
		return nil, NewError("blocked", "")
	}
	if cid := m.existingWith(b.Vault.IK, b.Vault.Relay.PK); cid != "" {
		// §6.4 "Already connected": the link is spent; no hs.init.
		return nil, &HandlerError{Code: "exists", Body: strictjson.NewBuilder().String("connection_id", cid).Bytes()}
	}
	// §6.2, §10.8 (0.18.0): the hs.init profile carries the core names;
	// a vault that somehow lacks them sends none (the enrollment rule
	// excludes it) rather than one its peer drops.
	profile, ok := m.handshakeProfile()
	if !ok {
		m.record(Activity{Kind: "profile.core_missing", Audit: true}, now)
		return nil, errUnavailable
	}
	p := peerFromPrincipal(m.newID(now), KindConnection, b.Vault, now)
	if introBy == "" {
		// §6.4 "Service connections" (0.69.0): the marker is read here, from
		// the bundle, and fixed for the life of the connection. A link
		// accepted through an introduction ignores it (§10.15).
		p.PeerKind = b.PeerKind
	}
	cfg := handshake.InitiatorConfig{
		Purpose: handshake.PurposeConnection, Ctx: b.InviteID,
		Identity: m.keys.ik, StaticKEM: m.keys.kem.Public(), Relay: m.ownAddr(),
		ResponderIK: b.Vault.IK, ResponderEK: b.Vault.KEM, ResponderRelayKey: b.Vault.Relay.PK,
		Policy: handshake.PolicyVaultToVault, Now: now, Profile: profile, Features: m.featuresFor(p),
	}
	if cfg.Token, err = m.mintRequest(p, now); err != nil {
		return nil, err
	}
	ini, err := handshake.NewInitiator(cfg)
	if err != nil {
		m.denyPeerTokens(p, now)
		return nil, err
	}
	og, err := m.recordOutgoing(ini, p.ID, p, handshake.PurposeConnection, nil, now)
	if err != nil {
		m.denyPeerTokens(p, now)
		return nil, err
	}
	og.Remote, og.Name, og.IntroBy = b.Remote, truncateUTF8(b.HintName, invite.MaxHintName), introBy
	og.Expires = now.Add(OutgoingRequestTTL)
	oe := &OutboxEntry{Op: OpDeposit, RelayURL: b.Vault.Relay.URL, Mailbox: b.Vault.Relay.Mailbox,
		Token: b.Token, Payload: ini.Envelope(), Acct: AcctRequests}
	if !m.queueDeposit(oe, now) {
		// §7.5: no room for the request in the requests' term: nothing of
		// it is kept.
		m.dropOutgoing(og.ID)
		m.denyPeerTokens(p, now)
		return nil, LimitError("storage", m.stateLimit())
	}
	og.InitOutbox = oe.ID // so a request abandoned before the deposit sends nothing (restoreLive)
	return og, nil
}

// existingWith returns our id for a peer with identity ik or relay key
// relayPK: a connection that is not stale, or an outgoing request (§6.4
// "Already connected").
func (m *Manager) existingWith(ik, relayPK []byte) string {
	same := func(p *Peer) bool {
		return p != nil && (suite.EqualPublic(p.IK, ik) || suite.EqualPublic(p.Relay.PK, relayPK))
	}
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if !p.replaceable() && same(p) {
			return p.ID
		}
	}
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.Purpose == handshake.PurposeConnection && same(og.New) {
			return og.New.ID
		}
	}
	for _, sortedK := range sortedKeys(m.st.Requests) {
		r, sortedOK := m.st.Requests[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if r.Dir == ReqOut && same(r.Peer) {
			return r.ID
		}
	}
	return ""
}

// VaultBundle returns the exact vault_bundle bytes of vault.enrolled
// (§11.3): {v, suite, ik, kem, relay{url, mailbox, pk}}.
func VaultBundle(pr handshake.Principal) []byte {
	p := handshake.MarshalPrincipal(pr)
	b := strictjson.NewBuilder().Uint("v", 1).Uint("suite", uint64(suite.Suite2)).Bytes()
	return append(append(b[:len(b)-1], ','), p[1:]...)
}

// testEnrolledBodyHook, set only by tests, sees vault.enrolled's body once
// enrollApp has wiped it.
var testEnrolledBodyHook func([]byte)

// enrollApp binds the first app (§11.3) and deposits vault.enrolled on the
// app's open token, with the enclave's attestation over the bundle when
// the enclave provides one (dev builds have none).
func (m *Manager) enrollApp(ctx context.Context, app *EnrollApp, now time.Time) error {
	bundle := VaultBundle(handshake.Principal{IK: m.keys.ik.Public().(ed25519.PublicKey), KEM: m.keys.kem.Public(), Relay: m.ownAddr()})
	pseudo := &Peer{ID: enrollDeviceID, Kind: KindApp, Relay: app.Relay}
	tok, issued, err := m.mintStanding(pseudo, now, nil)
	if err != nil {
		return err
	}
	m.st.Issued = append(m.st.Issued, issued...)
	m.st.Invites[m.st.VaultID] = &Invite{ID: m.st.VaultID, Kind: KindApp, Exp: now.Add(m.opt.scale(EnrollWindow)), // 0.43.0, S13
		EnrollIK: app.IK, EnrollRelayPK: app.Relay.PK, EnrollKEM: app.KEM.Bytes(), EnrollAttest: app.Attestation,
		CreatedBy: "enroll"}
	if d, c := signerOf(app.Attestation); d != "" {
		// §11.3, §11.7.1 (0.27.0): enrollment binds the vault to the
		// enrolling app's signer, from the first header on.
		class, _ := m.opt.signerClass(d, c)
		m.record(Activity{Kind: kindSignerBound, Ref: class, Audit: true}, now)
	}
	reqID := app.RequestID
	if reqID == "" {
		reqID = m.newID(now)
	}
	b := strictjson.NewBuilder().String("request_id", reqID).String("vault_id", m.st.VaultID).
		Uint("state_seq", m.st.StateSeq+1)
	if app.Attest != nil {
		doc, err := app.Attest(bundle)
		if err != nil {
			return err
		}
		b.Base64("attestation", doc)
	}
	body := b.Base64("vault_bundle", bundle).String("token", tok).Bytes()
	in := &envelope.Inner{ID: reqID, Type: "vault.enrolled", TS: now, Body: body}
	defer func() {
		suite.Wipe(body) // it carries the token
		if testEnrolledBodyHook != nil {
			testEnrolledBodyHook(body)
		}
	}()
	env, _, err := envelope.SealInner(in, app.KEM, suite.Anonymous)
	if err != nil {
		return err
	}
	if !m.queueDeposit(&OutboxEntry{Op: OpDeposit, RelayURL: app.Relay.URL, Mailbox: app.Relay.Mailbox, Token: app.OpenToken, Payload: env, Acct: AcctContent}, now) {
		return LimitError("storage", m.stateLimit())
	}
	return nil
}

// curID is the id of kr's current epoch.
func curID(kr *handshake.Keyring) []byte {
	id := kr.Current().ID()
	return id[:]
}

// awaitingConn reports whether the peer an answer awaits hs.fin from is a
// connection (a new one, or one known). With m.mu held.
func awaitingConn(m *Manager, aw *AwaitingHS) bool {
	if aw.New != nil {
		return aw.New.Kind == KindConnection
	}
	p := m.peer(aw.PeerID)
	return p != nil && p.Kind == KindConnection
}
