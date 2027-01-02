package vault

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// Token lifetimes and thresholds (§7), as vms/peerwire defines them.
const (
	StandingMax         = peerwire.StandingMax
	StandingRemintBelow = peerwire.StandingRemintBelow // issuer re-mints (§7.2)
	HolderRefreshBelow  = peerwire.HolderRefreshBelow  // holder asks (§7.2)
	PeerQuotaMsgs       = peerwire.PeerQuotaMsgs
	PeerQuotaBytes      = peerwire.PeerQuotaBytes
	tokenRefreshType    = peerwire.TypeTokenRefresh
	tokenIssuedType     = peerwire.TypeTokenIssued
)

func mailboxOf(k ed25519.PrivateKey) string {
	return relayauth.MailboxID(k.Public().(ed25519.PublicKey))
}

func (m *Manager) standingTTL(kind string) time.Duration {
	ttl := StandingMax
	if max := time.Duration(m.limits.MaxTokenLifetimeSeconds) * time.Second; max > 0 && max < ttl {
		ttl = max
	}
	if kind == KindConnection && m.opt.ConnectionStandingTTL > 0 && m.opt.ConnectionStandingTTL < ttl {
		ttl = m.opt.ConnectionStandingTTL
	}
	return ttl
}

func i64(v int64) *int64 { return &v }

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

// mintStanding issues a standing token for p (sub = p's relay key), with
// the peer quota for connections and none for owner devices (§7.1).
func (m *Manager) mintStanding(p *Peer, now time.Time, acc []IssuedToken) (string, []IssuedToken, error) {
	var quota *relayauth.Quota
	if p.Kind == KindConnection {
		quota = &relayauth.Quota{Msgs: i64(PeerQuotaMsgs), Bytes: i64(PeerQuotaBytes)}
	}
	return m.mint(p, TokStanding, m.standingTTL(p.Kind), quota, now, acc)
}

// mintReconnect issues a reconnect token (§6.6): ≤ 365 days and the relay
// cap, quota 8 messages / 768 KiB (0.102.4).
func (m *Manager) mintReconnect(p *Peer, now time.Time, acc []IssuedToken) (string, []IssuedToken, error) {
	ttl := handshake.ReconnectTokenLifetime(time.Duration(m.limits.MaxTokenLifetimeSeconds) * time.Second)
	quota := &relayauth.Quota{Msgs: i64(handshake.ReconnectTokenQuotaMsgs), Bytes: i64(handshake.ReconnectTokenQuotaBytes)}
	return m.mint(p, TokReconnect, ttl, quota, now, acc)
}

func (m *Manager) mint(p *Peer, kind string, ttl time.Duration, quota *relayauth.Quota, now time.Time, acc []IssuedToken) (string, []IssuedToken, error) {
	if !m.issuedRoom(p, kind, acc, now) && m.mintStrict {
		// §7.5: at most MaxIssuedPerKind records a peer and kind; only a
		// peer's own refresh is refused for it (a connection's is answered
		// too_soon, a device's is not answered).
		return "", acc, errIssuedFull
	}
	jti := m.newID(now)
	// §7.1 (0.32.0, release A): the standing tokens of the vault's own
	// app carry owner_device; no other token does (not a request,
	// reconnect or open token, nor a desktop's, an agent's or a
	// connection's: only the app sends attachments, §10.5.1, so only its
	// uploads may use the room the relay keeps).
	ownerDevice := kind == TokStanding && p.Kind == KindApp
	tok, err := m.relay.MintToken(p.Relay.PK, ttl, jti, quota, ownerDevice)
	if err != nil {
		return "", acc, err
	}
	// relayclient backdates iat by 60 s (RELAY-PROTOCOL §5.2); exp = iat + ttl.
	// The record takes the token's own exp, dated at its minting, so that
	// the vault ranks its tokens as the peer does (§7.5); the batch's time
	// only if it cannot be read.
	exp := now.UTC().Truncate(time.Second).Add(-tokenBackdate).Add(ttl)
	if c, err := relayauth.ParseToken(tok, pubOf(m.keys.relay)); err == nil && c.Jti == jti && absDur(c.Exp.Sub(exp)) <= time.Hour {
		exp = c.Exp // a relay client on another clock (not a long batch's minting) keeps the batch's
	}
	// The issuing mailbox, with relay key rotation off too (issuingMailbox).
	it := IssuedToken{JTI: jti, Kind: kind, Sub: relayauth.EncodeKey(p.Relay.PK), PeerID: p.ID, Exp: exp, Iss: m.issuingMailbox()}
	return tok, append(acc, it), nil
}

// heldToken validates a token another principal issued to the vault: its
// signature by the principal's relay key, iss = its mailbox, sub = the
// vault's relay key, aud = its relay URL, and a deposit scope
// (peerwire.VerifyHeldToken); and, as the relay refuses a deposit under it
// otherwise (RELAY-PROTOCOL §5.3), a lifetime exp - iat within
// VAULT-MESSAGING §7.1's cap for its kind (a reconnect token 365 days, any
// other token the vault holds 30 days; on the vault's own relay, at most
// that relay's max_token_lifetime_seconds), an exp later than its iat, and
// an iat not later than now plus the clock skew a message's ts may have
// (envelope.MaxClockSkewFuture). Without the cap, a token with a far exp (an
// old copy holding the peer's relay key can mint one) would win every "later
// exp" comparison and pin the held token to one the relay refuses. With
// relay-key rotation also rule T's "has not expired" (heldTokenFrom).
func (m *Manager) heldToken(tok string, p *Peer, kind string) (HeldToken, error) {
	return m.heldTokenFrom(tok, p, p.Relay, kind)
}

// tokenBackdate is how far relayclient backdates iat (RELAY-PROTOCOL §5.2,
// VAULT-MESSAGING §7.1).
const tokenBackdate = peerwire.TokenBackdate

// reconnectClass reports whether a deposit was made on a reconnect token,
// by its collect jti (§6.6): the jti is one of our reconnect tokens, or
// the message carries no jti (a pre-0.4 relay row), which is treated as a
// reconnect-token deposit.
func (m *Manager) reconnectClass(jti string) bool {
	if jti == "" {
		return true
	}
	for _, t := range m.st.Issued {
		if t.JTI == jti {
			return t.Kind == TokReconnect
		}
	}
	// Tokens minted in handshakes not yet complete, a pending epoch's
	// included (0.86.0, review M4).
	for _, p := range m.allPeers() {
		if p.Pending != nil {
			for _, t := range p.Pending.Issued {
				if t.JTI == jti {
					return t.Kind == TokReconnect
				}
			}
		}
	}
	for _, sortedK := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		for _, t := range aw.Issued {
			if t.JTI == jti {
				return t.Kind == TokReconnect
			}
		}
	}
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		for _, t := range og.Issued {
			if t.JTI == jti {
				return t.Kind == TokReconnect
			}
		}
	}
	return false
}

func (m *Manager) latestIssued(peer, kind string) *IssuedToken {
	var best *IssuedToken
	for i := range m.st.Issued {
		t := &m.st.Issued[i]
		if t.PeerID == peer && t.Kind == kind && !t.Denied && (best == nil || t.Exp.After(best.Exp)) {
			best = t
		}
	}
	return best
}

// remintIssued re-mints standing tokens with < 10 days left and reconnect
// tokens with < 60 days left, and delivers them as relay.token.issued
// (§7.2 "On unlock" steps 1-2; also run periodically).
func (m *Manager) remintIssued(now time.Time) {
	for _, p := range m.allPeers() {
		m.remintFor(p, now)
	}
}

// remintFor re-mints p's tokens that are due (remintIssued), admitted
// within the ceiling or owed (§7.5). None for a contact whose token from
// it has ended: it cannot be reached until its reconnect, which mints
// them anew.
func (m *Manager) remintFor(p *Peer, now time.Time) {
	if p.State != PeerActive {
		return
	}
	if p.Kind == KindConnection && (p.Standing.Token == "" || !now.Before(p.Standing.Exp)) {
		return
	}
	standing := func() bool {
		t := m.latestIssued(p.ID, TokStanding)
		return t == nil || t.Exp.Sub(now) < StandingRemintBelow && m.standingTTL(p.Kind) > StandingRemintBelow
	}()
	reconnect := p.Kind == KindConnection && func() bool {
		t := m.latestIssued(p.ID, TokReconnect)
		return t == nil || handshake.ReconnectRemintDue(t.Exp, now)
	}()
	if !standing && !reconnect || !m.admit(p, owedTokens, costTokens, now) {
		return
	}
	defer m.admitted(p)()
	if standing {
		m.issueTo(p, TokStanding, now)
	}
	if reconnect {
		m.issueTo(p, TokReconnect, now)
	}
}

func (m *Manager) issueTo(p *Peer, kind string, now time.Time) {
	m.issueToMarked(p, kind, false, now)
}

// issueToMarked is issueTo; prompt marks the token as the re-mint at a
// reconnect's confirmation (0.88.2 §6.3.1 "The prompt to adopt").
func (m *Manager) issueToMarked(p *Peer, kind string, prompt bool, now time.Time) {
	var tok string
	var issued []IssuedToken
	var err error
	if kind == TokReconnect {
		tok, issued, err = m.mintReconnect(p, now, nil)
	} else {
		tok, issued, err = m.mintStanding(p, now, nil)
	}
	if err != nil {
		return
	}
	for i := range issued {
		issued[i].Prompt = prompt
	}
	m.st.Issued = append(m.st.Issued, issued...)
	if id := m.sendTo(p, tokenIssuedType, peerwire.TokenIssuedBody(kind, tok), now); id != "" {
		m.carry(p, id, tok)
	}
}

// refreshHeld asks peers for fresh standing tokens when ours have < 3 days
// left (§7.2), and starts reconnects for connections whose token expired.
func (m *Manager) refreshHeld(now time.Time) {
	// §7.5: the contacts heard from most recently first (past the limit
	// they take the places first).
	peers := m.allPeers()
	sort.SliceStable(peers, func(i, j int) bool { return peers[i].LastActiveAt.After(peers[j].LastActiveAt) })
	for _, p := range peers {
		if p.State != PeerActive || p.Standing.Token == "" && p.Kind != KindConnection || m.bWaitsFor(p, now) {
			continue // B waits for the batch's messages (tickPendingB) and decides first
		}
		if p.Standing.Token == "" || !now.Before(p.Standing.Exp) {
			// Expired, or (0.88.2 §8.6) none held after a token_revoked;
			// not while carried tokens wait (0.88.2 §6.3.1). §7.5: its
			// reconnect is admitted, or owed.
			if p.Kind == KindConnection {
				m.noStandingReconnect(p, now)
			}
			continue
		}
		if p.Standing.Exp.Sub(now) >= HolderRefreshBelow {
			continue
		}
		m.refreshFor(p, now)
	}
}

// refreshFor asks p for a fresh standing token (refreshHeld), admitted
// within the ceiling or owed (§7.5).
func (m *Manager) refreshFor(p *Peer, now time.Time) {
	if p.State != PeerActive || p.Standing.Token == "" || !now.Before(p.Standing.Exp) {
		return
	}
	waits := m.quotaWaits(p.ID)
	if !waits && m.requestPending(p.ID, tokenRefreshType) {
		return
	}
	if !m.admit(p, owedRefresh, costRefresh, now) {
		return
	}
	defer m.admitted(p)()
	if waits {
		m.askQuotaRefresh(p, now) // the refresh that passes the quota wait (§8.6)
	} else if id := m.sendTo(p, tokenRefreshType, peerwire.TokenRefreshBody(), now); id != "" {
		m.requests[id] = p.ID
		m.requestTypes[id] = tokenRefreshType
	}
}

func (m *Manager) requestPending(peer, typ string) bool {
	for id, p := range m.requests {
		if p == peer && m.requestTypes[id] == typ {
			return true
		}
	}
	return false
}

// storeIssuedTo stores a token a peer issued to us ({kind, token}).
func (m *Manager) storeIssuedTo(p *Peer, body json.RawMessage, now time.Time) {
	kind, tok, err := peerwire.ParseTokenIssued(body)
	if err != nil {
		return
	}
	if m.relayRotation() && p.Kind == KindConnection {
		m.storeIssuedRK17(p, kind, tok, now)
		return
	}
	ht, err := m.heldToken(tok, p, kind)
	if err != nil {
		m.audit(now, "bad_issued_token", p.ID)
		return
	}
	if kind == TokReconnect {
		if p.Kind == KindConnection {
			if sameJTI(ht.Token, p.Reconnect.Token, p) {
				return // the held one offered again: nothing to adopt or refuse
			}
			if !m.replacesHeldTok(p.Reconnect, ht) {
				// As §6.3.1 adopts a carried token: it replaces the held
				// token of its kind only if its exp is later, or (relay-key
				// rotation, §3.4.1 S2) if it names the vault's current key
				// and the held one an older key (replacesHeld). Any other
				// (a late honest one, or an old copy's) is refused, so the
				// held reconnect token stays.
				m.audit(now, "issued_token_not_newer", p.ID)
				return
			}
			p.Reconnect = ht
			p.RelayAwaitRC = time.Time{} // §3.4.2 RK6: the token it waited for
			m.rk9Held(p)                 // §3.4.2 RK9: no longer without one
			if h := m.opt.Hooks.Adopt; h != nil {
				h(p.ID, TokReconnect, ht.Token, "issued")
			}
			if m.opt.RelayKeyRotation {
				m.rk6Tick(p, now)         // §3.4.2 RK6: a restart owed for want of this token
				m.restartOwedTick(p, now) // §3.4.1 S2 (a): likewise
			}
		}
		return
	}
	if m.offerStanding(p, ht, "issued", now) { // §3.4.1 S2 runs in the same write
		m.retryPeer(p.ID)
	}
}

// storeIssuedRK17 is storeIssuedTo between two vaults with relay-key
// rotation (0.100.2, §3.4.2 RK17). In order:
//   - §7.1's holder's checks, with a sub naming any relay key the vault
//     holds; one that fails is refused (bad_issued_token);
//   - a reconnect token whose jti is the held one's is ignored, without an
//     audit entry: not kept again, no second S2 move;
//   - a token naming a key older than the vault's key for p is refused
//     (bad_issued_token);
//   - the token is kept: it replaces the held token of its kind by key
//     order, then exp (replacesHeldTok); a reconnect token that loses is not
//     held and is audited issued_token_not_newer, but counts for S2;
//   - S2: the key for p moves to the key the token names, if newer.
//
// Either kind moves S2, so the order in which the two arrive does not
// matter.
func (m *Manager) storeIssuedRK17(p *Peer, kind, tok string, now time.Time) {
	ht, n, sub, err := m.heldTokenAnyKey(tok, p, p.Relay, kind)
	if err != nil {
		m.audit(now, "bad_issued_token", p.ID)
		return
	}
	if kind == TokReconnect && sameJTI(ht.Token, p.Reconnect.Token, p) {
		return // the held one offered again: nothing to adopt, refuse or move
	}
	if n < m.rk17Floor(p) {
		m.audit(now, "bad_issued_token", p.ID)
		return
	}
	if kind == TokReconnect {
		adopt := m.replacesHeldTok(p.Reconnect, ht)
		if adopt {
			p.Reconnect = ht
			p.RelayAwaitRC = time.Time{} // §3.4.2 RK6: the token it waited for
			m.rk9Held(p)                 // §3.4.2 RK9: no longer without one
			if h := m.opt.Hooks.Adopt; h != nil {
				h(p.ID, TokReconnect, ht.Token, "issued")
			}
		} else {
			m.audit(now, "issued_token_not_newer", p.ID)
		}
		moved := m.s2AdvanceTo(p, sub, now)
		if adopt {
			m.rk6Tick(p, now)         // §3.4.2 RK6: a restart owed for want of this token
			m.restartOwedTick(p, now) // §3.4.1 S2 (a): likewise
		}
		if moved {
			m.retryPeer(p.ID)
		}
		return
	}
	adopt := m.replacesHeldTok(p.Standing, ht)
	if adopt {
		p.Standing = ht
		if h := m.opt.Hooks.Adopt; h != nil {
			h(p.ID, TokStanding, ht.Token, "issued")
		}
	}
	if moved := m.s2AdvanceTo(p, sub, now); adopt || moved {
		m.retryPeer(p.ID)
	}
}

// denySub revokes every token issued to p's relay key (§7.4).
func (m *Manager) denySub(p *Peer, now time.Time) {
	sub := relayauth.EncodeKey(p.Relay.PK)
	for i := range m.st.Issued {
		if m.st.Issued[i].Sub == sub {
			m.st.Issued[i].Denied = true
		}
	}
	if !slices.Contains(m.st.DeniedSubs, sub) {
		m.st.DeniedSubs = append(m.st.DeniedSubs, sub)
	}
	m.queueRevoke("sub", sub, now)
}

// revokeIssued revokes a token minted in a handshake that ended before it
// entered the issued registry: it is recorded there as denied (so it
// stays classified until it expires) and revoked at the relay. It reports
// whether this call denied it (false: it was denied already).
func (m *Manager) revokeIssued(t IssuedToken, peerID string, now time.Time) bool {
	for i := range m.st.Issued {
		if m.st.Issued[i].JTI == t.JTI {
			if m.st.Issued[i].Denied {
				return false
			}
			m.st.Issued[i].Denied = true
			m.queueRevoke("jti", t.JTI, now)
			return true
		}
	}
	if t.PeerID == "" {
		t.PeerID = peerID
	}
	t.Denied = true
	m.st.Issued = append(m.st.Issued, t)
	m.queueRevoke("jti", t.JTI, now)
	return true
}

// denyPeerTokens revokes, by jti, every token issued to principal p,
// including those minted in handshakes still in flight (§7.4).
func (m *Manager) denyPeerTokens(p *Peer, now time.Time) {
	deny := func(t *IssuedToken) {
		if t.PeerID == p.ID && !t.Denied && t.Kind != TokOpen {
			t.Denied = true
			m.queueRevoke("jti", t.JTI, now)
		}
	}
	for i := range m.st.Issued {
		deny(&m.st.Issued[i])
	}
	inflight := func(ts []IssuedToken) {
		for _, t := range ts {
			if (t.PeerID == p.ID || t.PeerID == "") && t.Kind != TokOpen {
				m.revokeIssued(t, p.ID, now)
			}
		}
	}
	for _, sortedK := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.PeerID == p.ID {
			inflight(aw.Issued)
		}
	}
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.PeerID == p.ID {
			inflight(og.Issued)
		}
	}
	if pe := p.Pending; pe != nil {
		inflight(pe.Issued) // a pending reconnect's (0.86.0, review M4)
	}
}

// subDenied reports whether a relay key was denylisted as a whole (an
// unlinked device, §6.7). Connections are denied by jti (§7.4), which does
// not refuse a later connection with the same relay key.
func (m *Manager) subDenied(pk ed25519.PublicKey) bool {
	return slices.Contains(m.st.DeniedSubs, relayauth.EncodeKey(pk))
}

// denyJTI revokes one token (§7.4: invites and pairings).
func (m *Manager) denyJTI(jti string, now time.Time) {
	for i := range m.st.Issued {
		if m.st.Issued[i].JTI == jti {
			m.st.Issued[i].Denied = true
		}
	}
	m.queueRevoke("jti", jti, now)
}

// owedRevoke marks a revocation the queue did not take as owed (§7.5): on
// each record of its token (one with none, an open token's, gets a
// record of its own, kept until it is taken), or a sub in OwedSubs.
func (m *Manager) owedRevoke(kind, value string, now time.Time) {
	m.dirty = true
	if kind == "sub" {
		if !slices.Contains(m.st.OwedSubs, value) {
			m.st.OwedSubs = append(m.st.OwedSubs, value)
		}
		return
	}
	found := false
	for i := range m.st.Issued {
		if m.st.Issued[i].JTI == value {
			m.st.Issued[i].Denied, m.st.Issued[i].RevokeOwed, found = true, true, true
		}
	}
	if !found {
		m.st.Issued = append(m.st.Issued, IssuedToken{Acct: AcctOwn, JTI: value, Kind: TokOpen, Sub: "*", Exp: now.UTC(),
			Denied: true, RevokeOwed: true})
	}
}

// retryOwedRevokes queues again each revocation the queue did not take
// (§7.5). With m.mu held, at housekeeping.
func (m *Manager) retryOwedRevokes(now time.Time) {
	for i := range m.st.Issued {
		if t := &m.st.Issued[i]; t.RevokeOwed && m.tryRevoke("jti", t.JTI, now) {
			t.RevokeOwed = false
			m.dirty = true
		}
	}
	kept := m.st.OwedSubs[:0]
	for _, sub := range m.st.OwedSubs {
		if !m.tryRevoke("sub", sub, now) {
			kept = append(kept, sub)
		} else {
			m.dirty = true
		}
	}
	m.st.OwedSubs = kept
}

// pruneIssued drops registry entries long past expiry.
func (m *Manager) pruneIssued(now time.Time) {
	kept := m.st.Issued[:0]
	for _, t := range m.st.Issued {
		if now.Sub(t.Exp) < 30*24*time.Hour || t.RevokeOwed { // §7.5: not before the relay has its denial
			kept = append(kept, t)
		}
	}
	m.st.Issued = kept
}

// markDeviceTokens re-mints the active app's standing token at
// the first unlock under release A, whatever its remaining lifetime, so
// that each carries owner_device (§7.1, §7.2; 0.32.0). It runs once.
func (m *Manager) markDeviceTokens(now time.Time) {
	if m.st.DeviceTokensMarked {
		return
	}
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State == PeerActive && p.Kind == KindApp {
			m.issueTo(p, TokStanding, now)
		}
	}
	m.st.DeviceTokensMarked = true
	m.dirty = true
}

// errRevokedHeld: a standing token the relay answered token_revoked for is
// offered again (0.88.2 §8.6).
var errRevokedHeld = errors.New("vault: a revoked standing token")

// sameJTI reports whether tokens a and b, both issued by p's mailbox,
// carry the same jti.
func sameJTI(a, b string, p *Peer) bool {
	if a == "" || b == "" {
		return false
	}
	ca, err := relayauth.ParseToken(a, p.Relay.PK)
	if err != nil {
		return false
	}
	cb, err := relayauth.ParseToken(b, p.Relay.PK)
	return err == nil && ca.Jti == cb.Jti
}

// errHeldLifetime is a held token whose exp - iat is over §7.1's cap for
// its kind or not positive, or whose iat is in the future.
var errHeldLifetime = errors.New("vault: a held token's lifetime or iat is out of bounds")
