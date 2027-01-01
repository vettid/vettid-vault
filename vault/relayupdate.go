package vault

import (
	"encoding/json"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The vault's own relay.address.update (VAULT-MESSAGING §3.4 step 3 and
// "(b) Resend at each unlock", §3.4.1 S1, §3.4.2 RK5), only with
// Options.RelayKeyRotation: after a rotation's second write, each
// recipient is sent the new address, its new tokens, the relay links from
// the key it holds for the vault to the current one, and the vault's
// identity links since the signer of the epoch the update travels under.

// addressUpdateResendEvery is §3.4 (b)'s "at most one per recipient per
// hour".
const addressUpdateResendEvery = time.Hour

// addressUpdateBody is the relay.address.update to p (nil when none is to
// be sent: no record, no links from its key, or a body that does not build).
// It is made afresh at each deposit (RK5 "Sealed afresh"): the identity
// links are those since the signer of p's current epoch, and the tokens are
// minted again first when p's relay key has changed since (§3.4 (b), S3).
func (m *Manager) addressUpdateBody(p *Peer, now time.Time) []byte {
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil || rec.Standing == "" {
		return nil
	}
	m.recipientTokens(p, rec, now)
	links := m.ownLinksFrom(rec.KeyFor)
	if len(links) == 0 {
		return nil
	}
	u := &peerwire.AddressUpdate{Relay: m.ownAddr(), Token: rec.Standing, Links: links, Rotations: m.ownRotationsSince(p.OwnChainAtEpoch)}
	if p.Kind == KindConnection {
		u.ReconnectToken = rec.Reconnect
	}
	b, err := u.Marshal()
	if err != nil {
		return nil
	}
	return b
}

// recipientTokens mints rec's tokens again on the current key when they
// were minted for an earlier relay key of p (§3.4 (b): "the links and
// tokens made again for the recipient's current relay key", S3), or are
// nearly spent as the second write judges it (§7.2 "On unlock": a standing
// token with less than StandingRemintBelow left, a reconnect token
// ReconnectRemintDue), or its record was denied (the cap, §7.5: a resend
// must not carry a token the peer would have refused); the new ones enter
// the registry. A token that cannot be minted is left as it is.
func (m *Manager) recipientTokens(p *Peer, rec *RelayRecipient, now time.Time) {
	sub := relayauth.EncodeKey(p.Relay.PK)
	remint := func(tok *string, kind string) {
		if c, ok := unverifiedClaims(*tok); ok && c.Sub == sub && !m.st.deniedJTI(c.Jti) {
			spent := false
			if kind == TokStanding {
				spent = c.Exp.Sub(now) < StandingRemintBelow && m.standingTTL(p.Kind) > StandingRemintBelow
			} else {
				spent = handshake.ReconnectRemintDue(c.Exp, now)
			}
			if !spent {
				return
			}
		}
		t, it, err := m.mintOnKey(m.keys.relay, p, kind, now)
		if err != nil {
			return
		}
		*tok = t
		m.st.Issued = append(m.st.Issued, it)
		m.dirty = true
	}
	remint(&rec.Standing, TokStanding)
	if p.Kind == KindConnection && rec.Reconnect != "" {
		remint(&rec.Reconnect, TokReconnect)
	}
}

// ownLinksFrom is the vault's relay links from the key whose sub is sub to
// the current key (1 to MaxRelayLinks); nil when sub is the current key, no
// stored link starts at it, or the links stored after it do not chain (one
// not stored at a rotation leaves a gap: nothing is sent that the
// recipient would refuse relay_unlinked).
func (m *Manager) ownLinksFrom(sub string) []*handshake.RelayLink {
	var out []*handshake.RelayLink
	for _, raw := range m.st.Relay.OwnLinks {
		l, err := handshake.ParseRelayLink(raw)
		if err != nil {
			return nil
		}
		if out == nil && relayauth.EncodeKey(l.Old) != sub {
			continue
		}
		if len(out) > 0 && !l.Old.Equal(out[len(out)-1].New) {
			return nil
		}
		out = append(out, l)
	}
	if len(out) > handshake.MaxRelayLinks || len(out) > 0 && !out[len(out)-1].New.Equal(pubOf(m.keys.relay)) {
		return nil
	}
	return out
}

// sendAddressUpdates sends each recipient whose update is owed (UpdateDue)
// its relay.address.update: §3.4 step 3, "the held updates are sent" at the
// second write, even when that write draws the next key (a later key's
// updates wait for its own second write; these announce the current key).
// Called after a second write; when that write was not stored, what it
// queues is not stored either, and the next write that stores one stores
// both (markUnstored).
func (m *Manager) sendAddressUpdates(now time.Time) {
	if !m.relayRotation() || m.st == nil || m.locked || m.Panicked() {
		return
	}
	for _, p := range m.relayRecipients() {
		rec := m.st.Relay.Recipients[p.ID]
		if rec == nil || !rec.UpdateDue {
			continue
		}
		if rec.KeyFor == relayauth.EncodeKey(pubOf(m.keys.relay)) {
			rec.UpdateDue = false // it already follows (S2): nothing to announce
			continue
		}
		m.endUntriedUpdates(p.ID, now)
		if m.depositAddressUpdate(p, rec, now) {
			rec.UpdateDue = false
		}
	}
}

// resendAddressUpdates is §3.4 (b) at an unlock: each recipient that has
// not acknowledged (its key for the vault is not the current one), whose
// standing token is still valid and whose resends have not ended, is sent
// the update again, at most once per unlock and once per hour. Nothing is
// resent while a key is pending.
func (m *Manager) resendAddressUpdates(now time.Time) {
	if !m.relayRotation() || m.st == nil || m.locked || m.Panicked() || m.st.Relay.Pending != nil {
		return
	}
	cur := relayauth.EncodeKey(pubOf(m.keys.relay))
	for _, p := range m.relayRecipients() {
		rec := m.st.Relay.Recipients[p.ID]
		if rec == nil || rec.UpdateDue || rec.Ended || rec.KeyFor == cur || m.rk.resent[p.ID] || m.updateWaits(p.ID) {
			continue
		}
		if !now.Before(p.Standing.Exp) || now.Sub(rec.Sent) < addressUpdateResendEvery {
			continue
		}
		if m.depositAddressUpdate(p, rec, now) {
			if m.rk.resent == nil {
				m.rk.resent = map[string]bool{}
			}
			m.rk.resent[p.ID] = true
		}
	}
}

// depositAddressUpdate queues p's update (sealed under its current epoch,
// deposited on its standing token, so signed with the key that token names:
// relayFor). It reports whether one is in the outbox (queued or held): a
// message to a device under a demoted epoch is not held, so it stays owed.
func (m *Manager) depositAddressUpdate(p *Peer, rec *RelayRecipient, now time.Time) bool {
	body := m.addressUpdateBody(p, now)
	if body == nil {
		return false
	}
	if h := m.opt.Hooks.UpdateBody; h != nil {
		h(body)
	}
	id := m.sendTo(p, peerwire.TypeRelayAddressUpdate, json.RawMessage(body), now)
	suite.Wipe(body) // sealed or held as a copy: the plaintext goes
	if id == "" {
		return false
	}
	// §7.5: its tokens, whether it is stored (joining the list when
	// tried) or a copy sent from memory (at once).
	m.carryJTIs(p, id, m.updateCarries(p))
	if !m.inOutbox(p.ID, id) {
		return false
	}
	rec.Sent = now.UTC()
	m.dirty = true
	return true
}

// endUntriedUpdates ends the earlier updates to the recipient id that no
// deposit may have reached the relay (not Tried) before a new one is
// queued: the new one supersedes them, so the recipient gets one update at
// a time. One that may have reached the relay goes as it is.
func (m *Manager) endUntriedUpdates(id string, now time.Time) {
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != id || e.Type != peerwire.TypeRelayAddressUpdate || e.Tried {
			continue
		}
		if e.InnerID == "" {
			e.InnerID = heldID(e.Held) // as the restamp drop keeps it
		}
		suite.Wipe(e.Held)
		e.Done, e.Held, e.Payload, m.dirty = true, nil, nil, true
	}
}

// inOutbox reports whether the message whose inner id is id, to the
// recipient pid, is in the outbox (queued or held), not done.
func (m *Manager) inOutbox(pid, id string) bool {
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == pid && e.InnerID == id {
			return true
		}
	}
	return false
}

// updateWaits reports whether an update to the recipient id is still in
// the outbox (queued or held): a resend would only queue a second one
// behind it (§3.4.1 S1: one is deposited only after every earlier one has
// had a definite answer).
func (m *Manager) updateWaits(id string) bool {
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == id && e.Type == peerwire.TypeRelayAddressUpdate {
			return true
		}
	}
	return false
}

// addressUpdateRefused ends the resends to e's recipient when e, a
// relay.address.update, was refused for good (§3.4 (b)) on the token the
// recipient's resends would use (its current standing token): a refusal of
// a token since replaced ends nothing.
func (m *Manager) addressUpdateRefused(e *OutboxEntry, tok string) {
	if e.Type != peerwire.TypeRelayAddressUpdate || m.st.Relay.Recipients == nil {
		return
	}
	p := m.peer(e.PeerID)
	if p == nil || tok == "" || tok != p.Standing.Token {
		return
	}
	if rec := m.st.Relay.Recipients[e.PeerID]; rec != nil {
		rec.Ended, m.dirty = true, true
	}
}

// remakeUpdate makes a relay.address.update's body again when it is sealed
// again (RK5 "Sealed afresh": at a key change, and at a restamp), wiping the
// old one. It reports false when no update is owed to p any more: the
// entry is then not sent.
func (m *Manager) remakeUpdate(p *Peer, in *envelope.Inner, now time.Time) ([]string, bool) {
	body := m.addressUpdateBody(p, now)
	if body == nil {
		return nil, false
	}
	suite.Wipe(in.Body)
	in.Body = body
	// The body may carry tokens minted again (recipientTokens): these are
	// the ones it now carries (§7.5), for the entry once it is sealed
	// (remadeCarries).
	return m.updateCarries(p), true
}

// remadeCarries records on e, whose payload was just sealed from an update
// made again, the tokens it now carries (remakeUpdate). One already Tried
// gets them on the list at once: its next deposit goes with them, and a
// load after a crash notes only entries not yet Tried. With m.mu held.
func (m *Manager) remadeCarries(e *OutboxEntry, carries []string, remade bool) {
	if !remade {
		return
	}
	e.Carries, m.dirty = carries, true
	if e.Tried {
		m.tried(e)
	}
}

// updateCarries is the jtis of the tokens p's relay.address.update carries
// (addressUpdateBody): its standing token, and a connection's reconnect
// token.
func (m *Manager) updateCarries(p *Peer) []string {
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil {
		return nil
	}
	toks := []string{rec.Standing}
	if p.Kind == KindConnection && rec.Reconnect != "" {
		toks = append(toks, rec.Reconnect)
	}
	var out []string
	for _, tok := range toks {
		if c, ok := unverifiedClaims(tok); ok && c.Jti != "" {
			out = append(out, c.Jti)
		}
	}
	return out
}

// deniedJTI reports whether the registry's record of jti is denied.
func (st *State) deniedJTI(jti string) bool {
	for _, t := range st.Issued {
		if t.JTI == jti {
			return t.Denied
		}
	}
	return false
}
