package vault

import (
	"encoding/json"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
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
// links are those since the signer of p's current epoch.
func (m *Manager) addressUpdateBody(p *Peer) []byte {
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil || rec.Standing == "" {
		return nil
	}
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

// ownLinksFrom is the vault's relay links from the key whose sub is sub to
// the current key (1 to MaxRelayLinks); nil when sub is the current key or
// no stored link starts at it.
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
		out = append(out, l)
	}
	if len(out) > handshake.MaxRelayLinks {
		return nil
	}
	return out
}

// sendAddressUpdates sends each recipient whose update is owed (UpdateDue)
// its relay.address.update; nothing while a key is pending (its updates
// wait for its own second write). Called only after a second write is
// stored.
func (m *Manager) sendAddressUpdates(now time.Time) {
	if !m.relayRotation() || m.st.Relay.Pending != nil {
		return
	}
	for _, p := range m.relayRecipients() {
		rec := m.st.Relay.Recipients[p.ID]
		if rec == nil || !rec.UpdateDue {
			continue
		}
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
	if !m.relayRotation() || m.st.Relay.Pending != nil {
		return
	}
	cur := relayauth.EncodeKey(pubOf(m.keys.relay))
	for _, p := range m.relayRecipients() {
		rec := m.st.Relay.Recipients[p.ID]
		if rec == nil || rec.UpdateDue || rec.Ended || rec.KeyFor == cur || m.rk.resent[p.ID] {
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
// relayFor). It reports whether one was queued.
func (m *Manager) depositAddressUpdate(p *Peer, rec *RelayRecipient, now time.Time) bool {
	body := m.addressUpdateBody(p)
	if body == nil {
		return false
	}
	if m.sendTo(p, peerwire.TypeRelayAddressUpdate, json.RawMessage(body), now) == "" {
		return false
	}
	rec.Sent = now.UTC()
	m.dirty = true
	return true
}

// addressUpdateRefused ends the resends to e's recipient when e, a
// relay.address.update, was refused for good (§3.4 (b)).
func (m *Manager) addressUpdateRefused(e *OutboxEntry) {
	if e.Type != peerwire.TypeRelayAddressUpdate || m.st.Relay.Recipients == nil {
		return
	}
	if rec := m.st.Relay.Recipients[e.PeerID]; rec != nil {
		rec.Ended, m.dirty = true, true
	}
}
