package vault

import (
	"bytes"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// S1 and S2 on the rotating side (VAULT-MESSAGING §3.4.1 S1, S2), only with
// Options.RelayKeyRotation. After a rotation's second write each recipient
// Q has a key for the vault (RelayRecipient.KeyFor): the newest of the
// vault's relay keys whose relay.token.issued from Q has arrived. Until it
// is the current key (S1), the vault deposits to Q only the update,
// relay.token.issued, a reconnect's handshake, hs.confirm and a first
// contact's messages; everything else for Q waits in the outbox, in order.
// Q's standing token for a newer key advances it (S2), and what waited is
// deposited with the key that token names (relayFor).

// ownRelaySub is the sub of the vault's current relay key.
func (m *Manager) ownRelaySub() string {
	return relayauth.EncodeKey(pubOf(m.keys.relay))
}

// ownKeyRank is the age order of the vault's relay key whose sub is sub:
// the old keys by index, then the current key; -1 for a key the vault does
// not hold.
func (m *Manager) ownKeyRank(sub string) int {
	if sub == m.ownRelaySub() {
		return len(m.keys.oldRelay)
	}
	for i, k := range m.keys.oldRelay {
		if relayauth.EncodeKey(pubOf(k)) == sub {
			return i
		}
	}
	return -1
}

// inS1 reports whether the vault's key for the recipient id is not its
// current key (§3.4.1 S1).
func (m *Manager) inS1(id string) bool {
	if !m.relayRotation() || id == "" || m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[id]
	return rec != nil && rec.KeyFor != m.ownRelaySub()
}

// s1Waits reports whether the deposit e waits for S1: its recipient is in
// S1 and e is not on S1's list. A memory-only or direct deposit to such a
// recipient (peerID, e nil) always waits, as it is none of them.
func (m *Manager) s1Waits(peerID string, e *OutboxEntry) bool {
	if !m.inS1(peerID) {
		return false
	}
	if e == nil {
		return true
	}
	switch {
	case e.Type == peerwire.TypeRelayAddressUpdate, e.Type == peerwire.TypeTokenIssued:
		return false
	case e.Confirm:
		return false // (0.88.2, owner decision a) hs.confirm
	case e.Handshake:
		return !m.reconnectMessage(e)
	}
	return true
}

// reconnectMessage reports whether the handshake deposit e belongs to a
// reconnect: an hs.resp to the peer's reconnect, or the hs.fin of the
// vault's own (its hs.init carries no peer id, so it never waits). A
// rekey's messages are not on S1's list.
func (m *Manager) reconnectMessage(e *OutboxEntry) bool {
	if e.FinEpoch != nil {
		p := m.peer(e.PeerID)
		return p != nil && p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect &&
			bytes.Equal(e.FinEpoch, p.Pending.ID)
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		if aw := m.st.Awaiting[id]; aw != nil && aw.RespOutbox == e.ID {
			return aw.Purpose == handshake.PurposeReconnect
		}
	}
	return false
}

// s2Advance is S2 when Q's standing token tok is adopted (in the same
// write): when it names a newer key of the vault than Q's key for it, that
// key becomes Q's key for the vault. Once it is the current key, the
// updates to Q not yet tried end and no more are resent (the update's
// links would start at a key Q no longer holds: relay_unlinked); the
// record stays for S1's clock and the old key's deletion. When it is still
// an old key, the untried updates (made from the earlier key) give way to
// one made from the new one.
func (m *Manager) s2Advance(p *Peer, tok string, now time.Time) {
	if !m.relayRotation() || m.st.Relay.Recipients == nil {
		return
	}
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil {
		return
	}
	sub, ok := tokenSub(tok)
	if !ok {
		return
	}
	n := m.ownKeyRank(sub)
	if n < 0 || n <= m.ownKeyRank(rec.KeyFor) {
		return
	}
	rec.KeyFor, m.dirty = sub, true
	m.restartOldReconnects(p, n, now)
	m.endUntriedUpdates(p.ID, now)
	if sub != m.ownRelaySub() && !rec.UpdateDue && !rec.Ended && m.st.Relay.Pending == nil {
		m.depositAddressUpdate(p, rec, now)
	}
}

// restartOldReconnects is S2 (a): the vault's own open reconnect to p whose
// hs.init announced a key older than p's new key for the vault (rank n)
// and has sent no hs.fin (it is still outgoing: an hs.fin moves it to the
// pending epoch) is abandoned and started again, announcing the current
// key, naming the epoch it named.
func (m *Manager) restartOldReconnects(p *Peer, n int, now time.Time) {
	var named []byte
	restart := false
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, ok := m.st.Outgoing[id]
		if !ok || og.PeerID != p.ID || og.New != nil || og.Purpose != handshake.PurposeReconnect {
			continue
		}
		if m.announcedRank(og) >= n {
			continue
		}
		named, restart = og.Named, true
		m.abandonOutgoing(id, now)
	}
	if !restart {
		return
	}
	if len(named) > 0 {
		m.startReconnectCtx(p, named, now)
	} else {
		m.startReconnect(p, now)
	}
}

// announcedRank is the age order (ownKeyRank) of the relay key og's hs.init
// announced: its RelaySub, or for a record without one the key current when
// it was made (each old key was current until its MadeOld).
func (m *Manager) announcedRank(og *OutgoingHS) int {
	if og.RelaySub != "" {
		return m.ownKeyRank(og.RelaySub)
	}
	r := 0
	for _, o := range m.st.Relay.Old {
		if !o.MadeOld.After(og.Created) {
			r++
		}
	}
	return r
}
