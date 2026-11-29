package vault

import (
	"bytes"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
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
// current key (§3.4.1 S1). Not while a deletion runs: the vault ends, so
// no S2 can come, and its last notices (connection.removed,
// device.unlinked) go with the key the recipient holds, which it accepts
// in S1 (a reading of this release).
func (m *Manager) inS1(id string) bool {
	if !m.relayRotation() || id == "" || m.st.Relay.Recipients == nil || m.st.Deleting != nil {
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
		// Toward a device a rekey's messages go too, as a reconnect's do
		// between vaults: a device is rekeyed, never reconnected, and a
		// demoted device's update waits for its new epoch (a reading of
		// this release, pending the VAULT-MESSAGING erratum; lead, GC
		// #20412).
		if p := m.peer(peerID); p != nil && p.Kind != KindConnection {
			return false
		}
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
	if rec == nil || m.relayBlocked(p.ID) || p.suspended() {
		return // rule C, a suspension: nothing more is sent to it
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
	m.redepositKept(p, n)
	if sub == m.ownRelaySub() {
		// It follows: every update to it ends, tried or not (one tried
		// would go on with links from a key it no longer holds), and none
		// is owed any more.
		m.endUpdates(p.ID)
		rec.UpdateDue = false
		return
	}
	m.endUntriedUpdates(p.ID, now)
	if !rec.UpdateDue && !rec.Ended && m.st.Relay.Pending == nil {
		m.depositAddressUpdate(p, rec, now)
	}
}

// restartOldReconnects is S2 (a): the vault's own open reconnect to p whose
// hs.init announced a key older than p's new key for the vault (rank n)
// and has sent no hs.fin (it is still outgoing: an hs.fin moves it to the
// pending epoch) is abandoned and started again, announcing the current
// key, naming the epoch it named.
func (m *Manager) restartOldReconnects(p *Peer, n int, now time.Time) {
	if !m.canReconnect(p, now) || m.currentDemoted(p) {
		// Nothing is abandoned for a reconnect that cannot start (as
		// reconnectNaming); after a demotion the demotion's own restart
		// rules apply (RK1), never one naming a demoted epoch.
		return
	}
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
	if len(named) == 0 {
		named = p.LastEpochID
	}
	m.startReconnectCtx(p, named, now)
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

// keepForS2 marks e, just accepted by the relay on tok, for S2's re-deposit
// (RK4): an hs.resp or hs.fin to a peer on a held token (not a carried
// one: RK3 keeps its token's key) whose handshake is open.
func (m *Manager) keepForS2(e *OutboxEntry, tok string) {
	if !m.relayRotation() || !e.Handshake || e.CarriedTok || e.PeerID == "" || !m.handshakeOpen(e) {
		return
	}
	e.KeptSub = m.depositSub(tok)
}

// depositSub is the sub of the vault's relay key a deposit on tok is
// signed with (relayFor): the old key the token names, else the current.
func (m *Manager) depositSub(tok string) string {
	if sub, ok := tokenSub(tok); ok && m.ownKeyRank(sub) >= 0 {
		return sub
	}
	return m.ownRelaySub()
}

// keptForS2 reports whether the done entry e is kept for S2's re-deposit:
// marked, and its handshake still open.
func (m *Manager) keptForS2(e *OutboxEntry) bool {
	return e.Done && e.KeptSub != "" && m.handshakeOpen(e)
}

// handshakeOpen reports whether the handshake of the hs.fin or hs.resp
// entry e is open: an hs.fin's epoch is the peer's pending one (not yet
// confirmed); an hs.resp's answer still awaits its hs.fin.
func (m *Manager) handshakeOpen(e *OutboxEntry) bool {
	if e.FinEpoch != nil {
		p := m.peer(e.PeerID)
		return p != nil && p.Pending != nil && bytes.Equal(e.FinEpoch, p.Pending.ID)
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		if aw := m.st.Awaiting[id]; aw != nil && aw.RespOutbox == e.ID {
			return true
		}
	}
	return false
}

// redepositKept is S2 (b): each hs.resp or hs.fin to p deposited on a held
// token with a key older than p's new key for the vault (rank n), whose
// handshake is still open, is deposited again, the same bytes, on p's
// standing token: the one just adopted, so with the new key.
func (m *Manager) redepositKept(p *Peer, n int) {
	for _, e := range m.st.Outbox {
		if e.PeerID != p.ID || !m.keptForS2(e) || m.ownKeyRank(e.KeptSub) >= n {
			continue
		}
		e.Done, e.KeptSub, e.Token = false, "", ""
		e.NotBefore, e.AwaitToken, e.Attempts = time.Time{}, false, 0
		m.markUnstored(e) // deposited again only once a write stores the adoption
	}
}

// carriedKeyGone is §3.4.2 RK3 when the vault no longer holds the relay key
// the carried token tok names (deleted: §3.4 "When the old key is
// deleted"): the entry is dropped, an hs.resp with its answer (as rule J),
// an hs.fin or hs.confirm as "A carried token refused" drops one. It
// reports whether e was dropped. A token whose sub does not read is
// deposited as before (relayFor: the current key).
func (m *Manager) carriedKeyGone(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if !m.relayRotation() || !e.CarriedTok || e.Token == "" || p == nil {
		return false
	}
	sub, ok := tokenSub(tok)
	if !ok || m.ownKeyRank(sub) >= 0 {
		return false
	}
	e.Done, m.dirty = true, true
	m.audit(now, "carried_key_gone", p.ID)
	m.discardCarried(p, e, tok, "key_gone", now)
	return true
}

// endUpdates ends every update to the recipient id still in the outbox.
func (m *Manager) endUpdates(id string) {
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != id || e.Type != peerwire.TypeRelayAddressUpdate {
			continue
		}
		suite.Wipe(e.Held)
		e.Done, e.Held, m.dirty = true, nil, true
	}
}
