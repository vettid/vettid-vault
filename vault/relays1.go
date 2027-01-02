package vault

import (
	"bytes"
	"crypto/ed25519"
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
// its rotation number (RelayState.Seq), which an older key's deletion does
// not change; -1 for a key the vault does not hold.
func (m *Manager) ownKeyRank(sub string) int {
	m.st.Relay.seqs()
	if sub == m.ownRelaySub() {
		return m.st.Relay.Seq
	}
	if i := m.ownKeyIndex(sub); i >= 0 && i < len(m.st.Relay.Old) {
		return m.st.Relay.Old[i].Seq
	}
	return -1
}

// ownKeyIndex is the index in keys.oldRelay (and RelayState.Old) of the
// vault's old relay key whose sub is sub, or -1.
func (m *Manager) ownKeyIndex(sub string) int {
	for i, k := range m.keys.oldRelay {
		if relayauth.EncodeKey(pubOf(k)) == sub {
			return i
		}
	}
	return -1
}

// keyForRank is the age order of the vault's key for the recipient of rec
// (§3.4.1 S1), held or deleted since: §3.4.2 RK17 judges a token's key
// against it. A record from before KeyForSeq whose key is gone counts it as
// older than every key held, as such a state deleted no key out of order.
func (m *Manager) keyForRank(rec *RelayRecipient) int {
	if rec.KeyForSeq > 0 {
		return rec.KeyForSeq
	}
	if n := m.ownKeyRank(rec.KeyFor); n >= 0 {
		return n
	}
	return 0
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

// s2Advance is S2 at the arrival of p's valid standing token tok, by any
// path (relay.token.issued, a handshake's carried token, the app's unlock
// token), whatever its exp, in the same write: a held token names the
// vault's current key (VerifyHeldToken), so p's key for the vault becomes
// the current key. Every update to p ends, tried or not (one tried would go
// on with links from a key p no longer holds: relay_unlinked), none is
// owed any more, and none is resent; the record stays for S1's clock and
// the old key's deletion. Not toward a device under rule C or a suspended
// connection: nothing more is sent to them.
func (m *Manager) s2Advance(p *Peer, tok string, now time.Time) {
	if sub, ok := tokenSub(tok); ok && sub == m.ownRelaySub() {
		m.s2AdvanceTo(p, sub, now)
	}
}

// s2AdvanceTo is S2 moving the vault's key for p to its held key sub
// (0.100.2, §3.4.1 S2, §3.4.2 RK17): only forward, to a key newer than the
// key for p. When sub is the current key, S1 toward p is over; when it is
// a key between, S1 goes on (p has not yet acknowledged the current key)
// on its own clock and cap, and its updates in the outbox, whose links run
// from the key p no longer holds, end: §3.4 (b)'s resend carries the links
// from the new key. The restarts and re-deposits are by sub's age order.
// It reports whether the key for p moved.
func (m *Manager) s2AdvanceTo(p *Peer, sub string, now time.Time) bool {
	if !m.relayRotation() || m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil || m.relayBlocked(p.ID) || p.suspended() {
		return false
	}
	n := m.ownKeyRank(sub)
	if n < 0 || m.keyForRank(rec) >= n {
		return false
	}
	cur := sub == m.ownRelaySub()
	rec.KeyFor, rec.KeyForSeq, m.dirty = sub, n, true
	if cur {
		// S1 is over; at a key between it goes on, and a stale S1 stays stale.
		rec.Stale = false
		rec.RCRevoked, rec.RCWait, rec.S9At, rec.S9Short, rec.S9Done = false, false, time.Time{}, time.Time{}, false // RK9, S9: that S1 is over
	}
	m.restartOldReconnects(p, n, now)
	m.restartOldRekeys(p, n, now)
	m.redepositKept(p, n)
	m.endUpdates(p.ID)
	if cur {
		rec.UpdateDue = false
		m.releaseEarlierSent(p)
	} else {
		m.resendAtKeyBetween(p, rec, now)
	}
	return true
}

// resendAtKeyBetween is §3.4.2 RK17's resend at an advance to a key between
// (VAULT-MESSAGING 0.100.21): in the advance's write, with the updates
// still in the outbox just ended (endUpdates), one new update is queued as
// §3.4 (b)'s resend builds it (a new inner id, links from the new key for p
// to the current key, tokens for p's current key, identity links sealed
// afresh), deposited on p's standing token for the new key (it waits for
// that token if only the reconnect token has come). Not while locked, while
// a rotation of the vault's own is pending, or after a definite refusal
// ended the resends to p; then §3.4 (b)'s fallback stays. It restarts (b)'s
// hourly clock (rec.Sent) but does not count as the unlock's resend; an
// update the second write still owed is sent by it.
// Between two vaults only: toward a device S2 moves only to the current key.
func (m *Manager) resendAtKeyBetween(p *Peer, rec *RelayRecipient, now time.Time) {
	if p.Kind != KindConnection || rec.Ended || m.locked || m.st.Relay.Pending != nil {
		return
	}
	if m.depositAddressUpdate(p, rec, now) {
		// It announces the current key, as an owed update from the second
		// write would: that one is sent with it, so that a later
		// sendAddressUpdates does not end it and queue another inside
		// §3.4 (b)'s hour.
		rec.UpdateDue = false
	}
}

// standingBehindKeyFor reports whether p is a connection whose held
// standing token names a relay key of the vault's older than the vault's
// key for p (both held): S2 moved at p's reconnect token in
// relay.token.issued, and p's standing token for that key has not arrived
// yet (§3.4.2 RK17). Deposits on the standing token wait for it.
func (m *Manager) standingBehindKeyFor(p *Peer) bool {
	if p == nil || p.Kind != KindConnection || !m.relayRotation() || m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil {
		return false
	}
	sub, ok := tokenSub(p.Standing.Token)
	if !ok {
		return false
	}
	have := m.ownKeyRank(sub)
	return have >= 0 && have < m.keyForRank(rec)
}

// offerStanding is the adoption of p's valid standing token ht (from:
// "issued", "carried" or "unlock"): it replaces the held one if its exp is
// later or, with rotation on, if the held one names an older key of the
// vault (S2: "arrived", whatever its exp); S2 then runs. It reports whether
// ht was adopted.
func (m *Manager) offerStanding(p *Peer, ht HeldToken, from string, now time.Time) bool {
	adopt := m.replacesHeldTok(p.Standing, ht)
	if adopt {
		p.Standing = ht
		if h := m.opt.Hooks.Adopt; h != nil && from != "unlock" {
			h(p.ID, TokStanding, ht.Token, from) // the unlock token was never reported (unchanged)
		}
	}
	if from != "carried" || p.Kind != KindConnection {
		m.s2Advance(p, ht.Token, now) // between two vaults only relay.token.issued moves it (§3.4.2 RK3, RK17)
	}
	return adopt
}

// replacesHeld reports whether the valid token ht replaces the held one
// of its kind: its exp is later or, with rotation on, the held one names
// an older key of the vault and ht the current key (S2: a token for the
// new key is taken whatever its exp).
//
// (0.100.2, §3.4.2 RK17) With rotation on, between two tokens naming keys
// the vault holds, one naming a newer key replaces one naming an older key
// whatever their exp, and never the other way; exp decides only between
// tokens naming the same key.
func (m *Manager) replacesHeld(held, ht HeldToken) bool {
	if m.relayRotation() {
		sub, ok := tokenSub(held.Token)
		nsub, nok := tokenSub(ht.Token)
		if ok && nok {
			if a, b := m.ownKeyRank(sub), m.ownKeyRank(nsub); a >= 0 && b >= 0 && a != b {
				return b > a
			}
			if cur := m.ownRelaySub(); sub != cur && nsub == cur {
				return true
			}
		}
	}
	return ht.Exp.After(held.Exp)
}

// replacesHeldTok is replacesHeld that, with rotation on, never lets a token
// naming an earlier key of the vault's replace one naming the current key,
// whatever their exp.
func (m *Manager) replacesHeldTok(held, ht HeldToken) bool {
	if m.relayRotation() {
		cur := m.ownRelaySub()
		if sub, ok := tokenSub(held.Token); ok && sub == cur {
			if nsub, ok := tokenSub(ht.Token); ok && nsub != cur {
				return false
			}
		}
	}
	return m.replacesHeld(held, ht)
}

// restartOldReconnects is S2 (a): the vault's own open reconnect to p whose
// hs.init announced a key older than p's new key for the vault (rank n)
// and has sent no hs.fin (it is still outgoing: an hs.fin moves it to the
// pending epoch) is abandoned and started again, announcing the current
// key, naming the epoch it named.
func (m *Manager) restartOldReconnects(p *Peer, n int, now time.Time) {
	m.restartReconnects(p, n, true, now)
}

// restartReconnects is restartOldReconnects; waitToken false at the
// second write (§3.4.2 RK8), where the recipient has not followed yet and
// the reconnect token it holds for the earlier key is still good.
func (m *Manager) restartReconnects(p *Peer, n int, waitToken bool, now time.Time) {
	rec := m.st.Relay.Recipients[p.ID]
	if rec != nil && rec.RestartOwed && !m.hasOldReconnect(p, n) {
		rec.RestartOwed, m.dirty = false, true // nothing left to start again
	}
	if !waitToken {
		if dep := m.depositSub(p.Reconnect.Token); dep != m.ownRelaySub() {
			if _, links := m.rk8Announce(dep); links == nil {
				// The links from the reconnect token's key do not chain: the
				// restart would announce the current key without them and be
				// refused. The open reconnect stays (S2 starts it again).
				return
			}
		}
	}
	if rec != nil && waitToken && m.hasOldReconnect(p, n) {
		if sub, ok := tokenSub(p.Reconnect.Token); !ok || m.ownKeyRank(sub) < n {
			// The reconnect token held names the earlier key, which Q's
			// follow revokes: a restart on it would be refused, a counted
			// try. It waits for Q's reconnect token for the current key.
			rec.RestartOwed, m.dirty = true, true
			return
		}
		rec.RestartOwed = false
	}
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
	if rec != nil && rec.RestartOwed {
		rec.RestartOwed = false // made
	}
}

// announcedRank is the age order (ownKeyRank) of the relay key og's hs.init
// announced: its RelaySub, or for a record without one the key current when
// it was made, by its rotation number: each old key was current until its
// MadeOld, so it is the oldest key kept made old after og.Created, else the
// current key. (Such a record is from before RelaySub was stored; a key
// deleted since is not among those kept, and the next kept one stands in.)
func (m *Manager) announcedRank(og *OutgoingHS) int {
	if og.RelaySub != "" {
		return m.ownKeyRank(og.RelaySub)
	}
	m.st.Relay.seqs()
	for _, o := range m.st.Relay.Old { // oldest first
		if o.MadeOld.After(og.Created) {
			return o.Seq
		}
	}
	return m.st.Relay.Seq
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

// depositKeyGone ends the deposit e on tok when the token is bound to a
// key of the vault's that it does not hold (one since deleted, or one it
// never had): relayFor would sign it with the current key, which the
// token was not issued to. Fail closed: it ends, as carriedKeyGone's (the
// lead, GC #20787); a member's message to a connection is said not
// delivered, never dropped silently (§8.3, GC #20811). An open token
// (sub "*", bound to no sender) and one whose sub does not read are left
// to the relay, as is one naming the pending key.
func (m *Manager) depositKeyGone(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if !m.relayRotation() || tok == "" {
		return false
	}
	sub, ok := tokenSub(tok)
	if !ok || m.ownKeyRank(sub) >= 0 {
		return false
	}
	if _, bound := relayauth.DecodeKey(sub); !bound {
		return false // not sender-bound: any key deposits on it
	}
	if m.keys != nil && m.keys.pendingRelay != nil && encodeRelayKey(pubOf(m.keys.pendingRelay)) == sub {
		return false
	}
	if p != nil && p.Kind == KindConnection && memberDeposit(e) {
		m.notDelivered(e, "undelivered_key_gone", now)
		return true
	}
	suite.Wipe(e.Held)
	e.Done, e.Held, m.dirty = true, nil, true
	id := e.PeerID
	if p != nil {
		id = p.ID
	}
	m.audit(now, "deposit_key_gone", id)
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

// updateKeyWrong is the guard of an update's deposit on tok: an update goes
// only on a token naming p's key for the vault (§3.4.1 S1). Toward a device a
// token naming the current key while that is not yet its key for the vault
// is S2's arrival, which ends the update; toward a connection the update
// ends and S2 waits for its relay.token.issued (§3.4.2 RK17). It reports whether e is not to go.
func (m *Manager) updateKeyWrong(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if !m.relayRotation() || p == nil || e.Type != peerwire.TypeRelayAddressUpdate || m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	sub, ok := tokenSub(tok)
	if rec == nil || !ok || sub == rec.KeyFor {
		return false
	}
	if p.Kind != KindConnection {
		// Toward a device a token for the current key is S2's arrival. Between two vaults only p's
		// relay.token.issued moves the key for p (§3.4.2 RK3, RK17): a held token naming another key, from an
		// update or a carried adoption, only ends the update, which could not go with the key for p.
		m.s2Advance(p, tok, now)
	}
	if !e.Done {
		e.Done, m.dirty = true, true // a token for another key: not deposited
	}
	return true
}

// rekeyAddr is the relay address a rekey's hs.init to p announces: the
// vault's current address, or toward a device in S1 the address of the
// vault's key for it, which signs the deposit (S1: P deposits to Q only
// with that key). A reading of this release, pending the VAULT-MESSAGING
// erratum (lead, GC #20438).
func (m *Manager) rekeyAddr(p *Peer) handshake.RelayAddr {
	if p.Kind == KindConnection || !m.inS1(p.ID) {
		return m.ownAddr()
	}
	i := m.ownKeyIndex(m.st.Relay.Recipients[p.ID].KeyFor)
	if i < 0 || i >= len(m.keys.oldRelay) || i >= len(m.st.Relay.Old) {
		return m.ownAddr()
	}
	return handshake.RelayAddr{URL: m.st.Relay.URL, Mailbox: m.st.Relay.Old[i].Mailbox, PK: pubOf(m.keys.oldRelay[i])}
}

// restartOldRekeys is S2 for the vault's own open rekey with p whose
// hs.init announced a key older than p's new key for the vault (rank n)
// and has not been deposited (S1 held it): it would now go with the new
// key, which the address it announced does not match, so it is abandoned
// and started again, announcing the current key. One already deposited
// went with the key it announced and stays.
func (m *Manager) restartOldRekeys(p *Peer, n int, now time.Time) {
	restart := false
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, ok := m.st.Outgoing[id]
		if !ok || og.PeerID != p.ID || og.New != nil || og.Purpose != handshake.PurposeRekey || m.announcedRank(og) >= n {
			continue
		}
		if !m.initUndeposited(og) {
			continue
		}
		restart = true
		m.abandonOutgoing(id, now)
	}
	if restart {
		m.startRekey(p, now)
	}
}

// initUndeposited reports whether og's hs.init is still in the outbox and
// no deposit of it may have reached the relay.
func (m *Manager) initUndeposited(og *OutgoingHS) bool {
	for _, e := range m.st.Outbox {
		if e.ID == og.InitOutbox {
			return !e.Done && !e.Tried
		}
	}
	return false
}

// encodeRelayKey is a relay key's sub.
func encodeRelayKey(pk ed25519.PublicKey) string { return relayauth.EncodeKey(pk) }

// hasOldReconnect reports whether the vault has an open reconnect of its
// own to p whose hs.init announced a key older than rank n.
func (m *Manager) hasOldReconnect(p *Peer, n int) bool {
	for _, id := range sortedKeys(m.st.Outgoing) {
		if og := m.st.Outgoing[id]; og.PeerID == p.ID && og.New == nil && og.Purpose == handshake.PurposeReconnect && m.announcedRank(og) < n {
			return true
		}
	}
	return false
}

// restartOwedTick is S2 (a)'s owed restart at the adoption of p's reconnect
// token: once it names the current key, the restart is made.
func (m *Manager) restartOwedTick(p *Peer, now time.Time) {
	if !m.relayRotation() || m.st.Relay.Recipients == nil {
		return
	}
	if rec := m.st.Relay.Recipients[p.ID]; rec != nil && rec.RestartOwed {
		// (§3.4.2 RK17) S2 may have moved it to a key between.
		m.restartOldReconnects(p, m.keyForRank(rec), now)
	}
}

// rk8Announce is §3.4.2 RK8 for a reconnect's message deposited with the
// vault's key whose sub is dep: when that key is earlier than the current
// one, the current address and the relay links from it (1 to 32); nil
// otherwise, or with rotation off, or when the links do not chain.
func (m *Manager) rk8Announce(dep string) (*handshake.RelayAddr, []*handshake.RelayLink) {
	if !m.relayRotation() || dep == m.ownRelaySub() {
		return nil, nil
	}
	links := m.ownLinksFrom(dep)
	if len(links) == 0 {
		return nil, nil
	}
	a := m.ownAddr()
	return &a, links
}

// rk8AtSecondWrite is §3.4.2 RK8 at the second write: the vault's open
// reconnects with each connection that announced an earlier key and have
// sent no hs.fin are abandoned and started again, announcing the current
// key with the links from the key they are deposited with.
func (m *Manager) rk8AtSecondWrite(now time.Time) {
	if m.rk.openRecovery != "" {
		// A recovery's open: its rotation (S5) abandons and starts the
		// reconnects again in the same write, under the new ik.
		return
	}
	n := m.ownKeyRank(m.ownRelaySub())
	for _, p := range m.relayRecipients() {
		if p.Kind == KindConnection {
			m.restartReconnects(p, n, false, now)
		}
	}
}
