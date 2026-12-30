package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Reconnect after a restore (VAULT-MESSAGING 0.72.0, 0.72.1; §6.6, §15 item
// 45). A service vault restored from a backup is behind the epoch its
// member's vault holds. A member vault therefore keeps, for a connection
// whose stored peer_kind is "service" only, the history of its epochs for 35
// days after each was superseded, and accepts a reconnect hs.init whose ctx
// names one of them. Person connections keep the exact match. Accepting an
// older epoch records the line it replaced; a later authenticated sign of
// that line means two copies of the service exist and suspends the
// connection.

const (
	// EpochHistoryWindow is how long an epoch stays acceptable as a
	// reconnect ctx after its successor took over: the service's backup and
	// point-in-time-recovery retention (§6.6 "Epoch history").
	EpochHistoryWindow = 35 * 24 * time.Hour
	// EpochHistoryMax bounds the ids kept per connection, the oldest
	// dropped first. The cap costs availability only (§6.6).
	EpochHistoryMax = 512
	// InitMarkRetention is how long the th1 of an answered reconnect hs.init
	// is kept: the durable ts window of §8.4, 16 days in the past plus 5
	// minutes in the future (§6.6 "Replay").
	InitMarkRetention = DedupeRetention + envelope.MaxClockSkewFuture
)

// ownChainNow is the own rotation-chain count that signs a handshake begun
// now (§6.6, 0.72.0): recorded with the epoch it makes.
func (m *Manager) ownChainNow() *int {
	n := len(m.st.Rotations)
	return &n
}

// chainOr returns *c, or def for a record written before the count was kept.
func chainOr(c *int, def int) int {
	if c == nil {
		return def
	}
	return *c
}

// --- th1 marks (§6.6 "Replay") ---

func initKey(th1 [32]byte) string { return hex.EncodeToString(th1[:]) }

// initAnswered reports whether a reconnect hs.init with this transcript hash
// was answered already.
func (m *Manager) initAnswered(peer string, th1 [32]byte) bool {
	for _, acct := range []Account{AcctContent, AcctSpare, AcctEvidence} {
		if _, ok := m.st.SeenInit[markKey(acct, peer, th1)]; ok {
			return true
		}
	}
	_, ok := m.st.SeenInit[initKey(th1)] // a mark from before §7.5's stamp
	return ok
}

// markKey is the mark's key: its contact, and the account of its answer
// unless that is the contact's reservation.
func markKey(acct Account, peer string, th1 [32]byte) string {
	k := peer + "|" + initKey(th1)
	if acct == AcctSpare || acct == AcctEvidence {
		k = string(acct) + "|" + k
	}
	return k
}

// markInit marks th1 answered (kept as before, 16 days and 5 minutes),
// in its answer's account (§7.5): the contact's reservation, the spare or
// the evidence term. Its door took markSize with the answer.
func (m *Manager) markInit(acct Account, peer string, th1 [32]byte, now time.Time) {
	m.st.SeenInit[markKey(acct, peer, th1)] = now
	m.dirty = true
}

// --- epoch history (§6.6 "Epoch history") ---

// recordEpoch adds an activated epoch to a service connection's history and
// marks the previous current one superseded. A person connection keeps none.
func (m *Manager) recordEpoch(p *Peer, id []byte, ownChain int, now time.Time) {
	if !p.isService() {
		p.History = nil
		return
	}
	before := historyBytes(p.History)
	if n := len(p.History); n > 0 && p.History[n-1].Superseded.IsZero() {
		p.History[n-1].Superseded = now
	}
	r := EpochRecord{ID: append([]byte(nil), id...), Activated: now, OwnChain: ownChain}
	if e := p.epochMeta(id); e != nil && len(e.Signer) > 0 {
		r.Signer = append([]byte(nil), e.Signer...)
	}
	p.History = append(p.History, r)
	pruneHistory(p, now)
	m.historyRoom(p, before)
}

// historyBytes is a history's size as stored.
func historyBytes(h []EpochRecord) int {
	b, _ := json.Marshal(h)
	return len(b)
}

// historyRoom is a service's epoch history's door (§7.5): content in the
// contact's quarter. What it grew by since before is taken, or the oldest
// entries make room (the cap costs availability only, §6.6); the current
// one is never dropped.
func (m *Manager) historyRoom(p *Peer, before int) {
	if m.acct.measured == nil {
		return
	}
	grow := historyBytes(p.History) - before
	if grow <= 0 || m.take(AcctContent, p.ID, grow) {
		return
	}
	for len(p.History) > 1 && historyBytes(p.History) > before {
		p.History = append([]EpochRecord(nil), p.History[1:]...)
	}
	m.acctGrow(AcctContent, p.ID, historyBytes(p.History)-before)
}

// pruneHistory drops the epochs superseded 35 days ago or more, the oldest
// past the cap of 512, and a fork watch past its window. The current epoch
// is never dropped.
func pruneHistory(p *Peer, now time.Time) {
	kept := p.History[:0]
	for i, r := range p.History {
		if i < len(p.History)-1 && !r.Superseded.IsZero() && now.Sub(r.Superseded) >= EpochHistoryWindow {
			continue
		}
		kept = append(kept, r)
	}
	for i := len(kept); i < len(p.History); i++ {
		p.History[i] = EpochRecord{}
	}
	p.History = kept
	if over := len(p.History) - EpochHistoryMax; over > 0 {
		p.History = append([]EpochRecord(nil), p.History[over:]...)
	}
	if p.Watch != nil && !now.Before(p.Watch.Until) {
		p.Watch = nil
	}
}

func (m *Manager) pruneHistories(now time.Time) {
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if len(p.History) > 0 || p.Watch != nil {
			pruneHistory(p, now)
		}
	}
}

// ctxKind is what a reconnect hs.init's ctx names (§6.6 "Accepting ctx").
type ctxKind int

const (
	ctxNone    ctxKind = iota // no epoch this vault accepts
	ctxCurrent                // the connection's last epoch
	ctxOlder                  // an older epoch of a service's history (a restore)
	ctxFork                   // an epoch of a line a restore replaced (two copies)
)

// classifyCtx decides what ctx names and, for ctxOlder and ctxFork, the
// index of the epoch in p.History. Precedence (§6.6): the last epoch first;
// then the replaced line, which is never accepted as a restore; then, on a
// service connection only, the history within the window.
func classifyCtx(p *Peer, ctx string, now time.Time) (ctxKind, int) {
	if len(p.LastEpochID) > 0 && ctx == handshake.EpochCtx(epochIDOf(p.LastEpochID)) {
		return ctxCurrent, -1
	}
	if !p.isService() {
		return ctxNone, -1
	}
	idx := -1
	for i, r := range p.History {
		if len(r.ID) == suite.EpochIDSize && ctx == handshake.EpochCtx(epochIDOf(r.ID)) {
			idx = i
		}
	}
	if idx < 0 || p.History[idx].Rejected {
		return ctxNone, -1 // (0.100.3) §6.6 "Accepting ctx": a rejected epoch is never accepted, nor fork evidence
	}
	if p.Watch != nil && now.Before(p.Watch.Until) {
		for _, id := range p.Watch.Replaced {
			if bytes.Equal(id, p.History[idx].ID) {
				return ctxFork, idx
			}
		}
	}
	r := p.History[idx]
	if r.Superseded.IsZero() || now.Sub(r.Superseded) >= EpochHistoryWindow {
		// The current epoch is ctxCurrent above; an epoch past its window
		// is refused.
		return ctxNone, -1
	}
	return ctxOlder, idx
}

// historyAtResolve is §6.6 "Epoch history" at a resolve (0.100.3): an
// entry whose signer the resolve rejected is marked rejected; one without
// a recorded signer cannot be judged and is dropped. What the marks add,
// less what the dropped entries free, is noted in the contact's content.
func (m *Manager) historyAtResolve(p *Peer) {
	before := historyBytes(p.History)
	defer func() {
		if grow := historyBytes(p.History) - before; grow != 0 {
			m.acctGrow(AcctContent, p.ID, grow)
		}
	}()
	kept := p.History[:0]
	for _, r := range p.History {
		if len(r.Signer) == 0 {
			continue
		}
		if p.rejected(r.Signer) {
			r.Rejected = true
		}
		kept = append(kept, r)
	}
	for i := len(kept); i < len(p.History); i++ {
		p.History[i] = EpochRecord{}
	}
	if len(kept) == 0 {
		kept = nil
	}
	p.History = kept
}

// setWatch records the line an accepted older reconnect replaced: the epochs
// after the one it named, and the hs.init's inner ts (§6.6 "Fork detection").
// A second restore adds to the line already watched.
func (m *Manager) setWatch(p *Peer, named []byte, ts, now time.Time) {
	idx := -1
	for i, r := range p.History {
		if bytes.Equal(r.ID, named) {
			idx = i
		}
	}
	w := p.Watch
	if w == nil || !now.Before(w.Until) {
		w = &ForkWatch{}
	}
	if idx >= 0 {
		for _, r := range p.History[idx+1:] {
			dup := false
			for _, id := range w.Replaced {
				dup = dup || bytes.Equal(id, r.ID)
			}
			if !dup {
				w.Replaced = append(w.Replaced, append([]byte(nil), r.ID...))
			}
		}
	}
	w.TS, w.Until = ts, now.Add(EpochHistoryWindow)
	p.Watch = w
	m.dirty = true
}

// activatedAt returns when the epoch with this id was activated.
func (p *Peer) activatedAt(id []byte) time.Time {
	for _, r := range p.History {
		if bytes.Equal(r.ID, id) {
			return r.Activated
		}
	}
	return time.Time{}
}

// forkEvidence reports whether a message that decrypted under epoch ep,
// with inner ts ts, is authenticated evidence of a replaced line (§6.6
// "Fork detection"): its epoch is one the restore replaced and its ts is
// later than the accepted reconnect's. Traffic the restored peer sent
// before its crash has an earlier ts and is processed normally.
func forkEvidence(p *Peer, ep *handshake.Epoch, ts, now time.Time) bool {
	w := p.Watch
	if w == nil || ep == nil || !now.Before(w.Until) || !ts.After(w.TS) {
		return false
	}
	id := ep.ID()
	for _, r := range w.Replaced {
		if bytes.Equal(r, id[:]) {
			return true
		}
	}
	return false
}

// suspendFork suspends a connection on fork evidence (§6.6, under the rules
// of §3.4): it sends nothing and accepts nothing; what was in flight for it
// is abandoned; connection.fork_suspected is audited and makes a feed item
// of priority high (apps show "<connection name> may be running from two
// copies of its data. The connection is paused. Contact <connection name>
// before you connect again.", approved 2026-10-28). There is nothing to
// resolve (connection.rotation.resolve answers not_found): only a new
// invitation resumes it, after the member has contacted the service.
func (m *Manager) suspendFork(p *Peer, now time.Time) { m.suspendForkRef(p, "", now) }

// suspendForkRef is suspendFork with the audit's ref (0.86.0, §10.9):
// "epoch" for §3.4.1 "Epochs after an ik link" and §6.3.1 rule E, whose
// feed item the app shows in the neutral wording ("<connection name> or
// your vault may be running from an old copy. ..."), not §6.6's.
func (m *Manager) suspendForkRef(p *Peer, ref string, now time.Time) {
	m.suspendWith(p, ref, "", now)
}

// suspendStorage suspends p because a verified identity link found no room
// (§7.5): the same suspension as fork evidence (nothing sent or accepted,
// handshakes abandoned, waiting messages told), with its own reason and
// feed item. It ends by the contact's removal: then either side connects
// again with a new invitation.
func (m *Manager) suspendStorage(p *Peer, now time.Time) {
	m.suspendWith(p, "storage", "storage", now)
}

func (m *Manager) suspendWith(p *Peer, ref, reason string, now time.Time) {
	if reason == "storage" && p.Conflict != nil {
		// Evidence keeps its precedence (§7.5): a contact suspended for a
		// conflict is not paused for storage as well, so that resolving
		// the conflict is all it takes.
		return
	}
	if p.Fork != nil {
		if p.Fork.Reason == "storage" && reason != "storage" {
			// §7.5: evidence replaces the reason storage, never the other
			// way round, whatever order they come in.
			p.Fork.Reason = reason
			m.dirty = true
			m.record(relayForkItem(p, Activity{Kind: "connection.fork_suspected", ConnectionID: p.ID, Ref: ref, Audit: true, Feed: true, Priority: "high"}), now)
		}
		return
	}
	if p.Pending != nil {
		m.abandonPending(p, "suspended", false, now)
	}
	p.Fork = &ForkSuspension{At: now.UTC(), Reason: reason}
	m.abandonHandshakes(p, true, true, now)
	for _, e := range m.st.Outbox {
		if e.PeerID == p.ID && !e.Done && p.Kind == KindConnection && memberDeposit(e) {
			// 0.88.7 §8.3 "Not delivered" case 7: nothing is sent to a
			// suspended connection, and its waiting messages are told.
			m.notDelivered(e, "undelivered_suspended", now)
		} else if e.PeerID == p.ID {
			e.Done = true // nothing is sent to a suspended connection
		}
	}
	m.dirty = true
	if reason == "storage" {
		m.record(Activity{Kind: "connection.suspended_storage", ConnectionID: p.ID, Ref: "storage", Audit: true, Feed: true, Priority: "high",
			Key: "storage", Replace: storageItems}, now)
		return
	}
	m.record(relayForkItem(p, Activity{Kind: "connection.fork_suspected", ConnectionID: p.ID, Ref: ref, Audit: true, Feed: true, Priority: "high"}), now)
}

// relayForkItem has a relay fork's feed item replace, in place, the
// conflict's item or a refused resolve's while a conflict is recorded
// (0.100.5 rule C "Relay links").
func relayForkItem(p *Peer, a Activity) Activity {
	if a.Ref == "relay" && p.Conflict != nil {
		a.Replace, a.Key = "identity.rotate_conflict identity.rotate_resolve_refused", conflictKey(p.Conflict)
	}
	return a
}

// abandonHandshakes drops the reconnects (and with rekeys, when all is set)
// that are open for p: the responder state is aborted, the tokens issued in
// the hs.init or hs.resp are denylisted and the handshake message, if not
// yet deposited, is not sent (§6.6 "Crossing reconnects"). Answers
// (awaiting hs.fin) are dropped when answers is set; the vault's own
// hs.init always.
func (m *Manager) abandonHandshakes(p *Peer, all, answers bool, now time.Time) {
	if answers {
		for _, id := range sortedKeys(m.st.Awaiting) {
			aw := m.st.Awaiting[id]
			if aw.New == nil && aw.PeerID == p.ID && (all || aw.Purpose == handshake.PurposeReconnect) {
				m.abandonAwaiting(id, now)
			}
		}
	}
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New == nil && og.PeerID == p.ID && (all || og.Purpose == handshake.PurposeReconnect) {
			m.abandonOutgoing(id, now)
		}
	}
}

// markRekeysReplaced marks the rekeys open for p, ours and answered, as made
// on the replaced line (§6.6).
func (m *Manager) markRekeysReplaced(p *Peer) {
	for _, sortedK := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey {
			og.Replaced = true
			// Its hs.fin is never sent: it signs nothing more, so it does not hold
			// back the wipe of an ik a rotation replaces. In memory it is kept as
			// fork evidence only, as a restore after a lock keeps it (verify-only,
			// no identity key: DropIdentity, which cannot fail), so a second
			// copy's answer is still caught in this session.
			if i := m.outgoing[sortedK]; i != nil {
				i.DropIdentity()
			}
		}
	}
	for _, sortedK := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.New == nil && aw.PeerID == p.ID && aw.Purpose == handshake.PurposeRekey {
			aw.Replaced = true
		}
	}
	m.dirty = true
}

// replacedRekeyAnswered handles the verified hs.resp or hs.fin of a rekey
// made on the replaced line: with an inner ts later than the accepted
// reconnect's it is authenticated evidence of the other copy and suspends
// the connection; an earlier one (the restored peer's, from before its
// crash) activates nothing.
func (m *Manager) replacedRekeyAnswered(p *Peer, ts, now time.Time) {
	if w := p.Watch; w != nil && now.Before(w.Until) && ts.After(w.TS) {
		m.suspendFork(p, now)
		return
	}
	m.audit(now, "hs_replaced_line_dropped", p.ID)
}

// abandonAwaiting ends an answered handshake that did not complete: its
// state is aborted, its tokens denylisted and its hs.resp unsent.
func (m *Manager) abandonAwaiting(id string, now time.Time) {
	aw := m.st.Awaiting[id]
	if aw == nil {
		return
	}
	if r := m.awaiting[id]; r != nil {
		r.Abort()
	}
	for _, t := range aw.Issued {
		m.revokeIssued(t, aw.PeerID, now)
	}
	m.dropOutboxEntry(aw.RespOutbox)
	delete(m.awaiting, id)
	m.forgetAwaiting(id)
	m.dirty = true
}

// abandonOutgoing ends a handshake the vault initiated that did not
// complete: a later hs.resp to it finds nothing and is dropped and audited
// (unknown_kid), the tokens its hs.init carried are denylisted and the
// hs.init, if not yet deposited, is not sent.
func (m *Manager) abandonOutgoing(id string, now time.Time) {
	og := m.st.Outgoing[id]
	if og == nil {
		return
	}
	for _, t := range og.Issued {
		m.revokeIssued(t, og.PeerID, now)
	}
	m.dropOutgoing(id) // its hs.init too, if not yet deposited
	m.dirty = true
}

// dropOutboxEntry marks a queued deposit done, so it is not sent.
func (m *Manager) dropOutboxEntry(id string) {
	if id == "" {
		return
	}
	for _, e := range m.st.Outbox {
		if e.ID == id {
			e.Done = true
		}
	}
}

// storageItems is the feed kind a contact's storage suspension replaces in
// place (§7.5): one item a contact, however often it is set.
const storageItems = "connection.suspended_storage"

// storageEvidence applies rule C to the links a contact paused for storage
// carries (§7.5, §6.6): a valid (signed) other successor of a link kept for
// it, followed or seen, is fork evidence, which replaces the reason
// storage. The caller has run the sender checks. It reports whether
// evidence was found.
func (m *Manager) storageEvidence(p *Peer, links []*handshake.Rotation, now time.Time) bool {
	if p.Fork == nil || p.Fork.Reason != "storage" {
		return false
	}
	for _, r := range links {
		if r == nil || r.Verify() != nil || rejectedLink(p, r) || p.rejected(r.OldIK) {
			// An unsigned link is nothing; one the member dropped at a
			// resolve, or from a rejected key, is refused, not evidence
			// (as rule C judges it, rotationConflictRec).
			continue
		}
		for _, k := range m.keptLinks(p) {
			if bytes.Equal(k.OldIK, r.OldIK) && !bytes.Equal(k.NewIK, r.NewIK) && !rejectedLink(p, &handshake.Rotation{OldIK: k.OldIK, NewIK: k.NewIK}) {
				m.suspendForkRef(p, "storage_evidence", now)
				return true
			}
		}
	}
	return false
}
