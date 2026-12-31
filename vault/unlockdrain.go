package vault

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

// The unlock's drain (VAULT-MESSAGING 0.100.6 §12.2): a fixed point after
// an unlock, before which the rekey fallback (§6.3.1) is not judged, so
// that an hs.resp waiting in the vault's mailboxes is processed first. It
// completes at the end of the first batch after which every mailbox in the
// set has reached its drain point and every collected message deposited by
// t has been processed; it stays complete until the vault locks.

// judging reports whether the rules judged after the unlock's drain (B,
// the rekey fallback, S9, S1's end) are judged in this batch: once the
// drain is complete, and only at a real batch (realBatch; 0.100.7 §12.2
// "The last real batch": with the set already empty there are no collects
// and no batches, so nothing is judged until a mailbox is back). With m.mu
// held.
func (m *Manager) judging() bool { return m.unlockDrain && !m.notBatch }

// realBatch reports whether msgs from c is a batch: messages were given,
// or a collect returned (an empty poll counts). A round of the idle
// collector is none, and so is one of several mailboxes in which no
// collect returned: each failed, was waited out (retry_after), or its
// mailbox left the set (mailbox_unknown) or stopped (RK14).
func realBatch(c Collector, msgs []Message) bool {
	return len(msgs) > 0 || collectReturned(c)
}

// collectReturned reports whether a collect of c returned in its latest
// round (an empty poll counts): not the idle collector's round, nor one of
// several mailboxes in which every collect failed, was waited out, or
// left, whatever held messages it gave.
func collectReturned(c Collector) bool {
	if isIdle(c) {
		return false
	}
	if mc, ok := c.(*multiCollector); ok {
		return mc.collectedRound()
	}
	return true
}

// collectsCurrent reports whether c's latest round collected the current
// mailbox, or failed to: every round of a lone collector of it, a round of
// several mailboxes that reached its long poll; never the idle collector's.
func collectsCurrent(c Collector) bool {
	if isIdle(c) {
		return false
	}
	if mc, ok := c.(*multiCollector); ok {
		return mc.polledCurrentRound()
	}
	return true
}

// collectHorizon is, for a collector of several mailboxes during a
// relay-key rotation (which holds messages back for their order, §3.4.1),
// the time by which everything the vault had in its mailboxes has been
// given to a batch (multiCollector.horizon); zero for a lone collector,
// which holds nothing: the batch's time.
func collectHorizon(c Collector) time.Time {
	if mc, ok := c.(*multiCollector); ok {
		return mc.horizon()
	}
	return time.Time{}
}

// collectStarts is, for the messages a collector of several mailboxes
// released for the batch, the start of the collect that brought each
// (nil for a lone collector, whose messages are handled as collected).
func collectStarts(c Collector) map[string]time.Time {
	if mc, ok := c.(*multiCollector); ok {
		return mc.releasedGot()
	}
	return nil
}

// drainingCollect reports whether msgs from c ends the first drain: a
// collect that returned fewer than max, all given. Of several mailboxes,
// every one in the set collected so in the latest round that polled (in a
// round that let messages go before the current mailbox's long poll, the
// current one at its latest collect), and
// nothing of the unlock's backlog (deposited by t) still held: the batch
// that gives the last of it ends the drain, one released with no collect
// included. Messages held only for their order are later traffic, which no
// more holds the first drain than it would one mailbox's collect. Never
// the idle collector's round, nor a dropped collector's batch
// (ProcessBatch: inHandOff). With m.mu held.
func (m *Manager) drainingCollect(c Collector, msgs []Message) bool {
	if isIdle(c) {
		return false
	}
	if mc, ok := c.(*multiCollector); ok {
		return mc.drainedAll() && !heldDeposited(mc, m.drainT())
	}
	if r, ok := c.(collectReporter); ok {
		_, short := r.lastCollect() // RELAY-PROTOCOL 0.14.3 §6.3: one that proves the mailbox drained
		return short
	}
	return len(msgs) < MaxBatch
}

// lastRealBatch reports whether c, a collector of a real batch, was
// dropped during it because the final mailbox left the set: no mailbox is
// collected any more (RK14 ended the current one's collects and no old one
// is collected). With m.mu held.
func (m *Manager) lastRealBatch(c Collector) bool {
	if c == m.collector || isIdle(c) || !m.relayRotation() {
		return false
	}
	if mc, ok := c.(*multiCollector); ok && mc.holds() {
		return false // what it holds is processed first (handOff): the last of it is the last real batch
	}
	if m.handOffsHold() {
		return false // another dropped collector still holds messages
	}
	return !m.st.Relay.Collect.Stopped.IsZero() && !m.collectsOld()
}

// isIdle reports whether c is the idle collector (RK14 ended the current
// mailbox's collects and no old one is collected).
func isIdle(c Collector) bool {
	switch c.(type) {
	case idleCollector, *idleCollector:
		return true
	}
	return false
}

// drainT is t: the unlock plus DrainSkew, on the vault's clock.
func (m *Manager) drainT() time.Time { return m.openedAt.Add(DrainSkew) }

// drainNote records a collected message, collected from mailbox mb, for
// the drain and S9's boundary: one not processed is an obligation (a
// rule-T deferral counts as processed), owed to the drain when deposited
// by t. With m.mu held.
func (m *Manager) drainNote(msg Message, mb string, processed bool) {
	if processed {
		m.oblDone(msg.MsgID)
		return
	}
	m.noteObl(msg, mb, true)
	m.s9Note(msg, false)
	if m.unlockDrain || depositedAfter(msg, m.drainT()) {
		return
	}
	if m.drainOwed == nil {
		m.drainOwed = map[string]bool{}
	}
	m.drainOwed[msg.MsgID] = true
}

// obligation is a collected ID the vault has not acked or dropped (0.100.7
// §12.2 "Retention expiry of every outstanding ID"): its deposited_at
// (zero: none given), when this unlock first collected it, and the
// mailbox it came from.
type obligation struct {
	dep, seen time.Time
	mailbox   string
	// last: when the relay last gave it again (mailboxHeldOpen).
	last time.Time
	// why: the reason it was last left open (openReasons), or 0.
	why disposition
}

// leftRule is the rule of this specification that leaves a message
// unacked for redelivery (0.100.7 §12.2 "Handled"): an open handshake
// answer awaiting its hs.fin (§6.3), or a pending request after the
// member's own approval (§6.4). epoch: the answer is to an existing
// connection's rekey or reconnect, the one kind "A mailbox held open"
// (§3.4.2 RK14 step 1) bounds.
type leftRule struct {
	answer, request string
	epoch           bool
}

// LeftUnackedCap is the most distinct relay IDs left unacked per open
// answer or pending request (0.100.7 §12.2 "A cap on left-unacked
// messages", the owner's decision (b)).
const LeftUnackedCap = 32

// noteObl records an outstanding collected message. With m.mu held.
func (m *Manager) noteObl(msg Message, mb string, given bool) {
	if o, ok := m.obls[msg.MsgID]; ok {
		if given {
			o.last = m.now() // the relay gave it again
			m.obls[msg.MsgID] = o
		}
		return
	}
	if m.obls == nil {
		m.obls = map[string]obligation{}
	}
	m.obls[msg.MsgID] = obligation{dep: depositedTime(msg), seen: m.now(), mailbox: mb}
}

// oblDone ends an obligation: processed, expired or retired. Its slot
// under the cap is released. With m.mu held.
func (m *Manager) oblDone(id string) {
	delete(m.obls, id)
	delete(m.drainOwed, id)
	delete(m.s9Owed, id)
	if r, ok := m.leftFor[id]; ok {
		delete(m.leftIDs[r], id)
		delete(m.leftFor, id)
	}
}

// leaveForRedelivery records that the message being handled is left
// unacked by rule r (0.100.7 §12.2 "Handled"), within the cap of
// LeftUnackedCap distinct IDs per rule; a repeat delivery takes no new
// slot, and a slot whose ID's retention ran out is freed first. Past the
// cap it reports false: the caller acks and drops the message, audited
// drop.unacked_cap (capDropped); conn says whether the peer is a
// connection. With m.mu held.
func (m *Manager) leaveForRedelivery(r leftRule, peer string, conn bool, now time.Time) bool {
	id := m.msgID
	if id == "" {
		return true
	}
	ids := m.leftIDs[r]
	if r.epoch && m.openTooLong(m.collectedFrom()) {
		// §3.4.2 RK14 step 1, "A mailbox held open": past OpenLimit of
		// messages left open without a settled collect, none of an existing
		// connection's under a new epoch before its hs.fin is left open, one
		// left open before included when it comes again; acked and dropped.
		// (An approved request and a first contact are bounded on their
		// own, §6.4.)
		m.heldOpenDropped(peer, conn, now)
		return false
	}
	if !ids[id] && len(ids) >= LeftUnackedCap {
		at := m.now() // the cap is full: expiry judged at this admission, not at the batch's start
		for other := range ids {
			if o, ok := m.obls[other]; ok && m.oblExpired(o, at) {
				m.oblDone(other) // its slot is free
			}
		}
	}
	if !ids[id] && len(ids) >= LeftUnackedCap {
		m.capDropped(peer, conn, now)
		return false
	}
	if ids == nil {
		if m.leftIDs == nil {
			m.leftIDs = map[leftRule]map[string]bool{}
		}
		ids = map[string]bool{}
		m.leftIDs[r] = ids
	}
	if m.leftFor == nil {
		m.leftFor = map[string]leftRule{}
	}
	ids[id], m.leftFor[id] = true, r
	return true
}

// heldOpenDropped audits a drop by "A mailbox held open", thinned as
// capDropped's: at the 1st, 2nd, 4th, 8th ... of a peer's in this unlock.
func (m *Manager) heldOpenDropped(peer string, conn bool, now time.Time) {
	if m.heldOpenDrops == nil {
		m.heldOpenDrops = map[string]int{}
	}
	m.heldOpenDrops[peer]++
	if n := m.heldOpenDrops[peer]; n&(n-1) == 0 {
		m.auditPeer(now, "held_open", peer, strconv.Itoa(n), conn)
	}
}

// noteWhy records why message id, just left open, was (mailboxHeldOpen).
func (m *Manager) noteWhy(id string, d disposition) {
	if _, named := openReasons[d]; !named && strictOpenReasons {
		panic(fmt.Sprintf("vault: message %s left open with no named reason (%d)", id, d))
	}
	if o, ok := m.obls[id]; ok {
		o.why = d
		m.obls[id] = o
	}
}

// capDropped audits a message dropped past the cap: drop.unacked_cap for
// the peer (a connection, or a device) at its first drop in this unlock
// and again each time this unlock's count of its drops reaches a power of
// two, the entry's ref that count: the log is appended to, never changed,
// and still shows how many. With m.mu held.
func (m *Manager) capDropped(peer string, conn bool, now time.Time) {
	if m.capDrops == nil {
		m.capDrops = map[string]int{}
	}
	m.capDrops[peer]++
	if n := m.capDrops[peer]; n&(n-1) == 0 {
		m.auditPeer(now, "unacked_cap", peer, strconv.Itoa(n), conn)
	}
}

// handled reports whether outstanding message id is left for redelivery
// by a rule that still applies (0.100.7 §12.2 "Handled"): once its hs.fin
// establishes the epoch, or its request activates, it holds the drain and
// S9's boundary again until processed or expired. With m.mu held.
func (m *Manager) handled(id string) bool {
	r, ok := m.leftFor[id]
	if !ok {
		return false
	}
	if r.answer != "" {
		return m.st.Awaiting[r.answer] != nil
	}
	return m.st.Requests[r.request] != nil
}

// retention is how long the relay may keep a message: its
// message_ttl_seconds, or 14 days where it reports none.
func (m *Manager) retention() time.Duration {
	if s := m.limits.MessageTTLSeconds; s > 0 {
		return time.Duration(s) * time.Second
	}
	return 14 * 24 * time.Hour
}

// sweepObligations runs at each batch's end before the drain's and S9's
// decisions (0.100.7 §12.2): an outstanding ID whose deposited_at (when
// none was given, its first collect) plus the relay's retention plus
// DrainSkew has passed counts as handled; one whose mailbox has left the
// live collector's set is retired (the vault no longer has its bytes),
// unless a dropped collector, or the collector that adopted what one held,
// still holds it: that one is processed (handOff, adopt). With m.mu held.
func (m *Manager) sweepObligations(c Collector, now time.Time) {
	set, live := m.collectSet(c)
	for id, o := range m.obls {
		if m.oblExpired(o, now) || live && o.mailbox != "" && !set[o.mailbox] && !m.handOffHolds(id) {
			m.oblDone(id)
		}
	}
}

// handOffHolds reports whether a dropped collector waiting in handoffs,
// or the collector that adopted what one held, still holds message id.
// With m.mu held.
func (m *Manager) handOffHolds(id string) bool {
	if mc, ok := m.collector.(*multiCollector); ok && mc.holdsID(id) {
		return true
	}
	for _, h := range m.handoffs {
		if h.holdsID(id) {
			return true
		}
	}
	return false
}

// oblExpired reports whether o's retention ran out by now: its
// deposited_at (when none was given, its first collect) plus the relay's
// retention plus DrainSkew. With m.mu held.
func (m *Manager) oblExpired(o obligation, now time.Time) bool {
	base := o.dep
	if base.IsZero() {
		base = o.seen
	}
	return !now.Before(base.Add(m.retention() + DrainSkew))
}

// drainHeld reports whether an outstanding message deposited by t holds
// the drain. With m.mu held.
func (m *Manager) drainHeld() bool {
	for id := range m.drainOwed {
		if !m.handled(id) {
			return true
		}
	}
	return false
}

// drainComplete reports whether the batch msgs from c, just processed,
// completes the drain. The set is taken at each batch: with several
// mailboxes, those the collector still collects; with one, the current
// mailbox unless RK14 ended its collects (no collector of it). A mailbox's
// drain point is recorded under the mailbox the collect was issued to,
// once reached (a collector made again keeps it). A collector no longer
// the vault's (dropped during the batch or its collect) records its drain
// points but completes nothing: the set is the live collector's. With
// m.mu held.
func (m *Manager) drainComplete(c Collector, msgs []Message, now time.Time) bool {
	if m.drainPoints == nil {
		m.drainPoints = map[string]bool{}
	}
	live := c == m.collector
	var set map[string]bool
	heldByT := false
	if m.lastRealBatch(c) {
		// 0.100.7 §12.2 "The last real batch": the final mailbox left the
		// set during this batch, which completes the drain and judges as
		// usual; what the dropped collector held has left with its
		// mailbox (sweepObligations retired it).
		return !m.drainHeld()
	}
	switch x := c.(type) {
	case *multiCollector:
		var reached map[string]bool
		reached, heldByT = x.drainState(m.drainT())
		set = map[string]bool{}
		for mb, ok := range reached {
			set[mb] = true
			if ok {
				m.drainPoints[mb] = true
			}
		}
	case idleCollector, *idleCollector:
		set = map[string]bool{} // RK14 ended the current mailbox's collects: none left
	default:
		set = map[string]bool{m.st.Relay.Mailbox: true}
		// A collector that does not say when its collect started gives
		// no drain point. collectorMailbox is c's even when c was dropped
		// during its collect: only Step makes a collector, and it is in
		// this batch's Step (live or not, the point is the polled one's).
		if r, ok := c.(collectReporter); ok {
			if start, short := r.lastCollect(); short && !start.Before(m.openedAt.Add(DrainPointAfter)) {
				m.drainPoints[m.collectorMailbox] = true
			}
		}
	}
	if !live {
		return false
	}
	for mb := range set {
		if !m.drainPoints[mb] {
			return false
		}
	}
	return !heldByT && !m.drainHeld()
}

// dropCollector clears the collector (a failed collect, a new set of
// mailboxes, the stream's turn), keeping for the drain what it holds
// (drainKeep), and closes it; one that holds messages already collected
// is closed only once they are processed (handOff: 0.100.7 §12.2, a
// message already returned to the vault is processed whatever happens to
// its mailbox). With m.mu held.
func (m *Manager) dropCollector() {
	c := m.collector
	if c == nil {
		return
	}
	m.drainKeep(c)
	m.collector = nil
	if c == m.collecting {
		return // Step is collecting with it: it hands it off or closes it once Next returns
	}
	if mc, ok := c.(*multiCollector); ok && (mc.holds() || c == m.batchC) {
		// Its batch may still keep a message back into it: handOff closes it
		// once it holds nothing.
		if !m.handedOff(mc) {
			m.handoffs = append(m.handoffs, mc)
		}
		return
	}
	_ = c.Close()
}

// handOff deals with the messages a dropped collector held
// (dropCollector; a message already returned to the vault is processed
// whatever happens to its mailbox, 0.100.7 §12.2) by one rule, whatever
// the next collector (§3.4.1 "Order of processing"): a held message waits
// until every mailbox still in the set other than its own is collected
// past its time, and every later one waits with it; with no other, it
// goes at once.
//   - The vault's collector of several mailboxes adopts them all (adopt)
//     and releases them by the rule (release), in order with what it
//     collects itself. While a dropped collector holds messages, the next
//     collector is one of several even for one mailbox (rotationCollector),
//     and not a stream (wantStream).
//   - With any other (none: it was dropped in this step, or could not be
//     made; the idle collector; a lone one), the rule is judged on the
//     dropped collector's own collected-to times, for the mailboxes still
//     in the set (survivors). With no other mailbox in the set (no
//     rotation, or none collected), they all go. Those times no longer
//     move: what waits on them waits for the next collector of several,
//     which adopts it. (A lone live collector while a dropped one holds
//     messages is not made today: rotationCollector makes one of several
//     then.)
//
// What goes is processed in batches of the dropped collector, which still
// acks each to its mailbox; a dropped collector that holds nothing more is
// closed. Step runs it, without m.mu held, after it takes its collector
// and after each batch.
func (m *Manager) handOff(ctx context.Context) error {
	for i := 0; ; {
		m.mu.Lock()
		if m.locked || i >= len(m.handoffs) {
			m.mu.Unlock()
			return nil
		}
		mc := m.handoffs[i]
		if mc.limitDue(mc.clock()) {
			// §3.4.1 "When the limit acts": on a collector the vault drops,
			// before the next one adopts its held messages.
			m.mu.Unlock()
			if msgs := mc.release(); len(msgs) > 0 {
				if err := m.handOffBatch(ctx, mc, msgs); err != nil {
					return err
				}
				continue
			}
			m.mu.Lock()
			if m.locked || i >= len(m.handoffs) || m.handoffs[i] != mc {
				m.mu.Unlock()
				continue
			}
		}
		var limitFor func(heldMsg) (time.Time, bool)
		if live, ok := m.collector.(*multiCollector); ok {
			live.adopt(mc) // it takes them all: nothing is left here to release
			limitFor = func(heldMsg) (time.Time, bool) { return time.Time{}, false }
		} else {
			// Any other next collector (none, or one that cannot adopt):
			// the rule, on the dropped collector's collected-to times.
			set := m.survivors()
			limitFor = func(h heldMsg) (time.Time, bool) {
				var limit time.Time
				bounded := false
				for s := range set {
					if s == h.part.mailbox {
						continue
					}
					if to := mc.partTo(s); !bounded || to.Before(limit) {
						limit, bounded = to, true
					}
				}
				return limit, bounded
			}
		}
		m.mu.Unlock()
		if msgs := mc.releaseBy(limitFor); len(msgs) > 0 {
			if err := m.handOffBatch(ctx, mc, msgs); err != nil {
				return err
			}
			continue
		}
		if mc.holds() {
			i++ // what it holds waits for the next collector, or for the set's collects
			continue
		}
		m.mu.Lock()
		for j, h := range m.handoffs {
			if h == mc {
				m.handoffs = append(m.handoffs[:j:j], m.handoffs[j+1:]...)
				break
			}
		}
		m.mu.Unlock()
		_ = mc.Close()
	}
}

// handOffBatch processes a batch of a dropped collector's messages,
// flagged as no collect (inHandOff).
func (m *Manager) handOffBatch(ctx context.Context, mc *multiCollector, msgs []Message) error {
	m.mu.Lock()
	m.inHandOff = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.inHandOff = false
		m.mu.Unlock()
	}()
	return m.ProcessBatch(ctx, mc, msgs)
}

// handOffsHold reports whether a dropped collector waiting in handoffs
// still holds messages. With m.mu held.
func (m *Manager) handOffsHold() bool {
	for _, h := range m.handoffs {
		if h.holds() {
			return true
		}
	}
	return false
}

// holdsHanded reports whether the vault's collector holds messages it
// adopted from a dropped one (adopt). With m.mu held.
func (m *Manager) holdsHanded() bool {
	mc, ok := m.collector.(*multiCollector)
	return ok && mc.holdsHanded()
}

// survivors is the set of mailboxes collected now: the current one unless
// its collects ended, and each old one still collected, as
// rotationCollector judges it; without rotation, the current one. With
// m.mu held.
func (m *Manager) survivors() map[string]bool {
	set := map[string]bool{}
	if m.st.Relay.Collect.Stopped.IsZero() || !m.relayRotation() {
		set[m.st.Relay.Mailbox] = true
	}
	if !m.relayRotation() {
		return set
	}
	now := m.now()
	for i := range m.st.Relay.Old {
		o := &m.st.Relay.Old[i]
		if o.Collect.Stopped.IsZero() && !oldStopDue(o, now) && m.oldRelayClient(i) != nil {
			set[o.Mailbox] = true
		}
	}
	return set
}

// drainKeep: while the drain is open, what a dropped collector of several
// mailboxes had collected and still held back, deposited by t, stays owed:
// it comes back once its lease ends (§12.2: "the messages already
// collected ... stay to be processed"); and the drain points its mailboxes
// reached are kept. Called again for the same collector (it was dropped
// while it collected), it adds what it collected since. With m.mu held.
func (m *Manager) drainKeep(c Collector) {
	mc, ok := c.(*multiCollector)
	if !ok {
		return
	}
	if m.unlockDrain {
		for _, k := range mc.heldMsgs() {
			m.noteObl(k.msg, k.mailbox, false) // held since its collect: not given again
			m.s9Note(k.msg, false)
		}
		for mb, at := range mc.shortStarts() {
			m.noteShort(mb, at)
		}
		return
	}
	if m.drainPoints == nil {
		m.drainPoints = map[string]bool{}
	}
	set, _ := mc.drainState(m.drainT())
	for mb, ok := range set {
		if ok {
			m.drainPoints[mb] = true
		}
	}
	for mb, at := range mc.shortStarts() {
		m.noteShort(mb, at)
	}
	for _, k := range mc.heldMsgs() {
		m.noteObl(k.msg, k.mailbox, false) // held since its collect: not given again
		m.s9Note(k.msg, false)             // S9's boundary owes them too
	}
	for _, id := range mc.heldBy(m.drainT()) {
		if m.drainOwed == nil {
			m.drainOwed = map[string]bool{}
		}
		m.drainOwed[id] = true
	}
}

// noteShorts records, at each batch from c, when each mailbox's latest
// short long-poll collect started (as drainComplete reads the drain
// points: a lone collector's under the mailbox it polled). With m.mu held.
func (m *Manager) noteShorts(c Collector) {
	switch x := c.(type) {
	case *multiCollector:
		for mb, at := range x.shortStarts() {
			m.noteShort(mb, at)
		}
	case collectReporter:
		if start, short := x.lastCollect(); short {
			m.noteShort(m.collectorMailbox, start)
		}
	}
}

// noteShort records that mailbox mb's short long-poll collect started at
// at, keeping the latest. With m.mu held.
func (m *Manager) noteShort(mb string, at time.Time) {
	if at.IsZero() || !at.After(m.shortAt[mb]) {
		return
	}
	if m.shortAt == nil {
		m.shortAt = map[string]time.Time{}
	}
	m.shortAt[mb] = at
}

// collectSet is the set of mailboxes the vault collects from, taken at a
// batch from c, and whether c is still the vault's collector: a lone
// collector's is the mailbox it polls (polledMailbox), under which its
// short collects (noteShorts) and its messages' obligations (drainNote)
// are recorded. With m.mu held.
func (m *Manager) collectSet(c Collector) (set map[string]bool, live bool) {
	set = map[string]bool{}
	if m.lastRealBatch(c) {
		return set, true // the set is now empty
	}
	switch x := c.(type) {
	case *multiCollector:
		for mb := range x.shortStarts() {
			set[mb] = true
		}
	case idleCollector, *idleCollector:
	default:
		set[m.polledMailbox()] = true
	}
	return set, c == m.collector
}

// heldDeposited reports whether c holds a message deposited by t,
// collected but not yet given to a batch.
func heldDeposited(c Collector, t time.Time) bool {
	mc, ok := c.(*multiCollector)
	return ok && len(mc.heldBy(t)) > 0
}

// depositedTime is msg's deposited_at; zero when the relay gave none or
// it does not parse (counted as deposited by any time: fail closed).
func depositedTime(msg Message) time.Time {
	at, err := time.Parse(time.RFC3339Nano, msg.DepositedAt)
	if err != nil {
		return time.Time{}
	}
	return at
}
