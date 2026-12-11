package vault

import "time"

// The unlock's drain (VAULT-MESSAGING 0.100.6 §12.2): a fixed point after
// an unlock, before which the rekey fallback (§6.3.1) is not judged, so
// that an hs.resp waiting in the vault's mailboxes is processed first. It
// completes at the end of the first batch after which every mailbox in the
// set has reached its drain point and every collected message deposited by
// t has been processed; it stays complete until the vault locks.

// drainT is t: the unlock plus DrainSkew, on the vault's clock.
func (m *Manager) drainT() time.Time { return m.openedAt.Add(DrainSkew) }

// drainNote records a collected message for the drain: one deposited by t
// is owed until processed (a rule-T deferral counts as processed). With
// m.mu held.
func (m *Manager) drainNote(msg Message, processed bool) {
	m.s9Note(msg, processed)
	if m.unlockDrain || depositedAfter(msg, m.drainT()) {
		return
	}
	if processed {
		delete(m.drainOwed, msg.MsgID)
		return
	}
	if m.drainOwed == nil {
		m.drainOwed = map[string]bool{}
	}
	m.drainOwed[msg.MsgID] = true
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
	return !heldByT && len(m.drainOwed) == 0
}

// dropCollector closes and clears the collector (a failed collect, a new
// set of mailboxes, the stream's turn), keeping for the drain what it
// holds (drainKeep). With m.mu held.
func (m *Manager) dropCollector() {
	c := m.collector
	if c == nil {
		return
	}
	m.drainKeep(c)
	_ = c.Close()
	m.collector = nil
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
		for _, msg := range mc.heldMsgs() {
			m.s9Note(msg, false)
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
	for _, msg := range mc.heldMsgs() {
		m.s9Note(msg, false) // S9's boundary owes them too, while it waits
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
// batch from c (as drainComplete takes it), and whether c is still the
// vault's collector. With m.mu held.
func (m *Manager) collectSet(c Collector) (set map[string]bool, live bool) {
	set = map[string]bool{}
	switch x := c.(type) {
	case *multiCollector:
		for mb := range x.shortStarts() {
			set[mb] = true
		}
	case idleCollector, *idleCollector:
	default:
		set[m.st.Relay.Mailbox] = true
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
