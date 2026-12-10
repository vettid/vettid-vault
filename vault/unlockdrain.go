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
	if !ok || m.unlockDrain {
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
	for _, id := range mc.heldBy(m.drainT()) {
		if m.drainOwed == nil {
			m.drainOwed = map[string]bool{}
		}
		m.drainOwed[id] = true
	}
}
