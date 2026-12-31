package vault

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"
)

// Collecting the vault's own mailboxes across a relay-key rotation, only
// with Options.RelayKeyRotation (VAULT-MESSAGING §3.4 "Collecting while a
// key is pending", "Resending the new address" (a); §3.4.1 "Order of
// processing"; §3.4.2 RK14 step 1).
//
// After the second write the vault collects its current mailbox and each
// old one until RK14 step 1 ends it: 13 days after that key's anchor, on
// the vault's own clock (real time on staging too), at once if that has
// passed at the second write, and at any time once the relay answers
// mailbox_unknown for it. A key's mailbox that answers mailbox_unknown
// while a key is pending is not collected again either. While it collects
// more than one mailbox the vault processes each round's messages from all
// of them in (deposited_at, msg_id) order, and nothing deposited after the
// earliest collected-to time of the mailboxes in the set.
//
// The collect of the pending key's new mailbox before the second write
// (§3.4 "Collecting while a key is pending") needs no collector of its own
// here: a successful rotate is followed at once by the second write in
// memory, which collects the new mailbox from then on; a run that ends
// before that write is stored calls the rotate again at its next unlock.

const (
	// OldMailboxStop is how long after its anchor the vault ends its
	// collects of an old mailbox (§3.4.2 RK14 step 1: the relay's 14-day
	// grace less a day for clock drift). Not divided by time_scale.
	OldMailboxStop = 13 * 24 * time.Hour
	// collectedToWindow is RELAY-PROTOCOL §4.1's freshness window, which a
	// mailbox's collected-to time is less (§3.4.1 "Order of processing").
	collectedToWindow = 90 * time.Second
)

// collectRec is the RK14 record of one of the vault's own mailboxes: the
// current one or an old one; nil for any other.
func (m *Manager) collectRec(mailbox string) *MailboxCollect {
	if mailbox == m.st.Relay.Mailbox {
		return &m.st.Relay.Collect
	}
	for i := range m.st.Relay.Old {
		if m.st.Relay.Old[i].Mailbox == mailbox {
			return &m.st.Relay.Old[i].Collect
		}
	}
	return nil
}

// oldStopDue reports whether RK14 step 1's timed stop of o is due. An old
// key with no anchor (none was stored before its rotate) stops at once: a
// reading of this release (the spec should confirm), fail closed.
func oldStopDue(o *OldRelayKey, now time.Time) bool {
	return o.Anchor.IsZero() || !now.Before(o.Anchor.Add(OldMailboxStop))
}

// stopOldCollects ends the collects of each old mailbox whose stop is due,
// with its last_msg_id, and queues its telling, in the write that follows
// (§3.4.2 RK14 step 1 "When it is recorded": the second write itself, or
// a write of its own). From then on nothing is collected from it, even
// before that write. It reports whether any stopped.
func (m *Manager) stopOldCollects(now time.Time) bool {
	changed := false
	for i := range m.st.Relay.Old {
		o := &m.st.Relay.Old[i]
		if o.Collect.Stopped.IsZero() && oldStopDue(o, now) {
			o.Collect.Stopped, o.Collect.TellingDue = now.UTC(), true
			changed = true
		}
	}
	if changed {
		m.dirty = true
		m.resetCollector()
	}
	m.queueTellings(now) // in the run that records the stop, before its write (step 1)
	return changed
}

// mailboxGone is a mailbox_unknown answer for one of the vault's own
// mailboxes (to a collect, or to the rotate on the registration path):
// while a key is pending, or for an old key, its collects end at once and
// for good (§3.4.2 RK14 step 1 "When P stops"; fail secure). Before the
// second write only the stop and last_msg_id are recorded; the second
// write queues the telling. The caller stores it at once.
func (m *Manager) mailboxGone(mailbox string, now time.Time) bool {
	if !m.relayRotation() || m.st == nil {
		return false
	}
	if mailbox == m.st.Relay.Mailbox && m.st.Relay.Pending == nil {
		return false // a current key with no key pending registers again (§12.2)
	}
	r := m.collectRec(mailbox)
	if r == nil || !r.Stopped.IsZero() {
		return false
	}
	r.Stopped = now.UTC()
	if mailbox != m.st.Relay.Mailbox {
		r.TellingDue = true
		m.queueTellings(now) // an old key's: after the second write, so queued with the stop
	}
	m.dirty = true
	m.resetCollector()
	return true
}

// collectTrack bounds MailboxCollect's Unprocessed and Done (each): a
// message past it holds last_msg_id at the Ceiling, or is not counted as
// processed, which errs low.
const collectTrack = 256

// insertID adds id to the ordered list l, without duplicates, keeping at
// most collectTrack; it returns the list and the id it dropped ("" for
// none: the highest goes).
func insertID(l []string, id string) ([]string, string) {
	i := sort.Search(len(l), func(i int) bool { return !msgIDBefore(l[i], id) })
	if i < len(l) && l[i] == id {
		return l, ""
	}
	l = append(l, "")
	copy(l[i+1:], l[i:])
	l[i] = id
	if len(l) > collectTrack {
		dropped := l[len(l)-1]
		return l[:len(l)-1], dropped
	}
	return l, ""
}

func removeID(l []string, id string) []string {
	for i, x := range l {
		if x == id {
			return append(l[:i], l[i+1:]...)
		}
	}
	return l
}

// given records a message the relay gave from the mailbox at now.
func (r *MailboxCollect) given(id string, now time.Time) {
	if id == "" || r.LastMsgID != "" && !msgIDBefore(r.LastMsgID, id) {
		return // at or below last_msg_id: already processed
	}
	for _, d := range r.Done {
		if d == id {
			return
		}
	}
	var dropped string
	r.Unprocessed, dropped = insertID(r.Unprocessed, id)
	if r.GivenAt == nil {
		r.GivenAt = map[string]time.Time{}
	}
	if dropped != id {
		r.GivenAt[id] = now.UTC()
	}
	if dropped != "" {
		delete(r.GivenAt, dropped)
		if r.Ceiling == "" || msgIDBefore(dropped, r.Ceiling) {
			r.Ceiling, r.CeilingAt = dropped, now.UTC()
		}
	}
}

// pruneUnhanded is a full drain of the mailbox at now (a collect that
// returned fewer than max, over HTTP) that gave the ids in got: each
// unprocessed id given more than bound before it, absent from it and not
// held, is one the relay no longer has (acked before a crash undid its
// processing, or dropped by the relay), so it holds last_msg_id no more.
// A ceiling older than bound goes the same way, but only once nothing
// from the mailbox is held and nothing given is unprocessed: a message it
// stood for and still unprocessed would be in got, given again, unless
// it is among those held or tracked.
func (r *MailboxCollect) pruneUnhanded(got, held map[string]bool, now time.Time, bound time.Duration) bool {
	before, last, ceiling := len(r.Unprocessed), r.LastMsgID, r.Ceiling
	keep := r.Unprocessed[:0]
	for _, id := range r.Unprocessed {
		if !got[id] && !held[id] && now.Sub(r.GivenAt[id]) > bound {
			delete(r.GivenAt, id)
			continue
		}
		keep = append(keep, id)
	}
	r.Unprocessed = keep
	if r.Ceiling != "" && len(held) == 0 && len(r.Unprocessed) == 0 && now.Sub(r.CeilingAt) > bound {
		r.Ceiling, r.CeilingAt = "", time.Time{}
	}
	settled := r.Settled
	r.advance()
	return len(r.Unprocessed) != before || r.LastMsgID != last || r.Ceiling != ceiling || !r.Settled.Equal(settled)
}

// leaseBound is how long after a message was given a full drain without
// it shows the relay no longer has it: two of the relay's visibility
// timeouts (at least RuleTVisibility each), and a long-poll. false: the
// relay gave no visibility timeout, and nothing is pruned (fail closed).
func (m *Manager) leaseBound() (time.Duration, bool) {
	if m.limits.VisibilityTimeoutSeconds <= 0 {
		return 0, false
	}
	vis := time.Duration(m.limits.VisibilityTimeoutSeconds) * time.Second
	return 2*max(vis, RuleTVisibility) + LongPollWait, true
}

// noteDrained is pruneUnhanded for mailbox, under the lock.
func (m *Manager) noteDrained(mailbox string, got, held map[string]bool, now time.Time) {
	if m.st == nil {
		return
	}
	bound, ok := m.leaseBound()
	if !ok {
		return
	}
	if r := m.collectRec(mailbox); r != nil && r.pruneUnhanded(got, held, now, bound) {
		m.dirty = true
	}
}

// processed records a message processed and flushed with this batch, and
// moves last_msg_id up to below the lowest message given and not yet
// processed.
func (r *MailboxCollect) processed(id string) {
	r.Unprocessed = removeID(r.Unprocessed, id)
	delete(r.GivenAt, id)
	if r.Top == "" || msgIDBefore(r.Top, id) {
		r.Top = id
	}
	if r.LastMsgID == "" || msgIDBefore(r.LastMsgID, id) {
		r.Done, _ = insertID(r.Done, id)
	}
}

func (r *MailboxCollect) advance() {
	limit := r.Ceiling
	if len(r.Unprocessed) > 0 && (limit == "" || msgIDBefore(r.Unprocessed[0], limit)) {
		limit = r.Unprocessed[0]
	}
	n := 0
	for n < len(r.Done) && (limit == "" || msgIDBefore(r.Done[n], limit)) {
		n++
	}
	if n > 0 {
		r.LastMsgID = r.Done[n-1]
		r.Done = append([]string(nil), r.Done[n:]...)
	}
	r.trySettle()
}

// noteGiven records messages the relay gave from a mailbox (the order of
// processing holds some back before any batch sees them).
func (m *Manager) noteGiven(mailbox string, ids []string) {
	if m.st == nil {
		return
	}
	if r := m.collectRec(mailbox); r != nil {
		for _, id := range ids {
			r.given(id, m.now())
		}
		m.dirty = true
	}
}

// noteCollected keeps each mailbox's last_msg_id, in the flush of the batch
// (§3.4.2 RK14 step 1 "What P records"): processed is the batch's
// disposition per message (false: left unacked for redelivery). Every
// message the relay gave counts, in whatever order the batch has them.
func (m *Manager) noteCollected(c Collector, msgs []Message, processed []bool) {
	if m.st == nil || len(msgs) == 0 {
		return
	}
	touched := map[*MailboxCollect]bool{}
	for i, msg := range msgs {
		r := m.collectRec(collectMailbox(c, msg.MsgID, m.polledMailbox())) // a lone collector's: the one it polls
		if r == nil {
			continue
		}
		r.given(msg.MsgID, m.now())
		if processed[i] {
			r.processed(msg.MsgID)
		}
		touched[r] = true
	}
	for r := range touched {
		r.advance()
	}
	m.dirty = true
}

// collectedFrom is the vault mailbox the message being handled was
// collected from.
func (m *Manager) collectedFrom() string {
	if m.msgPolled != "" {
		return m.msgPolled // a collector of one mailbox: the one it polls, not the one current now
	}
	if m.msgMailbox != "" {
		return m.msgMailbox
	}
	return m.st.Relay.Mailbox
}

// polledMailbox is the mailbox a collector of one mailbox polls: the one
// current when it was made, else the current one.
func (m *Manager) polledMailbox() string {
	if m.collectorMailbox != "" {
		return m.collectorMailbox
	}
	return m.st.Relay.Mailbox
}

// mailboxCollector reports the vault mailbox each collected message came
// from.
type mailboxCollector interface {
	mailboxOf(msgID string) string
}

// collectMailbox is the vault mailbox msgID was collected from through c:
// its own when c collects several, else the current one.
func collectMailbox(c Collector, msgID, current string) string {
	if mc, ok := c.(mailboxCollector); ok {
		if mb := mc.mailboxOf(msgID); mb != "" {
			return mb
		}
	}
	return current
}

// --- the collector of several mailboxes ---

// collectPart is one mailbox of a multiCollector.
type collectPart struct {
	mailbox string
	c       Collector
	main    bool
	// seen: the start of its mailbox's latest collect that returned fewer
	// than max under an earlier collector (Manager.shortSeen), which bounds
	// the horizon until this collector's own (to) passes it.
	seen time.Time
	// okAt: the start of its mailbox's latest collect that returned fewer
	// than max (this collector's, or an earlier one's; the part's creation
	// when none is known), for the gap a collect ends (takeGap): a backlog
	// collected max at a time has not reached the mailbox's recent messages
	// yet, so the gap ends only at its first collect that returns fewer.
	okAt time.Time
	// stream: a WebSocket session, whose batches end on a time window, not
	// at the relay's max, so they never tell that the backlog is empty:
	// its collected-to never moves.
	stream bool
	to     time.Time // collected-to: zero until a collect returned fewer than max
	gone   bool      // left the set (mailbox_unknown, or its collects ended)
	// drained: its drain point is reached (0.100.6 §12.2): a long-poll
	// collect started at or after the multiCollector's drainAfter
	// returned fewer than max.
	drained bool
	// shortAt: when its latest short long-poll collect started (§3.4.1
	// S9's boundary from the refusal, as the drain's from the unlock).
	shortAt time.Time
	// short: its latest collect returned fewer than max (false until one
	// returns, and after a full batch or a failure).
	short bool
	// proof: its latest collect proved its mailbox drained (partProof).
	proof bool
}

type heldMsg struct {
	msg  Message
	at   time.Time
	part *collectPart
	// handed: held by a dropped collector, then adopted here (handOff)
	handed bool
	// got is the start, by the vault's clock, of the collect that brought
	// it (kept when adopted, the earliest of two copies): every message
	// collected by an earlier start has been given to a batch (horizon), and
	// its exp is judged at it (§3.4.1, releasedGot). Its HoldForOrderMax
	// counts from it.
	got time.Time
	// kept: kept back (§3.4.1 "Kept back"): released, and taken under a
	// key the vault knows for no one before the proof came. It has no
	// limit of its own any more and counts for no other release.
	kept bool
}

// multiCollector collects the current mailbox (long-poll) and old ones
// (polled without waiting, before it), holds what is deposited after the
// earliest collected-to time of the set, and returns the rest in
// (deposited_at, msg_id) order (§3.4.1 "Order of processing"). Acks go to
// the mailbox a message came from.
type multiCollector struct {
	mu    sync.Mutex
	parts []*collectPart
	held  []heldMsg
	// lastGot: each message of the latest batch released, the start of
	// the collect that brought it (releasedGot); lastHeld: each as it was
	// held, for keepBack and for the messages takeEarlier gives.
	lastGot  map[string]time.Time
	lastHeld map[string]heldMsg
	// senderOf names the sender a relay key belongs to (§3.4.1 "Per
	// sender": the contact, device or agent it is on record for); known
	// false for a key the vault knows for no one, a sender of its own. It
	// takes the vault's lock; nil: every key is a known sender of its own.
	senderOf func(key string) (id string, known bool)
	// halted reports whether the vault is locked (no state to judge a
	// release by); it takes the vault's lock. nil: never.
	halted func() bool
	from   map[string]*collectPart
	now    func() time.Time
	idle   time.Duration // the wait of a round with no long-poll
	// vault, if set, waits it (idleWait: the held neutral answers' bound
	// within it); nil: a plain sleep.
	vault *Manager
	// gone reports a mailbox_unknown from an old mailbox; stopped whether
	// a mailbox's collects have ended. Both take the vault's lock.
	gone    func(mailbox string)
	stopped func(mailbox string) bool
	// given records what a collect gave (last_msg_id never passes a
	// message held here); it takes the vault's lock.
	given func(mailbox string, ids []string)
	// drained reports a full drain of a mailbox (pruneUnhanded): what it
	// gave and what is still held here from it. It takes the vault's lock.
	drained func(mailbox string, got, held map[string]bool, at time.Time)
	// drainAfter: 180 s after the unlock; a short collect started then or
	// later is a mailbox's drain point (0.100.6 §12.2).
	drainAfter time.Time
	// collected: a collect returned in the latest round (realBatch);
	// drainedRound: in the latest round that polled (one that only released
	// what was held keeps it), every mailbox in the set was collected with
	// fewer than max (a round that let messages go before the current
	// mailbox's long poll: every old one in it, and the current one's
	// latest collect): the first drain once nothing of the unlock's backlog
	// is still held (drainingCollect), at the end of the batch that gives
	// the last of it. polledCurrent: the latest round collected the current
	// mailbox (or failed to): §3.4.2 RK14 step 1's "its last collect of K"
	// (collectedCurrent). With mu held.
	collected, drainedRound, polledCurrent bool
	// gap: the longest time a mailbox went without a collect that returned,
	// ended by a collect since the last batch that took it (takeGap). With
	// mu held.
	gap time.Duration
	// idleEnd: when an idle pause that a held message's limit ended early
	// would have ended (system clock); zero: none. Only Next reads and
	// writes it.
	idleEnd time.Time
	// currentFirst: the latest round let messages go before the current
	// mailbox's long poll, so the next one polls the current mailbox first
	// (roundOrder): an old mailbox's backlog does not put it off round
	// after round, and a failure of that poll comes before a new batch is
	// collected from the old ones. Only Next reads and writes it.
	currentFirst bool
	// oldFirst: an old mailbox whose collect a release by the limit put
	// off (it went just before its turn); the next rounds poll the old
	// ones cyclically from it until it is polled, so that with several old
	// mailboxes none is put off round after round. Only Next reads and
	// writes it.
	oldFirst *collectPart
	// dropped reports whether the vault has dropped this collector
	// (dropCollector: a stop, a rotation, a new set of mailboxes; or a
	// lock): a round already under way then collects no more. It takes
	// the vault's lock; nil: never.
	dropped func() bool
	// waitUntil is when an old mailbox's relay may be asked again (zero:
	// now); wait records a relay's retry_after. Both take the vault's
	// lock; nil: no waits are kept.
	waitUntil func(mailbox string) time.Time
	wait      func(mailbox string, until time.Time)
}

// waiting reports whether mailbox's relay asked to wait past now.
func (c *multiCollector) waiting(mailbox string) bool {
	return c.waitUntil != nil && c.now().Before(c.waitUntil(mailbox))
}

func (c *multiCollector) mailboxOf(id string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.from[id]; p != nil {
		return p.mailbox
	}
	return ""
}

// heldAt is a message's position in time: its deposited_at, or for one
// the relay gave none, the start of the collect that brought it (held at
// least until every mailbox is collected past it: a reading of this
// release, fail closed).
func heldAt(msg Message, start time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, msg.DepositedAt); err == nil {
		return t.UTC()
	}
	return start
}

func (c *multiCollector) Next(ctx context.Context) ([]Message, error) {
	c.setPart(nil, func() { c.collected, c.polledCurrent = false, false })
	for _, p := range c.parts {
		if !p.gone && !p.main && c.stopped(p.mailbox) {
			c.setPart(p, func() { p.gone = true }) // RK14 step 1: no collect after the stop
		}
	}
	// What may already be processed goes first, without a collect: it
	// does not wait for a poll (a long one, or one that fails). A batch
	// of it is no collect (collectedRound), and keeps the latest
	// collecting round's drainedRound: the backlog that round collected
	// is given now.
	if out := c.release(); len(out) > 0 {
		return out, nil
	}
	if !c.idleEnd.IsZero() {
		// An idle pause the limit ended early: the next collect waits for
		// its end.
		return c.pauseIdle(ctx)
	}
	c.setPart(nil, func() { c.drainedRound = false })
	allShort := true // every mailbox in the set collected with fewer than max
	for _, p := range c.roundOrder() {
		if p.gone {
			continue
		}
		if c.dueNow() {
			// §3.4.1 "When the limit acts": before each mailbox's collect.
			// What goes is no collect's: the round is no drained one. If
			// the current mailbox was not polled yet in this round, the
			// next round polls it first, so that releases before its poll
			// do not put it off round after round; if it was, the next
			// round keeps the base order, so that releases during its
			// long poll do not put off the old mailboxes instead.
			if out := c.release(); len(out) > 0 {
				first := !c.polledCurrent
				if !p.main {
					c.oldFirst = p // the next round polls it first of the old ones
				}
				c.setPart(nil, func() { c.drainedRound, c.currentFirst = false, first })
				return out, nil
			}
		}
		if !p.main && c.stopped(p.mailbox) {
			// A stop recorded while an earlier mailbox was polled: no
			// collect after it either (RK14 step 1).
			c.setPart(p, func() { p.gone = true })
			continue
		}
		if !p.main && c.dropped != nil && c.dropped() {
			// The vault dropped this collector, before or during the
			// round: no further poll; the round ends with what it
			// collected (as for the current mailbox, below).
			allShort = false
			break
		}
		if p.main {
			// What the old mailboxes' polls let go goes before the
			// current mailbox's long poll, without waiting for it, and the
			// next round polls the current mailbox first. A drained round
			// if every old mailbox was collected with fewer than max and
			// so was the current one at its latest collect: its backlog
			// was given then. Only a round in the base order lets messages
			// go here: one that polls the current mailbox first has polled
			// nothing before it, so this finds nothing the release at the
			// top of Next did not.
			if out := c.release(); len(out) > 0 {
				c.currentFirst = true
				c.setPart(p, func() { c.drainedRound = c.collected && allShort && p.proof })
				return out, nil
			}
			c.currentFirst = false
			// RK14 step 1: no collect of the current mailbox after its
			// stop, recorded while an old one was polled (mailboxGone): it
			// leaves the set, and what it held back may go. Nor once the
			// vault dropped this collector: the round ends there, with
			// what the old polls collected (held for the next collector,
			// or let go below).
			if c.stopped != nil && c.stopped(p.mailbox) {
				c.setPart(p, func() { p.gone = true })
				continue
			}
			if c.dropped != nil && c.dropped() {
				allShort = false
				break
			}
			c.setPart(p, func() { c.polledCurrent = true })
		}
		if !p.main && c.waiting(p.mailbox) {
			allShort = false
			continue // its relay asked to wait: as a failed collect, its collected-to does not move
		}
		start := c.now()
		if c.oldFirst == p {
			c.oldFirst = nil
		}
		msgs, err := p.c.Next(ctx)
		if RelayCode(err) == CodeMailboxUnknown && !p.main {
			c.setPart(p, func() { p.gone = true })
			c.gone(p.mailbox)
			continue
		}
		if err != nil {
			c.setPart(p, func() { p.short, p.proof = false, false })
			if p.main || errors.Is(err, ErrRelayClosed) {
				return nil, err // closed: the vault was zeroized, Run stops
			}
			// A failure: its collected-to does not move, and it holds back
			// what was deposited later in the other mailboxes until it is
			// collected past it, its stop (RK14 step 1) or mailbox_unknown:
			// a relay.address.update waiting in it must be processed before
			// a later message from the peer's earlier key, which it
			// supersedes (§3.4.1 "Order of processing"). Its collects do not
			// end on failures either: that update would be lost. A 429 or
			// 5xx's retry_after is waited (at most an hour).
			if ra := relayWait(busyRetryAfter(err)); ra > 0 && c.wait != nil {
				c.wait(p.mailbox, c.now().Add(ra))
			}
			allShort = false
			continue
		}
		proof := partProof(p, msgs) // RELAY-PROTOCOL 0.14.3 §6.3
		if !proof {
			allShort = false
		}
		c.setPart(p, func() {
			c.collected, p.short, p.proof = true, len(msgs) < MaxBatch && !p.stream, proof
			if p.short {
				if g := start.Sub(p.okAt); !p.okAt.IsZero() && g > c.gap {
					c.gap = g // the time its mailbox's recent messages went uncollected
				}
				p.okAt = start
			}
		})
		if proof { // RELAY-PROTOCOL 0.14.3 §6.3: drained up to its start
			p.to = start.Add(-collectedToWindow)
		}
		if at, short := partCollect(p); short {
			c.setPart(p, func() {
				p.shortAt = at
				if !at.Before(c.drainAfter) {
					p.drained = true // 0.100.6 §12.2: its drain point
				}
			})
		}
		ids := make([]string, 0, len(msgs))
		for _, msg := range msgs {
			ids = append(ids, msg.MsgID)
		}
		if len(ids) > 0 {
			c.given(p.mailbox, ids)
		}
		c.mu.Lock()
		for _, msg := range msgs {
			c.from[msg.MsgID] = p // acks go where it came from
			if c.isHeld(msg.MsgID) {
				continue // a redelivery of a message still held here
			}
			c.held = append(c.held, heldMsg{msg: msg, at: heldAt(msg, start), part: p, got: start})
		}
		var drainedHeld map[string]bool
		if proof && c.drained != nil {
			drainedHeld = map[string]bool{}
			for _, h := range c.held {
				if h.part == p {
					drainedHeld[h.msg.MsgID] = true
				}
			}
		}
		c.mu.Unlock()
		if drainedHeld != nil {
			got := map[string]bool{}
			for _, id := range ids {
				got[id] = true
			}
			c.drained(p.mailbox, got, drainedHeld, start)
		}
	}
	out := c.release()
	c.mu.Lock()
	c.drainedRound = c.collected && allShort
	c.mu.Unlock()
	if len(out) == 0 && !c.hasMain() && (c.dropped == nil || !c.dropped()) {
		// No long-poll in this round (the current mailbox is not
		// collected): wait as one would, so that the loop does not spin;
		// not when the vault dropped this collector (a stop of the
		// current mailbox comes with it), so the next one starts at once.
		c.idleEnd = time.Now().Add(c.idle)
		return c.pauseIdle(ctx)
	}
	return out, nil
}

// pauseIdle waits out the idle pause to idleEnd (by the system's clock), or
// until a held message's limit passes before it (§3.4.1 "When the limit
// acts": every wait between collects ends at the earliest limit); then
// what the limit lets go is returned without a collect, and the next
// collect still waits until the pause would have ended (Next).
func (c *multiCollector) pauseIdle(ctx context.Context) ([]Message, error) {
	d := time.Until(c.idleEnd)
	if at, ok := c.nextLimit(); ok {
		d = min(d, at.Sub(c.clock()))
	}
	// A message kept back whose key is known now went at Next's release
	// already, before this pause.
	if d > 0 {
		if err := idlePause(ctx, c.vault, d); err != nil {
			return nil, err
		}
	}
	if !time.Now().Before(c.idleEnd) {
		c.idleEnd = time.Time{}
	}
	return c.release(), nil
}

// roundOrder is the order a round polls the mailboxes in: the old ones,
// then the current one's long poll; after a round that let messages go
// before that long poll (currentFirst), the current one first, then the
// old ones. The old ones go cyclically from the one a release put off
// (oldFirst).
func (c *multiCollector) roundOrder() []*collectPart {
	if !c.currentFirst && c.oldFirst == nil {
		return c.parts
	}
	order := make([]*collectPart, 0, len(c.parts))
	if c.currentFirst {
		for _, p := range c.parts {
			if p.main {
				order = append(order, p)
			}
		}
	}
	// The old mailboxes in their base order, cyclically from oldFirst: the
	// one put off first, then those after it, then those before it, so
	// that with several old mailboxes none is put off round after round.
	var olds []*collectPart
	for _, p := range c.parts {
		if !p.main {
			olds = append(olds, p)
		}
	}
	if i := slices.Index(olds, c.oldFirst); i > 0 {
		olds = slices.Concat(olds[i:], olds[:i])
	}
	order = append(order, olds...)
	if !c.currentFirst {
		for _, p := range c.parts {
			if p.main {
				order = append(order, p)
			}
		}
	}
	return order
}

// partCollect is part p's last collect: its collector's own report (when
// it started, whether it was a short long-poll collect); a collector that
// does not report gives no drain point (0.100.6 §12.2).
func partCollect(p *collectPart) (time.Time, bool) {
	if r, ok := p.c.(collectReporter); ok {
		return r.lastCollect()
	}
	return time.Time{}, false // one that does not say gives no drain point
}

// partProof is whether part p's last collect, which gave msgs, proves its
// mailbox drained: its collector's own report (RELAY-PROTOCOL 0.14.3 §6.3:
// a pollCollector's waits out an uncertain attempt's leases and wants a
// look made then); one that does not report, by its batch alone.
func partProof(p *collectPart, msgs []Message) bool {
	if r, ok := p.c.(collectReporter); ok {
		_, short := r.lastCollect()
		return short
	}
	return len(msgs) < MaxBatch && !p.stream
}

// drainState reports, for the unlock's drain (0.100.6 §12.2), the
// mailboxes still in the set and whether each has reached its drain point,
// and whether a message deposited by t is still held here, collected but
// not yet given to a batch.
func (c *multiCollector) drainState(t time.Time) (set map[string]bool, heldByT bool) {
	set = map[string]bool{}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.parts {
		if !p.gone {
			set[p.mailbox] = p.drained
		}
	}
	for _, h := range c.held {
		if !depositedAfter(h.msg, t) {
			heldByT = true
		}
	}
	return set, heldByT
}

// shortStarts is, for each mailbox still in the set, when its latest
// short long-poll collect started (zero: none yet).
func (c *multiCollector) shortStarts() map[string]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]time.Time{}
	for _, p := range c.parts {
		if !p.gone {
			out[p.mailbox] = p.shortAt
		}
	}
	return out
}

// setPart runs f under c.mu: f changes a part's gone, drained, shortAt or
// short, or the round's collected, drainedRound or polledCurrent, which
// the vault reads (drainState, shortStarts, drainedAll,
// polledCurrentRound) while Next runs; p is the part f changes (nil: the
// round's state only), for the reader.
func (c *multiCollector) setPart(p *collectPart, f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

// holds reports whether messages are held here, collected and not yet
// given to a batch.
func (c *multiCollector) holds() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.held) > 0
}

// horizon is the time by which everything the vault had in the set's
// mailboxes has been given to a batch, by the vault's clock: the earliest
// start of a collect that brought a message still held here (from any
// mailbox, an adopted one included), and of each mailbox still collected
// its latest batch that proved it drained (collected-to plus the
// freshness window; zero collected-to: none yet). A mailbox whose relay
// asked to wait, or whose collects fail, holds it back until it is
// collected again (a keep-alive deposited there by a device that has not
// followed the address update; owner decision, GC #30426). A mailbox with
// no such collect yet (zero collected-to, nothing seen) holds it at the
// zero time: no silence is judged until it has one.
func (c *multiCollector) horizon() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	var at time.Time
	first := true
	take := func(t time.Time) {
		if first || t.Before(at) {
			at, first = t, false
		}
	}
	for _, h := range c.held {
		take(h.got)
	}
	for _, p := range c.parts {
		if !p.gone {
			b := p.to.Add(collectedToWindow) // zero collected-to: none yet, judging nothing
			if p.seen.After(b) {
				b = p.seen
			}
			take(b)
		}
	}
	return at
}

// partSeen is what the vault keeps of a collected mailbox across its
// collectors: the start of its latest collect that returned fewer than max
// (short) and of its latest that returned (ok).
type partSeen struct{ short, ok time.Time }

// shortSeen is, for each mailbox still collected, its latest collects as
// far as this collector knows (its own, or the one it was given).
func (c *multiCollector) shortSeen() map[string]partSeen {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]partSeen{}
	for _, p := range c.parts {
		if p.gone {
			continue
		}
		var b time.Time
		if !p.to.IsZero() {
			b = p.to.Add(collectedToWindow)
		}
		if p.seen.After(b) {
			b = p.seen
		}
		if !b.IsZero() || !p.okAt.IsZero() {
			out[p.mailbox] = partSeen{short: b, ok: p.okAt}
		}
	}
	return out
}

// takeGap returns, and clears, the longest time a mailbox went without a
// collect that returned, ended since it was last taken (zero: none ended).
func (c *multiCollector) takeGap() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	g := c.gap
	c.gap = 0
	return g
}

// collectOnce has each part's collect make one attempt: its start, which a
// held message's exp is judged at (§3.4.1), is then the attempt's, not that
// of relayclient's first try before its retries and retry_after waits; a
// failed one is retried at the next round (an old mailbox) or by the loop
// (the current one).
func collectOnce(parts []*collectPart) {
	for _, p := range parts {
		if pc, ok := p.c.(*pollCollector); ok {
			pc.oneAttempt = true
		}
	}
}

// releasedGot is, for each message of the latest batch released (release,
// releaseAll), the start of the collect that brought it (§3.4.1: a held
// message's exp is judged at that time).
func (c *multiCollector) releasedGot() map[string]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastGot
}

// holdsID reports whether message id is held here.
func (c *multiCollector) holdsID(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.isHeld(id)
}

// releaseAll returns, in order, at most a batch of the messages held
// here, whatever the collected-to times: the collector was dropped, and
// what it holds is processed (handOff).
func (c *multiCollector) releaseAll() []Message {
	return c.releaseBy(func(heldMsg) (time.Time, bool) { return time.Time{}, false })
}

// adopt takes over everything dropped holds (§3.4.1 "Order of processing":
// a message already collected keeps its place; §12.2: one returned to the
// vault is processed whatever happens to its mailbox): each is held here
// at its first time, behind the collected-to of every mailbox c collects,
// as if collected here, and each of c's parts is collected past at least
// what dropped's part of its mailbox was. One from a mailbox c collects is
// acked through c's part for it (an ack is by mailbox and id); one from a
// mailbox that left
// the set through its old part's collector, which c now owns as a part
// that is gone (never collected; closed with c: a stream kept open meanwhile
// is read by nobody, and a collector of several never has one, wantStream
// being false while old mailboxes are collected). The two collectors'
// locks are taken one after the other, never together.
func (c *multiCollector) adopt(dropped *multiCollector) {
	if c == dropped {
		return
	}
	parts := map[string]*collectPart{}
	c.mu.Lock()
	for _, p := range c.parts {
		if !p.gone {
			parts[p.mailbox] = p
		}
	}
	c.mu.Unlock()
	lent := map[*collectPart]*collectPart{}
	dropped.mu.Lock()
	// Collected-to is the mailbox's, not the collector's: what dropped
	// collected of a mailbox up to it is processed or held, and now here.
	tos := map[*collectPart]time.Time{}
	for mb, p := range parts {
		tos[p] = dropped.partTo(mb)
	}
	take := dropped.held
	dropped.held = nil
	for i, h := range take {
		p := parts[h.part.mailbox]
		if p == nil {
			if p = lent[h.part]; p == nil {
				p = &collectPart{mailbox: h.part.mailbox, c: h.part.c, gone: true}
				h.part.c = keptOpen{h.part.c} // closed with c, not with dropped
				lent[h.part] = p
			}
		}
		take[i].part, take[i].handed = p, true
		delete(dropped.from, h.msg.MsgID)
	}
	dropped.mu.Unlock()
	c.mu.Lock()
	for p, to := range tos {
		if to.After(p.to) {
			p.to = to
		}
	}
	c.mu.Unlock()
	if len(take) == 0 {
		return
	}
	c.mu.Lock()
	for _, p := range lent {
		c.parts = append(c.parts, p)
	}
	for _, h := range take {
		c.from[h.msg.MsgID] = h.part
		if i := c.heldIndex(h.msg.MsgID); i < 0 {
			c.held = append(c.held, h)
		} else {
			// A copy held here already (a redelivery collected here too): the
			// earlier collect, the earlier ordering time and a keeping back
			// count, so it gets no limit again and keeps its sender's order.
			e := &c.held[i]
			if h.got.Before(e.got) {
				e.got = h.got
			}
			if h.at.Before(e.at) {
				e.at = h.at
			}
			e.kept = e.kept || h.kept
		}
	}
	c.mu.Unlock()
}

// keptOpen is a collector lent to another (adopt): it is closed by the
// collector it was lent to, not by its own.
type keptOpen struct{ Collector }

func (keptOpen) Close() error { return nil }

// collectedRound reports whether a collect returned in the latest round.
func (c *multiCollector) collectedRound() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.collected
}

// polledCurrentRound reports whether its latest round collected the
// current mailbox, or failed to (the collect was made).
func (c *multiCollector) polledCurrentRound() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.polledCurrent
}

// drainedAll reports drainedRound: whether its latest round that polled
// collected every mailbox in the set with fewer than max (a round that let
// messages go before the current mailbox's long poll: every old one in it,
// and the current one at its latest collect). A round that only released
// what was held keeps the value.
func (c *multiCollector) drainedAll() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drainedRound
}

// heldBy is the ids of the messages held here deposited by t.
func (c *multiCollector) heldBy(t time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []string
	for _, h := range c.held {
		if !depositedAfter(h.msg, t) {
			ids = append(ids, h.msg.MsgID)
		}
	}
	return ids
}

// heldSendersBy is the senders of the messages held here deposited by t.
func (c *multiCollector) heldSendersBy(t time.Time) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, h := range c.held {
		if !depositedAfter(h.msg, t) {
			out = append(out, h.msg.Sender)
		}
	}
	return out
}

// heldMsgs is the messages held here, collected and not yet given to a
// batch.
func (c *multiCollector) heldMsgs() []keptMsg {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]keptMsg, 0, len(c.held))
	for _, h := range c.held {
		k := keptMsg{msg: Message{MsgID: h.msg.MsgID, DepositedAt: h.msg.DepositedAt}}
		if h.part != nil {
			k.mailbox = h.part.mailbox
		}
		out = append(out, k)
	}
	return out
}

// keptMsg is a held message's ID and deposited_at, with its mailbox.
type keptMsg struct {
	msg     Message
	mailbox string
}

// depositedAfter reports whether msg's deposited_at is later than t; one
// the relay gave none counts as deposited by t (fail closed).
func depositedAfter(msg Message, t time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, msg.DepositedAt)
	return err == nil && at.After(t)
}

// isHeld reports whether id is held here, collected and not yet released
// (a message released and left unacked is handed back by the relay and
// held again). With c.mu held.
func (c *multiCollector) isHeld(id string) bool { return c.heldIndex(id) >= 0 }

// heldIndex is the index of message id in held (-1: not held). With c.mu
// held.
func (c *multiCollector) heldIndex(id string) int {
	for i, h := range c.held {
		if h.msg.MsgID == id {
			return i
		}
	}
	return -1
}

func (c *multiCollector) hasMain() bool {
	for _, p := range c.parts {
		if p.main && !p.gone {
			return true
		}
	}
	return false
}

// release returns, in order and at most a batch, what the hold for order
// lets go now (§3.4.1 "Order of processing", "Per sender, and a limit of 8
// minutes"; selectRelease). The rest waits: behind a message waiting for
// a mailbox's first short collect, that mailbox's later messages are kept
// as they come, a backlog of more than a batch included (its relay gives
// each again, unacked, after its lease, and a copy is not kept twice).
func (c *multiCollector) release() []Message {
	if c.halted != nil && c.halted() {
		return nil // the vault locked: nothing is judged, nothing goes
	}
	snd := c.resolveSenders()
	now := c.clock()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sortHeld()
	return c.takeSelected(c.selectRelease(now, snd))
}

// releaseBy returns, in order and at most a batch, the held messages up to
// the first one deposited after its limitFor (false: nothing bounds it).
// With c.mu held while limitFor runs.
func (c *multiCollector) releaseBy(limitFor func(h heldMsg) (time.Time, bool)) []Message {
	known := c.keptKeysKnown()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sortHeld()
	sel := make([]bool, len(c.held))
	waitKey := map[string]bool{} // keys behind a message kept back
	for n := range c.held {
		h := c.held[n]
		if waitKey[h.msg.Sender] {
			continue
		}
		if h.kept && !c.proven(h) && !known[h.msg.Sender] {
			// Kept back: only its key or the proof ends it, no exception
			// (§3.4.1 "Kept back"); later messages under its key wait behind
			// it, and it holds back no other sender's. One whose key is known
			// now goes, as the release does (selectRelease): a later message
			// of its sender under another key would otherwise find it held
			// and wait behind it again.
			waitKey[h.msg.Sender] = true
			continue
		}
		if limit, bounded := limitFor(h); bounded && h.at.After(limit) {
			break
		}
		sel[n] = true
	}
	return c.takeSelected(sel)
}

// partTo is the collected-to time of mailbox mb's part (zero: none, or
// not collected past anything yet); a part gone from the set keeps what it
// was collected past. With c.mu held.
func (c *multiCollector) partTo(mb string) time.Time {
	var to time.Time
	for _, p := range c.parts {
		if p.mailbox == mb && p.to.After(to) {
			to = p.to
		}
	}
	return to
}

// holdsHanded reports whether c holds messages it adopted (adopt).
func (c *multiCollector) holdsHanded() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range c.held {
		if h.handed {
			return true
		}
	}
	return false
}

func (c *multiCollector) Ack(ctx context.Context, id string) error {
	c.mu.Lock()
	p := c.from[id]
	delete(c.from, id)
	c.mu.Unlock()
	if p == nil {
		return nil
	}
	return p.c.Ack(ctx, id)
}

func (c *multiCollector) Close() error {
	for _, p := range c.parts {
		_ = p.c.Close()
	}
	return nil
}

// idleCollector collects nothing (the current mailbox's collects ended
// while a key is pending, and no other is collected): the vault receives
// nothing until its key completes (§3.4.2 RK14 step 1). vault, if set,
// waits (idleWait).
type idleCollector struct {
	wait  time.Duration
	vault *Manager
}

func (c idleCollector) Next(ctx context.Context) ([]Message, error) {
	d := c.wait
	if c.vault != nil {
		if lw, ok := c.vault.holdLimitWait(); ok {
			d = min(d, lw) // a dropped collector's held message: the pause ends at its limit (§3.4.1)
		}
	}
	if err := idlePause(ctx, c.vault, d); err != nil {
		return nil, err
	}
	return nil, nil
}

// idlePause is a collector's wait d with no collect in progress: the
// vault's idleWait (the held neutral answers' bound within it), or with
// none a plain sleep.
func idlePause(ctx context.Context, m *Manager, d time.Duration) error {
	if m != nil {
		return m.idleWait(ctx, d)
	}
	if !sleep(ctx, d) {
		return ctx.Err()
	}
	return nil
}
func (idleCollector) Ack(context.Context, string) error { return nil }
func (idleCollector) Close() error                      { return nil }

// rotationCollector wraps the current mailbox's collector main with the
// old mailboxes still collected; nil main: the current one is not
// collected. Called with the lock held.
func (m *Manager) rotationCollector(ctx context.Context, main Collector) Collector {
	parts := []*collectPart{}
	if main != nil {
		_, ws := main.(*wsCollector)
		parts = append(parts, &collectPart{mailbox: m.st.Relay.Mailbox, c: main, main: true, stream: ws})
	}
	wait := m.opt.PollWait
	if wait == 0 {
		wait = LongPollWait
	}
	now := m.now()
	m.stopOldCollects(now)
	for i, o := range m.st.Relay.Old {
		if !o.Collect.Stopped.IsZero() {
			continue
		}
		r := m.oldRelayClient(i)
		if r == nil {
			continue
		}
		var c Collector
		if cr, ok := r.(*ClientRelay); ok {
			c = cr.NewPollCollector(0)
		} else if oc, err := r.Collector(ctx, false); err == nil {
			c = oc
		} else {
			continue // left out of this collector: neither held for nor bounding the horizon (not with a ClientRelay, which cannot fail here)
		}
		m.armProof(c)
		parts = append(parts, &collectPart{mailbox: o.Mailbox, c: c})
	}
	// Each mailbox's latest short collect under an earlier collector bounds
	// this one's horizon until its own collect passes it: a new collector
	// whose first collect of a mailbox waits or fails judges silence up to
	// that time, not none at all.
	for _, p := range parts {
		p.seen, p.okAt = m.shortSeen[p.mailbox].short, m.shortSeen[p.mailbox].ok
		if p.okAt.IsZero() {
			p.okAt = now // none known (an unlock, a rotation's start): its gap counts from here
		}
	}
	switch {
	case len(parts) == 0:
		return idleCollector{wait: wait, vault: m}
	case len(parts) == 1 && main != nil && !m.handOffsHold():
		return main // while a dropped collector's messages wait, one of several holds them (handOff)
	}
	collectOnce(parts)
	// Old mailboxes first: each is polled without waiting before the
	// current one's long-poll.
	sort.SliceStable(parts, func(i, j int) bool { return !parts[i].main && parts[j].main })
	mc := &multiCollector{parts: parts, from: map[string]*collectPart{}, now: m.now, idle: wait, vault: m,
		drainAfter: m.openedAt.Add(DrainPointAfter),
		senderOf: func(key string) (string, bool) {
			m.mu.Lock()
			defer m.unlockOnPanic()
			return m.holdSenderOf(key)
		},
		halted: func() bool {
			m.mu.Lock()
			defer m.unlockOnPanic()
			return m.locked || m.st == nil
		},
		gone: func(mb string) {
			m.mu.Lock()
			defer m.unlockOnPanic()
			if m.mailboxGone(mb, m.now()) {
				_ = m.persist(ctx, false) // at once (a copy could register it again)
			}
		},
		drained: func(mb string, got, held map[string]bool, at time.Time) {
			m.mu.Lock()
			defer m.unlockOnPanic()
			m.noteDrained(mb, got, held, at)
			if m.st == nil {
				return // locked meanwhile (zeroize)
			}
			if r := m.collectRec(mb); r != nil && len(got) > 0 {
				r.settleCandidate(at, slices.Collect(maps.Keys(got))) // RK14 step 1: from the collect's start
				m.dirty = true
			}
		},
		given: func(mb string, ids []string) {
			m.mu.Lock()
			defer m.unlockOnPanic()
			m.noteGiven(mb, ids)
		},
		waitUntil: func(mb string) time.Time {
			m.mu.Lock()
			defer m.unlockOnPanic()
			return m.oldWaits[mb]
		},
		wait: func(mb string, until time.Time) {
			m.mu.Lock()
			defer m.unlockOnPanic()
			now := m.now()
			for k, t := range m.oldWaits {
				if !now.Before(t) {
					delete(m.oldWaits, k) // run out
				}
			}
			if m.oldWaits == nil {
				m.oldWaits = map[string]time.Time{}
			}
			m.oldWaits[mb] = until
		},
		stopped: func(mb string) bool {
			m.mu.Lock()
			defer m.unlockOnPanic()
			if m.st == nil {
				return true
			}
			m.stopOldCollects(m.now())
			r := m.collectRec(mb)
			return r == nil || !r.Stopped.IsZero()
		}}
	mc.dropped = func() bool {
		m.mu.Lock()
		defer m.unlockOnPanic()
		return m.collector != mc
	}
	return mc
}

// beforeCollect is §3.4.2 RK14 step 1 "The order once the anchor is old":
// while the current key's anchor is more than 13 days old and a key is
// pending, the vault collects the current mailbox only after an attempt
// that got no 200 since its last collect, or while no attempt may be made
// (a retry_after runs, the refused state's attempt was made, or the
// sooner retries' wait runs: a reading of this release, the spec should
// confirm, so that a relay failing fast does not get an attempt before
// every collect). An attempt that succeeds leads to the second write,
// which stops the collects of the old mailbox before any.
func (m *Manager) beforeCollect(ctx context.Context) error {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked {
		return ErrLocked
	}
	m.notifyOpened(m.now())
	if !m.relayRotation() || m.st.Relay.Pending == nil || !m.st.Relay.Collect.Stopped.IsZero() || m.rk.noOK {
		return nil
	}
	if a := m.st.Relay.Anchor; a.IsZero() || !m.now().After(a.Add(OldMailboxStop)) {
		return nil
	}
	m.relayKeyStep(ctx, false)
	if m.locked {
		return ErrLocked
	}
	m.drainOutbox(ctx)
	return m.flushIfDirty(ctx)
}

// collectedCurrent notes a collect of the current mailbox (§3.4.2 RK14
// step 1: an attempt with no 200 counts until the next one). A collect
// that failed counts; a round of several mailboxes that did not reach the
// current one (it let messages go before its long poll, or only released
// what was held) does not, nor does the idle collector's round. With
// m.mu not held.
func (m *Manager) collectedCurrent() {
	m.mu.Lock()
	defer m.unlockOnPanic()
	m.rk.noOK = false
}

// collectsOld reports whether an old mailbox is still collected: the
// current one is then collected over HTTP, whose batch shows when the
// backlog is empty (collected-to), not over a WebSocket.
func (m *Manager) collectsOld() bool {
	for _, o := range m.st.Relay.Old {
		if o.Collect.Stopped.IsZero() && !oldStopDue(&o, m.now()) {
			return true
		}
	}
	return false
}

// noteBatchDrained is pruneUnhanded for a batch of the current mailbox's
// own collector (not one of several, which reports its drains itself; not
// a WebSocket session, whose batches never show a drain) that returned
// fewer than max.
func (m *Manager) noteBatchDrained(c Collector, msgs []Message, now time.Time) {
	if m.st == nil || len(msgs) >= MaxBatch {
		return
	}
	switch c.(type) {
	case *multiCollector, *wsCollector, idleCollector:
		return
	}
	// RELAY-PROTOCOL 0.14.3 §6.3: a collector that reports judges its own
	// short batch (one that does not, by its length).
	at := now
	if r, ok := c.(collectReporter); ok {
		start, short := r.lastCollect()
		if !short {
			return
		}
		if !start.IsZero() {
			at = start // RK14 step 1: a drain is judged by when its collect started
		}
	}
	got := map[string]bool{}
	for _, msg := range msgs {
		got[msg.MsgID] = true
	}
	m.noteDrained(m.polledMailbox(), got, nil, at) // the mailbox it polls, as drainNote
	if r := m.collectRec(m.polledMailbox()); r != nil && !m.loneStart.IsZero() && len(msgs) > 0 {
		ids := make([]string, len(msgs))
		for i, msg := range msgs {
			ids[i] = msg.MsgID
		}
		r.settleCandidate(m.loneStart, ids) // RK14 step 1: a settled collect starts when its request did
		m.dirty = true
	}
}
