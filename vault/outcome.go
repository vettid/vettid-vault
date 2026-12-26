package vault

import (
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Each message's outcome (VAULT-MESSAGING 0.101.3 §8.3, card GC #33615).
// The messaging feature keeps, for each text message the member sent, one
// fact ("a copy may have reached the relay", set once, never cleared) and
// a stored outcome, final until a receipt; "not confirmed" without one is
// computed when the message is read, from its deadline and the
// connection's confirmed_through. The vault core tells it what only the
// core sees: each deposit's answer, each end of a message, each complete
// collect, and a receipt on its early path.

// The stored outcomes.
const (
	OutcomeNotDelivered = "not_delivered"
	OutcomeNotConfirmed = "not_confirmed"
	OutcomeRefused      = "refused"
)

const (
	// ConfirmWindow (confirm_window) is how long after its sent_at, or its
	// latest 201, a message without a receipt shows not_confirmed once a
	// complete collect has passed: the 14 days a relay that serves vaults
	// keeps a message at most, and 2 days for the receipt's way back and
	// clock skew. STAGING-TIME-SCALE N19: not scaled, as the relay's 14
	// days are real time.
	ConfirmWindow = 16 * 24 * time.Hour
	// ConfirmNoCollect: without a complete collect, confirmed_through moves
	// to now less this (a deadline plus 14 days).
	ConfirmNoCollect = 14 * 24 * time.Hour
	// ConfirmUnlockWait: that end is not judged in the first 240 seconds
	// after an unlock, so that a receipt waiting at the relay comes first.
	ConfirmUnlockWait = 240 * time.Second
	// ConfirmStoredAfter: a 201 moves a message's deadline, stored only
	// when it came more than this after sent_at.
	ConfirmStoredAfter = time.Hour
	// ConfirmFeedEvery: the computed case makes at most one
	// message.delivery_unconfirmed feed item per connection in this time.
	ConfirmFeedEvery = 24 * time.Hour
)

// MessageOutcomes is implemented by the feature that keeps the member's
// messages (messaging). Each method reports whether it changed anything
// (the state is written then). With the manager's lock held.
type MessageOutcomes interface {
	// OutcomeTried sets messageID's fact: a copy may have reached the
	// relay; accepted when the relay answered 201 (its deadline moves).
	OutcomeTried(s *Session, conn, messageID string, accepted bool) bool
	// OutcomeFact reports messageID's fact, and whether the message is
	// stored at all.
	OutcomeFact(conn, messageID string) (tried, known bool)
	// OutcomeEnded stores outcome for messageID, unless it has a receipt
	// or a stored outcome.
	OutcomeEnded(s *Session, conn, messageID, outcome string) bool
	// OutcomeReceipt is a message.receipt's early path: it takes effect
	// only when it changes something.
	OutcomeReceipt(s *Session, conn string, body []byte) bool
	// OutcomeConfirm moves each connection's confirmed_through to through
	// (or to s.Now(), if later), where it newly covers a message.
	OutcomeConfirm(s *Session, through time.Time) bool
	// OutcomeWaiting sets the fact on messageID after an open that is not
	// certainly of the newest state.
	OutcomeWaiting(conn, messageID string) bool
}

// OutcomeNotice records the computed case's feed item for conn:
// message.delivery_unconfirmed under ref, named and batched as the other
// notices of §8.3.
func (s *Session) OutcomeNotice(conn, ref string) {
	a := Activity{Kind: NoticeUnconfirmed, ConnectionID: conn, Ref: ref, Feed: true, Batch: NoticeWindow}
	if s.m != nil {
		a.Name = noticeName(s.m.peer(conn))
	}
	s.Record(a)
}

// outcomes is the feature that keeps the outcomes, if any. With m.mu held.
func (m *Manager) outcomes() MessageOutcomes {
	for _, f := range m.features {
		if o, ok := f.(MessageOutcomes); ok {
			return o
		}
	}
	return nil
}

// textMessage reports whether e is a text message of the member's to a
// connection, the only kind with an outcome (a photo keeps its own state,
// §10.5.1).
func (m *Manager) textMessage(e *OutboxEntry) bool {
	if e == nil || e.MessageID == "" {
		return false
	}
	return m.entryType(e) == "message.deliver"
}

// factFromAnswer reports whether a deposit's answer sets the message's
// fact: no answer, any 5xx and a 201 may have stored it; a 4xx with the
// relay's own error body, 429 included, does not, except replay_detected
// (an earlier copy reached the relay); any other 4xx (a proxy's) does.
// The entry's own tried mark keeps its rule (mayHaveStored).
func factFromAnswer(err error) bool {
	if mayHaveStored(err) {
		return true
	}
	code := RelayCode(err)
	return code == CodeReplayDetected || code == ""
}

// outcomeDeposit records a deposit's answer on e's message. With m.mu held.
func (m *Manager) outcomeDeposit(e *OutboxEntry, err error, now time.Time) {
	if !factFromAnswer(err) || !m.textMessage(e) {
		return
	}
	if o := m.outcomes(); o != nil && o.OutcomeTried(m.session(now), e.PeerID, e.MessageID, err == nil) {
		m.dirty = true
	}
}

// outcomeKind is the feed kind for a text message's end: by its fact
// (§8.3 "Each message's outcome"); kind for anything else, or a message
// no longer stored.
func (m *Manager) outcomeKind(e *OutboxEntry, kind string) string {
	if !m.textMessage(e) {
		return kind
	}
	o := m.outcomes()
	if o == nil {
		return kind
	}
	if tried, known := o.OutcomeFact(e.PeerID, e.MessageID); known {
		if tried {
			return NoticeUnconfirmed
		}
		return NoticeNotDelivered
	}
	return kind
}

// outcomeEnd stores the outcome of a real end of e's message: by its fact,
// not_confirmed or not_delivered. At an ended connection (removed,
// blocked, replaced) only an untried message's not_delivered is stored:
// every other shows not_confirmed by the computed rule. With m.mu held.
func (m *Manager) outcomeEnd(e *OutboxEntry, ended bool, now time.Time) {
	if !m.textMessage(e) {
		return
	}
	o := m.outcomes()
	if o == nil {
		return
	}
	tried, known := o.OutcomeFact(e.PeerID, e.MessageID)
	if !known {
		return
	}
	out := OutcomeNotDelivered
	if tried {
		if ended {
			return
		}
		out = OutcomeNotConfirmed
	}
	if o.OutcomeEnded(m.session(now), e.PeerID, e.MessageID, out) {
		m.dirty = true
	}
}

// outcomeUnconfirmed stores not_confirmed for e's message: a deposit in the
// late window, RK14's cutoff and its end without a telling. With m.mu held.
func (m *Manager) outcomeUnconfirmed(peer, messageID, typ string, now time.Time) {
	if messageID == "" || typ != "message.deliver" {
		return
	}
	if o := m.outcomes(); o != nil && o.OutcomeEnded(m.session(now), peer, messageID, OutcomeNotConfirmed) {
		m.dirty = true
	}
}

// outcomeReceipt is a receipt's early path, after §3.4.1's key and epoch
// checks, only on a live connection: it takes effect before §8.4's time
// window, §7.3's rate, the dedupe and the gate, and only when it changes
// something. A message.attachment.status{stored} for the member's own
// photo takes the same path. With m.mu held.
func (m *Manager) outcomeReceipt(p *Peer, typ string, body []byte, now time.Time) {
	if p == nil || p.Kind != KindConnection || p.State != PeerActive || p.suspended() {
		return
	}
	switch typ {
	case "message.receipt":
		if o := m.outcomes(); o != nil && o.OutcomeReceipt(m.session(now), p.ID, body) {
			m.dirty = true
		}
	case TypeAttStatus:
		m.attStoredEarly(p.ID, body, now)
	}
}

// attStoredEarly: a stored status for the member's own photo makes it
// delivered, as the handler would, only when that changes it. With m.mu
// held.
func (m *Manager) attStoredEarly(conn string, body []byte, now time.Time) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return
	}
	msgID, err1 := o.String("message_id")
	st, err2 := o.String("status")
	at, err3 := o.String("at")
	if err1 != nil || err2 != nil || err3 != nil || st != StatusStored || !envelope.ValidULID(msgID) {
		return
	}
	if _, err := envelope.ParseTS(at); err != nil {
		return
	}
	e := m.attByMsg(conn, msgID, DirOut)
	if e == nil || e.Erasing {
		return
	}
	if e.State == AttSending || e.State == AttFailed && e.Reason == ReasonUnconfirmed {
		e.LatePending = false
		m.attSet(e, AttDelivered, "", m.attNow())
	}
}

// outcomeCollected: the batch from c completed a collect, in the sense of
// §8.3 "Each message's outcome": every mailbox in the set has returned a
// short collect, and every collected message deposited by the earliest of
// those starts has been handled. confirmed_through moves to that start.
// With m.mu held, at the batch's end.
func (m *Manager) outcomeCollected(c Collector, end time.Time) {
	o := m.outcomes()
	if o == nil {
		return
	}
	set, live := m.collectSet(c)
	if !live || len(set) == 0 {
		return
	}
	var start time.Time
	for mb := range set {
		at := m.shortAt[mb]
		if at.IsZero() {
			return
		}
		if start.IsZero() || at.Before(start) {
			start = at
		}
	}
	if start.After(end) {
		start = end
	}
	if !start.After(m.openedAt) || heldDeposited(c, start) || m.s9OwedBy(start) {
		return // not since this unlock, or something collected before it still waits
	}
	if o.OutcomeConfirm(m.session(end), start) {
		m.dirty = true
	}
}

// outcomeTick is the end without a complete collect: confirmed_through
// moves to now less ConfirmNoCollect, never in the first
// ConfirmUnlockWait after an unlock. With m.mu held, at housekeeping.
func (m *Manager) outcomeTick(now time.Time) {
	if m.openedAt.IsZero() || now.Sub(m.openedAt) < ConfirmUnlockWait {
		return
	}
	if o := m.outcomes(); o != nil && o.OutcomeConfirm(m.session(now), now.Add(-ConfirmNoCollect)) {
		m.dirty = true
	}
}

// outcomeOpened: after an open that is not certainly of the newest state
// (a load without a clean end, a recovery, a new phone), the fact is set
// on every waiting text message. With m.mu held, once the features are
// loaded.
func (m *Manager) outcomeOpened() {
	if m.st.loadedClean {
		return
	}
	o := m.outcomes()
	if o == nil {
		return
	}
	for _, e := range m.st.Outbox {
		if e == nil || e.Done || e.Op != OpDeposit || !m.textMessage(e) {
			continue
		}
		if o.OutcomeWaiting(e.PeerID, e.MessageID) {
			m.dirty = true
		}
	}
}
