package vault

import (
	"time"

	"github.com/vettid/vettid-relay/relayauth"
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
	// OutcomeFact reports messageID's fact, whether the computed case has
	// told it for its current deadline, and whether the message is stored
	// at all.
	OutcomeFact(conn, messageID string) (tried, told, known bool)
	// OutcomeEnded stores outcome for messageID, unless it has a receipt
	// or a stored outcome.
	OutcomeEnded(s *Session, conn, messageID, outcome string) bool
	// OutcomeReceipt is a message.receipt's early path: it takes effect
	// only when it changes something.
	OutcomeReceipt(s *Session, conn string, body []byte) bool
	// OutcomeConfirm moves each connection's confirmed_through to through
	// (or to s.Now(), if later), where it newly covers a message; not for
	// the connections in skip (a message of theirs is still held).
	OutcomeConfirm(s *Session, through time.Time, skip map[string]bool) bool
	// OutcomeWaiting sets the fact on messageID after an open that is not
	// certainly of the newest state.
	OutcomeWaiting(conn, messageID string) bool
}

// OutcomeNotice records the computed case's feed item for conn:
// message.delivery_unconfirmed under ref, named and batched as the other
// notices of §8.3.
func (s *Session) OutcomeNotice(conn, ref string, count int) {
	a := Activity{Kind: NoticeUnconfirmed, ConnectionID: conn, Ref: ref, Feed: true, Batch: NoticeWindow, Count: count}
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
	return RelayCode(err) == CodeReplayDetected || !relayOwnBody(err)
}

// relayCodes are the relay's own error codes with the status each comes
// with (RELAY-PROTOCOL §7.1). A 4xx whose code and status are not on this
// list is not the relay's (a proxy's, whatever its body says), and a code
// added to the protocol later falls on the safe side until it is listed.
var relayCodes = map[string]int{
	"bad_request": 400, "signature_invalid": 401, "timestamp_stale": 401, "replay_detected": 401,
	"token_invalid": 401, "token_expired": 401, "token_revoked": 403, "mailbox_unknown": 404,
	"blob_unknown": 404, "claim_unknown": 404, "code_unknown": 404, "not_found": 404,
	"token_used": 409, "code_taken": 409, "payload_too_large": 413, "quota_exceeded": 429,
	"rate_limited": 429,
}

// relayOwnBody reports whether err carries the relay's own error body: a
// code of the relay's, with its status.
func relayOwnBody(err error) bool {
	st, ok := statusOf(err)
	want, listed := relayCodes[RelayCode(err)]
	return ok && listed && st == want
}

// outcomeDeposit records a deposit's answer on e's message. With m.mu held.
func (m *Manager) outcomeDeposit(e *OutboxEntry, err error, now time.Time) {
	if !factFromAnswer(err) || !m.textMessage(e) {
		return
	}
	// The 201's time is the answer's, not the drain's start.
	if o := m.outcomes(); o != nil && o.OutcomeTried(m.session(m.now()), e.PeerID, e.MessageID, err == nil) {
		m.dirty = true
	}
}

// outcomeEnd notes a real end of one copy of e's message: its outcome, by
// its fact (not_confirmed or not_delivered), is stored once no other copy
// of the message is open (outcomeSettle). At an ended connection
// (removed, blocked, replaced) only an untried message's not_delivered is
// stored: every other shows not_confirmed by the computed rule. With m.mu
// held.
func (m *Manager) outcomeEnd(e *OutboxEntry, ended bool, now time.Time) {
	m.outcomeEndTell(e, ended, nil)
}

// outcomeEndTell is outcomeEnd with the member's notice the end would
// give (nil: none): a text message's notice is decided where its outcome
// is, in outcomeSettle, never here. It reports whether e is a text
// message (its notice is then outcomeSettle's).
func (m *Manager) outcomeEndTell(e *OutboxEntry, ended bool, tell *outcomeNotice) bool {
	if !m.textMessage(e) {
		return false
	}
	m.outcomeEnds = append(m.outcomeEnds, outcomeEnding{peer: e.PeerID, msg: e.MessageID, ended: ended, tell: tell})
	return true
}

// outcomeNotice is a notice outcomeSettle gives: noticeAs's arguments.
type outcomeNotice struct {
	e              OutboxEntry
	typ, kind, ref string
}

// tellFor is the notice of e's end: its kind, ref and type.
func tellFor(e *OutboxEntry, typ, kind, ref string) *outcomeNotice {
	n := &outcomeNotice{e: *e, typ: typ, kind: kind, ref: ref}
	n.e.Payload, n.e.Held = nil, nil
	return n
}

// outcomeUnconfirmed notes not_confirmed for a message: a deposit in the
// late window. With m.mu held.
func (m *Manager) outcomeUnconfirmed(e *OutboxEntry, typ string, now time.Time) bool {
	if e.MessageID == "" || typ != "message.deliver" {
		return false
	}
	m.outcomeEnds = append(m.outcomeEnds, outcomeEnding{peer: e.PeerID, msg: e.MessageID, late: true,
		tell: tellFor(e, typ, NoticeUnconfirmed, e.InnerID)})
	return true
}

// outcomeEnding is a copy's end waiting for outcomeSettle.
type outcomeEnding struct {
	peer, msg   string
	ended, late bool
	tell        *outcomeNotice
}

// outcomeSettle stores the outcomes noted since the last write, each once
// no copy of its message is open any more: none waiting in the outbox,
// none in the keep (§8.3: the end of one copy does not end a message with
// another copy still open). A deposit in the late window still goes: its
// not_confirmed is stored at once. With m.mu held, before each write.
func (m *Manager) outcomeSettle(now time.Time) {
	ends := m.outcomeEnds
	m.outcomeEnds = nil
	o := m.outcomes()
	if o == nil || len(ends) == 0 {
		return
	}
	// The one place that decides and tells: only once no copy of the
	// message is open (a deposit in the late window is told at it), and at
	// most once per message and deadline, whatever the path.
	for _, x := range ends {
		if !x.late && m.copyOpen(x.peer, x.msg) {
			continue // the last copy's end decides
		}
		tried, told, known := o.OutcomeFact(x.peer, x.msg)
		out, store := OutcomeNotConfirmed, known
		if known && !x.late {
			switch {
			case !tried:
				out = OutcomeNotDelivered
			case x.ended:
				store = false // an ended connection: computed
			}
		}
		if x.tell != nil && !told {
			kind := x.tell.kind
			if known {
				kind = NoticeNotDelivered
				if out == OutcomeNotConfirmed {
					kind = NoticeUnconfirmed
				}
			}
			m.notice(&x.tell.e, x.tell.typ, kind, x.tell.ref, now)
		}
		if store && o.OutcomeEnded(m.session(now), x.peer, x.msg, out) {
			m.dirty = true
		}
	}
}

// copyOpen reports whether a copy of message msg to peer still waits in
// the outbox or is kept (§3.4.2 RK14). With m.mu held.
func (m *Manager) copyOpen(peer, msg string) bool {
	for _, e := range m.st.Outbox {
		if e != nil && !e.Done && e.PeerID == peer && e.MessageID == msg {
			return true
		}
	}
	if p := m.peer(peer); p != nil && p.Keep != nil {
		for _, k := range p.Keep.Entries {
			// One with no mailbox is a re-deposit on its way: its outbox
			// entry, above, is the copy.
			if k.MessageID == msg && !k.Deleted && k.Mailbox != "" {
				return true
			}
		}
	}
	return false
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
	msgID, st, _, ok := parseAttStatus(body)
	if !ok || st != StatusStored {
		return
	}
	e := m.attByMsg(conn, msgID, DirOut)
	if e == nil || e.Erasing {
		return
	}
	if attStoredApplies(e) {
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
	// Only from DrainPointAfter after the unlock: receipts can still be
	// leased to the process before it.
	if start.Before(m.openedAt.Add(DrainPointAfter)) || m.s9OwedBy(start.Add(DrainSkew)) {
		return // not since this unlock, or something collected before it still waits
	}
	// A message held for a contact (§3.4.1 "Order of processing") holds
	// back that contact's judgment only; one whose sender is not known
	// holds back every contact's.
	var skip map[string]bool
	if mc, ok := c.(*multiCollector); ok {
		for _, sender := range mc.heldSendersBy(start.Add(DrainSkew)) {
			var p *Peer
			if pk, ok := relayauth.DecodeKey(sender); ok {
				p = m.peerByRelayKey(pk)
			}
			if p == nil {
				return
			}
			if skip == nil {
				skip = map[string]bool{}
			}
			skip[p.ID] = true
		}
	}
	if o.OutcomeConfirm(m.session(end), start, skip) {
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
	if o := m.outcomes(); o != nil && o.OutcomeConfirm(m.session(now), now.Add(-ConfirmNoCollect), nil) {
		m.dirty = true
	}
}

// outcomeOpened: after an open that is not certainly of the newest state
// (a load without a clean end, a recovery), the fact is set
// on every waiting text message. With m.mu held, once the features are
// loaded.
func (m *Manager) outcomeOpened() {
	if m.st.loadedClean {
		return
	}
	m.outcomeUncertain()
}

// outcomeUncertain sets the fact on every waiting text message: the open
// is not certainly of the newest state (a load without a clean end, a
// recovery). With m.mu held, once the features are loaded.
func (m *Manager) outcomeUncertain() {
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
