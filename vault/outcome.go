package vault

import (
	"slices"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Each message's outcome (VAULT-MESSAGING 0.101.4 §8.3, card GC #33615).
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
	// ConfirmLongPast: a message this long past its deadline is judged at
	// the first collect of any length, also within DrainPointAfter of an
	// unlock (a vault only ever opened for short times): the message can no
	// longer wait at the relay, though its receipt can. not_confirmed says
	// only that no confirmation came, and a later receipt always wins.
	ConfirmLongPast = 17 * 24 * time.Hour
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
	// OutcomeRefused takes a contact's refused receipt for messageID
	// (0.101.4 §8.3 "A message refused for room"): the member's own text
	// message without a receipt, while a copy is open (copyOpen) or its
	// deadline is not more than RefusedLate past, stores refused. It
	// reports whether it stored it (a repeat stores nothing).
	OutcomeRefused(s *Session, conn, messageID string, copyOpen bool) bool
	// OutcomeWouldTake reports whether the handler would take a
	// message.deliver or message.attachment.deliver body, by its own checks.
	OutcomeWouldTake(s *Session, typ string, body []byte) bool
	// OutcomeHasReceipt reports whether the member's own message messageID
	// to conn, text or photo, has a delivered or read receipt.
	OutcomeHasReceipt(conn, messageID string) bool
	// OutcomeHasIn reports whether the member already has messageID from
	// conn: a refused receipt is not sent for a repeat (0.101.4 §8.3).
	OutcomeHasIn(conn, messageID string) bool
	// OutcomeReceipt is a message.receipt's early path: it takes effect
	// only when it changes something.
	OutcomeReceipt(s *Session, conn string, body []byte) bool
	// OutcomeConfirm moves each connection's confirmed_through to through
	// (or to s.Now(), if later), where it newly covers a message; not for
	// the connections in skip (a message of theirs is still held).
	OutcomeConfirm(s *Session, through time.Time, skip map[string]bool) bool
	// OutcomeMarkTold notes that messageID was told for its current
	// deadline (a real end's notice, with or without a stored outcome).
	OutcomeMarkTold(conn, messageID string) bool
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

// outcomeEndTell notes a real end of one copy of e's message, with the
// member's notice the end would give (nil: none). Its outcome, by its fact
// (not_confirmed or not_delivered), and its notice are decided in one
// place, outcomeSettle, once no other copy is open. At an ended connection
// (removed, blocked, replaced) only an untried message's not_delivered is
// stored: every other shows not_confirmed by the computed rule. It reports whether e is a text
// message (its notice is then outcomeSettle's).
func (m *Manager) outcomeEndTell(e *OutboxEntry, ended bool, tell *outcomeNotice) bool {
	if !m.textMessage(e) || m.outcomes() == nil {
		return false // no feature keeps outcomes: told at once, as before
	}
	m.outcomeEnds = append(m.outcomeEnds, outcomeEnding{peer: e.PeerID, msg: e.MessageID, ended: ended, tell: tell})
	return true
}

// outcomeNotice is a notice outcomeSettle gives: noticeAs's arguments.
type outcomeNotice struct {
	e              OutboxEntry
	typ, kind, ref string
	// What will be gone at the write's end is noted when the end is: the
	// contact's name (its record may go, a removal) and whether the member
	// deleted the message (the keep may be cleared). unoTold names the kept
	// entry whose told mark is set once the notice goes.
	name    string
	deleted bool
	unoTold string
}

// tellFor is the notice of e's end: its kind, ref and type.
func (m *Manager) tellFor(e *OutboxEntry, typ, kind, ref string) *outcomeNotice {
	p := m.peer(e.PeerID)
	n := &outcomeNotice{e: *e, typ: typ, kind: kind, ref: ref, name: noticeName(p), deleted: m.deletedRedeposit(p, e)}
	n.e.Payload, n.e.Held = nil, nil
	return n
}

// outcomeUnconfirmed notes not_confirmed for a message: a deposit in the
// late window. With m.mu held.
func (m *Manager) outcomeUnconfirmed(e *OutboxEntry, typ string, now time.Time) bool {
	if e.MessageID == "" || typ != "message.deliver" || m.outcomes() == nil {
		return false
	}
	m.outcomeEnds = append(m.outcomeEnds, outcomeEnding{peer: e.PeerID, msg: e.MessageID, late: true,
		tell: m.lateTell(e, typ)})
	return true
}

// lateTell is a late deposit's notice, nil when the message was told for
// its deadline already (asked when the end is noted: the deposit's 201
// moves the deadline before the settle).
func (m *Manager) lateTell(e *OutboxEntry, typ string) *outcomeNotice {
	if o := m.outcomes(); o != nil {
		if _, told, _ := o.OutcomeFact(e.PeerID, e.MessageID); told {
			return nil
		}
	}
	return m.tellFor(e, typ, NoticeUnconfirmed, e.InnerID)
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
	// The one place that decides and tells, once, at the write's end, from
	// the final state: only once no copy of the message is open (a deposit
	// in the late window is told at it), and at most once per message and
	// deadline, whatever the path. An end whose message still has an open
	// copy waits for the next write's settle (in memory: lost at a lock,
	// when the computed case still covers the message).
	var carry []outcomeEnding
	toldNow, decided := map[string]bool{}, map[string]bool{}
	for _, x := range ends {
		if !x.late && m.copyOpen(x.peer, x.msg) {
			carry = append(carry, x)
			continue
		}
		key := x.peer + "|" + x.msg
		if decided[key] {
			continue // one decision per message in a settle
		}
		decided[key] = true
		tried, told, known := o.OutcomeFact(x.peer, x.msg)
		told = told || toldNow[key]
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
			m.noticeNoted(x.tell, kind, now)
			toldNow[x.peer+"|"+x.msg] = true
			if known && o.OutcomeMarkTold(x.peer, x.msg) {
				m.dirty = true
			}
		}
		if store && o.OutcomeEnded(m.session(now), x.peer, x.msg, out) {
			m.dirty = true
		}
	}
	m.outcomeEnds = append(carry, m.outcomeEnds...)
}

// outcomeProcessed: the contact says it processed a kept copy of msg (its
// telling, §3.4.2 RK14 step 5), so an end of the message's other copies
// waiting for the settle goes. With m.mu held.
func (m *Manager) outcomeProcessed(peer, msg string) {
	if msg == "" {
		return
	}
	m.outcomeEnds = slices.DeleteFunc(m.outcomeEnds, func(x outcomeEnding) bool {
		return x.peer == peer && x.msg == msg
	})
}

// noticeNoted gives a notice outcomeSettle decided, with what was noted
// when its end was (the contact's name, the member's delete), then sets
// the kept entry's told mark it names.
func (m *Manager) noticeNoted(n *outcomeNotice, kind string, now time.Time) {
	p := m.peer(n.e.PeerID)
	if n.deleted {
		if p != nil && n.ref != "" {
			m.resentSettled(p, n.ref) // §3.4.2 RK14 step 3: a deleted message's re-deposit stays out of the notice
		}
		return
	}
	m.noticeAsNamed(&n.e, n.typ, kind, n.ref, n.ref, n.name, now)
	if n.unoTold != "" && p != nil && p.Keep != nil {
		for i := range p.Keep.Entries {
			if p.Keep.Entries[i].InnerID == n.unoTold {
				p.Keep.Entries[i].UnoTold = true
			}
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
		if id, kind := receiptIDKind(body); kind == "refused" {
			m.refusedReceipt(p, id, now)
			return
		}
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
	// Only from DrainPointAfter after the unlock, since receipts can still
	// be leased to the process before it; earlier, only for messages
	// ConfirmLongPast past their deadline. That only selects the messages:
	// what is owed or held is asked of the collect's real start.
	through := start
	if start.Before(m.openedAt.Add(DrainPointAfter)) {
		if lp := end.Add(-ConfirmLongPast); lp.Before(through) {
			through = lp
		}
	}
	if m.s9OwedBy(start.Add(DrainSkew)) {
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
	if o.OutcomeConfirm(m.session(end), through, skip) {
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

// OutcomeMessageBytes bounds what a sent text message gains after it was
// admitted (0.101.4 §8.3 "Byte cost"): its fact, a stored deadline, the
// told mark and an outcome. It is counted when the message is admitted
// (§7.5), so that the limit holds however many messages gain it later.
const OutcomeMessageBytes = 112

// OutcomeConnectionBytes bounds a connection's confirmed_through and told
// time as stored (to the millisecond): bounded by the connections, inside
// the room the object keeps to spare.
const OutcomeConnectionBytes = 112

// RefusedLate is how long past its deadline a message still takes a
// contact's refused receipt when no copy of it is open (0.101.4 §8.3).
const RefusedLate = 14 * 24 * time.Hour

// receiptIDKind reads a message.receipt body's message_id and receipt
// ("" for anything that does not read).
func receiptIDKind(body []byte) (id, kind string) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return "", ""
	}
	id, err1 := o.String("message_id")
	kind, err2 := o.String("receipt")
	at, err3 := o.String("at")
	if err1 != nil || err2 != nil || err3 != nil || !envelope.ValidULID(id) {
		return "", ""
	}
	if _, err := envelope.ParseTS(at); err != nil {
		return "", "" // a receipt the handler would refuse: not taken
	}
	return id, kind
}

// refusedReceipt is a contact's refused receipt for the member's own
// message msg (0.101.4 §8.3 "A message refused for room"): the contact's
// vault dropped it for room. Only while the message is still open (a copy
// waits or is kept, or its deadline is not more than RefusedLate past)
// and without a receipt: a text message stores refused, told once as
// message.not_delivered; a photo becomes failed(undelivered). Its copies
// end first (queued, kept, resend, an owed upload), also when the member
// has deleted the message since, so that nothing of it reaches the
// contact again and no re-deposit waits for an upload; an end of it noted
// for the settle goes too, refused being its outcome. A repeat changes
// nothing. With m.mu held.
func (m *Manager) refusedReceipt(p *Peer, msg string, now time.Time) {
	if msg == "" {
		return
	}
	open := m.copyOpen(p.ID, msg)
	o := m.outcomes()
	told := false
	if o != nil {
		_, told, _ = o.OutcomeFact(p.ID, msg) // before refused is stored, which counts as told
	}
	text := o != nil && o.OutcomeRefused(m.session(now), p.ID, msg, open)
	e := m.attByMsg(p.ID, msg, DirOut)
	if e != nil && !e.RefusedAt.IsZero() {
		return // a repeat of a photo's refusal: nothing, also after a missing made it sending again
	}
	photo := e != nil && !e.Erasing && (e.State == AttSending || e.State == AttFailed && e.Reason == ReasonUnconfirmed) &&
		(open || now.Sub(attDeadline(e)) <= RefusedLate) && (o == nil || !o.OutcomeHasReceipt(p.ID, msg))
	if !text && !photo && !m.anyCopy(p, msg) {
		return
	}
	m.dirty = true
	m.auditRef(now, "message_refused_for_room", p.ID, msg)
	m.outcomeProcessed(p.ID, msg)
	for _, q := range m.st.Outbox {
		if !q.Done && q.PeerID == p.ID && q.MessageID == msg && keptDeliver(q.Type) && !redepositEntry(q) {
			wipeBytes(q.Payload)
			suite.Wipe(q.Held)
			q.Done, q.Payload, q.Held = true, nil, nil // queued, not yet at the relay: it does not go
		}
	}
	m.endKeptCopies(p, msg, "refused_ended", now)
	if photo {
		e.RefusedAt = now
		if e.State == AttSending {
			m.attFail(e, ReasonUndelivered, now)
		} else {
			m.attSet(e, AttFailed, ReasonUndelivered, now) // told already, as unconfirmed: not again
		}
	}
	if text && !told {
		// Told once, in the write that stores refused.
		m.record(Activity{Kind: NoticeNotDelivered, ConnectionID: p.ID, Name: noticeName(p), Ref: msg, Feed: true, Batch: NoticeWindow}, now)
		o.OutcomeMarkTold(p.ID, msg)
	}
}

// anyCopy reports whether the vault still holds a copy of its message msg
// to p: queued, or kept, also one the member has deleted since. With
// m.mu held.
func (m *Manager) anyCopy(p *Peer, msg string) bool {
	for _, q := range m.st.Outbox {
		if !q.Done && q.PeerID == p.ID && q.MessageID == msg && keptDeliver(q.Type) {
			return true
		}
	}
	if p.Keep != nil {
		for _, k := range p.Keep.Entries {
			if keptDeliver(k.Type) && k.MessageID == msg {
				return true
			}
		}
	}
	return false
}

// attDeadline is a photo's deadline, as a text message's: its sent_at plus
// ConfirmWindow.
func attDeadline(e *AttEntry) time.Time {
	if e.SentAt.IsZero() {
		return e.DeliverAt.Add(ConfirmWindow)
	}
	return e.SentAt.Add(ConfirmWindow)
}

// RefusedPerBatch bounds the refused receipts sent to one connection in a
// batch (0.101.4 §8.3): a batch holds at most MaxBatch messages.
const RefusedPerBatch = 32

// sendRefused answers a connection's message.deliver or
// message.attachment.deliver that the state's gate drops for good, for
// room (0.101.4 §8.3 "A message refused for room"), with a refused
// receipt from memory: not for a service connection, a message without a
// message_id that reads, or one the member already has, and at most
// RefusedPerBatch a batch and connection. A receipt is never answered, so
// two full vaults do not keep each other busy. With m.mu held.
func (m *Manager) sendRefused(p *Peer, in *envelope.Inner, now time.Time) {
	if p.Kind != KindConnection || p.isService() || in.Type != "message.deliver" && in.Type != TypeAttDeliver {
		return
	}
	if m.registry[in.Type] == nil || in.Re != "" || !m.credentialAllows(p, in.Type) {
		return // not a type the vault takes, an answer, or refused for its credential first: not refused for room
	}
	out := m.outcomes()
	if out == nil || !out.OutcomeWouldTake(m.session(now), in.Type, in.Body) {
		return // the handler would not take it: a malformed one is never answered refused
	}
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return
	}
	id, err := o.String("message_id")
	if err != nil || !envelope.ValidULID(id) {
		return
	}
	if out.OutcomeHasIn(p.ID, id) {
		return // a copy of one the member has: nothing was refused
	}
	if m.refusedSent[p.ID] >= RefusedPerBatch {
		return
	}
	body := strictjson.NewBuilder().String("message_id", id).String("receipt", "refused").String("at", envelope.FormatTS(now)).Bytes()
	if m.sendWith(p, "message.receipt", body, SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" {
		return
	}
	if m.refusedSent == nil {
		m.refusedSent = map[string]int{}
	}
	m.refusedSent[p.ID]++
}

// batchOutcomes is a batch end's outcome steps (0.101.4 §8.3). The seen
// door (§7.5) is asked first, as at the write: a pause it makes ends its
// contact's waiting messages, whose definite outcome then comes before
// the computed case tells anything, so that the feed and the chat say the
// same. Then the batch's definite ends, so the computed case skips what
// they decide; the end without a complete collect, after the batch's
// receipts; and a complete collect moving confirmed_through.
func (m *Manager) batchOutcomes(c Collector, end time.Time) {
	m.settleSeen(m.now())
	m.outcomeSettle(m.now())
	m.outcomeTick(end)
	m.outcomeCollected(c, end)
}

// credentialAllows reports whether dispatch's credential gate (§3.5.7) lets
// a message of type typ from p through.
func (m *Manager) credentialAllows(p *Peer, typ string) bool {
	return allowedWithoutCredential[typ] || m.credentialReady() || p.Recovering && recoveryAllowed[typ] && m.credentialExists()
}
