package messaging

import (
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Each message's outcome (VAULT-MESSAGING 0.101.4 §8.3, card GC #33615):
// the messaging side of vault.MessageOutcomes.

var _ vault.MessageOutcomes = (*Feature)(nil)

// upgraded starts each connection's confirmed_through at the first use
// after a load of a state from before 0.101.4. With f.mu held.
func (f *Feature) upgraded(s *vault.Session) {
	if !f.upgrade || s == nil {
		return
	}
	f.upgrade = false
	now := s.Now().UTC().Truncate(time.Millisecond) // stored to the millisecond (§7.5's bound)
	for conn := range f.convs {
		if _, ok := f.confirmed[conn]; !ok {
			f.confirmed[conn] = now
		}
	}
}

// textOut reports whether m is a sent text message: the only kind with an
// outcome (a photo keeps its own state, §10.5.1).
func textOut(m *Message) bool { return m != nil && m.Dir == DirOut && !m.hasAttachment() }

// outcomeBytes is what m's outcome fields take as stored now: each with
// its key, quotes, colon and comma (vault.OutcomeMessageBytes bounds them).
func outcomeBytes(m *Message) int {
	n := 0
	if m.Tried {
		n += len(`,"tried":true`)
	}
	if m.Outcome != "" {
		n += len(`,"outcome":""`) + len(m.Outcome)
	}
	if !m.Deadline.IsZero() {
		n += len(`,"deadline":""`) + len(m.Deadline.Format(time.RFC3339Nano))
	}
	if !m.Told.IsZero() {
		n += len(`,"told":""`) + len(m.Told.Format(time.RFC3339Nano))
	}
	return n
}

// deadline is m's deadline: its sent_at, or a later 201 stored, plus
// ConfirmWindow.
func deadline(m *Message) time.Time {
	if !m.Deadline.IsZero() {
		return m.Deadline
	}
	return m.SentAt.Add(vault.ConfirmWindow)
}

// farFuture stands for "no open message" in Feature.next.
var farFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// open reports whether m has neither a receipt nor a stored outcome.
func open(m *Message) bool { return !m.Delivered && !m.Read && m.Outcome == "" }

// received reports whether m has its delivered or read receipt: a copy
// accepted after it adds no outcome fields (they would count nowhere).
func received(m *Message) bool { return m.Delivered || m.Read }

// confirmedThrough is conn's confirmed_through as it counts at now: one
// later than now counts as now.
func (f *Feature) confirmedThrough(conn string, now time.Time) time.Time {
	ct := f.confirmed[conn]
	if ct.After(now) {
		return now
	}
	return ct
}

// outcomeOf is what m shows besides delivered and read: its stored
// outcome, else not_confirmed when its deadline is before its
// connection's confirmed_through, or its connection has no record. "" for
// anything else. With f.mu held.
func (f *Feature) outcomeOf(s *vault.Session, conn string, m *Message) string {
	if !textOut(m) || m.Delivered || m.Read {
		return ""
	}
	if m.Outcome != "" {
		return m.Outcome
	}
	if s == nil {
		return ""
	}
	if _, ok := s.Connection(conn); !ok {
		return vault.OutcomeNotConfirmed // ended: its deadline counts as passed
	}
	if deadline(m).Before(f.confirmedThrough(conn, s.Now())) {
		return vault.OutcomeNotConfirmed
	}
	return ""
}

// changed tells the owner's devices to read conn's conversation again.
func changed(s *vault.Session, conn string) {
	s.NotifyAllDevices("sync.event", strictjson.NewBuilder().String("kind", "conversation.changed").
		String("connection_id", conn).Bytes())
}

// OutcomeTried implements vault.MessageOutcomes.
func (f *Feature) OutcomeTried(s *vault.Session, conn, messageID string, accepted bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded(s)
	m := f.find(conn, messageID)
	if !textOut(m) || received(m) {
		return false
	}
	ch := !m.Tried
	m.Tried = true
	if !accepted {
		return ch
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	if now.Sub(m.SentAt) <= vault.ConfirmStoredAfter {
		return ch
	}
	dl := now.Add(vault.ConfirmWindow)
	if !dl.After(deadline(m)) {
		return ch
	}
	before := f.outcomeOf(s, conn, m)
	m.Deadline = dl
	delete(f.next, conn) // the deadline moved: find the next one again
	if before != f.outcomeOf(s, conn, m) {
		changed(s, conn) // shown as sent again: the only way back
	}
	return true
}

// OutcomeFact implements vault.MessageOutcomes.
func (f *Feature) OutcomeFact(conn, messageID string) (tried, told, known bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.find(conn, messageID)
	if !textOut(m) {
		return false, false, false
	}
	// Told: a stored outcome was told with it; the computed case marks the
	// deadline it told.
	return m.Tried, m.Delivered || m.Read || m.Outcome != "" || !m.Told.IsZero() && m.Told.Equal(deadline(m)), true
}

// OutcomeMarkTold implements vault.MessageOutcomes.
func (f *Feature) OutcomeMarkTold(conn, messageID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.find(conn, messageID)
	if !textOut(m) || m.Told.Equal(deadline(m)) {
		return false
	}
	m.Told = deadline(m)
	return true
}

// OutcomeWaiting implements vault.MessageOutcomes.
func (f *Feature) OutcomeWaiting(conn, messageID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.find(conn, messageID)
	if !textOut(m) || received(m) || m.Tried {
		return false
	}
	m.Tried = true
	return true
}

// OutcomeEnded implements vault.MessageOutcomes.
func (f *Feature) OutcomeEnded(s *vault.Session, conn, messageID, outcome string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded(s)
	m := f.find(conn, messageID)
	if !textOut(m) || !open(m) {
		return false
	}
	before := f.outcomeOf(s, conn, m)
	m.Outcome = outcome
	if before != outcome {
		changed(s, conn)
	}
	return true
}

// OutcomeRefused implements vault.MessageOutcomes: a contact's refused
// receipt (§8.3 "A message refused for room") stores refused for the
// member's own text message without a receipt, while a copy of it is
// open or its deadline is not more than vault.RefusedLate past. A repeat
// changes nothing; a later delivered or read receipt still wins.
func (f *Feature) OutcomeRefused(s *vault.Session, conn, messageID string, copyOpen bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded(s)
	m := f.find(conn, messageID)
	if !textOut(m) || m.Delivered || m.Read || m.Outcome != "" && m.Outcome != vault.OutcomeNotConfirmed {
		return false // refused replaces only a stored not_confirmed
	}
	if !copyOpen && s.Now().Sub(deadline(m)) > vault.RefusedLate {
		return false
	}
	before := f.outcomeOf(s, conn, m)
	m.Outcome = vault.OutcomeRefused
	if before != vault.OutcomeRefused {
		changed(s, conn)
	}
	return true
}

// OutcomeWouldTake implements vault.MessageOutcomes: whether the handler
// would take this message.deliver or message.attachment.deliver, by the
// handler's own checks (a refused receipt is sent only for such a one).
func (f *Feature) OutcomeWouldTake(s *vault.Session, typ string, body []byte) bool {
	switch typ {
	case "message.deliver":
		_, err := ParseDeliver(body)
		return err == nil
	case vault.TypeAttDeliver:
		ah := s.Attachments()
		if ah == nil {
			return false
		}
		o, err := strictjson.ParseObject(body)
		if err != nil {
			return false
		}
		_, _, _, _, ok := attDeliverReads(ah, o)
		return ok
	}
	return false
}

// OutcomeHasReceipt implements vault.MessageOutcomes: whether the
// member's own message messageID to conn, text or photo, has a delivered or
// read receipt.
func (f *Feature) OutcomeHasReceipt(conn, messageID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.find(conn, messageID)
	return m != nil && m.Dir == DirOut && (m.Delivered || m.Read)
}

// OutcomeHasIn implements vault.MessageOutcomes: whether messageID from
// conn is stored already.
func (f *Feature) OutcomeHasIn(conn, messageID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.find(conn, messageID)
	return m != nil && m.Dir == DirIn
}

// OutcomeReceipt implements vault.MessageOutcomes: a receipt's early path.
func (f *Feature) OutcomeReceipt(s *vault.Session, conn string, body []byte) bool {
	r, err := ParseReceipt(body)
	if err != nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded(s)
	return f.applyReceipt(s, conn, r)
}

// applyReceipt takes r for the member's own message on conn, only when it
// changes something: none or an outcome to delivered or read, delivered
// to read. Otherwise nothing happens: no write, no event. With f.mu held.
func (f *Feature) applyReceipt(s *vault.Session, conn string, r *Receipt) bool {
	m := f.find(conn, r.MessageID)
	if m == nil || m.Dir != DirOut {
		return false
	}
	switch r.Kind {
	case "delivered":
		if m.Delivered {
			return false
		}
		m.Delivered, m.Outcome = true, ""
	case "read":
		if m.Read {
			return false
		}
		m.Delivered, m.Read, m.Outcome = true, true, ""
	default:
		return false
	}
	s.NotifyAllDevices("sync.event", strictjson.NewBuilder().String("kind", "message.receipt").
		String("connection_id", conn).String("message_id", r.MessageID).String("receipt", r.Kind).Bytes())
	return true
}

// OutcomeConfirm implements vault.MessageOutcomes: each connection's
// confirmed_through moves to through (now, if later), written only when it
// newly covers a message without a receipt and without a stored outcome;
// then its devices are told, and the feed gets at most one
// message.delivery_unconfirmed item per connection in ConfirmFeedEvery,
// counting the messages it newly covers. A message is told at most once
// per deadline: confirmed_through only moves forward.
func (f *Feature) OutcomeConfirm(s *vault.Session, through time.Time, skip map[string]bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upgraded(s)
	now := s.Now().UTC().Truncate(time.Millisecond) // stored to the millisecond (§7.5's bound)
	if through.After(now) {
		through = now
	}
	through = through.UTC().Truncate(time.Millisecond)
	any := false
	for conn, ms := range f.convs {
		if _, ok := s.Connection(conn); !ok || skip[conn] {
			continue // ended: every open message shows not_confirmed already; or held
		}
		if f.confirmed[conn].After(now) {
			// A clock that jumped forward and back: confirmed_through comes
			// back to now, so that later messages are told when covered.
			f.confirmed[conn], any = now, true
			delete(f.next, conn) // what was found ahead of it no longer holds
		}
		old := f.confirmed[conn]
		if !through.After(old) {
			continue
		}
		if n, ok := f.next[conn]; ok && !through.After(n) {
			continue // nothing open falls before through: no scan
		}
		var covered []*Message
		var next time.Time
		for _, m := range ms {
			if !textOut(m) || !open(m) {
				continue
			}
			dl := deadline(m)
			switch {
			case dl.Before(old):
			case dl.Before(through):
				covered = append(covered, m)
			case next.IsZero() || dl.Before(next):
				next = dl
			}
		}
		if f.next == nil {
			f.next = map[string]time.Time{}
		}
		if next.IsZero() {
			next = farFuture
		}
		f.next[conn] = next
		if len(covered) == 0 {
			continue
		}
		f.confirmed[conn], any = through, true
		changed(s, conn)
		if f.told[conn].After(now) {
			delete(f.told, conn) // the told time comes back with the clock, as confirmed_through does
		}
		if t, ok := f.told[conn]; ok && now.Sub(t) < vault.ConfirmFeedEvery {
			continue
		}
		var tell []*Message
		for _, m := range covered {
			if !m.Told.Equal(deadline(m)) { // covered and told are two questions
				tell = append(tell, m)
			}
		}
		if len(tell) == 0 {
			continue
		}
		f.told[conn] = now
		for _, m := range tell {
			m.Told = deadline(m)
		}
		s.OutcomeNotice(conn, tell[0].ID, len(tell)) // one activity, counted
	}
	return any
}
