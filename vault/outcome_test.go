package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// VAULT-MESSAGING 0.101.4 §8.3 "Each message's outcome" (card GC #33615):
// what the vault core tells the feature that keeps the messages. The
// messaging side is tested in features/messaging.

// outFake records what the core tells a MessageOutcomes feature. facts
// holds the messages it keeps (conn/id), with their fact.
type outFake struct {
	facts     map[string]bool
	told      map[string]bool
	tried     []string // conn/id:accepted
	ended     []string // conn/id:outcome
	waiting   []string
	receipts  int
	calls     []string // receipt and confirm, in order
	confirms  []time.Time
	skips     []map[string]bool // each confirm's
	refused   []string          // conn/id:copyOpen, each refused receipt asked
	refuse    bool              // what OutcomeRefused answers
	hasIn     map[string]bool   // conn/id the member has
	stored    map[string]bool   // conn/id with a stored outcome (OutcomeRefused, OutcomeEnded)
	receipted map[string]bool   // conn/id with a delivered or read receipt
	badView   bool              // an attachment view the handler would not take
}

func newOutFake() *outFake { return &outFake{facts: map[string]bool{}, told: map[string]bool{}} }

var _ MessageOutcomes = (*outFake)(nil)

func (o *outFake) Name() string { return "outfake" }
func (o *outFake) Types() []TypeSpec {
	return []TypeSpec{{Type: "message.receipt", From: []string{KindConnection}}, {Type: "message.deliver", From: []string{KindConnection}}}
}
func (o *outFake) Load(json.RawMessage) error     { return nil }
func (o *outFake) Save() (json.RawMessage, error) { return nil, nil }
func (o *outFake) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, nil
}
func (o *outFake) OutcomeTried(_ *Session, conn, id string, accepted bool) bool {
	o.tried = append(o.tried, fmt.Sprintf("%s/%s:%v", conn, id, accepted))
	k := conn + "/" + id
	if _, ok := o.facts[k]; !ok {
		return false
	}
	ch := !o.facts[k] || accepted
	o.facts[k] = true
	if accepted {
		delete(o.told, k) // a 201 moves the deadline: told for the old one only
	}
	return ch
}
func (o *outFake) OutcomeFact(conn, id string) (bool, bool, bool) {
	t, ok := o.facts[conn+"/"+id]
	// As the feature: a stored outcome counts as told.
	return t, o.told[conn+"/"+id] || o.stored[conn+"/"+id], ok
}
func (o *outFake) OutcomeEnded(_ *Session, conn, id, out string) bool {
	o.ended = append(o.ended, conn+"/"+id+":"+out)
	o.calls = append(o.calls, "ended")
	return true
}
func (o *outFake) OutcomeRefused(_ *Session, conn, id string, copyOpen bool) bool {
	o.refused = append(o.refused, fmt.Sprintf("%s/%s:%v", conn, id, copyOpen))
	if o.refuse {
		if o.stored == nil {
			o.stored = map[string]bool{}
		}
		o.stored[conn+"/"+id] = true
	}
	return o.refuse
}
func (o *outFake) OutcomeHasIn(conn, id string) bool      { return o.hasIn[conn+"/"+id] }
func (o *outFake) OutcomeHasReceipt(conn, id string) bool { return o.receipted[conn+"/"+id] }
func (o *outFake) OutcomeWouldTake(_ *Session, typ string, body []byte) bool {
	ob, err := strictjson.ParseObject(body)
	if err != nil {
		return false
	}
	if _, err := ob.String("sent_at"); err != nil {
		return false
	}
	if typ == TypeAttDeliver {
		_, err := ob.Object("attachment")
		return err == nil && !o.badView
	}
	text, err := ob.String("text")
	return err == nil && text != "" && len(text) <= 16*1024
}
func (o *outFake) OutcomeReceipt(*Session, string, []byte) bool {
	o.receipts++
	o.calls = append(o.calls, "receipt")
	return false
}
func (o *outFake) OutcomeConfirm(_ *Session, through time.Time, skip map[string]bool) bool {
	o.confirms = append(o.confirms, through)
	o.skips = append(o.skips, skip)
	o.calls = append(o.calls, "confirm")
	return false
}
func (o *outFake) OutcomeMarkTold(conn, id string) bool {
	o.told[conn+"/"+id] = true
	return true
}
func (o *outFake) OutcomeWaiting(conn, id string) bool {
	o.waiting = append(o.waiting, conn+"/"+id)
	return true
}

// outFx is the two-vault fixture with an outFake on side 0.
func outFx(t *testing.T) (*r29Fx, *outFake) {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	o := newOutFake()
	f.m(0).features = append(f.m(0).features, o)
	return f, o
}

var outIDn int

// textMsg queues a message.deliver from side 0, known to o with fact.
func textMsg(f *r29Fx, o *outFake, fact bool) (*OutboxEntry, string) {
	outIDn++
	id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", outIDn)
	o.facts[f.id[0]+"/"+id] = fact
	var e *OutboxEntry
	f.do(0, func(m *Manager, p *Peer) {
		r := f.d[0].relay
		r.mu.Lock()
		r.failMailbox = map[string]error{f.m(1).st.Relay.Mailbox: &relayclient.Error{Status: 429, Code: "rate_limited"}}
		r.mu.Unlock()
		body := strictjson.NewBuilder().String("message_id", id).String("text", "hi").String("sent_at", envelope.FormatTS(f.clk)).Bytes()
		m.sendTo(p, "message.deliver", body, f.clk)
		e = m.st.Outbox[len(m.st.Outbox)-1]
	})
	if e.MessageID != id {
		f.t.Fatalf("setup: entry's message id %q", e.MessageID)
	}
	o.tried = nil
	return e, id
}

// deposit releases side 0's waiting entries with the relay answering err
// (nil: 201).
func deposit(f *r29Fx, err error) {
	r := f.d[0].relay
	r.mu.Lock()
	r.failMailbox = nil
	if err != nil {
		r.failMailbox = map[string]error{f.m(1).st.Relay.Mailbox: err}
	}
	r.mu.Unlock()
	f.release(0)
	r.mu.Lock()
	r.failMailbox = nil
	r.mu.Unlock()
}

// E6: which deposit answers set the message's fact. No answer, a 5xx and a
// 201 do; a 4xx with the relay's own body, 429 included, does not, except
// replay_detected; a proxy's 4xx (no relay body) does. The entry's own
// tried mark keeps its rule.
func TestOutcomeFactFromAnswers(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		fact     bool
		accepted bool
	}{
		{"201", nil, true, true},
		{"5xx", &relayclient.Error{Status: 503}, true, false},
		{"no answer", errors.New("connection reset"), true, false},
		{"429 relay", &relayclient.Error{Status: 429, Code: "rate_limited"}, false, false},
		{"4xx relay", &relayclient.Error{Status: 400, Code: "bad_request"}, false, false},
		{"replay_detected", &relayclient.Error{Status: 409, Code: CodeReplayDetected}, true, false},
		{"4xx proxy", &relayclient.Error{Status: 403, Code: "http_403"}, true, false},
		{"4xx proxy own code", &relayclient.Error{Status: 403, Code: "AccessDenied"}, true, false},
		{"relay code, wrong status", &relayclient.Error{Status: 403, Code: "bad_request"}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, o := outFx(t)
			e, id := textMsg(f, o, false)
			f.do(0, func(m *Manager, p *Peer) { e.NotBefore, e.AwaitToken = time.Time{}, false })
			deposit(f, c.err)
			want := []string{}
			if c.fact {
				want = []string{fmt.Sprintf("%s/%s:%v", f.id[0], id, c.accepted)}
			}
			if fmt.Sprint(o.tried) != fmt.Sprint(want) {
				t.Fatalf("told %v, want %v", o.tried, want)
			}
			if c.name == "4xx proxy" && e.Tried {
				t.Fatal("the entry's own mark changed: a 4xx is not stored")
			}
		})
	}
}

// E1 and the 0.100.32 rule: a text message's end is told and stored by
// its fact, not by the entry's own tried mark. An untried copy (a held
// re-deposit) of a message whose earlier copy reached the relay is told
// "may not have been delivered" and stored not_confirmed; one never tried
// is not_delivered.
func TestOutcomeEndByFact(t *testing.T) {
	for _, fact := range []bool{false, true} {
		t.Run(fmt.Sprint(fact), func(t *testing.T) {
			f, o := outFx(t)
			e, id := textMsg(f, o, fact)
			if e.Tried {
				t.Fatal("setup: the entry is tried")
			}
			before := f.unconfirmedNotices(0)
			f.do(0, func(m *Manager, p *Peer) { m.notDelivered(e, "undelivered_mailbox_unknown", f.clk) })
			want, told := OutcomeNotDelivered, 0
			if fact {
				want, told = OutcomeNotConfirmed, 1
			}
			if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + id + ":" + want}) {
				t.Fatalf("stored %v, want %s", o.ended, want)
			}
			if n := f.unconfirmedNotices(0) - before; n != told {
				t.Fatalf("%d unconfirmed notices, want %d", n, told)
			}
			if got := f.sink[0].has(NoticeNotDelivered); got == fact {
				t.Fatalf("not_delivered told: %v", got)
			}
		})
	}
}

// Ended connections: a removal stores not_delivered for an untried
// message only; a tried one shows not_confirmed by the computed rule, so
// nothing is stored for it.
func TestOutcomeRemovalStoresUntriedOnly(t *testing.T) {
	f, o := outFx(t)
	e1, untried := textMsg(f, o, false)
	e2, tried := textMsg(f, o, true)
	f.do(0, func(m *Manager, p *Peer) {
		m.notDelivered(e1, "undelivered_removed", f.clk)
		m.notDelivered(e2, "undelivered_removed", f.clk)
	})
	if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + untried + ":" + OutcomeNotDelivered}) {
		t.Fatalf("stored %v (tried %s)", o.ended, tried)
	}
}

// The late window ("At deposit"): a deposit more than 2 days after its ts
// stores not_confirmed.
func TestOutcomeLateWindowStored(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, true)
	f.do(0, func(m *Manager, p *Peer) { e.Tried = true })
	f.advance(RestampAfter + time.Hour)
	deposit(f, nil)
	want := f.id[0] + "/" + id + ":" + OutcomeNotConfirmed
	if len(o.ended) == 0 || o.ended[0] != want {
		t.Fatalf("stored %v, want %s", o.ended, want)
	}
}

// After an open that is not certainly of the newest state, the fact is
// set on every waiting text message; after a clean one, on none.
func TestOutcomeOpenedUnclean(t *testing.T) {
	f, o := outFx(t)
	_, id := textMsg(f, o, false)
	f.do(0, func(m *Manager, p *Peer) {
		m.st.loadedClean = true
		m.outcomeOpened()
	})
	if len(o.waiting) != 0 {
		t.Fatalf("a clean open set %v", o.waiting)
	}
	f.do(0, func(m *Manager, p *Peer) {
		m.st.loadedClean = false
		m.outcomeOpened()
	})
	if fmt.Sprint(o.waiting) != fmt.Sprint([]string{f.id[0] + "/" + id}) {
		t.Fatalf("an unclean open set %v", o.waiting)
	}
}

// The end without a complete collect is not judged in the first 240
// seconds after an unlock; then it moves confirmed_through to now less 14
// days.
func TestOutcomeTickWaitsAfterUnlock(t *testing.T) {
	f, o := outFx(t)
	f.do(0, func(m *Manager, p *Peer) {
		m.openedAt = f.clk
		m.outcomeTick(f.clk.Add(ConfirmUnlockWait - time.Second))
	})
	if len(o.confirms) != 0 {
		t.Fatal("judged within 240 seconds of the unlock")
	}
	at := f.clk.Add(ConfirmUnlockWait)
	f.do(0, func(m *Manager, p *Peer) { m.outcomeTick(at) })
	if len(o.confirms) != 1 || !o.confirms[0].Equal(at.Add(-ConfirmNoCollect)) {
		t.Fatalf("confirms %v", o.confirms)
	}
}

// A complete collect (every mailbox's short collect since the unlock, and
// what was collected before it handled) moves confirmed_through to the
// earliest such collect's start.
func TestOutcomeCompleteCollectConfirms(t *testing.T) {
	f, o := outFx(t)
	f.do(0, func(m *Manager, p *Peer) { m.openedAt = f.clk }) // as at an unlock
	f.advance(time.Minute)
	f.tick(0)
	for _, c := range o.confirms {
		if c.After(f.clk.Add(-ConfirmLongPast)) {
			t.Fatalf("a collect within DrainPointAfter of the unlock confirmed through %v", c)
		}
	}
	o.confirms = nil
	f.advance(DrainPointAfter)
	f.tick(0)
	if len(o.confirms) == 0 {
		t.Fatal("a short collect of the only mailbox did not confirm")
	}
	last := o.confirms[len(o.confirms)-1]
	if last.After(f.clk) || !last.After(f.m(0).openedAt) {
		t.Fatalf("confirmed through %v (opened %v, now %v)", last, f.m(0).openedAt, f.clk)
	}
}

// Receipts get through: 100 receipts in one drain each take the early
// path, though §7.3's rate drops 40 of them.
func TestOutcomeHundredReceiptsOneDrain(t *testing.T) {
	f, o := outFx(t)
	for i := range 100 {
		id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R9S%04d", i)
		body := strictjson.NewBuilder().String("message_id", id).String("receipt", "delivered").String("at", envelope.FormatTS(f.clk)).Bytes()
		f.do(1, func(m *Manager, p *Peer) { m.sendTo(p, "message.receipt", body, f.clk) })
	}
	f.settle()
	if o.receipts != 100 {
		t.Fatalf("%d of 100 receipts took the early path", o.receipts)
	}
}

// A message.attachment.status{stored} for the member's own photo takes the
// receipt's early path (§8.3 "Each message's outcome"): it makes a photo
// failed(unconfirmed) delivered even where no handler takes the status,
// and only when that changes it.
func TestOutcomePhotoStoredEarly(t *testing.T) {
	f, _ := outFx(t)
	msg := "01JB2Z6V9K3M4N5P6Q7R8S9P01"
	var e *AttEntry
	f.do(0, func(m *Manager, p *Peer) {
		a := m.st.attach()
		e = &AttEntry{Conn: p.ID, Msg: msg, Dir: DirOut, State: AttFailed, Reason: ReasonUnconfirmed}
		a.Entries["att-early"] = e
	})
	status := func(st string) {
		body := strictjson.NewBuilder().String("message_id", msg).String("status", st).String("at", envelope.FormatTS(f.clk)).Bytes()
		f.do(1, func(m *Manager, p *Peer) { m.sendTo(p, TypeAttStatus, body, f.clk) })
		f.settle()
	}
	status(StatusRefused)
	if e.State != AttFailed || e.Reason != ReasonUnconfirmed {
		t.Fatalf("a refusal took the early path: %s %s", e.State, e.Reason)
	}
	status(StatusStored)
	if e.State != AttDelivered {
		t.Fatalf("state %s after stored", e.State)
	}
}

// Two copies of one message: the end of the first stores nothing while the
// second waits; its end stores the outcome (§8.3: the end of one copy does
// not end a message with another copy still open).
func TestOutcomeOtherCopyOpen(t *testing.T) {
	f, o := outFx(t)
	e1, id := textMsg(f, o, false)
	var e2 *OutboxEntry
	f.do(0, func(m *Manager, p *Peer) {
		c := *e1
		c.ID = e1.ID + "-copy"
		e2 = &c
		m.st.Outbox = append(m.st.Outbox, e2)
		m.notDelivered(e1, "undelivered_stale", f.clk)
	})
	if len(o.ended) != 0 || f.sink[0].has(NoticeNotDelivered) {
		t.Fatalf("stored %v, or told, while a copy waits", o.ended)
	}
	f.do(0, func(m *Manager, p *Peer) { m.notDelivered(e2, "undelivered_stale", f.clk) })
	if n := countKind(f.sink[0].got, NoticeNotDelivered); n != 1 {
		t.Fatalf("told %d times after the last copy", n)
	}
	if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + id + ":" + OutcomeNotDelivered}) {
		t.Fatalf("stored %v after the last copy", o.ended)
	}
}

// A message the computed case told for its deadline is not told again by
// a real end (§8.3: at most once per deadline); its outcome is still
// stored.
func TestOutcomeToldNotToldAgain(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, true)
	o.told[f.id[0]+"/"+id] = true
	before := f.unconfirmedNotices(0)
	f.do(0, func(m *Manager, p *Peer) { m.notDelivered(e, "undelivered_stale", f.clk) })
	if f.unconfirmedNotices(0) != before || f.sink[0].has(NoticeNotDelivered) {
		t.Fatal("told again")
	}
	if len(o.ended) != 1 {
		t.Fatalf("stored %v", o.ended)
	}
}

// The real removal: the member's own stores not_delivered for an untried
// message and nothing for a tried one, and tells nothing; the contact's
// removal tells the untried one.
func TestOutcomeRealRemoval(t *testing.T) {
	for _, dir := range []string{"out", "in"} {
		t.Run(dir, func(t *testing.T) {
			f, o := outFx(t)
			_, untried := textMsg(f, o, false)
			textMsg(f, o, true)
			f.do(0, func(m *Manager, p *Peer) { m.removeConnection(p, dir, f.clk) })
			if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + untried + ":" + OutcomeNotDelivered}) {
				t.Fatalf("stored %v", o.ended)
			}
			if told := f.sink[0].has(NoticeNotDelivered); told != (dir == "in") {
				t.Fatalf("told %v", told)
			}
		})
	}
}

// The early path needs a live connection: not a stale one, not one
// suspended.
func TestOutcomeEarlyPathLiveOnly(t *testing.T) {
	f, o := outFx(t)
	body := strictjson.NewBuilder().String("message_id", "01JB2Z6V9K3M4N5P6Q7R9S0001").String("receipt", "delivered").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(0, func(m *Manager, p *Peer) {
		p.State = PeerStale
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		p.State = PeerActive
		p.Fork = &ForkSuspension{}
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		p.Fork = nil
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
	})
	if o.receipts != 1 {
		t.Fatalf("%d receipts taken, want 1 (the live one)", o.receipts)
	}
}

// A kept entry with no mailbox is its own re-deposit on its way: once that
// copy ends, nothing else is open, and the outcome is stored.
func TestOutcomeRedepositKeptNotOpen(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, false)
	f.do(0, func(m *Manager, p *Peer) {
		p.Keep = &RelayKeep{Entries: []KeptEntry{{InnerID: "k1", MessageID: id, Type: "message.deliver"}}} // Mailbox "": the re-deposit
		m.notDelivered(e, "undelivered_stale", f.clk)
	})
	if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + id + ":" + OutcomeNotDelivered}) {
		t.Fatalf("stored %v", o.ended)
	}
}

func countKind(as []Activity, kind string) int {
	n := 0
	for _, a := range as {
		if a.Kind == kind && a.Feed {
			n++
		}
	}
	return n
}

// A removal with two waiting copies of one message tells it once, and the
// notice names the contact although its record is gone by the settle.
func TestOutcomeRemovalToldOnceNamed(t *testing.T) {
	f, o := outFx(t)
	e1, _ := textMsg(f, o, false)
	f.do(0, func(m *Manager, p *Peer) {
		p.Name = "Bob"
		c := *e1
		c.ID = e1.ID + "-copy"
		m.st.Outbox = append(m.st.Outbox, &c)
		m.removeConnection(p, "in", f.clk)
	})
	var named []string
	for _, a := range f.sink[0].got {
		if a.Kind == NoticeNotDelivered && a.Feed {
			named = append(named, a.Name)
		}
	}
	if len(named) != 1 || named[0] != "Bob" {
		t.Fatalf("told %v", named)
	}
}

// A late deposit of a message told for its deadline is not told again,
// though its 201 moves the deadline before the settle.
func TestOutcomeLateToldAlready(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, true)
	o.told[f.id[0]+"/"+id] = true
	f.do(0, func(m *Manager, p *Peer) { e.Tried = true })
	f.advance(RestampAfter + time.Hour)
	before := f.unconfirmedNotices(0)
	deposit(f, nil)
	if f.unconfirmedNotices(0) != before {
		t.Fatal("told again at the late deposit")
	}
}

// Owed messages (collected, not yet handled) hold back the judgment.
func TestOutcomeOwedHoldsBack(t *testing.T) {
	f, o := outFx(t)
	f.do(0, func(m *Manager, p *Peer) {
		m.openedAt = f.clk.Add(-time.Hour)
		if m.s9Owed == nil {
			m.s9Owed = map[string]time.Time{}
		}
		m.s9Owed["owed-1"] = f.clk.Add(-2 * time.Hour) // deposited before the collect began
	})
	f.tick(0)
	for _, c := range o.confirms {
		if c.After(f.clk.Add(-ConfirmNoCollect)) { // the 14-day end still runs
			t.Fatalf("a collect judged through %v with a message owed", c)
		}
	}
}

// A message the member deleted, its re-deposit waiting, stays out of the
// notice when the contact removes the connection, though the keep that
// says so is cleared before the settle.
func TestOutcomeDeletedQuietAfterRemoval(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, false)
	f.do(0, func(m *Manager, p *Peer) {
		e.Cutoff = f.clk.Add(30 * 24 * time.Hour) // a re-deposit
		p.Keep = &RelayKeep{Deleted: map[string]time.Time{id: f.clk}}
		m.removeConnection(p, "in", f.clk)
	})
	if f.sink[0].has(NoticeNotDelivered) || f.unconfirmedNotices(0) != 0 {
		t.Fatal("a message the member deleted was told")
	}
}

// An end put off while another copy was open is decided when that copy
// leaves quietly (delivered), at the next write's settle.
func TestOutcomeCarriedUntilTheCopyLeaves(t *testing.T) {
	f, o := outFx(t)
	e1, id := textMsg(f, o, false)
	var e2 *OutboxEntry
	f.do(0, func(m *Manager, p *Peer) {
		c := *e1
		c.ID = e1.ID + "-copy"
		e2 = &c
		m.st.Outbox = append(m.st.Outbox, e2)
		m.notDelivered(e1, "undelivered_stale", f.clk)
	})
	if len(o.ended) != 0 {
		t.Fatal("decided while a copy was open")
	}
	f.do(0, func(m *Manager, p *Peer) {
		e2.Done = true // it leaves without an end of its own
		m.dirty = true
	})
	if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + id + ":" + OutcomeNotDelivered}) {
		t.Fatalf("stored %v after the copy left", o.ended)
	}
}

// A batch's receipts are taken before the 14-day end judges anything.
func TestOutcomeReceiptsBeforeTheTick(t *testing.T) {
	f, o := outFx(t)
	f.do(0, func(m *Manager, p *Peer) { m.openedAt = f.clk.Add(-time.Hour) })
	body := strictjson.NewBuilder().String("message_id", "01JB2Z6V9K3M4N5P6Q7R9S0002").String("receipt", "delivered").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(1, func(m *Manager, p *Peer) { m.sendTo(p, "message.receipt", body, f.clk) })
	o.calls = nil
	f.settle()
	if len(o.calls) < 2 || o.calls[0] != "receipt" {
		t.Fatalf("calls in order %v: the receipt must come first", o.calls)
	}
}

// A message told at one write's end is not told again by a later copy's
// end at another write (the told mark is kept).
func TestOutcomeToldMarkAcrossWrites(t *testing.T) {
	f, o := outFx(t)
	e1, _ := textMsg(f, o, true)
	f.do(0, func(m *Manager, p *Peer) { m.notDelivered(e1, "undelivered_stale", f.clk) })
	first := f.unconfirmedNotices(0)
	f.do(0, func(m *Manager, p *Peer) {
		c := *e1
		c.ID, c.Done = e1.ID+"-later", false
		m.st.Outbox = append(m.st.Outbox, &c)
		m.notDelivered(&c, "undelivered_stale", f.clk)
	})
	if first != 1 || f.unconfirmedNotices(0) != first {
		t.Fatalf("told %d then %d", first, f.unconfirmedNotices(0))
	}
}

// The keep half of copyOpen: a kept copy with a mailbox is open, so an end
// of the message's other copy waits; one the member deleted is not, nor
// is a kept copy of another message.
func TestOutcomeKeptCopyOpen(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, false)
	var k *KeptEntry
	f.do(0, func(m *Manager, p *Peer) {
		p.Keep = &RelayKeep{Entries: []KeptEntry{
			{InnerID: "k0", MessageID: "01JB2Z6V9K3M4N5P6Q7R8SOTHR", Mailbox: "old-mailbox", Type: "message.deliver"},
			{InnerID: "k1", MessageID: id, Mailbox: "old-mailbox", Type: "message.deliver"},
		}}
		k = &p.Keep.Entries[1]
		m.notDelivered(e, "undelivered_stale", f.clk)
	})
	if len(o.ended) != 0 || f.sink[0].has(NoticeNotDelivered) {
		t.Fatalf("stored %v, or told, while a kept copy is open", o.ended)
	}
	f.do(0, func(m *Manager, p *Peer) {
		k.Deleted = true
		m.dirty = true
	})
	if fmt.Sprint(o.ended) != fmt.Sprint([]string{f.id[0] + "/" + id + ":" + OutcomeNotDelivered}) {
		t.Fatalf("stored %v once the kept copy was deleted", o.ended)
	}
}

// 1: a definite end and the computed case in one batch. The end is
// decided first, so the computed case skips the message it decided (the
// row and the feed then say the same).
func TestOutcomeEndsSettledBeforeTheComputedCase(t *testing.T) {
	f, o := outFx(t)
	e, _ := textMsg(f, o, false)
	m := f.m(0)
	m.mu.Lock()
	m.openedAt = f.clk.Add(-time.Hour)
	m.notDelivered(e, "undelivered_stale", f.clk) // noted in the batch, not yet written
	c := m.collector
	m.mu.Unlock()
	o.calls = nil
	if err := m.ProcessBatch(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	ended, confirm := -1, -1
	for i, call := range o.calls {
		if call == "ended" && ended < 0 {
			ended = i
		}
		if call == "confirm" && confirm < 0 {
			confirm = i
		}
	}
	if ended < 0 || confirm < 0 || ended > confirm {
		t.Fatalf("calls in order %v: the end must be decided before the computed case", o.calls)
	}
}

// 2: the member's own removal is quiet also for an end noted before it,
// still waiting for another copy; the contact's removal tells it.
func TestOutcomeOwnRemovalQuietForAnEarlierEnd(t *testing.T) {
	for _, dir := range []string{"out", "in"} {
		t.Run(dir, func(t *testing.T) {
			f, o := outFx(t)
			e1, _ := textMsg(f, o, true)
			f.do(0, func(m *Manager, p *Peer) {
				c := *e1
				c.ID = e1.ID + "-copy"
				m.st.Outbox = append(m.st.Outbox, &c)
				m.notDelivered(e1, "undelivered_stale", f.clk) // carried: the copy is open
			})
			if f.unconfirmedNotices(0) != 0 {
				t.Fatal("setup: told while a copy was open")
			}
			f.do(0, func(m *Manager, p *Peer) { m.removeConnection(p, dir, f.clk) })
			if told := f.unconfirmedNotices(0) > 0 || f.sink[0].has(NoticeNotDelivered); told != (dir == "in") {
				t.Fatalf("told %v", told)
			}
		})
	}
}

// 3: the contact says it processed the kept copy (its telling, §3.4.2
// RK14 step 5): the end of the message's other copy waiting for the settle
// goes, untold and unstored.
func TestOutcomeProcessedKeptCopyEndsTheWait(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, true)
	const msgID = "01JB2Z6V9K3M4N5P6Q7R8S9M01"
	var old string
	f.do(0, func(m *Manager, p *Peer) {
		old = "x" + p.Relay.Mailbox[1:] // a mailbox P followed Q away from
		p.Keep = &RelayKeep{
			Entries: []KeptEntry{{InnerID: "k1", MessageID: id, Mailbox: old, MsgID: msgID, Type: "message.deliver", Inner: []byte("sealed")}},
			Pins:    map[string]time.Time{old: f.clk},
		}
		m.notDelivered(e, "undelivered_stale", f.clk) // carried: the kept copy is open
	})
	if len(o.ended) != 0 {
		t.Fatal("setup: decided while the kept copy was open")
	}
	f.do(0, func(m *Manager, p *Peer) {
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old, LastMsgID: msgID}, f.clk, f.clk)
	})
	if len(o.ended) != 0 || f.unconfirmedNotices(0) != 0 || f.sink[0].has(NoticeNotDelivered) {
		t.Fatalf("stored %v, or told, for a message the contact processed", o.ended)
	}
}

// 4: a collect within DrainPointAfter of the unlock judges only messages
// long past their deadline, but what is owed is asked of the collect's
// real start: a message owed from before it holds the judgment back.
func TestOutcomeShortCollectOwedAtItsStart(t *testing.T) {
	for _, owed := range []bool{false, true} {
		t.Run(fmt.Sprint(owed), func(t *testing.T) {
			f, o := outFx(t)
			f.do(0, func(m *Manager, p *Peer) {
				m.openedAt = f.clk // as at an unlock
				if owed {
					if m.s9Owed == nil {
						m.s9Owed = map[string]time.Time{}
					}
					m.s9Owed["owed-1"] = f.clk.Add(-2 * time.Hour) // after end - 17 days, before the collect
				}
			})
			f.advance(time.Minute)
			o.confirms = nil
			f.tick(0)
			if judged := len(o.confirms) > 0; judged == owed {
				t.Fatalf("owed %v: judged through %v", owed, o.confirms)
			}
		})
	}
}

// 4: a message held for the contact, deposited before a short collect
// began, holds back that contact's judgment, also when the collect judges
// only messages long past their deadline.
func TestOutcomeShortCollectHeldAtItsStart(t *testing.T) {
	f, o := outFx(t)
	f.do(0, func(m *Manager, p *Peer) { m.openedAt = f.clk }) // as at an unlock
	f.advance(time.Minute)
	m := f.m(0)
	m.mu.Lock()
	defer m.mu.Unlock()
	const mb = "outcome-held-mailbox"
	mc := &multiCollector{parts: []*collectPart{{mailbox: mb, main: true, short: true}}, from: map[string]*collectPart{},
		now: func() time.Time { return f.clk }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	old := m.collector
	m.collector = mc
	defer func() { m.collector = old }()
	if m.shortAt == nil {
		m.shortAt = map[string]time.Time{}
	}
	m.shortAt[mb] = f.clk.Add(-10 * time.Second) // the collect's start
	mc.held = append(mc.held, heldMsg{msg: Message{MsgID: "01JB2Z6V9K3M4N5P6Q7R8SHELD", Sender: relayauth.EncodeKey(f.p(0).Relay.PK),
		DepositedAt: f.clk.Add(-2 * time.Hour).Format(time.RFC3339Nano)}}) // after end - 17 days, before the collect
	o.confirms, o.skips = nil, nil
	m.outcomeCollected(mc, f.clk)
	if len(o.confirms) == 0 {
		t.Fatal("setup: the collect judged nothing")
	}
	for i := range o.confirms {
		if !o.skips[i][f.id[0]] {
			t.Fatalf("judged through %v without holding back the contact (skip %v)", o.confirms[i], o.skips[i])
		}
	}
}

// A contact's refused receipt (0.101.4 §8.3 "A message refused for room")
// takes its early path: the feature is asked with whether a copy is open,
// and the queued copy does not go. A repeat ends nothing more and is not
// audited again.
func TestRefusedReceiptEndsTheCopies(t *testing.T) {
	f, o := outFx(t)
	e, id := textMsg(f, o, false)
	body := strictjson.NewBuilder().String("message_id", id).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(0, func(m *Manager, p *Peer) {
		if e.Done {
			t.Fatal("setup: the copy is not waiting")
		}
		o.refuse = true
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		if len(o.refused) != 1 || o.refused[0] != p.ID+"/"+id+":true" {
			t.Fatalf("asked %v, want once with a copy open", o.refused)
		}
		if !e.Done || e.Payload != nil || !auditedIn(m, "message_refused_for_room") {
			t.Fatal("the refused message's queued copy still goes, or keeps its payload")
		}
		if o.receipts != 0 {
			t.Fatal("a refused receipt went the delivered/read path too")
		}
		n := len(m.st.Audit)
		o.refuse = false
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		for _, a := range m.st.Audit[n:] {
			if a.Event == "message_refused_for_room" {
				t.Fatal("a repeat was audited again")
			}
		}
	})
}
