package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// keptPast is a kept id of class class processed at at, as RK14 step 2
// stores it.
func keptPast(at time.Time, class int, in ...KeptIn) *KeptID {
	return &KeptID{At: at.UTC(), Class: class, In: in}
}

// With no anchor (rotation off, or none attempted), a mailbox keeps an id
// 78 days after it was processed, or a copy of it was last dropped, and
// no longer; from the anchor on, for no age.
func TestKeptNoAnchorSeventyEightDays(t *testing.T) {
	for _, anchored := range []bool{false, true} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.st.Relay.Old = nil // the current mailbox alone
			if anchored {
				m.st.Relay.Anchor = m.now()
			}
			keptProcessed(m, p, "a", m.st.Relay.Mailbox, ulidAt(t, m.now()))
			keptProcessed(m, p, "b", m.st.Relay.Mailbox, ulidAt(t, m.now()))
			t0 := p.DedupeKept["a"].At
			p.DedupeKept["b"].Copy = t0.Add(10 * 24 * time.Hour) // a copy of b dropped on day 10
			m.keptTicks(t0.Add(KeptNoAnchor - time.Second))
			if !m.keptDup(p, "a", m.now()) || !m.keptDup(p, "b", m.now()) {
				t.Fatalf("anchored %v: dropped before 78 days", anchored)
			}
			m.keptTicks(t0.Add(KeptNoAnchor))
			if m.keptDup(p, "a", m.now()) == !anchored || !m.keptDup(p, "b", m.now()) {
				t.Fatalf("anchored %v: at 78 days a kept %v, b kept %v", anchored, m.keptDup(p, "a", m.now()), m.keptDup(p, "b", m.now()))
			}
			m.keptTicks(t0.Add(10*24*time.Hour + KeptNoAnchor))
			if m.keptDup(p, "b", m.now()) == !anchored {
				t.Fatalf("anchored %v: 78 days after its last copy, b kept %v", anchored, m.keptDup(p, "b", m.now()))
			}
		})
	}
}

// An id another mailbox still keeps stays when one mailbox's settled
// collect drops it, and goes only when no mailbox keeps it.
func TestKeptPerMailbox(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Old = nil
		m.st.Relay.Anchor = m.now() // no age drop
		cur := m.st.Relay.Mailbox
		old := oldMailbox(m, "")
		lastOld(m).Anchor = m.now()
		msgOld := ulidAt(t, m.now())
		m.msgID, m.msgMailbox = msgOld, old
		m.markSeen(p, c+"|x", "x", "message.deliver", m.now())
		m.msgID, m.msgMailbox = "", ""
		if k := p.DedupeKept["x"]; k == nil || len(k.In) != 1 || k.In[0].Mailbox != old {
			t.Fatalf("recorded %+v", k)
		}
		later := m.now().Add(SeenInnerRetention + time.Hour)
		m.st.Relay.Collect.Settled, m.st.Relay.Collect.LastMsgID = later, ulidAt(t, later)
		lastOld(m).Collect.Settled = later // settled too, but x is above its last_msg_id
		m.keptTicks(later)
		if !m.keptDup(p, "x", later) {
			t.Fatal("the current mailbox's settled collect dropped an id the old one keeps")
		}
		if k := p.DedupeKept["x"]; len(k.In) != 1 {
			t.Fatalf("the old mailbox's msg_id dropped: %+v", k)
		}
		lastOld(m).Collect.LastMsgID = msgOld // last_msg_id passes it
		m.keptTicks(later)
		if m.keptDup(p, "x", later) {
			t.Fatal("kept with no mailbox keeping it")
		}
		_ = cur
	})
}

// No cap: past §8.2's own window, a message.receipt's id goes at the next
// tick (a copy of a receipt changes nothing), while every other id stays
// as long as a mailbox keeps it, however many there are.
func TestKeptReceiptsGoPastTheWindowNoCap(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		old := now.Add(-20 * 24 * time.Hour)
		p.DedupeKept = map[string]*KeptID{}
		for i := range 5000 {
			p.DedupeKept[fmt.Sprintf("rest-%d", i)] = keptPast(old.Add(time.Duration(i)*time.Second), keptRest, KeptIn{m.st.Relay.Mailbox, "ZZZZ"})
		}
		p.DedupeKept["receipt-old"] = keptPast(old, keptReceipt, KeptIn{m.st.Relay.Mailbox, "ZZZZ"})
		p.DedupeKept["receipt-new"] = keptPast(now, keptReceipt)
		m.keptTick(p, now)
		if _, ok := p.DedupeKept["receipt-old"]; ok {
			t.Fatal("a receipt's id kept past §8.2's window")
		}
		if _, ok := p.DedupeKept["receipt-new"]; !ok {
			t.Fatal("a receipt's id dropped within §8.2's window")
		}
		if n := len(p.DedupeKept); n != 5001 {
			t.Fatalf("%d ids kept, want the 5,000 others and the new receipt", n)
		}
		if keptClass("message.receipt") != keptReceipt || keptClass(TypeAttStatus) != keptRest || keptClass("message.deliver") != keptRest {
			t.Fatal("classes")
		}
	})
}

// A collect that gave messages and returned fewer than its limit settles
// once nothing from the mailbox is open and last_msg_id is at or past what
// it gave; an empty collect does not, nor one after the stop. A later one
// keeps the earlier settled time until it settles.
func TestKeptSettledCollect(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a, b := "01J0000000000000000000000A", "01J0000000000000000000000B"
	r := &MailboxCollect{}
	r.settleCandidate(t0, nil)
	if !r.SettleAt.IsZero() {
		t.Fatal("an empty collect is a candidate")
	}
	r.given(a, t0)
	r.given(b, t0)
	r.settleCandidate(t0, []string{b, a})
	if r.SettleTop != b || !r.Settled.IsZero() {
		t.Fatalf("candidate %+v", r)
	}
	r.processed(a)
	r.advance()
	if !r.Settled.IsZero() {
		t.Fatal("settled with b open")
	}
	r.processed(b)
	r.advance()
	if !r.Settled.Equal(t0) || !r.SettleAt.IsZero() {
		t.Fatalf("not settled at the collect's start: %+v", r)
	}
	// A later collect whose message stays open: the earlier settled time stays.
	c := "01J0000000000000000000000C"
	r.given(c, t0.Add(time.Hour))
	r.settleCandidate(t0.Add(time.Hour), []string{c})
	if !r.Settled.Equal(t0) {
		t.Fatal("moved by a collect not settled")
	}
	r.Stopped = t0.Add(2 * time.Hour)
	r.processed(c)
	r.advance()
	if !r.Settled.Equal(t0) {
		t.Fatal("settled after the stop")
	}
}

// With rotation off, the current mailbox's last_msg_id and settled collect
// are recorded too, and the ids processed (§3.4.2 RK14 step 1, 0.100.32).
func TestKeptRecordedWithRotationOff(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		m.st.Relay.Collect = MailboxCollect{}
		p := m.peer(c)
		id := ulidAt(t, m.now())
		msgs := []Message{{MsgID: id}}
		m.noteGiven(m.st.Relay.Mailbox, []string{id})
		keptProcessed(m, p, "x", m.st.Relay.Mailbox, id)
		m.noteCollected(&wsCollector{}, msgs, []bool{true})
		r := &m.st.Relay.Collect
		if r.LastMsgID != id {
			t.Fatalf("last_msg_id %q with rotation off", r.LastMsgID)
		}
		r.settleCandidate(m.now(), []string{id})
		if r.Settled.IsZero() || p.DedupeKept["x"] == nil {
			t.Fatalf("not settled, or not recorded: %+v", r)
		}
	})
}

// A lone collector's collect settles from the start Step recorded, not the
// batch's time.
func TestKeptSettledFromTheLoneStart(t *testing.T) {
	fx, _ := keepFx(t)
	fx.do(func(m *Manager) {
		r := &m.st.Relay.Collect
		*r = MailboxCollect{}
		start := m.now().Add(-time.Minute)
		m.loneStart = start
		id := ulidAt(t, m.now())
		msgs := []Message{{MsgID: id}}
		m.noteCollected(fakeLone{}, msgs, []bool{true})
		m.noteBatchDrained(fakeLone{}, msgs, m.now())
		if !r.Settled.Equal(start.UTC()) {
			t.Fatalf("settled %v, the collect started %v", r.Settled, start)
		}
	})
}

type fakeLone struct{}

func (fakeLone) Next(context.Context) ([]Message, error) { return nil, nil }
func (fakeLone) Ack(context.Context, string) error       { return nil }
func (fakeLone) Close() error                            { return nil }

// More than 256 tracked ids (collectTrack): with a message left open below
// them, P processes 300 more, so last_msg_id stays below them all and Done
// drops the highest. Past §8.2's 16 days and a settled collect of every
// mailbox, the copies Q would deposit again after a telling are all still
// refused.
func TestKeptPastTheTrackedIDs(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		calls := 0
		reg := m.registry["message.deliver"]
		defer func() { m.registry["message.deliver"] = reg }()
		m.registry["message.deliver"] = &typeEntry{spec: TypeSpec{Type: "message.deliver", From: []string{KindConnection}},
			handler: HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { calls++; return nil, nil })}
		p := m.peer(c)
		mb := m.st.Relay.Mailbox
		r := &m.st.Relay.Collect
		*r = MailboxCollect{}
		base := m.now().Add(-time.Hour)
		open := ulidAt(t, base)
		m.noteGiven(mb, []string{open}) // given, never processed: open
		const n = 300
		var msgs []Message
		var inners []*envelope.Inner
		for i := range n {
			at := m.now().Add(time.Duration(i) * 1100 * time.Millisecond) // within the rate limit
			msgID := ulidAt(t, base.Add(time.Duration(i+1)*time.Millisecond))
			in := &envelope.Inner{ID: ulidAt(t, base.Add(time.Duration(i+1)*time.Millisecond)), Type: "message.deliver", TS: at,
				Body: []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)}
			m.msgID, m.msgMailbox = msgID, mb
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at)
			msgs = append(msgs, Message{MsgID: msgID})
			inners = append(inners, in)
		}
		m.msgID, m.msgMailbox = "", ""
		processed := make([]bool, n)
		for i := range processed {
			processed[i] = true
		}
		m.noteCollected(fakeLone{}, msgs, processed)
		if calls != n || len(r.Done) != collectTrack || r.LastMsgID != "" {
			t.Fatalf("setup: %d handled, %d tracked, last_msg_id %q", calls, len(r.Done), r.LastMsgID)
		}
		later := m.now().Add(SeenInnerRetention + 24*time.Hour)
		settledAll(m, later.Add(-time.Hour), open) // last_msg_id below every one of them
		m.st.SeenInner = map[string]time.Time{}    // §8.2 forgot them all
		m.keptTicks(later)
		for i, in := range inners {
			at := later.Add(time.Duration(i) * 1100 * time.Millisecond)
			in.TS = at // a re-deposit's fresh ts
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at)
		}
		if calls != n {
			t.Fatalf("%d of the %d copies run again", calls-n, n)
		}
		at := later.Add(time.Duration(n) * 1100 * time.Millisecond)
		fresh := &envelope.Inner{ID: ulidAt(t, at), Type: "message.deliver", TS: at, Body: inners[0].Body}
		m.dispatch(context.Background(), p, fresh, m.sessions[c].Current(), nil, nil, at)
		if calls != n+1 {
			t.Fatal("a new id was not run: the copies were refused for another reason")
		}
	})
}

// A device's messages are not recorded (RK14 step 2).
func TestKeptNotForADevice(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		conn := m.peer(c)
		dev := &Peer{ID: "dev-x", Kind: KindApp}
		m.markSeen(dev, "dev-x|a", "a", "settings.set", m.now())
		m.markSeen(conn, c+"|b", "b", "message.deliver", m.now())
		if dev.DedupeKept != nil || conn.DedupeKept["b"] == nil {
			t.Fatalf("device %v, connection %v", dev.DedupeKept, conn.DedupeKept)
		}
	})
}

// A settled collect needs nothing from the mailbox open, also above what
// it gave, and last_msg_id at or past what it gave; a candidate never
// moves the settled time back.
func TestKeptSettledNeeds(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	a, c := "01J0000000000000000000000A", "01J0000000000000000000000C"
	// Open above it: a given and processed, c given since and still open.
	r := &MailboxCollect{}
	r.given(a, t0)
	r.processed(a)
	r.advance()
	r.given(c, t0)
	r.settleCandidate(t0, []string{a})
	if !r.Settled.IsZero() {
		t.Fatal("settled with a message open above it")
	}
	// Nothing tracked yet (a candidate before its messages are noted), last_msg_id below it.
	r = &MailboxCollect{LastMsgID: a}
	r.settleCandidate(t0, []string{c})
	if !r.Settled.IsZero() {
		t.Fatal("settled below what it gave")
	}
	// A ceiling (a message past the tracked ones, still open) holds it.
	r = &MailboxCollect{LastMsgID: c, Ceiling: "01J0000000000000000000000Z"}
	r.settleCandidate(t0, []string{a})
	if !r.Settled.IsZero() {
		t.Fatal("settled with a ceiling")
	}
	// An earlier candidate settling after a later one keeps the later time.
	r = &MailboxCollect{LastMsgID: c, Settled: t0.Add(time.Hour)}
	r.settleCandidate(t0, []string{a})
	if !r.Settled.Equal(t0.Add(time.Hour)) {
		t.Fatalf("moved back to %v", r.Settled)
	}
}

// A kept time is whole seconds, never earlier than the time it stands for.
func TestKeptAtRoundsUp(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := keptAt(t0.Add(300 * time.Millisecond)); !got.Equal(t0.Add(time.Second)) {
		t.Fatalf("%v", got)
	}
	if got := keptAt(t0); !got.Equal(t0) {
		t.Fatalf("%v", got)
	}
}

// The collector of several mailboxes settles a collect from its start, as
// it reports its drain.
func TestKeptSettledFromTheMultiCollector(t *testing.T) {
	fx, _, _ := rotated(t)
	var mc *multiCollector
	var mb, id string
	fx.do(func(m *Manager) {
		c, ok := m.rotationCollector(context.Background(), &countCollector{}).(*multiCollector)
		if !ok {
			t.Fatal("no collector of several mailboxes")
		}
		mc = c
		o := &m.st.Relay.Old[0]
		mb, id = o.Mailbox, ulidAt(t, m.now())
		o.Collect = MailboxCollect{LastMsgID: id}
	})
	at := fx.clk.Add(-time.Minute)
	mc.drained(mb, map[string]bool{id: true}, nil, at)
	fx.do(func(m *Manager) {
		if got := m.st.Relay.Old[0].Collect.Settled; !got.Equal(at.UTC()) {
			t.Fatalf("settled %v, the collect started %v", got, at)
		}
	})
}

// A lock while a collect of several mailboxes runs: its drain arrives with
// no state, and is dropped.
func TestKeptMultiCollectorDrainAfterALock(t *testing.T) {
	fx, _, _ := rotated(t)
	var mc *multiCollector
	var mb string
	fx.do(func(m *Manager) {
		c, ok := m.rotationCollector(context.Background(), &countCollector{}).(*multiCollector)
		if !ok {
			t.Fatal("no collector of several mailboxes")
		}
		mc, mb = c, m.st.Relay.Old[0].Mailbox
		m.zeroize()
	})
	mc.drained(mb, map[string]bool{"01J0000000000000000000000A": true}, nil, fx.clk) // no panic
}

// The record begins once with the ids §8.2 holds for each connection then
// (not a device's), from when it saw them.
func TestKeptBeginsWithWhatSeenInnerHolds(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.DedupeKept = nil
		at := m.now().Add(-3 * 24 * time.Hour)
		m.st.KeptBegun = false
		m.st.SeenInner = map[string]time.Time{c + "|before": at, "dev-x|dev": at}
		m.keptTicks(m.now())
		if k := p.DedupeKept["before"]; k == nil || !k.At.Equal(keptAt(at)) || !m.st.KeptBegun {
			t.Fatalf("not begun with it: %+v", p.DedupeKept)
		}
		m.st.SeenInner[c+"|later"] = m.now()
		m.keptTicks(m.now())
		if _, ok := p.DedupeKept["later"]; ok {
			t.Fatal("begun again")
		}
	})
}

// A connection whose quarter is full of kept ids keeps the same reserve as
// one full of messages (§7.5): its upkeep still gets in, and each upkeep
// message's own id is kept (in the reserve), while an ordinary message is
// dropped.
func TestKeptQuarterFullOfIDsLeavesTheReserve(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	p := b.m.peer(id)
	if p.DedupeKept == nil {
		p.DedupeKept = map[string]*KeptID{}
	}
	old := b.m.now().Add(-20 * 24 * time.Hour)
	for i := range 3000 {
		p.DedupeKept[fmt.Sprintf("01JB2Z6V9K3M4N5P6Q%08d", i)] = keptPast(old, keptRest, KeptIn{b.m.st.Relay.Mailbox, "ZZZZZZZZZZZZZZZZZZZZZZZZZZ"})
	}
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	q := b.m.size.conn[id]
	b.m.opt.StateLimit = 4 * q // the quarter full, most of it ids
	before := len(p.DedupeKept)
	b.m.mu.Unlock()
	if q < 3000*100 {
		t.Fatalf("setup: the part %d is not mostly ids", q)
	}
	for _, typ := range []string{"call.end", "identity.rotate", "message.receipt", "x.budget"} {
		a.m.mu.Lock()
		for _, c := range a.m.st.Connections {
			a.m.sendTo(c, typ, []byte(`{}`), a.m.now())
		}
		a.m.mu.Unlock()
		full := sbAudits(b, "full")
		pump(t, a, b)
		dropped := sbAudits(b, "full") > full
		if want := typ == "x.budget"; dropped != want {
			t.Errorf("%s with the quarter full of ids: dropped %v, want %v", typ, dropped, want)
		}
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	if got := len(b.m.peer(id).DedupeKept); got != before+3 {
		t.Fatalf("%d ids kept, want the 3,000 and the three upkeep messages'", got)
	}
}

// Refused, never twice: one peer keeps the mailbox from settling (an open
// message), while a connection sends until its quarter refuses it. Past
// §8.2's 16 days, Q deposits every one of them again: each message ran
// once, or was refused and runs at most once now; none runs twice.
func TestKeptRefusedNeverTwice(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		ran := map[string]int{}
		reg := m.registry["message.deliver"]
		defer func() { m.registry["message.deliver"] = reg }()
		m.registry["message.deliver"] = &typeEntry{spec: TypeSpec{Type: "message.deliver", From: []string{KindConnection}},
			handler: HandlerFunc(func(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
				ran[in.ID]++
				return nil, nil
			})}
		p := m.peer(c)
		mb := m.st.Relay.Mailbox
		base := m.now().Add(-time.Hour)
		m.noteGiven(mb, []string{ulidAt(t, base)}) // another peer's message, left open: no settled collect
		m.dirty = true
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		m.opt.StateLimit = 4 * (m.size.conn[c] + 150000) // room for some of them only
		const n = 120
		body := []byte(`{"text":"` + strings.Repeat("t", 1500) + `"}`)
		var inners []*envelope.Inner
		for i := range n {
			at := m.now().Add(time.Duration(i) * 1100 * time.Millisecond)
			in := &envelope.Inner{ID: ulidAt(t, base.Add(time.Duration(i+1)*time.Millisecond)), Type: "message.deliver", TS: at, Body: body}
			m.msgID, m.msgMailbox = ulidAt(t, base.Add(time.Duration(i+1)*time.Millisecond)), mb
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), make([]byte, 2200), nil, at)
			inners = append(inners, in)
			if i%10 == 9 {
				m.dirty = true
				if err := m.persist(context.Background(), false); err != nil {
					t.Fatal(err)
				}
			}
		}
		m.msgID, m.msgMailbox = "", ""
		first := len(ran)
		if first == 0 || first == n {
			t.Fatalf("setup: %d of %d ran: the quarter refused none or all", first, n)
		}
		later := m.now().Add(SeenInnerRetention + 24*time.Hour)
		m.st.SeenInner = map[string]time.Time{} // §8.2 forgot them all
		m.keptTicks(later)
		for i, in := range inners {
			at := later.Add(time.Duration(i) * 1100 * time.Millisecond)
			in.TS = at // a re-deposit's fresh ts
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), make([]byte, 2200), nil, at)
		}
		for id, k := range ran {
			if k > 1 {
				t.Fatalf("%s ran %d times", id, k)
			}
		}
		t.Logf("%d of %d ran at first, %d after the copies", first, n, len(ran))
	})
}

// A kept id is counted at its largest from its first write on: once it has
// a copy's time and a msg_id from each of the vault's mailboxes, the
// connection's part, the contact's share and the vault's use are what
// they were, so ids that grow once stored cannot pass the quarter.
func TestKeptCountedAtItsLargest(t *testing.T) {
	for _, ids := range []int{40, 4000} { // within the record's flat reservation, and past it
		keptCountedAtItsLargest(t, ids)
	}
}

func keptCountedAtItsLargest(t *testing.T, ids int) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	id := firstConn0(b.m)
	p := b.m.st.Connections[id]
	b.m.st.Relay.Old = append(b.m.st.Relay.Old, OldRelayKey{Mailbox: "mb-old-" + strings.Repeat("x", 20)})
	at := keptAt(b.m.now())
	p.DedupeKept = map[string]*KeptID{}
	for i := range ids {
		k := &KeptID{At: at}
		switch i % 4 {
		case 1:
			k.Copy = at
		case 2:
			k.In = []KeptIn{{Mailbox: b.m.st.Relay.Mailbox, MsgID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V"}}
		case 3:
			k.In = []KeptIn{{Mailbox: b.m.st.Relay.Mailbox, MsgID: "01JB2Z"}} // a shorter one
		}
		p.DedupeKept[fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", i)] = k
	}
	if keptGrowth(p, b.m.keptMailboxNames()) == 0 {
		t.Fatal("setup: nothing left to grow")
	}
	measure := func() (conn, contact, used int) {
		b.m.dirty = true
		if err := b.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		return b.m.size.conn[id], b.m.acctContact(id), b.m.stateUsed()
	}
	measure()
	c0, k0, u0 := measure()
	s0, g0 := b.m.stateUsed()-b.m.acct.grows, keptGrowth(p, b.m.keptMailboxNames())
	if b.m.acct.measured.reserved[id] > stateFlatUpkeep {
		t.Fatalf("setup: %d ids of content in the record's reservation", ids)
	}
	for _, k := range p.DedupeKept {
		k.Copy = at
		for _, mb := range []string{b.m.st.Relay.Mailbox, b.m.st.Relay.Old[0].Mailbox} {
			k.addIn(mb, "01JB2Z6V9K3M4N5P6Q7R8S9T0W")
		}
	}
	if n := keptGrowth(p, b.m.keptMailboxNames()); n != 0 {
		t.Fatalf("at their largest, %d still to grow", n)
	}
	c1, k1, u1 := measure()
	if c1 != c0 || k1 != k0 || u1 != u0 {
		t.Fatalf("%d ids grown to their largest: quarter's measure %+d, contact's share %+d, use %+d", ids, c1-c0, k1-k0, u1-u0)
	}
	// The stored use (the unlock's eviction judges it) gains by the growth:
	// kept ids are content in the contact's part, not in its reservation.
	want := g0
	if s1 := b.m.stateUsed() - b.m.acct.grows; s1-s0 != want {
		t.Fatalf("%d ids: the stored use moved %+d when they grew, want %+d", ids, s1-s0, want)
	}
}

// Why no receipt's id is kept past §8.2's window, nor its copies or
// msg_ids within it: a copy of a refused receipt that comes again after it,
// with its own ts or sealed again with a fresh one, is handled again (the
// outcome takes a receipt before the dedupe and the ts window) and changes
// nothing. The member's
// message took refused at the first and its copies ended then; the
// repeat stores no outcome (the feature: a repeat stores nothing), ends
// nothing, audits nothing and tells the member nothing again.
func TestKeptReceiptReplayedPastTheWindowChangesNothing(t *testing.T) {
	f, o := outFx(t)
	_, msg := textMsg(f, o, true)
	deposit(f, nil)
	f.settle()
	rid, _ := envelope.NewULID(f.clk)
	first := f.clk
	receiptAt := func(ts time.Time) {
		f.do(1, func(m *Manager, p *Peer) {
			body := strictjson.NewBuilder().String("message_id", msg).String("receipt", "refused").String("at", envelope.FormatTS(ts)).Bytes()
			m.sealAndQueue(p, &envelope.Inner{ID: rid, Type: "message.receipt", TS: ts, Body: body})
		})
		f.deliver(1, 0, kAny)
	}
	receipt := func() { receiptAt(f.clk) }
	count := func() (audits, notices int) {
		for _, a := range f.m(0).st.Audit {
			if a.Event == "message_refused_for_room" && a.Ref == msg {
				audits++
			}
		}
		for _, a := range f.sink[0].got {
			if a.Kind == NoticeNotDelivered && a.Ref == msg {
				notices++
			}
		}
		return audits, notices
	}
	o.refuse = true
	receipt()
	if a, n := count(); a != 1 || n != 1 || len(o.refused) != 1 {
		t.Fatalf("setup: the refused receipt: audited %d, told %d, asked %d", a, n, len(o.refused))
	}
	o.refuse = false // the feature: a repeat stores nothing
	for range 17 {
		f.advance(24 * time.Hour)
		f.tick(0)
		f.tick(1)
		f.settle()
	}
	f.do(0, func(m *Manager, p *Peer) {
		if _, ok := m.st.SeenInner[p.ID+"|"+rid]; ok {
			t.Fatal("setup: §8.2 still holds the receipt's id")
		}
		if _, ok := p.DedupeKept[rid]; ok {
			t.Fatal("the receipt's id kept past §8.2's window")
		}
	})
	outbox := len(f.m(0).st.Outbox)
	receipt()
	if len(o.refused) != 2 {
		t.Fatalf("the replay did not reach the handler (asked %d)", len(o.refused))
	}
	if a, n := count(); a != 1 || n != 1 || len(f.m(0).st.Outbox) != outbox {
		t.Fatalf("the replay changed something: audited %d, told %d, outbox %d of %d", a, n, len(f.m(0).st.Outbox), outbox)
	}
	// A late copy that keeps its ts runs again too (the outcome takes a
	// receipt before the dedupe and the ts window, §8.2), and changes
	// nothing either.
	receiptAt(first)
	if len(o.refused) != 3 {
		t.Fatalf("the late copy with its own ts did not reach the handler (asked %d)", len(o.refused))
	}
	if a, n := count(); a != 1 || n != 1 || len(f.m(0).st.Outbox) != outbox {
		t.Fatalf("the late copy with its own ts changed something: audited %d, told %d, outbox %d of %d", a, n, len(f.m(0).st.Outbox), outbox)
	}
}

// A clock that jumped ahead and came back: the settled collect it left in
// the future drops nothing, and the next settled collect, earlier by the
// clock, replaces it.
func TestKeptSettledInTheFuture(t *testing.T) {
	r := &MailboxCollect{}
	t0 := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	r.LastMsgID = "g1"
	r.settleCandidate(t0.Add(40*24*time.Hour), []string{"g1"}) // the clock 40 days ahead
	k := &KeptID{At: t0.Add(time.Hour)}                        // processed after it came back
	b := keptMailbox{mailbox: "m", settled: r.Settled, last: r.LastMsgID}
	if !b.keeps(k, t0.Add(17*24*time.Hour)) {
		t.Fatal("a settled collect in the future dropped an id 17 days on")
	}
	d := newDevFixture(t)
	d.withLock(func(m *Manager) {
		m.st.Relay.Collect = *r
		m.keptTicks(t0.Add(time.Hour)) // the clock back: the future one is none
		*r = m.st.Relay.Collect
	})
	if !r.Settled.IsZero() {
		t.Fatalf("a settled time in the future kept: %v", r.Settled)
	}
	r.settleCandidate(t0.Add(2*time.Hour), []string{"g1"})
	if !r.Settled.Equal(t0.Add(2 * time.Hour)) {
		t.Fatalf("settled %v, want the later collect's start", r.Settled)
	}
	b.settled = r.Settled
	if !b.keeps(k, t0.Add(17*24*time.Hour)) {
		t.Fatal("an id processed after the settled collect was dropped")
	}
}

// The keep marks a connection holds past its quarter (gateKeepMarks)
// bound its kept ids too: the oldest mark's id goes with it.
func TestKeptWithinTheKeepMarks(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	p := b.m.st.Connections[firstConn0(b.m)]
	now := b.m.now()
	for i := range gateKeepMarks + 8 {
		id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", i)
		key := p.ID + "|" + id
		b.m.st.SeenInner[key] = now
		b.m.noteKept(p, id, "data.revoked", false, now)
		b.m.gateKeepMark(p.ID, key)
	}
	if n := len(p.DedupeKept); n != gateKeepMarks {
		t.Fatalf("%d kept ids past %d keep marks", n, gateKeepMarks)
	}
	if p.DedupeKept["01JB2Z6V9K3M4N5P6Q7R8S0000"] != nil {
		t.Fatal("the oldest mark's id stayed")
	}
}

// §3.4.2 RK14 step 2 (0.101.8): a kept id is counted with room for two of
// P's mailboxes, so the rotation that adds the second changes no
// contact's measure; only a third live mailbox (a second rotation while
// the old one is still collected, the member's own doing) grows each id
// by one msg_id.
func TestKeptMailboxAddedChangesNoMeasure(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	id := firstConn0(b.m)
	p := b.m.st.Connections[id]
	at := keptAt(b.m.now())
	p.DedupeKept = map[string]*KeptID{}
	const ids = 300
	for i := range ids {
		p.DedupeKept[fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", i)] = &KeptID{At: at}
	}
	measure := func() (conn, contact int) {
		b.m.dirty = true
		if err := b.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		return b.m.size.conn[id], b.m.acctContact(id)
	}
	c1, k1 := measure()
	mb := b.m.st.Relay.Mailbox
	b.m.st.Relay.Old = append(b.m.st.Relay.Old, OldRelayKey{Mailbox: strings.Repeat("o", len(mb))})
	c2, k2 := measure()
	if c2 != c1 || k2 != k1 {
		t.Fatalf("a second mailbox moved the contact's measure: quarter %+d, share %+d", c2-c1, k2-k1)
	}
	b.m.st.Relay.Old = append(b.m.st.Relay.Old, OldRelayKey{Mailbox: strings.Repeat("q", len(mb))})
	c3, _ := measure()
	if want := ids * (keptInGrowth + len(mb) + keptMsgIDLength); c3-c2 != want {
		t.Fatalf("a third mailbox grew the measure by %d, want %d (one msg_id an id)", c3-c2, want)
	}
}

// An id that holds a msg_id under a mailbox no longer live (an old one
// that ended) has its second place already: once only the current mailbox
// is live, it can still gain one msg_id there, and no spare place on top.
func TestKeptSpareNotCountedTwice(t *testing.T) {
	cur, old := strings.Repeat("c", 43), strings.Repeat("o", 43)
	at := keptAt(time.Now())
	p := &Peer{ID: "c1", Kind: KindConnection, DedupeKept: map[string]*KeptID{
		"01JB2Z6V9K3M4N5P6Q7R8S9T0V": {At: at, Copy: at, In: []KeptIn{{Mailbox: old, MsgID: strings.Repeat("0", keptMsgIDLength)}}},
	}}
	if got, want := keptGrowth(p, []string{cur}), keptInGrowth+len(cur)+keptMsgIDLength; got != want {
		t.Fatalf("growth %d, want %d (one msg_id under the current mailbox, no spare)", got, want)
	}
	if got := keptGrowth(p, nil); got != 0 {
		t.Fatalf("with no mailbox at all: growth %d, want 0", got)
	}
}

// Two receipts recorded at the same time, with the same class (a receipt's
// id is its time and class only) are two kept ids: the record is keyed by
// the inner id, so neither is lost, and a copy of either is a copy.
func TestKeptTwoReceiptsSameTimeBothKept(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		a, b := ulidAt(t, now), ulidAt(t, now.Add(time.Millisecond))
		m.noteKept(p, a, "message.receipt", false, now)
		m.noteKept(p, b, "message.receipt", false, now)
		ka, kb := p.DedupeKept[a], p.DedupeKept[b]
		if ka == nil || kb == nil || ka == kb || !ka.At.Equal(kb.At) || ka.Class != keptReceipt || kb.Class != keptReceipt {
			t.Fatalf("two receipts of one time and class: %+v, %+v", ka, kb)
		}
		for _, id := range []string{a, b} {
			if !m.keptDup(p, id, now.Add(time.Second)) {
				t.Fatalf("a copy of receipt %s is not taken for one", id)
			}
		}
	})
}

// §7.5: a keep request past the quarter takes one of its sender's bounded
// keep marks as soon as it is marked, whether or not its handler is
// reached: 200 connection.removed with the credential not ready leave at
// most gateKeepMarks kept ids.
func TestKeptKeepMarkBeforeTheHandler(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7c)
	d.m.mu.Lock()
	d.m.addFeature(&ocFeature{noCred: true})
	d.m.opt.StateLimit = 1 << 20
	before := len(d.m.st.Connections["c1"].DedupeKept)
	d.m.mu.Unlock()
	for range 200 {
		d.m.mu.Lock()
		d.m.size = stateSize{used: 1<<20 + 1, conn: map[string]int{"c1": (1<<20)/4 + 1}} // past L and its quarter, within the reserves
		delete(d.m.buckets, "c1")
		d.m.mu.Unlock()
		if err := d.batch([]Message{d.connMsg(t, td, "connection.removed", `{}`)}); err != nil {
			t.Fatal(err)
		}
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	if p == nil {
		t.Fatal("setup: the connection went (the credential should keep the handler from running)")
	}
	if n := len(p.DedupeKept) - before; n > gateKeepMarks || n == 0 {
		t.Fatalf("%d kept ids from 200 withdrawals past the quarter, want 1..%d", n, gateKeepMarks)
	}
	if n := len(d.m.st.KeepMarks["c1"]); n != gateKeepMarks {
		t.Fatalf("%d keep marks, want %d", n, gateKeepMarks)
	}
}

// §3.4.2 RK14 step 2: a kept id takes the class the gate decided for its
// message, which for an answer goes by its re, not only by its type, both
// ways round: an answer to one of the vault's requests is reserve class
// whatever its type, and a reserve type whose re names none is content.
func TestKeptClassIsTheGates(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections[td.peer.ID]
	now := d.m.now()
	if d.m.requests == nil {
		d.m.requests = map[string]string{}
	}
	d.m.requests["REQ1"] = p.ID
	rs := &revokeSink{held: map[string]bool{"g1": true}}
	d.m.addFeature(rs)
	for i, tc := range []struct {
		typ, re string
		want    int
		body    string
	}{
		{"data.revoked", "", keptReserve, `{"grant_id":"g1"}`}, // a matched withdrawal
		{"data.value", "REQ1", keptReserve, ""},                // an answer the vault asked for
		{"connection.removed", "NOPE", keptRest, ""},           // a re that names nothing
		{"data.value", "", keptRest, ""},                       // content
		{"connection.removed", "", keptReserve, ""},            // a keep request
		{"message.receipt", "", keptReceipt, ""},               // a receipt
	} {
		d.m.gateKept, d.m.gateKeptSet = 0, false
		id := ulidAt(t, now.Add(time.Duration(i)*time.Millisecond))
		body := tc.body
		if body == "" {
			body = `{}`
		}
		in := &envelope.Inner{ID: id, Type: tc.typ, Re: tc.re, TS: now, Body: []byte(body)}
		if disp, done := d.m.gateIn(p, in, d.m.registry[tc.typ], make([]byte, 100), false, now); done {
			t.Fatalf("%s re %q: not admitted (%v)", tc.typ, tc.re, disp)
		}
		if !d.m.gateKeptSet || d.m.gateKept != tc.want {
			t.Fatalf("%s re %q: the gate decided class %d (set %v), want %d", tc.typ, tc.re, d.m.gateKept, d.m.gateKeptSet, tc.want)
		}
		if got, want := d.m.gateCharge, d.m.stateInCost(make([]byte, 100))+d.m.keptCostOf(id, tc.want); got != want {
			t.Fatalf("%s re %q: the door took %d, want the message and its id of class %d, %d", tc.typ, tc.re, got, tc.want, want)
		}
		d.m.markSeen(p, p.ID+"|"+id, id, tc.typ, now)
		if k := p.DedupeKept[id]; k == nil || k.Class != tc.want {
			t.Fatalf("%s re %q: kept as %+v, want class %d", tc.typ, tc.re, k, tc.want)
		}
	}
}

// §7.5: a connection's keep request past its quarter, the vault not full,
// keeps no relay msg_id mark beside its bounded inner mark, whether or not
// its handler is reached.
func TestKeptKeepMarkLeavesNoRelayMark(t *testing.T) {
	for _, ready := range []bool{false, true} {
		d := newDevFixture(t)
		td := d.asConnection(t, "c1", 0x7e)
		d.m.mu.Lock()
		if !ready {
			d.m.addFeature(&ocFeature{noCred: true})
		}
		d.m.opt.StateLimit = 1 << 20
		d.m.size = stateSize{used: 1 << 10, conn: map[string]int{"c1": (1<<20)/4 + 1}} // its quarter, not the vault
		d.m.mu.Unlock()
		msg := d.connMsg(t, td, "connection.removed", `{}`)
		if err := d.batch([]Message{msg}); err != nil {
			t.Fatal(err)
		}
		d.m.mu.Lock()
		_, marked := d.m.st.SeenMsgIDs[msg.MsgID]
		n := len(d.m.st.KeepMarks["c1"])
		d.m.mu.Unlock()
		if marked || !ready && n != 1 { // reached, the removal takes its marks with the connection
			t.Fatalf("handler reached %v: relay mark kept %v, keep marks %d (want none, 1)", ready, marked, n)
		}
	}
}

// §7.5: past the reserves too, a keep request runs without any mark: no
// inner mark, no kept id, no keep mark, no relay mark, no kept answer (a
// copy runs it again, which each keep type is safe to).
func TestKeptKeepPastTheReservesLeavesNothing(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7f)
	d.m.mu.Lock()
	d.m.addFeature(&ocFeature{noCred: true})
	d.m.opt.StateLimit = 1 << 20
	before := countsOf(d.m)
	kept := len(d.m.st.Connections["c1"].DedupeKept)
	d.m.mu.Unlock()
	for i := range 50 {
		d.m.mu.Lock()
		used := 1<<20 + stateAllReserve + 1 // past L and the shared reserve: no relay mark is made at all
		if i%2 == 1 {
			used = 1 << 10 // the vault not full, the contact past its own reserve: the relay mark is taken back
		}
		d.m.size = stateSize{used: used, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
		delete(d.m.buckets, "c1")
		d.m.mu.Unlock()
		msg := d.connMsg(t, td, "connection.removed", `{}`)
		if err := d.batch([]Message{msg}); err != nil {
			t.Fatal(err)
		}
		d.m.mu.Lock()
		_, marked := d.m.st.SeenMsgIDs[msg.MsgID]
		d.m.mu.Unlock()
		if marked {
			t.Fatal("past the reserves: a relay mark kept")
		}
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if after := countsOf(d.m); after.inner != before.inner || after.keep != before.keep {
		t.Fatalf("past the reserves: marks %+v -> %+v", before, after)
	}
	if n := len(d.m.st.Connections["c1"].DedupeKept); n != kept || len(d.m.st.KeepMarks["c1"]) != 0 {
		t.Fatalf("past the reserves: %d kept ids (from %d), %d keep marks", n, kept, len(d.m.st.KeepMarks["c1"]))
	}
}

// A keep request run without a mark leaves nothing for the next message:
// the gate decides each message's marks afresh, so a contact's ordinary
// message after it, in the same batch, is marked as always.
func TestKeepNoMarkIsThatMessagesOnly(t *testing.T) {
	d := newDevFixture(t)
	full := d.asConnection(t, "c1", 0x71)
	other := d.asConnection(t, "c2", 0x72)
	d.m.mu.Lock()
	d.m.addFeature(&ocFeature{noCred: true})
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1 << 10, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}} // c1 past its own reserve
	d.m.mu.Unlock()
	keep := d.connMsg(t, full, "connection.removed", `{}`)
	next := d.connMsg(t, other, "message.receipt", `{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)
	if err := d.batch([]Message{keep, next}); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if _, ok := d.m.st.SeenMsgIDs[keep.MsgID]; ok {
		t.Fatal("setup: the keep request past the reserves kept its relay mark")
	}
	if _, ok := d.m.st.SeenMsgIDs[next.MsgID]; !ok {
		t.Fatal("the next contact's message, after a keep request run without a mark, has no relay mark")
	}
}
