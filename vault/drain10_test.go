package vault

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// handOffOne is a rotated fixture whose collector was dropped holding one
// message (of the current mailbox, or of the old one), with no collector
// yet; set changes the state first.
func handOffOne(t *testing.T, fromOld bool, set func(m *Manager)) (*rotFx, string) {
	t.Helper()
	fx, old, cur := rotated(t)
	mb := cur
	if fromOld {
		mb = old
	}
	fx.do(func(m *Manager) {
		set(m)
		p := &collectPart{mailbox: mb, c: &fakeCollector{}, main: !fromOld}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01H"}, part: p, at: m.now()}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	return fx, cur
}

func seen(fx *rotFx, id string) bool {
	var ok bool
	fx.do(func(m *Manager) { _, ok = m.st.SeenMsgIDs[id] })
	return ok
}

// With no collector, a held message waits until every mailbox still in
// the set (as rotationCollector judges it) other than its own is collected
// past it; with no other, it is processed at once. The dropped collector
// here was collected past nothing.
func TestHandOffWaitsForTheOtherMailboxesInTheSet(t *testing.T) {
	for _, c := range []struct {
		name    string
		fromOld bool
		set     func(m *Manager)
		wait    bool
	}{
		{"both collected", false, func(m *Manager) {}, true},
		{"the old one stopped", false, func(m *Manager) { m.st.Relay.Old[0].Collect.Stopped = m.now() }, false},
		{"the old one's stop due", false, func(m *Manager) { m.st.Relay.Old[0].Anchor = m.now().Add(-OldMailboxStop) }, false},
		{"the old one's stop due in a second", false, func(m *Manager) { m.st.Relay.Old[0].Anchor = m.now().Add(time.Second - OldMailboxStop) }, true},
		{"the current one's collects ended, from it", false, func(m *Manager) { m.st.Relay.Collect.Stopped = m.now() }, true},
		{"the current one's collects ended, from the old one", true, func(m *Manager) { m.st.Relay.Collect.Stopped = m.now() }, false},
		{"the old one stopped, from it", true, func(m *Manager) { m.st.Relay.Old[0].Collect.Stopped = m.now() }, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, _ := handOffOne(t, c.fromOld, c.set)
			if err := fx.m.handOff(context.Background()); err != nil {
				t.Fatal(err)
			}
			if seen(fx, "01H") == c.wait {
				t.Fatalf("processed %v, want waiting %v", seen(fx, "01H"), c.wait)
			}
		})
	}
}

// When the next collector cannot be made, what can go on without it is
// processed all the same (handOff after getCollector's failure).
func TestHandOffWhenNoCollectorCanBeMade(t *testing.T) {
	fx, _ := handOffOne(t, false, func(m *Manager) { m.st.Relay.Old[0].Collect.Stopped = m.now() })
	fx.w.mu.Lock()
	fx.w.openErr = errors.New("no stream")
	fx.w.mu.Unlock()
	if _, err := fx.m.Step(context.Background()); err == nil {
		t.Fatal("setup: the collector was made")
	}
	if !seen(fx, "01H") {
		t.Fatal("the dropped collector's message waited for a collector that could not be made")
	}
}

// The next collector adopts everything a dropped one held, those of a
// mailbox that left the set too (under a part that is gone, through the
// dropped part's collector, which the new collector now closes): nothing
// is processed before an earlier message held behind a mailbox's
// collected-to, and the order holds across them (§3.4.1 "Order of
// processing").
func TestAdoptKeepsTheOrderWithAMailboxThatLeft(t *testing.T) {
	t0 := testNow().UTC()
	curC, leftC, liveGoneC := &fakeCollector{}, &closeCount{}, &fakeCollector{}
	keep := &collectPart{mailbox: "cur", c: curC, main: true}
	left := &collectPart{mailbox: "left", c: leftC}
	dropped := &multiCollector{parts: []*collectPart{left, keep}, from: map[string]*collectPart{},
		held: []heldMsg{
			{msg: Message{MsgID: "01A"}, part: keep, at: t0.Add(1 * time.Second)},
			{msg: Message{MsgID: "01B"}, part: left, at: t0.Add(2 * time.Second)},
		}}
	dropped.from["01A"], dropped.from["01B"] = keep, left
	newCur := &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true}
	// A part of the new collector for "left" that is gone already is not
	// the ack route of the dropped one's messages.
	liveGone := &collectPart{mailbox: "left", c: liveGoneC, gone: true}
	live := &multiCollector{parts: []*collectPart{liveGone, newCur}, from: map[string]*collectPart{}, now: testNow}
	live.adopt(dropped)
	if dropped.holds() || len(dropped.from) != 0 {
		t.Fatal("the dropped collector still holds messages")
	}
	// 01A's own mailbox is the only one in the set: it goes; 01B waits
	// for the current mailbox.
	if got := live.release(); len(got) != 1 || got[0].MsgID != "01A" {
		t.Fatalf("released %v, want 01A alone", got)
	}
	newCur.to = t0.Add(time.Minute)
	if got := live.release(); len(got) != 1 || got[0].MsgID != "01B" {
		t.Fatalf("released %v, want 01B", got)
	}
	for _, id := range []string{"01A", "01B"} {
		if err := live.Ack(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	if newCur.c.(*fakeCollector).acked[0] != "01A" || len(leftC.acked) != 1 || leftC.acked[0] != "01B" || len(liveGoneC.acked) != 0 {
		t.Fatal("not acked through each message's own mailbox's collector")
	}
	_ = dropped.Close()
	if leftC.closed != 0 {
		t.Fatal("the lent collector was closed with the dropped one")
	}
	_ = live.Close()
	if leftC.closed != 1 {
		t.Fatalf("the lent collector closed %d times with the new one", leftC.closed)
	}
}

type closeCount struct {
	fakeCollector
	closed int
}

func (c *closeCount) Close() error { c.closed++; return nil }

// A hand-off batch is at most a batch.
func TestReleaseAllIsAtMostABatch(t *testing.T) {
	p := &collectPart{mailbox: "left", c: &fakeCollector{}}
	mc := &multiCollector{from: map[string]*collectPart{}}
	for i := range MaxBatch + 1 {
		mc.held = append(mc.held, heldMsg{msg: Message{MsgID: fmt.Sprintf("m%04d", i)}, part: p})
	}
	if n := len(mc.releaseAll()); n != MaxBatch {
		t.Fatalf("released %d", n)
	}
	if !mc.holdsID(fmt.Sprintf("m%04d", MaxBatch)) {
		t.Fatal("the rest was not kept")
	}
}

// A real collect's batch that drained its mailboxes counts as the first
// drain even when its collector was dropped while it collected: only a
// hand-off's own batch does not. (One that still holds a message drained
// nothing yet: TestFirstDrainOfSeveralNeedsEveryMailboxDrained.)
func TestDroppedCollectorsOwnBatchIsADrain(t *testing.T) {
	fx := inS1Fx(t)
	var mc *multiCollector
	fx.do(func(m *Manager) {
		p := &collectPart{mailbox: m.st.Relay.Mailbox, c: &fakeCollector{}}
		mc = &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now,
			collected: true, drainedRound: true}
		m.collector, m.handoffs, m.drainedOnce = nil, nil, false
	})
	if err := fx.m.ProcessBatch(context.Background(), mc, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !m.drainedOnce {
			t.Fatal("a real collect's short batch did not count as the first drain")
		}
	})
}

// An adopted message of a mailbox that left the set keeps its obligation
// while the collector that adopted it holds it: the vault still has its
// bytes (0.100.7 §12.2).
func TestAdoptedMessageKeepsItsObligation(t *testing.T) {
	fx, _, cur := rotated(t)
	fx.do(func(m *Manager) {
		now := m.now()
		main := &collectPart{mailbox: cur, c: &fakeCollector{}, main: true, to: now}
		gone := &collectPart{mailbox: "left-mb", c: &fakeCollector{}, gone: true}
		live := &multiCollector{parts: []*collectPart{gone, main}, from: map[string]*collectPart{"01G": gone}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01G"}, part: gone, at: now}}}
		m.collector = live
		m.noteObl(Message{MsgID: "01G", DepositedAt: now.Format(time.RFC3339Nano)}, "left-mb", true)
		m.noteObl(Message{MsgID: "01R", DepositedAt: now.Format(time.RFC3339Nano)}, "left-mb", true)
		m.sweepObligations(live, now)
		if _, ok := m.obls["01G"]; !ok {
			t.Fatal("the adopted message's obligation was retired while its bytes are held")
		}
		if _, ok := m.obls["01R"]; ok {
			t.Fatal("setup: a message of the left mailbox held by nobody was not retired")
		}
	})
}

// A message of a stopped old mailbox waits behind the lone current
// mailbox until it is collected past it, with no collector (judged on the
// dropped collector's collected-to) and with a lone collector, which is
// then one of several holding it; the current mailbox's later message
// waits behind it.
func TestStoppedMailboxsMessageWaitsBehindTheLoneCurrent(t *testing.T) {
	t.Run("no collector", func(t *testing.T) {
		fx, old, cur := rotated(t)
		var curPart *collectPart
		var at time.Time
		fx.do(func(m *Manager) {
			m.st.Relay.Old[0].Collect.Stopped = m.now()
			at = m.now().Add(-30 * time.Second)
			oldPart := &collectPart{mailbox: old, c: &fakeCollector{}}
			curPart = &collectPart{mailbox: cur, c: &fakeCollector{}, main: true, to: at.Add(-time.Second)}
			mc := &multiCollector{parts: []*collectPart{oldPart, curPart}, from: map[string]*collectPart{}, now: m.now,
				held: []heldMsg{{msg: Message{MsgID: "01X"}, part: oldPart, at: at}}}
			m.collector, m.handoffs = nil, []*multiCollector{mc}
		})
		if err := fx.m.handOff(context.Background()); err != nil {
			t.Fatal(err)
		}
		if seen(fx, "01X") {
			t.Fatal("processed before the current mailbox was collected past it")
		}
		fx.do(func(m *Manager) { curPart.to = at })
		if err := fx.m.handOff(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !seen(fx, "01X") {
			t.Fatal("not processed once the current mailbox was collected past it")
		}
	})
	t.Run("a lone collector", func(t *testing.T) {
		fx, old, cur := rotated(t)
		oldC := &fakeCollector{}
		fx.do(func(m *Manager) {
			m.st.Relay.Old[0].Collect.Stopped = m.now()
			oldPart := &collectPart{mailbox: old, c: oldC}
			mc := &multiCollector{parts: []*collectPart{oldPart}, from: map[string]*collectPart{"01X": oldPart}, now: m.now,
				held: []heldMsg{{msg: Message{MsgID: "01X"}, part: oldPart, at: m.now().Add(-30 * time.Second)}}}
			m.collector, m.handoffs = nil, []*multiCollector{mc}
		})
		fx.w.put(cur, "01C", fx.clk.Add(-20*time.Second), []byte("x"))
		if n := fx.step(); n != 0 {
			t.Fatalf("processed %d before the current mailbox was collected past the held message", n)
		}
		fx.do(func(m *Manager) {
			if _, ok := m.collector.(*multiCollector); !ok {
				t.Fatalf("the lone collector is a %T while a dropped collector's message waits", m.collector)
			}
		})
		fx.setClk(fx.clk.Add(2 * time.Minute))
		if n := fx.step(); n != 2 || !seen(fx, "01X") || !seen(fx, "01C") {
			t.Fatalf("processed %d once collected past them", n)
		}
		if len(oldC.acked) != 1 || oldC.acked[0] != "01X" {
			t.Fatalf("the stopped mailbox's message acked %v", oldC.acked)
		}
	})
}

// With the current mailbox's collects ended and one old mailbox left, a
// held message of that survivor goes in the next batch: no other mailbox
// holds it back, with a collector of it or with none.
func TestSoleSurvivorsMessageGoesAtOnce(t *testing.T) {
	for _, none := range []bool{true, false} {
		t.Run(fmt.Sprintf("no collector %v", none), func(t *testing.T) {
			fx, old, _ := rotated(t)
			fx.do(func(m *Manager) {
				m.st.Relay.Collect.Stopped = m.now()
				p := &collectPart{mailbox: old, c: &fakeCollector{}}
				mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{"01Y": p}, now: m.now,
					held: []heldMsg{{msg: Message{MsgID: "01Y"}, part: p, at: m.now().Add(-30 * time.Second)}}}
				m.collector, m.handoffs = nil, []*multiCollector{mc}
			})
			if none {
				if err := fx.m.handOff(context.Background()); err != nil {
					t.Fatal(err)
				}
			} else if n := fx.step(); n != 1 {
				t.Fatalf("processed %d", n)
			}
			if !seen(fx, "01Y") {
				t.Fatal("the sole survivor's message waited")
			}
		})
	}
}

// A hand-off batch that replaces the collector (a rotation, a new set)
// ends the step: the retired collector is not polled after it.
func TestHandOffBatchReplacingTheCollectorEndsTheStep(t *testing.T) {
	fx, _, cur := rotated(t)
	fired := false
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false // one mailbox: the hand-off goes at once
		p := &collectPart{mailbox: cur, c: &fakeCollector{}}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{"01R": p}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01R"}, part: p}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
		m.opt.Hooks.AfterFlush = func() error {
			if !fired {
				fired = true
				m.resetCollector() // with m.mu held, as a rotation's
			}
			return nil
		}
	})
	before, _ := fx.worldLog()
	if n := fx.step(); n != 0 {
		t.Fatalf("collected %d", n)
	}
	after, _ := fx.worldLog()
	if !fired || !seen(fx, "01R") {
		t.Fatal("setup: the hand-off batch did not run")
	}
	if len(after) != len(before) {
		t.Fatalf("the retired collector was polled after the hand-off: %v", after[len(before):])
	}
}

// adopt takes a message the new collector already holds (a redelivery it
// collected first) once.
func TestAdoptTakesAHeldMessageOnce(t *testing.T) {
	p := &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true}
	live := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{"01D": p}, now: testNow,
		held: []heldMsg{{msg: Message{MsgID: "01D"}, part: p}}}
	q := &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true}
	dropped := &multiCollector{parts: []*collectPart{q}, from: map[string]*collectPart{"01D": q},
		held: []heldMsg{{msg: Message{MsgID: "01D"}, part: q}}}
	live.adopt(dropped)
	if got := live.releaseAll(); len(got) != 1 {
		t.Fatalf("held %d copies", len(got))
	}
}

// partNexter is a collector whose Next runs f, and which records whether
// it was closed by the time its Next ran.
type partNexter struct {
	closeCount
	f            func()
	closedAtNext int
}

func (c *partNexter) Next(context.Context) ([]Message, error) {
	c.closedAtNext = c.closed
	if c.f != nil {
		c.f()
	}
	return nil, nil
}

// A collector dropped while Step collects with it (a mailbox gone, a
// rotation) is not closed before Next is done with it: Step closes it
// after.
func TestCollectorDroppedMidCollectClosedAfter(t *testing.T) {
	fx, _, cur := rotated(t)
	first, second := &partNexter{}, &partNexter{}
	first.f = func() {
		fx.m.mu.Lock()
		fx.m.dropCollector()
		fx.m.mu.Unlock()
	}
	fx.do(func(m *Manager) {
		m.collector = &multiCollector{from: map[string]*collectPart{}, now: m.now, parts: []*collectPart{
			{mailbox: cur, c: first, main: true}, {mailbox: cur, c: second, main: true}}}
		m.handoffs = nil
	})
	fx.step()
	if second.closedAtNext != 0 {
		t.Fatal("closed while Next was still collecting with it")
	}
	if first.closed != 1 || second.closed != 1 {
		t.Fatalf("closed %d, %d times after Next", first.closed, second.closed)
	}
}

// A handed message is not held back by its own mailbox, with others in
// the set; one collected here is, unless its mailbox is the set alone.
func TestReleaseExemptsItsOwnMailbox(t *testing.T) {
	at := testNow().UTC()
	parts := func() (a, b *collectPart) {
		return &collectPart{mailbox: "A", c: &fakeCollector{}, to: at.Add(-time.Second)},
			&collectPart{mailbox: "B", c: &fakeCollector{}, main: true, to: at}
	}
	a, b := parts()
	live := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: testNow}
	da := &collectPart{mailbox: "A", c: &fakeCollector{}}
	live.adopt(&multiCollector{parts: []*collectPart{da}, from: map[string]*collectPart{"01H": da},
		held: []heldMsg{{msg: Message{MsgID: "01H"}, part: da, at: at}}})
	if got := live.release(); len(got) != 1 {
		t.Fatal("a handed message was held back by its own mailbox")
	}
	a, b = parts()
	fresh := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{},
		held: []heldMsg{{msg: Message{MsgID: "01F"}, part: a, at: at}}}
	if got := fresh.release(); len(got) != 0 {
		t.Fatal("a message collected here was not held back by its own mailbox")
	}
	a, _ = parts()
	alone := &multiCollector{parts: []*collectPart{a}, from: map[string]*collectPart{},
		held: []heldMsg{{msg: Message{MsgID: "01F"}, part: a, at: at}}}
	if got := alone.release(); len(got) != 1 {
		t.Fatal("a set of one held its own message back")
	}
}

// With no collector, a message waits for the earliest collected-to of the
// other mailboxes in the set.
func TestHandOffWaitsForTheEarliestOther(t *testing.T) {
	fx, old, cur := rotated(t)
	fx.do(func(m *Manager) {
		at := m.now().Add(-time.Minute)
		left := &collectPart{mailbox: "left-mb", c: &fakeCollector{}}
		mc := &multiCollector{from: map[string]*collectPart{}, now: m.now, parts: []*collectPart{left,
			{mailbox: old, c: &fakeCollector{}, to: at.Add(-time.Second)},
			{mailbox: cur, c: &fakeCollector{}, main: true, to: at.Add(time.Hour)}},
			held: []heldMsg{{msg: Message{MsgID: "01E"}, part: left, at: at}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen(fx, "01E") {
		t.Fatal("processed while the old mailbox is not collected past it")
	}
}

// adopt carries the dropped collector's collected-to of each mailbox to
// the new collector's part for it (never back).
func TestAdoptCarriesCollectedTo(t *testing.T) {
	at := testNow().UTC()
	o := &collectPart{mailbox: "O", c: &fakeCollector{}}
	c := &collectPart{mailbox: "C", c: &fakeCollector{}, main: true, to: at.Add(time.Hour)}
	live := &multiCollector{parts: []*collectPart{o, c}, from: map[string]*collectPart{}, now: testNow}
	live.adopt(&multiCollector{from: map[string]*collectPart{}, parts: []*collectPart{
		{mailbox: "O", c: &fakeCollector{}, to: at}, {mailbox: "C", c: &fakeCollector{}, main: true, to: at},
		{mailbox: "O", c: &fakeCollector{}, gone: true}}}) // a part lent to it: the latest collected-to counts
	if !o.to.Equal(at) || !c.to.Equal(at.Add(time.Hour)) {
		t.Fatalf("collected-to O %v, C %v", o.to, c.to)
	}
}

// No stream while a dropped collector's messages wait, in handoffs or
// adopted: a stream's collected-to never moves, and they would wait for
// good.
func TestNoStreamWhileHandedMessagesWait(t *testing.T) {
	fx, _, cur := rotated(t)
	fx.do(func(m *Manager) {
		m.opt.WebSocket, m.unlockDrain = true, true
		m.st.Relay.Old[0].Collect.Stopped = m.now()
		m.collector, m.handoffs = nil, nil
		if !m.wantStream() {
			t.Fatal("setup: no stream wanted")
		}
		p := &collectPart{mailbox: "left-mb", c: &fakeCollector{}}
		held := func() []heldMsg { return []heldMsg{{msg: Message{MsgID: "01W"}, part: p}} }
		m.handoffs = []*multiCollector{{parts: []*collectPart{p}, from: map[string]*collectPart{}, held: held()}}
		if m.wantStream() {
			t.Fatal("a stream while a dropped collector holds messages")
		}
		m.handoffs = nil
		live := &multiCollector{parts: []*collectPart{{mailbox: cur, c: &fakeCollector{}, main: true}}, from: map[string]*collectPart{}}
		live.adopt(&multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, held: held()})
		m.collector = live
		if m.wantStream() {
			t.Fatal("a stream while the collector holds adopted messages")
		}
	})
}

// A lock while Step collects closes the collector once (the lock's), and
// Step leaves what the lock cleared alone.
func TestLockDuringNextClosesOnce(t *testing.T) {
	fx, _, cur := rotated(t)
	p := &partNexter{}
	p.f = func() { _ = fx.m.Lock(context.Background()) }
	fx.do(func(m *Manager) {
		m.collector = &multiCollector{from: map[string]*collectPart{}, now: m.now,
			parts: []*collectPart{{mailbox: cur, c: p, main: true}}}
		m.handoffs = nil
	})
	_, _ = fx.m.Step(context.Background())
	if p.closed != 1 {
		t.Fatalf("closed %d times", p.closed)
	}
}

// ackRecorder is a lone collector that gives one message, runs f during
// its Next, and records whether it was closed when acked.
type ackRecorder struct {
	closeCount
	f            func()
	given        bool
	closedAtAcks []int
}

func (c *ackRecorder) Next(context.Context) ([]Message, error) {
	if c.f != nil {
		c.f()
	}
	if c.given {
		return nil, nil
	}
	c.given = true
	return []Message{{MsgID: "01Q", Payload: []byte("not a message")}}, nil
}

func (c *ackRecorder) Ack(ctx context.Context, id string) error {
	c.closedAtAcks = append(c.closedAtAcks, c.closed)
	return c.closeCount.Ack(ctx, id)
}

// A collector dropped while it collected is closed after its batch is
// acked, not before.
func TestDroppedMidCollectClosedAfterItsAcks(t *testing.T) {
	fx, _, _ := rotated(t)
	c := &ackRecorder{}
	c.f = func() {
		fx.m.mu.Lock()
		fx.m.dropCollector()
		fx.m.mu.Unlock()
	}
	fx.do(func(m *Manager) { m.collector, m.handoffs = c, nil })
	_, _ = fx.m.Step(context.Background())
	if len(c.closedAtAcks) == 0 {
		t.Fatal("setup: the batch was not acked")
	}
	if c.closedAtAcks[0] != 0 || c.closed != 1 {
		t.Fatalf("closed %v at its acks, %d in all", c.closedAtAcks, c.closed)
	}
}

// A collector dropped while Step collects with it, then a lock in the same
// Next: the lock closes it once.
func TestDropThenLockDuringNextClosesOnce(t *testing.T) {
	fx, _, cur := rotated(t)
	p := &partNexter{}
	p.f = func() {
		fx.m.mu.Lock()
		fx.m.dropCollector()
		fx.m.mu.Unlock()
		_ = fx.m.Lock(context.Background())
	}
	fx.do(func(m *Manager) {
		m.collector = &multiCollector{from: map[string]*collectPart{}, now: m.now,
			parts: []*collectPart{{mailbox: cur, c: p, main: true}}}
		m.handoffs = nil
	})
	_, _ = fx.m.Step(context.Background())
	if p.closed != 1 {
		t.Fatalf("closed %d times", p.closed)
	}
}
