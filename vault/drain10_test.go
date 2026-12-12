package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

// handOffOne is a rotated fixture whose collector was dropped holding one
// message of the current mailbox, with no collector yet; set changes the
// state first.
func handOffOne(t *testing.T, set func(m *Manager)) (*rotFx, string) {
	t.Helper()
	fx, _, cur := rotated(t)
	fx.do(func(m *Manager) {
		set(m)
		p := &collectPart{mailbox: cur, c: &fakeCollector{}, main: true}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01H"}, part: p}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	return fx, cur
}

func seen(fx *rotFx, id string) bool {
	var ok bool
	fx.do(func(m *Manager) { _, ok = m.st.SeenMsgIDs[id] })
	return ok
}

// With no collector yet, a message waits only for a collector of several
// mailboxes: the set the next one would collect, as rotationCollector
// judges it. With one mailbox left (the old one's collects stopped, or its
// stop due, or the current one's collects ended) it is processed at once.
func TestHandOffWaitsOnlyForASetOfSeveral(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(m *Manager)
		wait bool
	}{
		{"both collected", func(m *Manager) {}, true},
		{"the old one stopped", func(m *Manager) { m.st.Relay.Old[0].Collect.Stopped = m.now() }, false},
		{"the old one's stop due", func(m *Manager) { m.st.Relay.Old[0].Anchor = m.now().Add(-OldMailboxStop) }, false},
		{"the old one's stop due in a second", func(m *Manager) { m.st.Relay.Old[0].Anchor = m.now().Add(time.Second - OldMailboxStop) }, true},
		{"the current one's collects ended", func(m *Manager) { m.st.Relay.Collect.Stopped = m.now() }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, _ := handOffOne(t, c.set)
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
	fx, _ := handOffOne(t, func(m *Manager) { m.st.Relay.Old[0].Collect.Stopped = m.now() })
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
	if got := live.release(); len(got) != 0 {
		t.Fatalf("released %v before the current mailbox was collected past them", got)
	}
	newCur.to = t0.Add(time.Minute)
	got := live.release()
	if len(got) != 2 || got[0].MsgID != "01A" || got[1].MsgID != "01B" {
		t.Fatalf("released %v, want 01A then 01B", got)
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

// A real collect's batch counts as the first drain even when its
// collector was dropped while it collected and waits to be handed off:
// only a hand-off's own batch does not.
func TestDroppedCollectorsOwnBatchIsADrain(t *testing.T) {
	fx := inS1Fx(t)
	var mc *multiCollector
	fx.do(func(m *Manager) {
		p := &collectPart{mailbox: m.st.Relay.Mailbox, c: &fakeCollector{}}
		mc = &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now, collected: true,
			held: []heldMsg{{msg: Message{MsgID: "01Z"}, part: p}}}
		m.collector, m.handoffs, m.drainedOnce = nil, []*multiCollector{mc}, false
	})
	if err := fx.m.ProcessBatch(context.Background(), mc, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !m.drainedOnce || !slices.Contains(m.handoffs, mc) {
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
		m.noteObl(Message{MsgID: "01G", DepositedAt: now.Format(time.RFC3339Nano)}, "left-mb")
		m.noteObl(Message{MsgID: "01R", DepositedAt: now.Format(time.RFC3339Nano)}, "left-mb")
		m.sweepObligations(live, now)
		if _, ok := m.obls["01G"]; !ok {
			t.Fatal("the adopted message's obligation was retired while its bytes are held")
		}
		if _, ok := m.obls["01R"]; ok {
			t.Fatal("setup: a message of the left mailbox held by nobody was not retired")
		}
	})
}
