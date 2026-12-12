package vault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A dropped collector's held messages keep their place across mailboxes
// (§3.4.1 "Order of processing"): after an ordinary poll failure of the
// current mailbox drops the collector, the next one adopts what it held
// from the mailboxes it collects, so a message is not processed before
// an earlier one in a mailbox not yet collected past it (as a
// superseding relay.address.update would be). Acks go through the new
// collector to the message's own mailbox.
func TestDroppedCollectorsHeldKeepTheirPlace(t *testing.T) {
	fx, old, cur := rotated(t)
	t0 := fx.clk.Add(-10 * time.Minute)
	setErr := func(mb string, err error) {
		fx.w.mu.Lock()
		defer fx.w.mu.Unlock()
		if err == nil {
			delete(fx.w.collectErr, mb)
		} else {
			fx.w.collectErr[mb] = err
		}
	}
	setErr(old, errors.New("poll failed"))
	fx.w.put(cur, "01X", t0.Add(5*time.Second), []byte("x"))
	if n := fx.step(); n != 0 {
		t.Fatalf("setup: processed %d while the old mailbox is not collected", n)
	}
	setErr(cur, errors.New("poll failed")) // the main part fails: the collector is dropped, holding 01X
	if _, err := fx.m.Step(context.Background()); err == nil {
		t.Fatal("setup: the current mailbox's collect did not fail")
	}
	fx.do(func(m *Manager) {
		if len(m.handoffs) != 1 || m.collector != nil {
			t.Fatalf("setup: handed off %d, collector %T", len(m.handoffs), m.collector)
		}
	})
	setErr(cur, nil)
	fx.step()
	if _, acks := fx.worldLog(); len(acks) != 0 {
		t.Fatalf("processed before the old mailbox was collected past it: acks %v", acks)
	}
	fx.do(func(m *Manager) {
		mc, ok := m.collector.(*multiCollector)
		if !ok || !mc.holdsID("01X") || len(m.handoffs) != 0 {
			t.Fatalf("not adopted: collector %T, handed off %d", m.collector, len(m.handoffs))
		}
		mc.mu.Lock()
		p := mc.from["01X"]
		mc.mu.Unlock()
		if p == nil || p.mailbox != cur || !slices.Contains(mc.parts, p) || p.gone {
			t.Fatal("the adopted message is not acked through the new collector's part for its mailbox")
		}
	})
	fx.w.put(old, "01U", t0.Add(1*time.Second), []byte("x")) // earlier, in the mailbox not yet collected
	setErr(old, nil)
	if n := fx.step(); n != 2 {
		t.Fatalf("processed %d once collected past it", n)
	}
	if _, acks := fx.worldLog(); strings.Join(acks, ",") != old+"/01U,"+cur+"/01X" {
		t.Fatalf("acks %v: not in deposit order, or not to each message's mailbox", acks)
	}
}

// With no collector yet, a dropped collector's messages are processed in
// order up to the first from a mailbox the next collector will collect:
// that one waits for it, and so does every later one, also of a mailbox
// that left the set.
func TestHandOffWaitsOnlyForMailboxesStillCollected(t *testing.T) {
	fx, old, cur := rotated(t)
	t0 := testNow().UTC()
	fx.do(func(m *Manager) {
		keep := &collectPart{mailbox: cur, c: &fakeCollector{}, main: true}
		left := &collectPart{mailbox: "left-mb", c: &fakeCollector{}}
		mc := &multiCollector{parts: []*collectPart{left, keep}, from: map[string]*collectPart{}, now: m.now,
			held: []heldMsg{
				{msg: Message{MsgID: "01M"}, part: left, at: t0.Add(3 * time.Second)},
				{msg: Message{MsgID: "01K"}, part: keep, at: t0.Add(2 * time.Second)},
				{msg: Message{MsgID: "01L"}, part: left, at: t0.Add(1 * time.Second)},
			}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
		if !m.multiSet()[old] || !m.multiSet()[cur] {
			t.Fatalf("setup: set %v", m.multiSet())
		}
	})
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if _, seen := m.st.SeenMsgIDs["01L"]; !seen {
			t.Fatal("the left mailbox's earlier message was not processed")
		}
		if len(m.handoffs) != 1 || !m.handoffs[0].holdsID("01K") || !m.handoffs[0].holdsID("01M") || m.handoffs[0].holdsID("01L") {
			t.Fatal("the still-collected mailbox's message, or the later one behind it, did not wait")
		}
		for _, id := range []string{"01K", "01M"} {
			if _, seen := m.st.SeenMsgIDs[id]; seen {
				t.Fatalf("%s processed before the next collector", id)
			}
		}
	})
}

// The last real batch (0.100.7 §12.2) waits for every dropped collector
// still holding messages, not only the batch's own; and it needs the
// current mailbox's collects to have ended.
func TestLastRealBatchWaitsForEveryHandOff(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) {
		now := m.now()
		m.st.Relay.Collect.Stopped = now
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped = now
		}
		empty := &multiCollector{from: map[string]*collectPart{}}
		part := &collectPart{mailbox: "gone", c: &fakeCollector{}}
		other := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{},
			held: []heldMsg{{msg: Message{MsgID: "h1"}, part: part}}}
		m.collector, m.handoffs = nil, []*multiCollector{empty, other}
		if m.lastRealBatch(empty) {
			t.Fatal("the last real batch while another dropped collector holds a message")
		}
		other.releaseAll()
		if !m.lastRealBatch(empty) {
			t.Fatal("not the last real batch once none holds anything")
		}
		m.st.Relay.Collect.Stopped = time.Time{}
		if m.lastRealBatch(empty) {
			t.Fatal("the last real batch while the current mailbox is still collected")
		}
	})
}

// A dropped collector's batch (handOff) is no collect: it does not count
// as the first drain (drainedOnce).
func TestHandOffBatchIsNotTheFirstDrain(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) {
		part := &collectPart{mailbox: m.st.Relay.Mailbox, c: &fakeCollector{}}
		mc := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{}, now: m.now, collected: true,
			held: []heldMsg{{msg: Message{MsgID: "01H"}, part: part}}}
		m.collector, m.handoffs, m.drainedOnce = &pollFake{}, []*multiCollector{mc}, false
	})
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if _, seen := m.st.SeenMsgIDs["01H"]; !seen || len(m.handoffs) != 0 {
			t.Fatal("setup: not handed off")
		}
		if m.drainedOnce {
			t.Fatal("a hand-off batch counted as the first drain")
		}
	})
}

// The cap's slots are freed by expiry judged when the cap is full at an
// admission, at that time, not at the batch's start: a slot that expires
// while the batch runs is free for a later message of it.
func TestCapExpiryAtAdmission(t *testing.T) {
	fx := inS1Fx(t)
	r := leftRule{answer: "aw-late"}
	var start time.Time
	fx.do(func(m *Manager) {
		start = m.now()
		dep := start.Add(-m.retention() - DrainSkew + 30*time.Second) // expires 30 s after the batch's start
		for i := range LeftUnackedCap {
			id := "c" + string(rune('A'+i/26)) + string(rune('a'+i%26))
			m.msgID = id
			if !m.leaveForRedelivery(r, "p", true, start) {
				t.Fatalf("setup: %s not left", id)
			}
			m.noteObl(Message{MsgID: id, DepositedAt: dep.Format(time.RFC3339Nano)}, "mb")
		}
		m.msgID = "c-over"
		if m.leaveForRedelivery(r, "p", true, start) {
			t.Fatal("setup: past the cap, left, before the expiry")
		}
		m.msgID = ""
	})
	fx.setClk(start.Add(time.Minute)) // the batch goes on past the expiry
	fx.do(func(m *Manager) {
		m.msgID = "c-later"
		if !m.leaveForRedelivery(r, "p", true, start) {
			t.Fatal("a slot that expired during the batch was not freed at the admission")
		}
		m.msgID = ""
	})
}

// RK14's records for a lone collector's batch are the mailbox it polls,
// as drainNote's: last_msg_id (noteCollected) and the pruning of what the
// relay no longer has (noteBatchDrained) go to the old mailbox it still
// polls after a rotation, not to the current one.
func TestRK14RecordsUnderThePolledMailbox(t *testing.T) {
	fx, _, _ := rotated(t)
	fx.do(func(m *Manager) {
		now := m.now()
		m.limits.VisibilityTimeoutSeconds = 30
		old := &m.st.Relay.Old[0].Collect
		cur := &m.st.Relay.Collect
		m.collectorMailbox = m.st.Relay.Old[0].Mailbox // made before the rotation: it still polls the old one
		var c Collector = &fakeCollector{}
		m.noteCollected(c, []Message{{MsgID: "05"}}, []bool{true})
		if old.LastMsgID != "05" || cur.LastMsgID == "05" {
			t.Fatalf("last_msg_id: old %q, current %q", old.LastMsgID, cur.LastMsgID)
		}
		long := now.Add(-time.Hour)
		old.Unprocessed, old.GivenAt = []string{"06"}, map[string]time.Time{"06": long}
		cur.Unprocessed, cur.GivenAt = []string{"07"}, map[string]time.Time{"07": long}
		m.noteBatchDrained(c, nil, now)
		if len(old.Unprocessed) != 0 || len(cur.Unprocessed) != 1 {
			t.Fatalf("pruned: old %v, current %v", old.Unprocessed, cur.Unprocessed)
		}
	})
}
