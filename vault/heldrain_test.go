package vault

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// liveCollector makes c m's live collector, of the current mailbox.
func liveCollector(m *Manager, c Collector) Collector {
	m.mu.Lock()
	m.collector, m.collectorMailbox = c, m.st.Relay.Mailbox
	m.mu.Unlock()
	return c
}

// unlockDrainPoint is m's live collector whose last collect was short and
// started DrainPointAfter after the unlock: its batch completes the
// unlock's drain (§12.2, one mailbox).
func unlockDrainPoint(m *Manager) Collector {
	m.mu.Lock()
	u := m.openedAt
	m.mu.Unlock()
	return liveCollector(m, &pollFake{start: u.Add(DrainPointAfter), short: true})
}

func heldRefs(d *devFixture) []string {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	var out []string
	for _, h := range d.m.st.Connections["c1"].Asks.Held {
		out = append(out, h.Ref)
	}
	return out
}

func batch(t *testing.T, m *Manager, c Collector, msgs ...Message) {
	t.Helper()
	if err := m.ProcessBatch(context.Background(), c, msgs); err != nil {
		t.Fatal(err)
	}
}

// 0.100.8 §10.4.1: a first drain (a short collect) is not the unlock's
// drain, and 60 s no longer ends the hold: a withdraw processed 90 s after
// the unlock, in the batch that completes the drain, still drops its
// answer, and the other goes at the end of that batch. Fails if the hold
// ends at drainedOnce or at the old 60 s bound.
func TestAWithdrawBeforeTheUnlocksDrainDropsItsAnswer(t *testing.T) {
	d, td := heldFixture(t, refA, refB)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-90 * time.Second)
	u := d.m.openedAt
	d.m.mu.Unlock()
	batch(t, d.m, liveCollector(d.m, &pollFake{start: u.Add(DrainPointAfter - time.Second), short: true}))
	d.m.mu.Lock()
	first, done := d.m.drainedOnce, d.m.unlockDrain
	d.m.mu.Unlock()
	if !first || done {
		t.Fatalf("fixture: drainedOnce %v, unlockDrain %v", first, done)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent after a first drain, before the unlock's: %v", got)
	}
	msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
	batch(t, d.m, unlockDrainPoint(d.m), msg)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent at the drain's end %v, want [%s]", got, refA)
	}
	if h := heldRefs(d); len(h) != 0 {
		t.Fatalf("still held %v", h)
	}
}

// Without a withdraw the answers go at the end of the batch that completes
// the drain, not before: a collect that is not a drain point leaves them
// held. The hold covers an answer due while locked (refA) and one that
// fell due after the unlock (refB).
func TestHeldAnswersGoWhenTheUnlocksDrainCompletes(t *testing.T) {
	d, td := heldFixture(t, refA, refB)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-200 * time.Second)
	u := d.m.openedAt
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refB {
			h.Due = u.Add(100 * time.Second)
		}
	}
	d.m.mu.Unlock()
	batch(t, d.m, liveCollector(d.m, &pollFake{start: u.Add(190 * time.Second), short: false}))
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent before the drain completed: %v", got)
	}
	batch(t, d.m, unlockDrainPoint(d.m))
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 2 || got[0] != refA || got[1] != refB {
		t.Fatalf("sent at the drain's end %v", got)
	}
}

// heldClock gives m a clock that moves only when set.
func heldClock(m *Manager, at time.Time) *time.Time {
	clk := at
	m.mu.Lock()
	m.now = func() time.Time { return clk }
	m.mu.Unlock()
	return &clk
}

// A mailbox that never drains: the hold ends 240 s after the unlock (not a
// moment before), the answers already due go, and one due later keeps its
// due time though the drain is still open.
func TestHeldAnswersGoAtTheBoundWithoutADrain(t *testing.T) {
	if HeldAnswerHoldBound != 240*time.Second {
		t.Fatalf("HeldAnswerHoldBound %v", HeldAnswerHoldBound)
	}
	d, td := heldFixture(t, refA, refB)
	clk := heldClock(d.m, time.Now())
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + time.Millisecond)
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refB {
			h.Due = clk.Add(time.Hour)
		}
	}
	d.m.mu.Unlock()
	full := liveCollector(d.m, &pollFake{start: *clk, short: false})
	batch(t, d.m, full)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent within the bound: %v", got)
	}
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound)
	d.m.mu.Unlock()
	batch(t, d.m, full)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent at the bound %v, want [%s]", got, refA)
	}
	d.m.mu.Lock()
	open := !d.m.unlockDrain
	d.m.mu.Unlock()
	if !open {
		t.Fatal("fixture: the drain completed")
	}
	*clk = clk.Add(time.Hour)
	batch(t, d.m, full)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refB {
		t.Fatalf("sent at its due time %v, want [%s]", got, refB)
	}
}

// The bound passing during a batch ends the hold at that batch's end: the
// answers go after its messages (a withdraw in it still drops its answer),
// not at the next batch.
func TestHeldAnswersGoAtTheEndOfTheBatchThatPassesTheBound(t *testing.T) {
	d, td := heldFixture(t, refA, refB)
	msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
	start := time.Now()
	calls := 0
	d.m.mu.Lock()
	d.m.openedAt = start.Add(-HeldAnswerHoldBound + time.Millisecond)
	d.m.now = func() time.Time { // each read 1 ms later: the batch's start is within the bound, its end is not
		calls++
		return start.Add(time.Duration(calls-1) * time.Millisecond)
	}
	d.m.mu.Unlock()
	batch(t, d.m, liveCollector(d.m, &pollFake{start: start, short: false}), msg)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v at the end of the batch that passed the bound, want [%s]", got, refA)
	}
	if h := heldRefs(d); len(h) != 0 {
		t.Fatalf("still held %v", h)
	}
}

// An answer dropped past its exp, with nothing sent, is a change of state:
// the batch persists it.
func TestAnExpiredHeldAnswerDropMarksTheStateDirty(t *testing.T) {
	d, _ := heldFixture(t, refA)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.Connections["c1"].Asks.Held[0].Exp = time.Now().Add(-time.Second)
	d.m.dirty = false
	d.m.sendHeldAnswers(time.Now())
	if !d.m.dirty || len(d.m.st.Connections["c1"].Asks.Held) != 0 {
		t.Fatalf("dirty %v, held %+v", d.m.dirty, d.m.st.Connections["c1"].Asks.Held)
	}
}

// 0.100.8 §10.4.1: a held answer whose ask's exp has passed when it would
// be sent is dropped silently and frees its place; one held before 0.100.8
// (no exp) is sent as before; one whose exp is still ahead is sent.
func TestAHeldAnswerPastItsExpIsDropped(t *testing.T) {
	d, td := heldFixture(t, refA, refB, refC)
	now := time.Now()
	d.m.mu.Lock()
	for i := range d.m.st.Connections["c1"].Asks.Held {
		h := &d.m.st.Connections["c1"].Asks.Held[i]
		switch h.Ref {
		case refA:
			h.Exp = now.Add(-time.Second) // expired during the hold
		case refC:
			h.Exp = now.Add(time.Hour)
		}
	}
	d.m.mu.Unlock()
	batch(t, d.m, unlockDrainPoint(d.m))
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 2 || got[0] != refB || got[1] != refC {
		t.Fatalf("sent %v, want [%s %s]", got, refB, refC)
	}
	if h := heldRefs(d); len(h) != 0 {
		t.Fatalf("still held %v", h)
	}
}

// The ask's exp is kept with the held answer and stored; DueAnswers drops
// an answer at its exp, not a moment after; an answer stored before
// 0.100.8 reads back with no exp.
func TestHeldAnswerExpKeptAndBoundary(t *testing.T) {
	st := &AskState{Muted: true}
	a := grantAsk("r1", "x")
	a.Exp = askT0.Add(10 * time.Minute)
	CheckAsk(st, "c1", a, 0, askT0, time.Minute, func(Activity) {})
	if len(st.Held) != 1 || !st.Held[0].Exp.Equal(a.Exp) {
		t.Fatalf("held %+v", st.Held)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	var back AskState
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Held) != 1 || !back.Held[0].Exp.Equal(a.Exp) {
		t.Fatalf("stored %s: %+v %v", raw, back.Held, err)
	}
	var old AskState
	if err := json.Unmarshal([]byte(`{"muted":true,"held":[{"due":"2026-10-01T12:00:00Z","type":"data.decided","ref":"r0","body":{}}]}`), &old); err != nil ||
		len(old.Held) != 1 || !old.Held[0].Exp.IsZero() {
		t.Fatalf("an answer from before 0.100.8: %+v %v", old.Held, err)
	}
	at := func(exp time.Time) int {
		s := &AskState{Held: []HeldAnswer{{Due: askT0, Exp: exp, Type: "data.decided", Ref: "r"}}}
		n := len(DueAnswers(s, askT0.Add(time.Minute)))
		if len(s.Held) != 0 {
			t.Fatalf("a due answer kept: %+v", s.Held)
		}
		return n
	}
	if at(askT0.Add(time.Minute)) != 0 {
		t.Fatal("sent at its exp")
	}
	if at(askT0.Add(time.Minute+time.Millisecond)) != 1 {
		t.Fatal("not sent before its exp")
	}
	if at(time.Time{}) != 1 {
		t.Fatal("an answer with no exp not sent")
	}
}
