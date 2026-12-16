package vault

import (
	"context"
	"encoding/json"
	"errors"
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
	// 95 s later (the unlock moved back: the messages keep the real
	// time), a collect started at the drain point completes the drain.
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-185 * time.Second)
	d.m.mu.Unlock()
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
// fell due after the unlock (refB); one due a few minutes after the drain
// (refC) keeps its due time.
func TestHeldAnswersGoWhenTheUnlocksDrainCompletes(t *testing.T) {
	d, td := heldFixture(t, refA, refB, refC)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-200 * time.Second)
	u := d.m.openedAt
	for i := range d.m.st.Connections["c1"].Asks.Held {
		switch h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref {
		case refB:
			h.Due = u.Add(100 * time.Second)
		case refC:
			h.Due = time.Now().Add(3 * time.Minute)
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
	if h := heldRefs(d); len(h) != 1 || h[0] != refC {
		t.Fatalf("held after the drain %v, want [%s]", h, refC)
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
	// Once the hold has ended, an answer goes at its due time, at the
	// batch's start: a withdraw in that batch comes after it (§12.2
	// Residual), and the hold does not start again.
	d.m.mu.Lock()
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refB {
			h.Due = clk.Add(-time.Millisecond)
		}
	}
	d.m.mu.Unlock()
	msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
	batch(t, d.m, full, msg)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refB {
		t.Fatalf("sent at its due time %v, want [%s]", got, refB)
	}
}

// The bound passing during a batch ends the hold at that batch's end: the
// answers go after its messages (a withdraw in it still drops its answer),
// not at the next batch.
func TestHeldAnswersGoAtTheEndOfTheBatchThatPassesTheBound(t *testing.T) {
	d, td := heldFixture(t, refA, refB, refC)
	msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
	start := time.Now()
	calls := 0
	d.m.mu.Lock()
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refC {
			h.Due = start.Add(time.Millisecond) // falls due during the batch: sent at its end too
		}
	}
	d.m.openedAt = start.Add(-HeldAnswerHoldBound + time.Millisecond)
	d.m.now = func() time.Time { // each read 1 ms later: the batch's start is within the bound, its end is not
		calls++
		return start.Add(time.Duration(calls-1) * time.Millisecond)
	}
	d.m.mu.Unlock()
	batch(t, d.m, liveCollector(d.m, &pollFake{start: start, short: false}), msg)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 2 || got[0] != refA || got[1] != refC {
		t.Fatalf("sent %v at the end of the batch that passed the bound, want [%s %s]", got, refA, refC)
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
	acts := &refSink{}
	d.m.mu.Lock()
	d.m.addFeature(acts)
	audits := len(d.m.st.Audit)
	d.m.mu.Unlock()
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
	in := d.inbox(td, d.self())
	if got := sentRefs(in["c1"]); len(got) != 2 || got[0] != refB || got[1] != refC {
		t.Fatalf("sent %v, want [%s %s]", got, refB, refC)
	}
	if h := heldRefs(d); len(h) != 0 {
		t.Fatalf("still held %v", h)
	}
	// Silently: no activity at all (audit, feed) for the connection, no
	// message to the member's devices from that batch, and nothing
	// audited by the vault itself.
	for _, a := range acts.acts {
		if a.ConnectionID == "c1" || a.Ref == refA {
			t.Fatalf("the batch recorded %+v", a)
		}
	}
	if e := in[d.devPeer.ID]; len(e) != 0 {
		t.Fatalf("the batch sent the devices %d messages, the first %s", len(e), e[0].Type)
	}
	d.m.mu.Lock()
	n := len(d.m.st.Audit)
	d.m.mu.Unlock()
	if n != audits {
		t.Fatalf("%d audit entries written", n-audits)
	}
}

// refSink records the activities.
type refSink struct {
	actSink
	acts []Activity
}

func (r *refSink) RecordActivity(_ *Session, x Activity) { r.acts = append(r.acts, x) }

// The hold ends only at a batch's end, never at its start: a withdraw in
// the batch processed first after the bound, whether the batch before
// ended within it (straddling), there was none (first after the bound), or
// it starts exactly at the bound, still drops its answer, and the other
// goes after its messages.
func TestTheBoundEndsTheHoldAfterTheBatchsMessages(t *testing.T) {
	for _, c := range []struct {
		name    string
		pre, at time.Duration // pre: a batch before at that time since the unlock (0: none)
	}{
		{"straddling", 230 * time.Second, 245 * time.Second},
		{"first after the bound", 0, 300 * time.Second},
		{"at the bound", 0, HeldAnswerHoldBound},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, td := heldFixture(t, refA, refB)
			clk := heldClock(d.m, time.Now())
			full := liveCollector(d.m, &pollFake{start: *clk, short: false}) // no drain point
			if c.pre != 0 {
				d.m.mu.Lock()
				d.m.openedAt = clk.Add(-c.pre)
				d.m.mu.Unlock()
				batch(t, d.m, full)
				if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
					t.Fatalf("sent within the bound: %v", got)
				}
			}
			d.m.mu.Lock()
			d.m.openedAt = clk.Add(-c.at) // the clock moved on (the unlock moved back: the messages keep the real time)
			d.m.mu.Unlock()
			msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
			batch(t, d.m, full, msg)
			if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
				t.Fatalf("sent %v, want [%s]", got, refA)
			}
			if h := heldRefs(d); len(h) != 0 {
				t.Fatalf("still held %v", h)
			}
		})
	}
}

// With no batch being processed at the bound (Run waits after a failed
// collect: a relay's retry_after), the hold ends at the bound itself: the
// answers already due are sent then, without waiting for a good collect.
func TestTheBoundEndsTheHoldDuringAFailedCollectsWait(t *testing.T) {
	d, td := heldFixture(t, refA)
	cc := &raCollector{}
	d.m.mu.Lock()
	// No first-poll spread, and no housekeeping round within the test (one
	// is due an idle round after the last batch): only the wait itself
	// (waitWithoutBatch) can end the hold at the bound.
	d.m.opt.PollWait = time.Hour
	d.m.relay = &raRelay{Relay: d.m.relay, c: cc}
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + time.Second)
	d.m.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	_ = d.m.Run(ctx)
	if n := cc.n.Load(); n != 1 {
		t.Fatalf("fixture: %d collects, want 1 (failed, within its retry_after)", n)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v during the wait, want [%s]", got, refA)
	}
}

// A failed collect's wait that ends before the bound sends nothing; one
// across the bound sends the due answers at the bound and still waits its
// full length.
func TestAFailedCollectsWaitEndsTheHoldOnlyAtTheBound(t *testing.T) {
	d, td := heldFixture(t, refA)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + time.Minute)
	d.m.mu.Unlock()
	_, _ = d.m.releaseHeldAtBound(t.Context()) // before the bound: nothing
	d.m.mu.Lock()
	released := d.m.heldReleased
	d.m.mu.Unlock()
	if released {
		t.Fatal("released before the bound")
	}
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 50*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent within the bound: %v", got)
	}
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + 20*time.Millisecond)
	d.m.mu.Unlock()
	start := time.Now()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 100*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if w := time.Since(start); w < 100*time.Millisecond || w > 2*time.Second {
		t.Fatalf("waited %v across the bound, want 100 ms", w)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v at the bound within the wait, want [%s]", got, refA)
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

// A lock, or one a batch asked for and still owes, ends the hold's release
// at the bound: a lock during a failed collect's wait (zeroize closes
// Run's wake) sends nothing and does not touch the wiped state, nor does a
// release with the bound passed on a locked vault, or one with a lock
// pending.
func TestNoReleaseAtTheBoundAcrossALock(t *testing.T) {
	d, td := heldFixture(t, refA)
	d.m.mu.Lock()
	wake := d.m.runWake // the Manager's own, which zeroize closes
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound)
	d.m.mu.Unlock()
	for _, owed := range []string{"lock", "deletion"} {
		d.m.mu.Lock()
		d.m.lockPending, d.m.deletePending = owed == "lock", owed == "deletion"
		d.m.mu.Unlock()
		if _, err := d.m.releaseHeldAtBound(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
			t.Fatalf("sent with a %s owed: %v", owed, got)
		}
	}
	d.m.mu.Lock()
	d.m.lockPending, d.m.deletePending = false, false
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + heldWakeBound)
	d.m.mu.Unlock()
	started := clockRead(d.m)
	done := make(chan error, 1)
	go func() {
		_, err := d.m.waitWithoutBatch(t.Context(), wake, heldWakeWait)
		done <- err
	}()
	if err := lockWhenStarted(t, d.m, started, done); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound)
	d.m.mu.Unlock()
	if _, err := d.m.releaseHeldAtBound(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent across the lock: %v", got)
	}
}

// §12.3: the release's write at the bound finding another writer zeroizes
// the vault, and Run ends with ErrSplitBrain, not the ErrLocked its next
// step would report.
func TestASplitBrainAtTheBoundEndsRun(t *testing.T) {
	d, _ := heldFixture(t, refA)
	cc := &raCollector{}
	d.m.mu.Lock()
	d.m.opt.PollWait = time.Hour // no first-poll spread, no housekeeping round: the wait's release at the bound
	d.m.relay = &raRelay{Relay: d.m.relay, c: cc}
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + 3*time.Second)
	d.m.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- d.m.Run(ctx) }()
	for cc.n.Load() == 0 {
		select {
		case err := <-done:
			t.Fatalf("Run returned %v before its first collect", err)
		case <-ctx.Done():
			t.Fatal("no collect")
		case <-time.After(5 * time.Millisecond):
		}
	}
	// Into the retry_after's wait: another instance writes the state.
	second, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Crash()
	second.mu.Lock()
	if err := second.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	second.mu.Unlock()
	if err := <-done; !errors.Is(err, ErrSplitBrain) || !d.m.Locked() {
		t.Fatalf("Run returned %v (locked %v), want ErrSplitBrain", err, d.m.Locked())
	}
	if n := cc.n.Load(); n != 1 {
		t.Fatalf("fixture: %d collects, want 1", n)
	}
}

// The bound release sets the latch: an answer due later goes at its due
// time, at the next batch's start, before a withdraw in that batch (the
// hold does not start again).
func TestTheBoundReleaseEndsTheHoldForGood(t *testing.T) {
	d, td := heldFixture(t, refA, refB)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound)
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refB {
			h.Due = time.Now().Add(time.Hour)
		}
	}
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 10*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v at the bound, want [%s]", got, refA)
	}
	d.m.mu.Lock()
	for i := range d.m.st.Connections["c1"].Asks.Held {
		if h := &d.m.st.Connections["c1"].Asks.Held[i]; h.Ref == refB {
			h.Due = time.Now().Add(-time.Millisecond)
		}
	}
	d.m.mu.Unlock()
	msg := d.connMsg(t, td, peerwire.TypeConnAuthWithdraw, string(peerwire.ConnAuthWithdrawBody(refB)))
	batch(t, d.m, liveCollector(d.m, &pollFake{start: time.Now(), short: false}), msg)
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refB {
		t.Fatalf("sent %v at its due time, want [%s]", got, refB)
	}
}

// A wait that ends exactly at the bound ends the hold at its end, before
// the next collect; one that ends before it does not; a release with ctx
// ended does nothing.
func TestAWaitEndingAtTheBoundEndsTheHold(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := heldClock(d.m, time.Now())
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + 20*time.Millisecond + time.Nanosecond)
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 20*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent before the bound: %v", got)
	}
	// The bound is the wait's end: the fixed clock moves to it once the
	// wait has read it at its start.
	var moved bool
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + 20*time.Millisecond)
	d.m.now = func() time.Time { return clk.Add(20 * time.Millisecond) }
	d.m.mu.Unlock()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.m.releaseHeldAtBound(ended); err != nil { // at the bound, ctx ended: nothing
		t.Fatal(err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent with ctx ended: %v", got)
	}
	d.m.mu.Lock()
	d.m.now = func() time.Time {
		if moved {
			return clk.Add(20 * time.Millisecond)
		}
		moved = true // the wait's first read; later ones are at its end
		return *clk
	}
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 20*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v at a wait's end at the bound, want [%s]", got, refA)
	}
}

// The idle collector's wait, and a round of several mailboxes with none
// long-polled, are no batch: the hold ends at the bound within them, not
// at the end of the batch that follows (an answer valid at the bound would
// expire meanwhile).
func TestTheBoundEndsTheHoldDuringAnIdleWait(t *testing.T) {
	for _, kind := range []string{"idle collector", "no long-poll"} {
		t.Run(kind, func(t *testing.T) {
			d, td := heldFixture(t, refA)
			d.m.mu.Lock()
			d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + 50*time.Millisecond)
			now := d.m.now
			d.m.mu.Unlock()
			var c Collector = idleCollector{wait: 300 * time.Millisecond, vault: d.m}
			if kind == "no long-poll" {
				c = &multiCollector{parts: []*collectPart{{mailbox: "old", c: &fakeCollector{}, to: time.Now()}},
					from: map[string]*collectPart{}, now: now, idle: 300 * time.Millisecond, vault: d.m,
					stopped: func(string) bool { return false }, given: func(string, []string) {}}
			}
			start := time.Now()
			if out, err := c.Next(t.Context()); err != nil || len(out) != 0 {
				t.Fatalf("collected %v (%v)", out, err)
			}
			if w := time.Since(start); w < 300*time.Millisecond {
				t.Fatalf("waited %v, want the idle wait", w)
			}
			if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
				t.Fatalf("sent %v during the wait, want [%s]", got, refA)
			}
		})
	}
}

// The vault's collectors that wait with no collect in progress wait
// through it (idleWait, the held answers' bound): the idle collector, and
// one of several mailboxes.
func TestTheVaultsIdleWaitsKnowTheBound(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	ic, ok := d.m.rotationCollector(context.Background(), nil).(idleCollector)
	d.m.mu.Unlock()
	if !ok || ic.vault != d.m {
		t.Fatalf("idle collector %+v", ic)
	}
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		mc, ok := m.rotationCollector(context.Background(), &fakeCollector{}).(*multiCollector)
		if !ok || mc.vault != m {
			t.Fatal("the collector of several mailboxes does not wait through the vault")
		}
	})
}

// §12.3 in an idle wait: the bound's write finding another writer ends the
// collect with ErrSplitBrain (Run returns it).
func TestASplitBrainAtTheBoundInAnIdleWait(t *testing.T) {
	d, _ := heldFixture(t, refA)
	second, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Crash()
	second.mu.Lock()
	if err := second.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	second.mu.Unlock()
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + 20*time.Millisecond)
	d.m.mu.Unlock()
	if _, err := (idleCollector{wait: 50 * time.Millisecond, vault: d.m}).Next(t.Context()); !errors.Is(err, ErrSplitBrain) {
		t.Fatalf("idle wait returned %v, want ErrSplitBrain", err)
	}
}
