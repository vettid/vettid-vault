package vault

import (
	"context"
	"testing"
	"time"
)

// A wait whose timer fires a moment past the bound, though it was set to
// end before it, ends the hold then: the bound is judged again by the
// vault's clock when the wait wakes, not at the next batch's end.
func TestAWaitWakingPastTheBoundReleasesThen(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := time.Now()
	const wait = 20 * time.Millisecond
	woke := false
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + wait + time.Millisecond) // the bound 1 ms after the wait's end
	d.m.now = func() time.Time {
		if woke {
			return clk.Add(wait + 2*time.Millisecond) // the timer fired late: past the bound
		}
		woke = true // the wait's first read, at its start
		return clk
	}
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, wait); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v when the wait woke past the bound, want [%s]", got, refA)
	}
}

// A lock during an idle wait (the idle collector's) ends the wait at once
// and releases nothing, though the bound passes; the next unlock starts
// the 240 s again, the answer still held.
func TestALockDuringAnIdleWaitEndsItAndReleasesNothing(t *testing.T) {
	d, td := heldFixture(t, refA)
	d.m.mu.Lock()
	d.m.runWake = make(chan struct{}) // as Run makes it
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + 200*time.Millisecond)
	d.m.mu.Unlock()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := (idleCollector{wait: 3 * time.Second, vault: d.m}).Next(t.Context())
		done <- err
	}()
	time.Sleep(50 * time.Millisecond) // into the wait, before the bound
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	locked := time.Now()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the idle wait returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the idle wait went on after the lock")
	}
	if w := time.Since(start); w > 2*time.Second {
		t.Fatalf("the idle wait took %v after the lock", w)
	}
	time.Sleep(250 * time.Millisecond) // past the old bound
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent across the lock: %v", got)
	}
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	defer m.mu.Unlock()
	var held []string
	for _, h := range m.st.Connections["c1"].Asks.Held {
		held = append(held, h.Ref)
	}
	if len(held) != 1 || held[0] != refA {
		t.Fatalf("held after the next unlock %v, want [%s]", held, refA)
	}
	if m.heldReleased || m.openedAt.Before(locked) || m.heldHoldEnds(m.now()) {
		t.Fatalf("the next unlock's hold: released %v, from %v (locked at %v)", m.heldReleased, m.openedAt, locked)
	}
}

// A lock just before an idle wait, its runWake already closed and gone,
// skips the wait: it does not sleep the collector's whole wait.
func TestALockBeforeAnIdleWaitSkipsIt(t *testing.T) {
	d, _ := heldFixture(t, refA)
	d.m.mu.Lock()
	d.m.runWake = make(chan struct{}) // as Run makes it
	d.m.mu.Unlock()
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := (idleCollector{wait: 3 * time.Second, vault: d.m}).Next(t.Context()); err != nil {
		t.Fatalf("the idle wait returned %v", err)
	}
	if w := time.Since(start); w > time.Second {
		t.Fatalf("the idle wait took %v after a lock before it", w)
	}
}
