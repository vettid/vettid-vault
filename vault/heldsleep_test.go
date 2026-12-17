package vault

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// releasedWithin waits for the held answer to reach c1 while wait runs, and says how long after start it was seen;
// false if not within limit.
func releasedWithin(t *testing.T, d *devFixture, td *tdev, start time.Time, wait func(), limit time.Duration) (time.Duration, bool) {
	t.Helper()
	go wait()
	for time.Since(start) < limit {
		if len(sentRefs(d.inbox(td)["c1"])) > 0 {
			return time.Since(start), true
		}
		time.Sleep(time.Millisecond)
	}
	return 0, false
}

// The vault's clock reads before the bound when the release looks, and past it a moment later, when the wait's
// sleep is sized: the release is looked at again at once, not after a floor (codex, #388's review). With the floor
// widened to an hour, a late release would come only at the wait's end.
func TestAClockPastTheBoundBySleepTimeReleasesAtOnce(t *testing.T) {
	floor := heldPollFloor
	heldPollFloor = time.Hour
	t.Cleanup(func() { heldPollFloor = floor })
	d, td := heldFixture(t, refA)
	clk := time.Now()
	var reads atomic.Int32
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + time.Millisecond) // the bound 1 ms after the first reading
	d.m.now = func() time.Time {
		if reads.Add(1) == 1 {
			return clk // the release's reading: before the bound
		}
		return clk.Add(2 * time.Millisecond) // every later one: past it
	}
	d.m.mu.Unlock()
	done := make(chan struct{})
	at, ok := releasedWithin(t, d, td, time.Now(), func() {
		defer close(done)
		_, _ = d.m.waitWithoutBatch(t.Context(), nil, time.Second)
	}, 500*time.Millisecond)
	// The wait (ended by t.Context) is over before the floor is restored (Cleanups run last first).
	t.Cleanup(func() { <-done })
	if !ok {
		t.Fatal("not released within 500 ms: the sleep was not sized to a clock already past the bound")
	}
	t.Logf("released after %v", at)
}

// The common case: the vault's clock (real time here) reads the bound a few milliseconds ahead when the wait
// starts. The first sleep is exactly that time, with no floor (codex, #388's review): with the floor widened to an
// hour, the release still comes at the bound, not at the wait's end.
func TestABoundAFewMillisecondsAheadReleasesAtIt(t *testing.T) {
	floor := heldPollFloor
	heldPollFloor = time.Hour
	t.Cleanup(func() { heldPollFloor = floor })
	d, td := heldFixture(t, refA)
	start := time.Now()
	d.m.mu.Lock()
	d.m.openedAt = start.Add(-HeldAnswerHoldBound + 3*time.Millisecond)
	d.m.now = time.Now
	d.m.mu.Unlock()
	done := make(chan struct{})
	at, ok := releasedWithin(t, d, td, start, func() {
		defer close(done)
		_, _ = d.m.waitWithoutBatch(t.Context(), nil, time.Second)
	}, 500*time.Millisecond)
	// The wait (ended by t.Context) is over before the floor is restored (Cleanups run last first).
	t.Cleanup(func() { <-done })
	if !ok {
		t.Fatal("not released within 500 ms of a bound 3 ms ahead: the first sleep was floored")
	}
	if at < 3*time.Millisecond {
		t.Fatalf("released after %v, before the bound", at)
	}
}

// A clock that lags (it reads before the bound for three parts) releases when it first reads past the bound, within
// a floor of it: not before (F2) and not at the wait's end (F3).
func TestALaggingClocksReleaseLandsWhenItPassesTheBound(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := time.Now()
	const part = 50 * time.Millisecond
	real := time.Now()
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + part)
	d.m.now = func() time.Time {
		if time.Since(real) < 3*part {
			return clk.Add(part / 2) // before the bound
		}
		return clk.Add(part + time.Millisecond) // past it from 3 parts on
	}
	d.m.mu.Unlock()
	done := make(chan struct{})
	at, ok := releasedWithin(t, d, td, real, func() { // measured from the clock's own start
		defer close(done)
		_, _ = d.m.waitWithoutBatch(t.Context(), nil, 3*time.Second)
	}, 2*time.Second)
	// The wait (ended by t.Context) is over before the test ends: a later test may write heldPollFloor.
	t.Cleanup(func() { <-done })
	if !ok {
		t.Fatal("not released before the wait's end")
	}
	if at < 3*part {
		t.Fatalf("released after %v, before the clock read past the bound (%v)", at, 3*part)
	}
	if at > 3*part+20*heldPollFloor {
		t.Fatalf("released after %v, long after the clock read past the bound (%v)", at, 3*part)
	}
}

// countingCollector counts its collects.
type countingCollector struct {
	fakeCollector
	n atomic.Int32
}

func (c *countingCollector) Next(ctx context.Context) ([]Message, error) {
	c.n.Add(1)
	return nil, ctx.Err() // a Run left spinning on it ends with the test's context
}

// R1: Run's first poll is spread (not set by PollWait, as in production); a lock during the spread ends it at once:
// Run returns and nothing is collected. The delay is fixed at an hour, and the lock comes once Run has drawn it.
func TestALockDuringRunsFirstPollSpreadEndsIt(t *testing.T) {
	delay := firstPollDelay
	reached := make(chan struct{})
	var once sync.Once
	firstPollDelay = func() time.Duration { once.Do(func() { close(reached) }); return time.Hour }
	t.Cleanup(func() { firstPollDelay = delay })
	d := newDevFixture(t)
	c := &countingCollector{}
	d.m.mu.Lock()
	d.m.opt.PollWait = 0 // the spread runs
	d.m.collector = c
	d.m.mu.Unlock()
	done := make(chan error, 1)
	ended := make(chan struct{})
	go func() { done <- d.m.Run(t.Context()); close(ended) }()
	// Run (ended by t.Context) is over before the delay is restored (Cleanups run last first).
	t.Cleanup(func() { <-ended })
	select {
	case <-reached:
	case err := <-done:
		t.Fatalf("Run ended before its first-poll spread: %v", err)
	case <-time.After(heldWakeDeadline):
		t.Fatal("Run did not reach its first-poll spread")
	}
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(heldWakeDeadline):
		t.Fatal("a lock did not end Run's first-poll spread")
	}
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d collects after a lock in the spread", n)
	}
}
