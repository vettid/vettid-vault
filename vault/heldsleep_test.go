package vault

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// releasedWithin waits for the held answer to reach c1 while wait runs, and says how long after the start it was
// seen; false if not within limit.
func releasedWithin(t *testing.T, d *devFixture, td *tdev, wait func(), limit time.Duration) (time.Duration, bool) {
	t.Helper()
	start := time.Now()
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
	at, ok := releasedWithin(t, d, td, func() {
		defer close(done)
		_, _ = d.m.waitWithoutBatch(t.Context(), nil, 5*time.Second)
	}, 2*time.Second)
	if !ok {
		t.Fatal("not released within 2 s: the sleep was not sized to a clock already past the bound")
	}
	t.Logf("released after %v", at)
	<-done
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
	at, ok := releasedWithin(t, d, td, func() {
		defer close(done)
		_, _ = d.m.waitWithoutBatch(t.Context(), nil, 3*time.Second)
	}, 2*time.Second)
	if !ok {
		t.Fatal("not released before the wait's end")
	}
	if at < 3*part {
		t.Fatalf("released after %v, before the clock read past the bound (%v)", at, 3*part)
	}
	if at > 3*part+20*heldPollFloor {
		t.Fatalf("released after %v, long after the clock read past the bound (%v)", at, 3*part)
	}
	<-done
}

// countingCollector counts its collects.
type countingCollector struct {
	fakeCollector
	n atomic.Int32
}

func (c *countingCollector) Next(context.Context) ([]Message, error) {
	c.n.Add(1)
	return nil, nil
}

// R1: Run's first poll is spread (not set by PollWait, as in production); a lock during the spread ends it at once:
// Run returns and nothing is collected.
func TestALockDuringRunsFirstPollSpreadEndsIt(t *testing.T) {
	spread := firstPollSpread
	firstPollSpread = time.Hour
	t.Cleanup(func() { firstPollSpread = spread })
	d := newDevFixture(t)
	c := &countingCollector{}
	d.m.mu.Lock()
	d.m.opt.PollWait = 0 // the spread runs
	d.m.collector = c
	d.m.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- d.m.Run(t.Context()) }()
	time.Sleep(50 * time.Millisecond) // in the spread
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
