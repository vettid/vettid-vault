package vault

import (
	"testing"
	"time"
)

// monoIdleFixture is an idle fixture whose idle clock advances on a
// monotonic clock the test moves (mono), apart from the wall clock (clk),
// from a fresh opening at clk.
func monoIdleFixture(t *testing.T) (*idleFixture, *time.Duration) {
	f := newIdleFixture(t)
	mono := new(time.Duration)
	f.m.mu.Lock()
	f.m.opt.IdleMonotonic = func() time.Duration { return *mono }
	f.m.idleOpened, f.m.idleGrace = false, time.Time{}
	f.m.idleLockAt(f.clk) // the opening's first look, on the test's clocks
	f.m.mu.Unlock()
	return f, mono
}

// §3.6.8: activity, then the wall clock stepped back by more than the
// idle time: the vault still locks at its idle time, counted on the
// monotonic clock since the last look.
func TestIdleLockNotDeferredByAClockSteppedBack(t *testing.T) {
	f, mono := monoIdleFixture(t)
	start := f.clk
	due := f.deadline().Add(DefaultIdleLockAfter).Sub(start) // from the opening
	*mono = time.Hour
	f.clk = start.Add(time.Hour)
	if f.poke(t) {
		t.Fatal("locked an hour in")
	}
	// Back by more than the idle time, then the time runs on.
	f.clk = start.Add(-DefaultIdleLockAfter - 48*time.Hour)
	*mono = due - time.Minute
	if f.poke(t) {
		t.Fatal("locked a minute before its time")
	}
	*mono = due + time.Minute
	f.clk = f.clk.Add(time.Minute) // the stepped clock runs too, far behind
	if !f.poke(t) {
		t.Fatal("not locked at its time: the clock stepped back deferred the idle lock")
	}
}

// A wall clock that stopped does not defer it either.
func TestIdleLockNotDeferredByAStoppedClock(t *testing.T) {
	f, mono := monoIdleFixture(t)
	due := f.deadline().Add(DefaultIdleLockAfter).Sub(f.clk)
	*mono = due - time.Minute
	if f.poke(t) {
		t.Fatal("locked early")
	}
	*mono = due + time.Minute
	if !f.poke(t) {
		t.Fatal("not locked at its time with the wall clock stopped")
	}
}

// A step forward counts and is kept: a clock stepped forward and then back
// within an opening keeps the time it reached.
func TestIdleLockKeepsAStepForward(t *testing.T) {
	f, mono := monoIdleFixture(t)
	start := f.clk
	at := f.deadline().Add(DefaultIdleLockAfter)
	f.clk = at.Add(-time.Hour) // forward, an hour before the idle time
	if f.poke(t) {
		t.Fatal("locked an hour before its time")
	}
	f.clk = start // and back
	*mono = 2 * time.Hour
	if !f.poke(t) {
		t.Fatal("the step forward was lost: not locked two hours after it")
	}
}

// A new opening starts the idle clock again from its own first reading:
// the stored deadline and setting decide, as before.
func TestIdleClockStartsAgainAtAnOpening(t *testing.T) {
	f, mono := monoIdleFixture(t)
	start := f.clk
	*mono = 3 * time.Hour
	f.clk = start.Add(3 * time.Hour)
	if f.poke(t) {
		t.Fatal("locked")
	}
	f.m.mu.Lock()
	f.m.idleOpened, f.m.idleGrace = false, time.Time{} // a new opening (a new Manager)
	f.m.mu.Unlock()
	f.clk = start // a wall clock that reads earlier than the last opening's
	if f.poke(t) {
		t.Fatal("locked at a new opening")
	}
	f.m.mu.Lock()
	got := f.m.idleNow(f.clk)
	f.m.mu.Unlock()
	if !got.Equal(start) {
		t.Fatalf("the idle clock at the new opening is %v, want its own reading %v", got, start)
	}
}
