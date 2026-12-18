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

// A check passed after a step back gives the whole interval and idle time
// again, counted from the stepped clock it is set on, and vault.status's
// idle_lock_at is the time kept: the vault does not lock right after it.
func TestACheckAfterAStepBackGivesTheWholeTime(t *testing.T) {
	f, mono := monoIdleFixture(t)
	f.clk = f.clk.Add(-9 * 24 * time.Hour)
	if f.poke(t) {
		t.Fatal("locked by the step back")
	}
	// Time passes on the monotonic clock before the check: the clock the
	// check takes up again is read with its monotonic reading, not only its
	// wall time.
	*mono += 3 * 24 * time.Hour
	f.clk = f.clk.Add(3 * 24 * time.Hour)
	f.req(t, f.app, TypeOwnerCheck, `{"ok":true}`)
	whole := 24*time.Hour + DefaultIdleLockAfter
	at := idleLockAtOf(t, f.req(t, f.app, "vault.status", `{}`).Body)
	if want := f.clk.Add(whole); !at.Equal(want) {
		t.Fatalf("idle_lock_at %v, want the check's time + interval + idle time %v", at, want)
	}
	*mono += time.Minute
	f.clk = f.clk.Add(time.Minute)
	if f.poke(t) {
		t.Fatal("locked a minute after a check passed")
	}
	*mono += whole - 2*time.Minute
	f.clk = f.clk.Add(whole - 2*time.Minute)
	if f.poke(t) {
		t.Fatal("locked before the time shown")
	}
	*mono += 2 * time.Minute
	f.clk = f.clk.Add(2 * time.Minute)
	if !f.poke(t) {
		t.Fatal("not locked at the time shown")
	}
}

// A check passed after a step forward that is then corrected also keeps
// the whole time: counted from the check, on the monotonic clock.
func TestACheckAfterAStepForwardKeepsTheWholeTime(t *testing.T) {
	f, mono := monoIdleFixture(t)
	start := f.clk
	f.clk = start.Add(3 * 24 * time.Hour) // forward, then a check
	f.req(t, f.app, TypeOwnerCheck, `{"ok":true}`)
	f.clk = start // corrected
	whole := 24*time.Hour + DefaultIdleLockAfter
	*mono += whole - time.Minute
	if f.poke(t) {
		t.Fatal("locked before the whole time since the check")
	}
	*mono += 2 * time.Minute
	if !f.poke(t) {
		t.Fatal("not locked the whole time after the check")
	}
}

// Run's own idle timer (idleWatchOnce) judges the same clock: after a
// step back, it still locks at the idle time.
func TestIdleWatchNotDeferredByAClockSteppedBack(t *testing.T) {
	f, mono := monoIdleFixture(t)
	due := f.deadline().Add(DefaultIdleLockAfter).Sub(f.clk)
	f.clk = f.clk.Add(-30 * 24 * time.Hour)
	*mono = due - time.Minute
	if f.m.idleWatchOnce() {
		t.Fatal("the timer locked before the idle time")
	}
	*mono = due + time.Minute
	if !f.m.idleWatchOnce() || !f.m.Locked() {
		t.Fatal("the timer did not lock at the idle time after a step back")
	}
}

// In production the clock's readings come from time.Now(), with Go's
// monotonic reading in them: the idle clock keeps and returns the wall
// reading alone, so its comparisons are of wall times (a monotonic
// reading would make Before and Add ignore a step of the wall clock).
func TestIdleClockKeepsWallReadings(t *testing.T) {
	f := newIdleFixture(t)
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	f.m.opt.OwnerCheckClock = nil // ocTime: the time passed, here time.Now()
	f.m.idleLast = time.Time{}
	for i := range 3 {
		got := f.m.idleNow(time.Now())
		if got != got.Round(0) || f.m.idleLast != f.m.idleLast.Round(0) {
			t.Fatalf("look %d: the idle clock holds a monotonic reading (%v, kept %v)", i+1, got, f.m.idleLast)
		}
	}
}

// On the real monotonic clock (Options.IdleMonotonic nil: the reading
// since the Manager was made), a wall clock that stopped does not stop
// the idle clock.
func TestIdleClockRunsOnTheRealMonotonicClock(t *testing.T) {
	f := newIdleFixture(t)
	stopped := f.clk
	f.m.mu.Lock()
	f.m.opt.IdleMonotonic = nil
	f.m.idleLast = time.Time{}
	f.m.idleNow(stopped)
	f.m.mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	f.m.mu.Lock()
	got := f.m.idleNow(stopped)
	f.m.mu.Unlock()
	if got.Sub(stopped) < 50*time.Millisecond {
		t.Fatalf("the idle clock moved %v in 60 ms with the wall clock stopped", got.Sub(stopped))
	}
}

// A check passed after an unlock that came past the idle time ends the
// hour that unlock gave (§3.6.8 "After an unlock"): the new deadline
// decides, even when that unlock read a clock that was then corrected.
func TestACheckEndsTheUnlocksHour(t *testing.T) {
	f, mono := monoIdleFixture(t)
	start := f.clk
	// An opening on a clock far ahead, past the idle time: an hour from it.
	f.clk = f.deadline().Add(DefaultIdleLockAfter + 30*24*time.Hour)
	f.m.mu.Lock()
	f.m.idleOpened, f.m.idleGrace = false, time.Time{}
	f.m.idleLockAt(f.clk)
	f.m.mu.Unlock()
	// The clock is corrected, and the check passes at once.
	f.clk = start
	f.req(t, f.app, TypeOwnerCheck, `{"ok":true}`)
	whole := 24*time.Hour + DefaultIdleLockAfter
	if at := idleLockAtOf(t, f.req(t, f.app, "vault.status", `{}`).Body); !at.Equal(f.clk.Add(whole)) {
		t.Fatalf("idle_lock_at %v after the check, want the check + interval + idle time %v (not the old unlock's hour)", at, f.clk.Add(whole))
	}
	*mono += whole + time.Minute
	f.clk = f.clk.Add(whole + time.Minute)
	if !f.poke(t) {
		t.Fatal("not locked at the new deadline's idle time")
	}
}

// A new interval takes the idle clock up again with both its readings:
// the time its deadline is set on and the monotonic reading now, so time
// that passed before it is not counted again.
func TestANewIntervalTakesBothReadings(t *testing.T) {
	f, mono := monoIdleFixture(t)
	*mono = 5 * 24 * time.Hour // since the last look
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	f.m.startClock(f.m.st.OwnerCheck, f.clk)
	if f.m.idleLastMon != *mono {
		t.Fatalf("the idle clock's monotonic reading at the new interval is %v, want the current %v", f.m.idleLastMon, *mono)
	}
	if got := f.m.idleNow(f.clk); !got.Equal(f.clk.UTC().Truncate(time.Millisecond)) {
		t.Fatalf("the idle clock right after the new interval reads %v, want its deadline's clock %v", got, f.clk)
	}
}
