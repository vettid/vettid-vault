package vault

import (
	"context"
	"sync"
	"testing"
	"time"
)

// ocClock is an owner-check clock the test steps (Options.OwnerCheckClock).
type ocClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *ocClock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *ocClock) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }
func (f *ocFixture) ocState() string {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	return f.m.ownerCheckState()
}
func (f *ocFixture) ocDeadline() time.Time {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	return f.m.st.OwnerCheck.Deadline
}

// latchFixture is an owner-check fixture on a clock the test steps.
func latchFixture(t *testing.T) (*ocFixture, *ocClock) {
	f := newOCFixture(t)
	c := &ocClock{t: time.Now()}
	f.m.mu.Lock()
	f.m.opt.OwnerCheckClock = c.now
	f.m.mu.Unlock()
	return f, c
}

// §3.6.3: none of the restricted owner requests is served after the
// deadline until a check succeeds, whatever the wall clock reads later. A
// clock stepped back below the deadline after a reading past it leaves the
// vault held: the gate still refuses, vault.status still says held.
func TestAClockSteppedBackKeepsTheHold(t *testing.T) {
	f, clk := latchFixture(t)
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "" {
		t.Fatalf("before the deadline: %q", errCode(r))
	}
	d := f.ocDeadline()
	clk.set(d.Add(time.Minute))
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "owner_check_required" {
		t.Fatalf("past the deadline: %q", errCode(r))
	}
	clk.set(d.Add(-time.Hour)) // the wall clock stepped back
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "owner_check_required" {
		t.Fatalf("a clock stepped back served a restricted request (%q)", errCode(r))
	}
	if st, _ := f.status(t, f.app).String("state"); st != OwnerCheckHeld {
		t.Fatalf("status %q after the step back, want held", st)
	}
	// Housekeeping (the tick) after the step back keeps it too.
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after a tick on the stepped-back clock", st)
	}
}

// The latch is set by any reading past the deadline, a request's own
// included, not only the tick's: a request handled after the crossing, then
// the clock stepped back before any tick, still finds the vault held.
func TestARequestsReadingLatchesTheDeadline(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	clk.set(d.Add(time.Second))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the deadline", st)
	}
	clk.set(d.Add(-time.Hour))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after the step back, before any tick", st)
	}
	// With the hold off, the latch reads as due, not ok.
	f.m.mu.Lock()
	f.m.st.Settings.HoldOff = true
	f.m.mu.Unlock()
	if st := f.ocState(); st != OwnerCheckDue {
		t.Fatalf("state %q with the hold off, want due", st)
	}
}

// The latch is part of the stored record: after a lock and an unlock, a
// clock stepped back below the deadline still reads as held.
func TestTheDeadlinesLatchSurvivesAReload(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	clk.set(d.Add(time.Minute))
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "owner_check_required" {
		t.Fatalf("past the deadline: %q", errCode(r))
	}
	if err := f.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.addFeature(&ocFeature{}) // the fixture's credential gate, as the first instance had
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshOwnerCred()
	if !m.st.OwnerCheck.Reached {
		t.Fatal("the latch was not stored")
	}
	if st := m.ownerCheckStateOn(d.Add(-time.Hour)); st != OwnerCheckHeld {
		t.Fatalf("state %q after the reload on a stepped-back clock", st)
	}
}

// A successful check clears the latch with the new interval: before the new
// deadline the vault is ok again, and a later step back below the old one
// changes nothing.
func TestASuccessfulCheckClearsTheLatch(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	clk.set(d.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the deadline", st)
	}
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true}`); errCode(r) != "" {
		t.Fatalf("check: %q", errCode(r))
	}
	f.m.mu.Lock()
	reached, next := f.m.st.OwnerCheck.Reached, f.m.st.OwnerCheck.Deadline
	f.m.mu.Unlock()
	if reached || !next.After(d) {
		t.Fatalf("after the check: latched %v, deadline %v (was %v)", reached, next, d)
	}
	if st := f.ocState(); st != OwnerCheckOK {
		t.Fatalf("state %q after a successful check", st)
	}
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "" {
		t.Fatalf("a restricted request after the check: %q", errCode(r))
	}
}
