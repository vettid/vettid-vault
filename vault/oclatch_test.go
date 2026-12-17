package vault

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/strictjson"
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

// A record stored before the latch (Gate set by the tick, Reached unset), as
// a vault already due or held when it is restarted onto this release, is
// latched by its Gate: a clock stepped back below the deadline at that
// restart still reads held, and the latch is set from it.
func TestAStoredCrossingWithoutTheLatchStaysHeld(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	f.m.mu.Lock()
	f.m.st.OwnerCheck.Gate, f.m.st.OwnerCheck.Reached = OwnerCheckHeld, false
	f.m.mu.Unlock()
	clk.set(d.Add(-time.Hour))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q for a stored crossing on a stepped-back clock", st)
	}
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil) // the start's tick
	f.m.mu.Lock()
	gate, reached := f.m.st.OwnerCheck.Gate, f.m.st.OwnerCheck.Reached
	f.m.mu.Unlock()
	if gate != OwnerCheckHeld || !reached {
		t.Fatalf("after the tick: gate %q, latched %v", gate, reached)
	}
	if r := f.req(t, f.app, "settings.get", `{}`); errCode(r) != "owner_check_required" {
		t.Fatalf("a restricted request served (%q)", errCode(r))
	}
}

// A reading alone (no batch, no change of Gate) marks the record changed,
// so the next write stores the latch: after a crash and a reload, a clock
// stepped back still reads held.
func TestALatchSetByAReadingIsStored(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	ctx := context.Background()
	f.m.mu.Lock()
	if err := f.m.flushIfDirty(ctx); err != nil { // nothing else left to write
		f.m.mu.Unlock()
		t.Fatal(err)
	}
	f.m.mu.Unlock()
	clk.set(d.Add(time.Second))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the deadline", st)
	}
	f.m.mu.Lock()
	err := f.m.flushIfDirty(ctx)
	f.m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.m.Crash()
	m, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.st.OwnerCheck.Reached {
		t.Fatal("a latch set by a reading was not written")
	}
}

// The tick's own reading latches too (housekeeping crosses the deadline,
// then the clock steps back), and neither a start's init on the existing
// record nor a settings change clears the latch.
func TestTheTicksReadingLatchesAndNothingButACheckClearsIt(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	clk.set(d.Add(time.Second))
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	clk.set(d.Add(-time.Hour))
	f.m.mu.Lock()
	f.m.ownerCheckInit(clk.now())
	prev := f.m.st.Settings
	next := prev
	next.OwnerCheckSeconds = uint64((12 * time.Hour) / time.Second)
	f.m.settingsOwnerCheck(prev, next, clk.now())
	reached := f.m.st.OwnerCheck.Reached
	f.m.mu.Unlock()
	if !reached {
		t.Fatal("the latch was cleared by a start's init or a settings change")
	}
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after the tick's crossing and a step back", st)
	}
}

// stateReader is a feature that reads the owner check's state whenever an activity is recorded, as holdDelivers
// does when a feed item is offered.
type stateReader struct {
	recSink
	states []string
}

func (r *stateReader) Name() string { return "state-reader" }
func (r *stateReader) RecordActivity(s *Session, a Activity) {
	r.states = append(r.states, a.Kind+":"+s.OwnerCheckState())
}

// A passed check with a hold change clears the gate with the latch, before it records anything: the hold change's
// feed item, judged as it is recorded, does not latch the old deadline again from a gate left behind.
func TestAPassedChecksOwnRecordsDoNotLatchAgain(t *testing.T) {
	f, clk := latchFixture(t)
	sr := &stateReader{}
	f.m.addFeature(sr)
	clk.set(f.ocDeadline().Add(time.Minute))
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil) // the tick: gated
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true,"hold":false}`); errCode(r) != "" {
		t.Fatalf("check: %q", errCode(r))
	}
	f.m.mu.Lock()
	rec := *f.m.st.OwnerCheck
	f.m.mu.Unlock()
	if rec.Reached || rec.Gate != "" {
		t.Fatalf("after a passed check: latched %v, gate %q", rec.Reached, rec.Gate)
	}
	if st := f.ocState(); st != OwnerCheckOK {
		t.Fatalf("state %q after a passed check", st)
	}
	judged := false
	for _, s := range sr.states {
		if strings.HasPrefix(s, "owner_check.hold_changed:") {
			judged = true
			if s != "owner_check.hold_changed:"+OwnerCheckOK {
				t.Fatalf("the hold change was judged %q", s)
			}
		}
	}
	if !judged {
		t.Fatal("setup: the hold change was not recorded")
	}
}

// Only a successful check clears the latch. Set by a reading alone (no tick, so no gate to mask it), it survives a
// failed check, a tick on a stepped-back clock, a settings change, a start's init, and a lock and unlock.
func TestOnlyASuccessfulCheckClearsTheLatch(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	latched := func(what string) {
		t.Helper()
		f.m.mu.Lock()
		r := f.m.st.OwnerCheck.Reached
		f.m.mu.Unlock()
		if !r {
			t.Fatalf("the latch was cleared by %s", what)
		}
	}
	clk.set(d.Add(time.Second))
	_ = f.ocState() // a request's reading
	f.m.mu.Lock()
	lastAt := f.m.st.OwnerCheck.LastAt
	f.m.mu.Unlock()
	// Stepped back to half an hour after the last check: before even the hour's deadline the settings change below
	// moves it to, so no reading can latch again and only the latch keeps the vault held.
	clk.set(lastAt.Add(30 * time.Minute))
	f.m.mu.Lock()
	gate := f.m.st.OwnerCheck.Gate
	f.m.ownerCheckFailed("pin", clk.now())
	f.m.mu.Unlock()
	if gate != "" {
		t.Fatalf("setup: gate %q", gate)
	}
	latched("a failed check")
	f.m.mu.Lock()
	f.m.ownerCheckInit(clk.now())
	prev := f.m.st.Settings
	next := prev
	next.IdleLockSeconds = 600
	next.OwnerCheckSeconds = uint64(time.Hour / time.Second) // shorter: the deadline-moving branch runs too
	f.m.settingsOwnerCheck(prev, next, clk.now())
	nd := f.m.st.OwnerCheck.Deadline
	f.m.mu.Unlock()
	if want := lastAt.Add(time.Hour); !nd.Equal(want) {
		t.Fatalf("setup: the shorter interval's deadline %v, want the last check plus an hour %v", nd, want)
	}
	latched("a start's init or a settings change")
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	latched("a tick on the stepped-back clock")
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after the tick on the stepped-back clock", st)
	}
	if err := f.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	reached := m.st.OwnerCheck.Reached
	m.mu.Unlock()
	if !reached {
		t.Fatal("the latch was cleared by a lock and unlock")
	}
}

// A step forward past the deadline latches too: back below it, before any tick, the vault still reads held.
func TestAStepForwardLatchesUntilACheck(t *testing.T) {
	f, clk := latchFixture(t)
	d := f.ocDeadline()
	clk.set(d.Add(72 * time.Hour))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after a step forward", st)
	}
	clk.set(d.Add(-time.Hour))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after a step forward and back", st)
	}
}

// hold_off_until is latched the same way: a reading past it turns the hold on, a clock stepped back below it does
// not turn it off again (before or after the tick), and a successful check clears that latch.
func TestTheHoldOffsEndIsLatched(t *testing.T) {
	f, clk := latchFixture(t)
	until := clk.now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true,"hold":false,"until":"`+until.Format(time.RFC3339)+`"}`); errCode(r) != "" {
		t.Fatalf("check with a hold-off: %q", errCode(r))
	}
	d := f.ocDeadline()
	if !d.Before(until) {
		t.Fatalf("setup: deadline %v not before the hold-off's end %v", d, until)
	}
	clk.set(d.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckDue {
		t.Fatalf("state %q past the deadline, the hold off", st)
	}
	clk.set(until.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the hold-off's end", st)
	}
	clk.set(until.Add(-time.Hour)) // stepped back below hold_off_until, still past the deadline
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("a clock stepped back below hold_off_until turned the hold off (%q)", st)
	}
	if r := f.req(t, f.desk, "test.req", `{}`); errCode(r) != "owner_check_required" {
		t.Fatalf("a desktop served while the hold-off had ended: %q", errCode(r))
	}
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil) // the tick ends the hold-off in the settings
	f.m.mu.Lock()
	holdOff, ended := f.m.st.Settings.HoldOff, f.m.st.OwnerCheck.HoldOffEnded
	f.m.mu.Unlock()
	if holdOff || ended {
		t.Fatalf("after the tick: hold off %v, latch %v", holdOff, ended)
	}
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q after the tick on the stepped-back clock", st)
	}
}

// holdOffFixture is a latch fixture whose last check turned the hold off until 72 h from now (the deadline 24 h from
// now); it returns the hold-off's end.
func holdOffFixture(t *testing.T) (*ocFixture, *ocClock, time.Time) {
	t.Helper()
	f, clk := latchFixture(t)
	until := clk.now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true,"hold":false,"until":"`+until.Format(time.RFC3339)+`"}`); errCode(r) != "" {
		t.Fatalf("check with a hold-off: %q", errCode(r))
	}
	return f, clk, until
}

func (f *ocFixture) holdOff() (bool, bool) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	return f.m.st.Settings.HoldOff, f.m.st.OwnerCheck.HoldOffEnded
}

// A plain successful check (one that leaves the hold as it is) after a reading reached hold_off_until, on a clock
// stepped back below it and before any tick, ends that hold-off: the new interval is held past its deadline, a desktop
// refused. A check that sets a new hold-off instead is honored.
func TestAPlainCheckEndsAnExpiredHoldOff(t *testing.T) {
	for _, newHoldOff := range []bool{false, true} {
		f, clk, until := holdOffFixture(t)
		d := f.ocDeadline()
		clk.set(until.Add(time.Minute))
		if st := f.ocState(); st != OwnerCheckHeld {
			t.Fatalf("state %q past the hold-off's end", st)
		}
		clk.set(d.Add(time.Minute)) // stepped back below hold_off_until
		later := clk.now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
		var change *HoldChange // a plain check: the hold as it is
		if newHoldOff {
			change = &HoldChange{On: false, Until: later}
		}
		// The check, handled before any tick (as in the batch whose request read the end): what every successful
		// check runs (a transfer's approval, a recovery and a new credential too).
		f.m.mu.Lock()
		v := f.m.st.Settings.Version
		f.oc.got = nil
		f.m.ownerCheckPassed(change, true, "", clk.now())
		f.m.flushThenDrain(context.Background())
		v2 := f.m.st.Settings.Version
		f.m.mu.Unlock()
		holdOff, ended := f.holdOff()
		if ended {
			t.Fatal("the hold-off's latch outlived a successful check")
		}
		if holdOff != newHoldOff {
			t.Fatalf("new hold-off %v: hold off %v after the check", newHoldOff, holdOff)
		}
		if !newHoldOff {
			// The hold-off's end is the settings' change, as the tick makes it: audited and in the feed, a new
			// version, and the devices told.
			if !f.oc.hasActivity("owner_check.hold_changed", "on:expired") {
				t.Fatal("the expired hold-off's end was not recorded (on:expired)")
			}
			if v2 != v+1 {
				t.Fatalf("settings version %d after the check, want %d", v2, v+1)
			}
			if !f.gotSettingsChanged(t, v2) {
				t.Fatal("no settings.changed sync event for the hold-off's end")
			}
		}
		nd := f.ocDeadline()
		if !nd.Before(until) {
			t.Fatalf("setup: the new deadline %v is not before the old hold-off's end %v", nd, until)
		}
		clk.set(nd.Add(time.Minute))
		want := OwnerCheckHeld
		if newHoldOff {
			want = OwnerCheckDue
		}
		if st := f.ocState(); st != want {
			t.Fatalf("new hold-off %v: state %q past the new deadline, want %q", newHoldOff, st, want)
		}
		if !newHoldOff {
			if r := f.req(t, f.desk, "test.req", `{}`); errCode(r) != "owner_check_required" {
				t.Fatalf("a desktop served past the new deadline: %q", errCode(r))
			}
		}
	}
}

// A check handled when the clock is past hold_off_until, before any reading of it (no tick, no request between), ends
// the hold-off as the tick would: a clock then stepped back below hold_off_until leaves the hold on.
//
// The check is judged by the owner check's clock (here the test's, past the end), not the time the batch passes in
// (here the real one, before it); at exactly hold_off_until the hold-off is over, as for the tick.
func TestACheckPastTheHoldOffsEndEndsItUnread(t *testing.T) {
	for _, past := range []time.Duration{0, time.Minute} {
		f, clk, until := holdOffFixture(t)
		if _, ended := f.holdOff(); ended {
			t.Fatal("setup: the hold-off's end latched before any reading past it")
		}
		clk.set(until.Add(past)) // no reading at this time but the check's own
		f.m.mu.Lock()
		f.m.ownerCheckPassed(nil, true, "", time.Now())
		f.m.mu.Unlock()
		if holdOff, _ := f.holdOff(); holdOff {
			t.Fatalf("%v past it: a check at the hold-off's end kept it", past)
		}
		clk.set(until.Add(-time.Hour)) // stepped back below the old hold_off_until
		_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
		if holdOff, _ := f.holdOff(); holdOff {
			t.Fatalf("%v past it: a clock stepped back brought the ended hold-off back", past)
		}
		clk.set(f.ocDeadline().Add(time.Minute))
		if st := f.ocState(); st != OwnerCheckHeld {
			t.Fatalf("%v past it: state %q past the new deadline, want held", past, st)
		}
	}
}

// The hold-off latch is stored, by a reading alone (with the deadline latched already, so only it changes): after
// a write and a crash, the reloaded record has it, and a clock stepped back below hold_off_until reads held. A failed
// check and a start's init keep it.
func TestTheHoldOffLatchIsStoredAndKept(t *testing.T) {
	f, clk, until := holdOffFixture(t)
	d := f.ocDeadline()
	ctx := context.Background()
	clk.set(d.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckDue { // the deadline latched, the hold off
		t.Fatalf("state %q past the deadline, the hold off", st)
	}
	f.m.mu.Lock()
	if err := f.m.flushIfDirty(ctx); err != nil {
		f.m.mu.Unlock()
		t.Fatal(err)
	}
	f.m.mu.Unlock()
	clk.set(until.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the hold-off's end", st)
	}
	f.m.mu.Lock()
	err := f.m.flushIfDirty(ctx) // the reading's change alone
	f.m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	// Back below hold_off_until (no reading can latch it again): a failed check and a start's init keep it.
	clk.set(until.Add(-time.Hour))
	f.m.mu.Lock()
	f.m.ownerCheckFailed("pin", clk.now())
	f.m.ownerCheckInit(clk.now())
	ended := f.m.st.OwnerCheck.HoldOffEnded
	f.m.mu.Unlock()
	if !ended {
		t.Fatal("a failed check or a start's init cleared the hold-off's latch")
	}
	f.m.Crash()
	m, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.addFeature(&ocFeature{})
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshOwnerCred()
	if !m.st.OwnerCheck.HoldOffEnded {
		t.Fatal("the hold-off's latch was not stored")
	}
	if st := m.ownerCheckStateOn(until.Add(-time.Hour)); st != OwnerCheckHeld {
		t.Fatalf("state %q after the reload on a clock stepped back below hold_off_until", st)
	}
}

// hasActivity: the hold's change recorded as the tick records an expired hold-off's end (audit, feed, high).
func (o *ocFeature) hasActivity(kind, ref string) bool {
	for _, a := range o.got {
		if a.Kind == kind && a.Ref == ref && a.Audit && a.Feed && a.Priority == "high" {
			return true
		}
	}
	return false
}

// gotSettingsChanged: the desktop got a settings.changed sync event for version v.
func (f *ocFixture) gotSettingsChanged(t *testing.T, v uint64) bool {
	t.Helper()
	for _, in := range f.inbox(f.desk)["desk1"] {
		if in.Type == "sync.event" && bodyStr(t, in, "kind") == "settings.changed" {
			o, err := strictjson.ParseObject(in.Body)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := o.Uint("version", 0, ^uint64(0)); err == nil && got == v {
				return true
			}
		}
	}
	return false
}

// A hold-off that ends before the deadline is latched by a reading past its end, with the deadline still ahead (the
// state OK then): a check after a clock stepped back below hold_off_until does not carry it into the next interval.
func TestAnEarlyHoldOffEndIsLatched(t *testing.T) {
	t.Run("OwnerCheckClock", func(t *testing.T) {
		f, clk := latchFixture(t)
		earlyHoldOffEnd(t, f, clk)
	})
	// The production path: no OwnerCheckClock, the vault's own clock (Manager.now) moved instead.
	t.Run("vault clock", func(t *testing.T) {
		f := newOCFixture(t)
		clk := &ocClock{t: time.Now()}
		f.m.mu.Lock()
		if f.m.opt.OwnerCheckClock != nil {
			f.m.mu.Unlock()
			t.Fatal("setup: the fixture set an OwnerCheckClock")
		}
		f.m.now = clk.now
		f.m.mu.Unlock()
		earlyHoldOffEnd(t, f, clk)
	})
}

func earlyHoldOffEnd(t *testing.T, f *ocFixture, clk *ocClock) {
	t.Helper()
	d := f.ocDeadline()
	until := clk.now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	if !until.Before(d) {
		t.Fatalf("setup: hold_off_until %v is not before the deadline %v", until, d)
	}
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true,"hold":false,"until":"`+until.Format(time.RFC3339)+`"}`); errCode(r) != "" {
		t.Fatalf("check with a hold-off: %q", errCode(r))
	}
	if !f.ocDeadline().After(until) {
		t.Fatal("setup: the new deadline is not after hold_off_until")
	}
	clk.set(until.Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckOK { // before the deadline: a reading only
		t.Fatalf("state %q before the deadline", st)
	}
	if _, ended := f.holdOff(); !ended {
		t.Fatal("a reading past hold_off_until, before the deadline, did not latch it")
	}
	clk.set(until.Add(-30 * time.Minute)) // stepped back below hold_off_until
	f.m.mu.Lock()
	f.m.ownerCheckPassed(nil, true, "", clk.now())
	f.m.mu.Unlock()
	if holdOff, _ := f.holdOff(); holdOff {
		t.Fatal("a plain check after the step back kept the ended hold-off")
	}
	clk.set(f.ocDeadline().Add(time.Minute))
	if st := f.ocState(); st != OwnerCheckHeld {
		t.Fatalf("state %q past the new deadline, want held", st)
	}
}

// On the vault's own clock (no OwnerCheckClock), a check is judged, and its interval starts, by the clock when it
// finishes, not by the time its batch started: one finishing past hold_off_until in a batch that began before it ends
// the hold-off, and the new deadline counts from the finish.
func TestACheckIsJudgedByTheClockWhenItFinishes(t *testing.T) {
	f := newOCFixture(t)
	until := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	if r := f.req(t, f.app, TypeOwnerCheck, `{"ok":true,"hold":false,"until":"`+until.Format(time.RFC3339)+`"}`); errCode(r) != "" {
		t.Fatalf("check with a hold-off: %q", errCode(r))
	}
	batch := until.Add(-time.Minute) // the batch's start, before the end
	finish := until.Add(time.Minute) // the clock when the check finishes, past it
	f.m.mu.Lock()
	f.m.now = func() time.Time { return finish }
	f.m.ownerCheckPassed(nil, true, "", batch)
	holdOff, lastAt := f.m.st.Settings.HoldOff, f.m.st.OwnerCheck.LastAt
	f.m.mu.Unlock()
	if holdOff {
		t.Fatal("a check finishing past hold_off_until kept the hold-off (judged by the batch's start)")
	}
	if !lastAt.Equal(finish.Truncate(time.Millisecond)) {
		t.Fatalf("the new interval starts at %v, want the finish %v", lastAt, finish)
	}
}
