package vault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// The waits below are long (heldWakeWait) and the hold's bound far
// (heldWakeBound): a wait that a lock did not end would outlive
// heldWakeDeadline, so the test fails rather than passing on its timer.
const (
	heldWakeWait     = 20 * time.Second
	heldWakeBound    = 10 * time.Second
	heldWakeDeadline = 3 * time.Second
)

// clockRead makes m's clock close the returned channel at its next read:
// a wait has started once it reads the clock (waitWithoutBatch does, just
// before it sleeps).
func clockRead(m *Manager) <-chan struct{} {
	c := make(chan struct{})
	var once sync.Once
	m.mu.Lock()
	prev := m.now
	m.now = func() time.Time {
		once.Do(func() { close(c) })
		return prev()
	}
	m.mu.Unlock()
	return c
}

// lockWhenStarted locks m once started is closed and fails the test unless
// done reports within heldWakeDeadline of the lock.
func lockWhenStarted(t *testing.T, m *Manager, started <-chan struct{}, done <-chan error) error {
	t.Helper()
	select {
	case <-started:
	case <-time.After(heldWakeDeadline):
		t.Fatal("the wait did not start")
	}
	if err := m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	locked := time.Now()
	select {
	case err := <-done:
		if w := time.Since(locked); w > heldWakeDeadline {
			t.Fatalf("the wait went on %v after the lock", w)
		}
		return err
	case <-time.After(heldWakeDeadline):
		t.Fatal("the wait went on after the lock")
	}
	return nil
}

// heldWaitFixture is heldFixture with the hold's bound heldWakeBound away.
func heldWaitFixture(t *testing.T) (*devFixture, *tdev) {
	d, td := heldFixture(t, refA)
	d.m.mu.Lock()
	d.m.openedAt = time.Now().Add(-HeldAnswerHoldBound + heldWakeBound)
	d.m.mu.Unlock()
	return d, td
}

// signalNext is a collector whose collect fails with err. The first time,
// it arms clockRead on vault and hands the channel over: nothing on Run's
// goroutine reads the vault's clock between a failed collect and the retry
// wait, so the channel closes as that wait starts (its first reading).
type signalNext struct {
	fakeCollector
	err   error
	vault *Manager
	armed chan (<-chan struct{})
	once  sync.Once
}

func (c *signalNext) Next(context.Context) ([]Message, error) {
	c.once.Do(func() { c.armed <- clockRead(c.vault) })
	return nil, c.err
}

// armedIdle is an idle collector that arms clockRead as its collect
// begins, so that only the idle wait's own clock read (not Step's, nor
// Start's attachments loop's) signals that the wait has started.
type armedIdle struct {
	idleCollector
	started chan (<-chan struct{})
}

func (c armedIdle) Next(ctx context.Context) ([]Message, error) {
	c.started <- clockRead(c.vault)
	return c.idleCollector.Next(ctx)
}

// A Manager driven by Start and Step, never Run, still has its wake: a lock
// during a collector's idle wait ends it at once and releases nothing.
func TestALockDuringStepsIdleWaitEndsIt(t *testing.T) {
	d, td := heldWaitFixture(t)
	if err := d.m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	armed := make(chan (<-chan struct{}), 1)
	d.m.mu.Lock()
	d.m.collector = armedIdle{idleCollector: idleCollector{wait: heldWakeWait, vault: d.m}, started: armed}
	d.m.mu.Unlock()
	done := make(chan error, 1)
	go func() {
		_, err := d.m.Step(t.Context())
		done <- err
	}()
	var started <-chan struct{}
	select {
	case started = <-armed:
	case <-time.After(heldWakeDeadline):
		t.Fatal("the collect did not start")
	}
	if err := lockWhenStarted(t, d.m, started, done); err != nil && !errors.Is(err, ErrLocked) {
		t.Fatalf("the step returned %v", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent across the lock: %v", got)
	}
}

// Run's wait after a failed collect (a relay's retry_after of an hour) ends
// at a lock, and Run returns; nothing is released.
func TestALockDuringRunsRetryWaitEndsIt(t *testing.T) {
	d, td := heldWaitFixture(t)
	c := &signalNext{err: &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}, vault: d.m,
		armed: make(chan (<-chan struct{}), 1)}
	d.m.mu.Lock()
	d.m.collector = c
	d.m.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- d.m.Run(t.Context()) }()
	var started <-chan struct{}
	select {
	case started = <-c.armed:
	case <-time.After(heldWakeDeadline):
		t.Fatal("Run did not collect")
	}
	if err := lockWhenStarted(t, d.m, started, done); err != nil && !errors.Is(err, ErrLocked) {
		t.Fatalf("Run returned %v", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent across the lock: %v", got)
	}
}

// A collector of several mailboxes with none long-polled pauses through the
// vault's idle wait: a lock ends that pause at once and releases nothing.
func TestALockDuringAMultiCollectorsPauseEndsIt(t *testing.T) {
	d, td := heldWaitFixture(t)
	mc := &multiCollector{from: map[string]*collectPart{}, now: time.Now, idle: heldWakeWait, vault: d.m}
	started := clockRead(d.m)
	done := make(chan error, 1)
	go func() {
		_, err := mc.Next(t.Context())
		done <- err
	}()
	if err := lockWhenStarted(t, d.m, started, done); err != nil {
		t.Fatalf("the pause returned %v", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent across the lock: %v", got)
	}
}

// A clock that still reads before the bound when the wait's first part ends
// (it lost its monotonic reading) gets another part: the hold ends within
// this wait, at the bound by that clock, not at the next wait.
func TestHeldWaitWhoseClockLagsLoopsToTheBound(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := time.Now()
	const part = 20 * time.Millisecond
	real := time.Now()
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + part)
	d.m.now = func() time.Time {
		switch e := time.Since(real); {
		case e < part: // the first part: the bound one part away
			return clk
		case e < 3*part: // that part ended, but the clock lags: before the bound
			return clk.Add(part / 2)
		default:
			return clk.Add(part + time.Millisecond)
		}
	}
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, time.Second); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v by the wait's end, want [%s]", got, refA)
	}
}

// The release is decided on one reading of the vault's clock: a clock that
// reads past the bound once and before it the next time (it stepped back)
// still releases within the wait, never sleeping out the rest unreleased.
func TestHeldReleaseDecidedOnOneReading(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := time.Now()
	reads := 0
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound)
	d.m.now = func() time.Time {
		reads++
		if reads%2 == 0 {
			return clk.Add(-time.Second) // stepped back: before the bound
		}
		return clk.Add(time.Millisecond) // past the bound
	}
	d.m.mu.Unlock()
	if ok, err := d.m.waitWithoutBatch(t.Context(), nil, 200*time.Millisecond); !ok || err != nil {
		t.Fatalf("wait ended (%v)", err)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 1 || got[0] != refA {
		t.Fatalf("sent %v by the wait's end, want [%s]", got, refA)
	}
}

// A clock stuck just before the bound never stretches the wait past d, nor
// is it polled hard: each pass sleeps at least heldPollFloor, and the wait
// ends after d, releasing nothing.
func TestHeldWaitWhoseClockIsStuckEndsAfterD(t *testing.T) {
	d, td := heldFixture(t, refA)
	clk := time.Now()
	reads := 0
	d.m.mu.Lock()
	d.m.openedAt = clk.Add(-HeldAnswerHoldBound + time.Nanosecond) // just before the bound, for good
	d.m.now = func() time.Time { reads++; return clk }
	d.m.mu.Unlock()
	done := make(chan bool, 1)
	start := time.Now()
	go func() {
		ok, _ := d.m.waitWithoutBatch(t.Context(), nil, 50*time.Millisecond)
		done <- ok
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("the wait reported its context ended")
		}
	case <-time.After(heldWakeDeadline):
		t.Fatal("the wait went on past d")
	}
	if w := time.Since(start); w > heldWakeDeadline {
		t.Fatalf("the wait took %v", w)
	}
	if got := sentRefs(d.inbox(td)["c1"]); len(got) != 0 {
		t.Fatalf("sent before the bound: %v", got)
	}
	d.m.mu.Lock()
	n := reads
	d.m.mu.Unlock()
	if n > 20 { // a pass at least heldPollFloor: about 50 ms / 10 ms, two reads a pass
		t.Fatalf("the clock was read %d times in a 50 ms wait", n)
	}
}
