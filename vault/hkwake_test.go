package vault

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vault/store"
)

// refusingRelay is the fixture's relay whose every collect fails with a 429
// asking an hour's retry_after; deposits still go through. first, if set,
// runs at the first collect, before it is refused.
type refusingRelay struct {
	Relay
	collects atomic.Int64
	first    func()
	ra       int   // retry_after in seconds; 0 for an hour
	err      error // if set, every collect fails with it instead (a transient error: retryWait's short wait)
	mu       sync.Mutex
	at       []time.Time // each collect's time
}

type refusedCollector struct {
	fakeCollector
	r *refusingRelay
}

func (c *refusedCollector) Next(context.Context) ([]Message, error) {
	c.r.mu.Lock()
	c.r.at = append(c.r.at, time.Now())
	c.r.mu.Unlock()
	if c.r.collects.Add(1) == 1 && c.r.first != nil {
		c.r.first()
	}
	if c.r.err != nil {
		return nil, c.r.err
	}
	ra := c.r.ra
	if ra == 0 {
		ra = 3600
	}
	return nil, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: ra}
}

func (r *refusingRelay) collectTimes() []time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Time(nil), r.at...)
}

func (r *refusingRelay) Collector(context.Context, bool) (Collector, error) {
	return &refusedCollector{r: r}, nil
}

// hkClock is a vault clock the test moves (m.now), safe to read from Run.
type hkClock struct{ ns atomic.Int64 }

func (c *hkClock) now() time.Time      { return time.Unix(0, c.ns.Load()).UTC() }
func (c *hkClock) set(t time.Time)     { c.ns.Store(t.UnixNano()) }
func (c *hkClock) add(d time.Duration) { c.ns.Add(int64(d)) }
func newHKClock(t time.Time) *hkClock  { c := &hkClock{}; c.set(t); return c }
func (f *ocFixture) holdStarted() int  { f.m.mu.Lock(); defer f.m.mu.Unlock(); return f.oc.started }
func (f *ocFixture) runAsync(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- f.m.Run(ctx) }()
	return done
}

// refuseAll puts r in place of f's relay, with an idle round of every and
// the vault's clock c.
func (f *ocFixture) refuseAll(r *refusingRelay, every time.Duration, c *hkClock) {
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	r.Relay = f.m.relay
	f.m.relay, f.m.collector = r, nil
	f.m.opt.PollWait = every
	f.m.now = c.now
}

// A relay that refuses every collect with an hour's retry_after holds back
// no housekeeping. The owner check's deadline passes (the vault's clock
// moves past it) at the first refusal: the hold starts at the first round,
// one idle round after the unlock (whose start ticked the owner check), not
// at once and not after the hour; its vault.held reaches the app, and the
// relay is asked to collect only once meanwhile.
func TestHousekeepingRunsWhileCollectsAreRefused(t *testing.T) {
	f := newOCFixture(t)
	const every = 200 * time.Millisecond
	clk := newHKClock(time.Now())
	f.m.mu.Lock()
	rec := f.m.st.OwnerCheck
	rec.LastAt, rec.Deadline = clk.now().Add(-23*time.Hour), clk.now().Add(time.Hour)
	f.m.mu.Unlock()
	var refusedAt atomic.Int64
	r := &refusingRelay{first: func() {
		clk.add(2 * time.Hour) // past the deadline
		refusedAt.Store(time.Now().UnixNano())
	}}
	f.refuseAll(r, every, clk)
	ctx, cancel := context.WithCancel(t.Context())
	done := f.runAsync(ctx)
	var heldAt time.Time
	for limit := time.Now().Add(5 * time.Second); time.Now().Before(limit); time.Sleep(time.Millisecond) {
		if f.holdStarted() > 0 {
			heldAt = time.Now()
			break
		}
	}
	if heldAt.IsZero() {
		cancel()
		<-done
		t.Fatal("the hold did not start while collects are refused")
	}
	after := heldAt.Sub(time.Unix(0, refusedAt.Load()))
	if after < every/2 {
		t.Fatalf("the hold started %v after the refusal: the first round came before an idle round since the unlock", after)
	}
	if after > 3*every {
		t.Fatalf("the hold started %v after the refusal, want within an idle round (%v)", after, every)
	}
	time.Sleep(3 * every) // more rounds, still within the retry_after
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end")
	}
	if n := r.collects.Load(); n != 1 {
		t.Fatalf("%d collects within the retry_after, want 1", n)
	}
	if f.oc.started != 1 || !f.audited("owner_check.held") {
		t.Fatalf("the hold entered %d times, or not audited", f.oc.started)
	}
	if find(f.inbox(f.app)["dev1"], ofType("vault.held")) == nil {
		t.Fatal("vault.held not sent while collects are refused")
	}
}

// collectedSeen is a feature that records Session.Collected at each Tick
// and BatchEnd.
type collectedSeen struct {
	recSink
	mu  sync.Mutex
	got []bool
	at  []time.Time // each Tick's time
}

func (c *collectedSeen) Name() string { return "collected-seen" }
func (c *collectedSeen) Tick(s *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, s.Collected())
	c.at = append(c.at, time.Now())
}
func (c *collectedSeen) BatchEnd(s *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, s.Collected())
}
func (c *collectedSeen) ticks() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.at...)
}
func (c *collectedSeen) seen() []bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]bool(nil), c.got...)
}

// Features tell a housekeeping round from a batch: in the rounds Run makes
// while its collects are refused, Tick and BatchEnd see Collected false
// (nothing was received: call liveness must not judge a silence by it); a
// batch of a collect that returned sees it true.
func TestHousekeepingRoundsAreNotCollects(t *testing.T) {
	f := newOCFixture(t)
	cs := &collectedSeen{}
	f.m.addFeature(cs)
	f.refuseAll(&refusingRelay{}, 50*time.Millisecond, newHKClock(time.Now()))
	ctx, cancel := context.WithCancel(t.Context())
	done := f.runAsync(ctx)
	time.Sleep(300 * time.Millisecond)
	cancel()
	<-done
	got := cs.seen()
	if len(got) < 4 {
		t.Fatalf("%d observer calls in the rounds, want at least two rounds' worth", len(got))
	}
	for i, c := range got {
		if c {
			t.Fatalf("call %d of a housekeeping round saw Collected true", i)
		}
	}
	if err := f.m.ProcessBatch(t.Context(), &fakeCollector{}, nil); err != nil {
		t.Fatal(err)
	}
	got = cs.seen()[len(got):]
	if len(got) != 2 || !got[0] || !got[1] {
		t.Fatalf("a collected batch's Tick and BatchEnd saw %v, want [true true]", got)
	}
}

// A pending deletion that a housekeeping round finishes, whose erase fails
// (the store unreachable past the retry bound), ends Run with that failure:
// the vault is locked and the marker stays for the resume; the failure is
// not dropped as a lock for the next Step to report.
func TestHousekeepingRoundReturnsAFailedErase(t *testing.T) {
	f := newOCFixture(t)
	f.m.mu.Lock()
	f.m.opt.DeleteRetry = fastRetry
	f.m.opt.Store = &delFailStore{Store: f.store, key: store.HeaderKey(f.vid, testRelease.PCR0), n: -1}
	f.m.mu.Unlock()
	r := &refusingRelay{}
	r.first = func() {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		f.m.beginDelete("app", time.Now()) // the round finishes it
	}
	f.refuseAll(r, 50*time.Millisecond, newHKClock(time.Now()))
	var err error
	select {
	case err = <-f.runAsync(t.Context()):
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end")
	}
	if err == nil || errors.Is(err, ErrLocked) {
		t.Fatalf("Run ended with %v, want the erase's failure", err)
	}
	if exists, marked := f.headerDeleting(); !exists || !marked {
		t.Fatal("the marker did not stay")
	}
}

// hkNext, with a clock the test sets: when a round is due and when the
// wait ends (every 100 ms; times in ms from the latest batch or round).
func TestHousekeepingSchedule(t *testing.T) {
	base := time.Unix(1_000_000, 0)
	ms := func(n int) time.Time { return base.Add(time.Duration(n) * time.Millisecond) }
	const every = 100 * time.Millisecond
	for _, c := range []struct {
		name               string
		now, deadline, end int // end -1: the latest was a batch
		act                hkAction
		wait               int
	}{
		{"before the round: wait until it", 30, 10_000, -1, hkWait, 70},
		{"the round's time", 100, 10_000, -1, hkRound, 0},
		{"overdue by several intervals: one round now", 450, 10_000, -1, hkRound, 0},
		{"due from the start, not the end, of a quick round", 100, 10_000, 30, hkRound, 0},
		{"a round of 75 ms adds no wait", 100, 10_000, 75, hkRound, 0},
		{"after a round that overran: half an interval", 160, 10_000, 150, hkWait, 40},
		{"half an interval after the overrun", 200, 10_000, 150, hkRound, 0},
		{"the deadline first, before the round", 100, 100, -1, hkDone, 0},
		{"the deadline past", 5_000, 1_000, -1, hkDone, 0},
		{"waits until the deadline when it comes first", 30, 60, -1, hkWait, 30},
	} {
		var end time.Time
		if c.end >= 0 {
			end = ms(c.end)
		}
		act, w := hkNext(ms(c.now), ms(c.deadline), base, end, every)
		if act != c.act || w != time.Duration(c.wait)*time.Millisecond {
			t.Errorf("%s: %v %v, want %v %v ms", c.name, act, w, c.act, c.wait)
		}
	}
}

// Through Run: rounds keep their interval while collects are refused (one
// per interval over a window, give or take one), and the wait ends at a
// short retry_after: the second collect comes after it (with collectWait's
// spread), not an interval or an hour late.
func TestHousekeepingRoundsKeepTheirInterval(t *testing.T) {
	f := newOCFixture(t)
	cs := &collectedSeen{}
	f.m.addFeature(cs)
	const every = 100 * time.Millisecond
	r := &refusingRelay{ra: 1}
	f.refuseAll(r, every, newHKClock(time.Now()))
	ctx, cancel := context.WithCancel(t.Context())
	done := f.runAsync(ctx)
	time.Sleep(3 * time.Second)
	cancel()
	<-done
	ticks := cs.ticks()
	if len(ticks) < 3 {
		t.Fatalf("%d rounds", len(ticks))
	}
	from, to := ticks[0], ticks[0].Add(time.Second)
	n := 0
	for _, at := range ticks {
		if !at.Before(from) && at.Before(to) {
			n++
		}
	}
	// A round is due from the previous one's start, so a sleep that overran
	// by an interval (a loaded machine) drops one: two are allowed for.
	if want := int(time.Second / every); n < want-2 || n > want+1 {
		t.Fatalf("%d rounds in a second, want %d (-2, +1)", n, want)
	}
	at := r.collectTimes()
	if len(at) < 2 {
		t.Fatalf("%d collects in 3 s with a retry_after of 1 s", len(at))
	}
	// collectWait: the retry_after plus a spread of half to one and a half
	// of retryBase (1 s), so 1.5 s to 2.5 s, and Step's own time.
	if gap := at[1].Sub(at[0]); gap < 1500*time.Millisecond || gap > 2800*time.Millisecond {
		t.Fatalf("the second collect %v after the first, want 1.5 s to 2.5 s (retry_after and its spread)", gap)
	}
}

// Collected is a poll's: a batch of messages a collector held from an
// earlier poll, given without one, is not collected, nor a dropped
// collector's (a hand-off), nor one that only an old mailbox's poll
// returned (a relay-key rotation's round that let them go before the
// current mailbox's long poll, where keep-alives arrive); a batch after a
// poll of the current mailbox that returned is.
func TestCollectedNeedsAPoll(t *testing.T) {
	f := newOCFixture(t)
	cs := &collectedSeen{}
	f.m.addFeature(cs)
	for i, c := range []struct {
		polled, current, handOff, want bool
	}{
		{polled: false, want: false},                              // held messages, released without a poll
		{polled: true, current: true, want: true},                 // a poll of the current mailbox returned
		{polled: true, current: false, want: false},               // only an old mailbox's poll returned
		{polled: true, current: true, handOff: true, want: false}, // a dropped collector's (handOff)
	} {
		msg := []Message{{MsgID: fmt.Sprintf("held-%d", i), Sender: "not a key"}} // dropped bad_sender: only the batch matters
		mc := &multiCollector{from: map[string]*collectPart{}, collected: c.polled, polledCurrent: c.current}
		n := len(cs.seen())
		f.m.mu.Lock()
		f.m.inHandOff = c.handOff
		f.m.mu.Unlock()
		err := f.m.ProcessBatch(t.Context(), mc, msg)
		f.m.mu.Lock()
		f.m.inHandOff = false
		f.m.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		got := cs.seen()[n:]
		if len(got) != 2 || got[0] != c.want || got[1] != c.want {
			t.Fatalf("polled %v, current %v, hand-off %v: Tick and BatchEnd saw %v, want %v", c.polled, c.current, c.handOff, got, c.want)
		}
	}
}

// A round that finishes a pending deletion is not bounded as other rounds
// are (hkRoundBound): finishDelete keeps its own budgets, and with a bound
// already past the deletion still completes (deleted reported).
func TestHousekeepingRoundDeletionUnbounded(t *testing.T) {
	old := hkRoundBound
	hkRoundBound = time.Nanosecond
	t.Cleanup(func() { hkRoundBound = old })
	f := newOCFixture(t)
	var events eventLog
	f.m.mu.Lock()
	f.m.opt.Lifecycle = events.add
	f.m.opt.DeleteRetry = fastRetry
	f.m.mu.Unlock()
	r := &refusingRelay{}
	r.first = func() {
		f.m.mu.Lock()
		defer f.m.mu.Unlock()
		f.m.beginDelete("app", time.Now())
	}
	f.refuseAll(r, 50*time.Millisecond, newHKClock(time.Now()))
	select {
	case <-f.runAsync(t.Context()):
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end")
	}
	if ev := events.all(); !containsStr(ev, "deleted") {
		t.Fatalf("the deletion did not complete in a round: lifecycle %v", ev)
	}
}
