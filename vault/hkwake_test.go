package vault

import (
	"context"
	"errors"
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
}

type refusedCollector struct {
	fakeCollector
	r *refusingRelay
}

func (c *refusedCollector) Next(context.Context) ([]Message, error) {
	if c.r.collects.Add(1) == 1 && c.r.first != nil {
		c.r.first()
	}
	return nil, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}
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
	const every = 100 * time.Millisecond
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
}

func (c *collectedSeen) Name() string { return "collected-seen" }
func (c *collectedSeen) Tick(s *Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, s.Collected())
}
func (c *collectedSeen) BatchEnd(s *Session) { c.Tick(s) }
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
