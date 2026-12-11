package vault

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// retryAfterValues are the retry_after values every site is tried with:
// huge (past time.Duration's range in seconds), the bound and either side
// of it, normal, zero and negative.
var retryAfterValues = []struct {
	s    int
	want time.Duration // the wait a relay's retry_after gives
}{
	{math.MaxInt, time.Hour},
	{math.MaxInt64 / int(time.Second), time.Hour},
	{1 << 40, time.Hour},
	{maxRelayRetryAfter + 1, time.Hour},
	{3600, time.Hour},
	{3599, 3599 * time.Second},
	{30, 30 * time.Second},
	{1, time.Second},
	{0, 0},
	{-1, 0},
	{math.MinInt, 0},
}

// A relay's retry_after is honoured up to an hour at every site, never
// overflows into a negative or a past wait, and none or a negative one
// leaves the site's own backoff.
func TestRelayRetryAfterBoundedAtEverySite(t *testing.T) {
	if maxRelayRetryAfter != 3600 {
		t.Fatalf("maxRelayRetryAfter is %d, want 3600", maxRelayRetryAfter)
	}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	for _, v := range retryAfterValues {
		t.Run(fmt.Sprint(v.s), func(t *testing.T) {
			if got := relayWait(v.s); got != v.want {
				t.Errorf("relayWait = %v, want %v", got, v.want)
			}
			limited := &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: v.s}
			if got := retryAfter(limited); got != v.want {
				t.Errorf("outbox retryAfter = %v, want %v", got, v.want)
			}
			if got := retryAfterOf(limited); got != v.want {
				t.Errorf("rotation retryAfterOf = %v, want %v", got, v.want)
			}
			// Only a 429 carries a wait to the outbox and the rotation.
			other := &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: v.s}
			if retryAfter(other) != 0 || retryAfterOf(other) != 0 {
				t.Error("a wait from an answer other than 429")
			}
			// An attachment's retry: its own backoff (at most 30 s in the
			// first hour) or the retry_after, whichever is longer.
			e := &AttEntry{SentAt: now}
			attRetry(e, now, relayRetryAfter(limited))
			d := e.NotBefore.Sub(now)
			switch {
			case d <= 0:
				t.Errorf("attachment retry not after now: %v", d)
			case d < v.want:
				t.Errorf("attachment retry in %v, before the retry_after %v", d, v.want)
			case v.want > outboxMaxBackoff && d != v.want:
				t.Errorf("attachment retry in %v, want %v", d, v.want)
			case v.want <= outboxMaxBackoff && d > outboxMaxBackoff:
				t.Errorf("attachment retry in %v, past its own backoff", d)
			}
		})
	}
}

// The collect loop waits out a relay's retry_after (up to the hour) when
// it asks for longer than the loop's own wait, also through a joined
// error (a collector of several parts), and never sooner.
func TestCollectWaitHonoursRetryAfter(t *testing.T) {
	for _, v := range retryAfterValues {
		t.Run(fmt.Sprint(v.s), func(t *testing.T) {
			for _, err := range []error{
				&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: v.s},
				errors.Join(errors.New("old mailbox"), &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: v.s}),
			} {
				w := collectWait(0, err)
				switch {
				case w <= 0:
					t.Fatalf("wait %v", w)
				case v.want > 0 && (w < v.want || w > v.want+2*retryBase):
					t.Fatalf("wait %v, want %v to %v", w, v.want, v.want+2*retryBase)
				case v.want == 0 && w > 2*retryBase:
					t.Fatalf("wait %v past the loop's own", w)
				}
			}
		})
	}
	// Spread: vaults a relay asked to wait do not all poll again together.
	seen := map[time.Duration]bool{}
	for range 20 {
		seen[collectWait(0, &relayclient.Error{Status: 429, RetryAfter: 60})] = true
	}
	if len(seen) < 2 {
		t.Fatalf("collect waits not spread: %v", seen)
	}
	// Refused polls keep their own wait when it is the longer.
	if w := collectWait(20, &relayclient.Error{Status: 429, RetryAfter: 1}); w < retryMax/2 {
		t.Fatalf("refused wait %v", w)
	}
}

// deleteCounter is a relay whose DeleteBlob is counted and answered err.
type deleteCounter struct {
	Relay
	n    int
	err  error
	list BlobList
}

func (r *deleteCounter) ListBlobs(context.Context) (BlobList, error) { return r.list, nil }

func (r *deleteCounter) DeleteBlob(context.Context, string) error {
	r.n++
	return r.err
}

// The best-effort blob deletes (the drops and the orphan purge) send a
// relay nothing more in the pass once it asks to wait; an error without a
// retry_after does not stop them.
func TestBlobDeletesStopWhenTheRelayAsksToWait(t *testing.T) {
	ids := []string{"01JB2Z6V9K3M4N5P6Q7R8S9T71", "01JB2Z6V9K3M4N5P6Q7R8S9T72", "01JB2Z6V9K3M4N5P6Q7R8S9T73"}
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"429 retry_after", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}, 1},
		{"503 retry_after", &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: 120}, 1},
		{"503", &relayclient.Error{Status: 503, Code: "unavailable"}, 3},
		{"ok", nil, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
			rel := &deleteCounter{err: c.err}
			var list BlobList
			var discards []attDiscard
			d.withLock(func(m *Manager) {
				rel.Relay = m.relay
				m.relay = rel
				m.att = r
				for _, id := range ids {
					list.Blobs = append(list.Blobs, BlobEntry{BlobID: id, Sender: "dev", CreatedAt: m.attNow().Add(-48 * time.Hour).Format(time.RFC3339)})
					discards = append(discards, attDiscard{blob: id, sender: "dev"})
				}
			})
			rel.list = list
			d.m.attPurge(r, list, rel)
			if rel.n != c.want {
				t.Fatalf("purge: %d deletes, want %d", rel.n, c.want)
			}
			rel.n = 0
			d.m.attMaintain(r, &attWork{drops: ids})
			if rel.n != c.want {
				t.Fatalf("drops: %d deletes, want %d", rel.n, c.want)
			}
			rel.n = 0
			d.m.attMaintain(r, &attWork{discards: discards, needList: true})
			if rel.n != c.want {
				t.Fatalf("discards: %d deletes, want %d", rel.n, c.want)
			}
		})
	}
}

// raCollector fails every collect with a 429 asking a minute's wait.
type raCollector struct{ n atomic.Int32 }

func (c *raCollector) Next(context.Context) ([]Message, error) {
	c.n.Add(1)
	return nil, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}
}
func (c *raCollector) Ack(context.Context, string) error { return nil }
func (c *raCollector) Close() error                      { return nil }

// raRelay hands out its raCollector for every collect.
type raRelay struct {
	Relay
	c *raCollector
}

func (r *raRelay) Collector(context.Context, bool) (Collector, error) { return r.c, nil }

// Run's collect loop waits out a retry_after the relay client returned:
// no second poll within its own retry wait (at most 1.5 s).
func TestRunWaitsTheCollectRetryAfter(t *testing.T) {
	f := newFixture(t)
	cc := &raCollector{}
	f.m.mu.Lock()
	f.m.opt.PollWait = time.Millisecond // no first-poll spread
	f.m.relay = &raRelay{Relay: f.m.relay, c: cc}
	f.m.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	_ = f.m.Run(ctx)
	if n := cc.n.Load(); n != 1 {
		t.Fatalf("%d collects inside the retry_after, want 1", n)
	}
}

// A lock Run did not ask for ends its wait through a relay's retry_after
// at once (the idle lock's own; Lock and Crash zeroize the same way): Run
// returns ErrLocked, not when the retry_after runs out.
func TestALockEndsTheCollectRetryAfterWait(t *testing.T) {
	for _, lock := range []string{"idle", "Lock", "Crash"} {
		t.Run(lock, func(t *testing.T) {
			f := newFixture(t)
			cc := &raCollector{}
			f.m.mu.Lock()
			f.m.opt.PollWait = time.Millisecond // no first-poll spread
			f.m.relay = &raRelay{Relay: f.m.relay, c: cc}
			f.m.mu.Unlock()
			done := make(chan error, 1)
			go func() { done <- f.m.Run(t.Context()) }()
			for cc.n.Load() == 0 {
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond) // into the wait
			switch lock {
			case "idle":
				f.m.mu.Lock() // as idleWatchOnce locks
				_ = f.m.lockLocked(context.Background())
				f.m.mu.Unlock()
			case "Lock":
				_ = f.m.Lock(context.Background())
			case "Crash":
				f.m.Crash()
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrLocked) && !errors.Is(err, ErrCrash) {
					t.Fatalf("Run returned %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Run still waiting out the retry_after after the lock")
			}
		})
	}
}

// An old mailbox whose relay asks to wait (retry_after 60 s) is not
// collected again before then; the current mailbox is, every round.
func TestOldMailboxWaitsItsRetryAfter(t *testing.T) {
	old, main := &raCollector{}, &countCollector{}
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: old}, {mailbox: "cur", c: main, main: true}},
		from: map[string]*collectPart{}, now: func() time.Time { return now }, idle: time.Millisecond, gone: func(string) {},
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
	for _, step := range []struct {
		at        time.Duration
		old, main int
	}{{0, 1, 1}, {30 * time.Second, 1, 2}, {59 * time.Second, 1, 3}, {61 * time.Second, 2, 4}} {
		now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC).Add(step.at)
		if _, err := c.Next(context.Background()); err != nil {
			t.Fatalf("at %v: %v", step.at, err)
		}
		if n := int(old.n.Load()); n != step.old || main.n != step.main {
			t.Fatalf("at %v: old collected %d, current %d; want %d, %d", step.at, n, main.n, step.old, step.main)
		}
	}
}
