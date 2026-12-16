package vault

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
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
	// A refusal other than a 429 or 5xx keeps the loop's short wait, its
	// retry_after notwithstanding (§12.2: only the next poll tells).
	for _, err := range []error{
		&relayclient.Error{Status: 404, Code: CodeMailboxUnknown, RetryAfter: 3600},
		&relayclient.Error{Status: 401, Code: CodeTimestampStale, RetryAfter: 600},
	} {
		if w := collectWait(1, err); w > 2*retryBase {
			t.Fatalf("collectWait(%v) = %v, want the loop's own", err, w)
		}
	}
}

// deleteCounter is a relay whose DeleteBlob and ListBlobs are counted and
// answered err and listErr.
type deleteCounter struct {
	Relay
	n, lists     int
	once         int // calls whose context has no withRetries
	err, listErr error
	list         BlobList
}

func (r *deleteCounter) ListBlobs(ctx context.Context) (BlobList, error) {
	r.lists++
	if ctx.Value(retriesKey{}) == nil {
		r.once++
	}
	return r.list, r.listErr
}

func (r *deleteCounter) DeleteBlob(ctx context.Context, _ string) error {
	r.n++
	if ctx.Value(retriesKey{}) == nil {
		r.once++
	}
	return r.err
}

// The blob maintenance (drops, discards, the orphan purge, the list) asks
// a relay nothing more once it answers a 429 or 5xx with a retry_after,
// until that runs out, across passes; the drops and discards it did not
// get are queued again and go when it has. Another answer (no
// retry_after, or a 4xx's) stops nothing.
func TestBlobMaintenanceWaitsTheRelay(t *testing.T) {
	ids := []string{"01JB2Z6V9K3M4N5P6Q7R8S9T71", "01JB2Z6V9K3M4N5P6Q7R8S9T72", "01JB2Z6V9K3M4N5P6Q7R8S9T73"}
	for _, c := range []struct {
		name  string
		err   error
		waits bool
	}{
		{"429 retry_after", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}, true},
		{"503 retry_after", &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: 120}, true},
		{"404 retry_after", &relayclient.Error{Status: 404, Code: "not_found", RetryAfter: 60}, false},
		{"503", &relayclient.Error{Status: 503, Code: "unavailable"}, false},
		{"ok", nil, false},
	} {
		for _, op := range []string{"purge", "drops", "discards", "list"} {
			t.Run(c.name+"/"+op, func(t *testing.T) {
				d := newDevFixture(t)
				r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
				rel := &deleteCounter{err: c.err}
				var list BlobList
				var discards []attDiscard
				var mb string
				now := time.Now()
				d.withLock(func(m *Manager) {
					m.opt.AttachClock = func() time.Time { return now }
					rel.Relay = m.relay
					m.relay = rel
					m.att = r
					mb = m.st.Relay.Mailbox
					for _, id := range ids {
						list.Blobs = append(list.Blobs, BlobEntry{BlobID: id, Sender: "dev", CreatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339)})
						discards = append(discards, attDiscard{blob: id, sender: "dev"})
					}
				})
				rel.list = list
				if op == "list" {
					rel.err, rel.listErr = nil, c.err
				}
				queued := func() *attWork { // what the next pass takes (attMaintenanceWork)
					d.m.mu.Lock()
					defer d.m.mu.Unlock()
					w := &attWork{drops: r.drops, owed: r.owed, discards: r.discards, needList: len(r.discards) > 0}
					r.drops, r.owed, r.discards = nil, nil, nil
					return w
				}
				pass := func(w *attWork) {
					switch op {
					case "purge":
						d.m.attPurge(r, list, rel, mb)
					case "drops":
						d.m.attMaintain(r, w)
					case "discards", "list":
						d.m.attMaintain(r, w)
					}
				}
				first := &attWork{drops: ids}
				if op == "discards" || op == "list" {
					first = &attWork{discards: discards, needList: true}
				}
				pass(first)
				calls := rel.n
				if op == "list" {
					calls = rel.lists
				}
				want := 3
				if c.waits || op == "list" {
					want = 1
				}
				if calls != want {
					t.Fatalf("first pass: %d calls, want %d", calls, want)
				}
				if rel.once != 0 { // each maintenance site keeps relayclient's retries (withRetries)
					t.Fatalf("%d blob calls without relayclient's retries", rel.once)
				}
				if !c.waits {
					return
				}
				// A pass inside the wait: no call; what was not done is
				// queued again (the purge's rest waits for the next purge).
				w := queued()
				if op != "purge" && len(w.drops)+len(w.owed)+len(w.discards) != 3 {
					t.Fatalf("queued again: %d drops, %d owed, %d discards, want 3", len(w.drops), len(w.owed), len(w.discards))
				}
				rel.n, rel.lists = 0, 0
				now = now.Add(30 * time.Second)
				pass(w)
				if rel.n+rel.lists != 0 {
					t.Fatalf("inside the wait: %d deletes, %d lists", rel.n, rel.lists)
				}
				// After it: the queued work goes.
				rel.err, rel.listErr = nil, nil
				now = now.Add(2 * time.Hour)
				pass(queued())
				if op != "purge" && rel.n != 3 {
					t.Fatalf("after the wait: %d deletes, want 3", rel.n)
				}
			})
		}
	}
}

// One own relay's wait stops nothing at another: with a rotation's old
// mailbox asking to wait, the drops, discards and purge still go to the
// current mailbox in full.
func TestBlobMaintenanceWaitIsPerRelay(t *testing.T) {
	fx, old, cur := rotated(t)
	ids := []string{"01JB2Z6V9K3M4N5P6Q7R8S9T71", "01JB2Z6V9K3M4N5P6Q7R8S9T72", "01JB2Z6V9K3M4N5P6Q7R8S9T73"}
	r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
	var discards []attDiscard
	fx.w.mu.Lock()
	fx.w.blobDelErr = map[string]error{old: &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}}
	if fx.w.blobs == nil {
		fx.w.blobs = map[string]map[string][]byte{}
	}
	if fx.w.blobInfo == nil {
		fx.w.blobInfo = map[string]BlobEntry{}
	}
	created := fx.clk.Add(-48 * time.Hour).Format(time.RFC3339)
	for _, mb := range []string{old, cur} {
		fx.w.blobs[mb] = map[string][]byte{}
		for _, id := range ids {
			fx.w.blobs[mb][id] = []byte("x")
			fx.w.blobInfo[mb+"/"+id] = BlobEntry{Sender: "dev", CreatedAt: created}
		}
	}
	fx.w.mu.Unlock()
	for _, id := range ids {
		discards = append(discards, attDiscard{blob: id, sender: "dev"})
	}
	fx.do(func(m *Manager) { m.att = r })
	refill := func() { // what the last operation deleted, back
		fx.w.mu.Lock()
		defer fx.w.mu.Unlock()
		for _, mb := range []string{cur, old} {
			for _, id := range ids {
				fx.w.blobs[mb][id] = []byte("x")
			}
		}
	}
	deletes := func() (atOld, atCur int) {
		fx.w.mu.Lock()
		defer fx.w.mu.Unlock()
		for _, d := range fx.w.blobDeletes {
			switch {
			case strings.HasPrefix(d, old+"/"):
				atOld++
			case strings.HasPrefix(d, cur+"/"):
				atCur++
			}
		}
		fx.w.blobDeletes = nil
		return
	}
	rels, mbs := fx.m.ownRelayMailboxes()
	if len(rels) != 2 || mbs[0] != cur || mbs[1] != old {
		t.Fatalf("setup: own mailboxes %v", mbs)
	}
	fx.m.attMaintain(r, &attWork{drops: ids})
	if o, c := deletes(); o != 1 || c != 3 {
		t.Fatalf("drops: %d at the old mailbox, %d at the current one; want 1, 3", o, c)
	}

	refill()
	fx.m.attMaintain(r, &attWork{discards: discards, needList: true})
	if o, c := deletes(); o != 0 || c != 3 {
		t.Fatalf("discards: %d at the old mailbox, %d at the current one; want 0, 3", o, c)
	}
	refill()
	list, _ := rels[0].ListBlobs(context.Background())
	fx.m.attPurge(r, list, rels[0], mbs[0])
	oldList, _ := rels[1].ListBlobs(context.Background())
	fx.m.attPurge(r, oldList, rels[1], mbs[1])
	if o, c := deletes(); o != 0 || c != 3 {
		t.Fatalf("purge: %d at the old mailbox, %d at the current one; want 0, 3", o, c)
	}
	// The drops queued again are owed to the old mailbox only: passes
	// inside its wait ask nobody, and after it only the old one.
	takeOwed := func() *attWork {
		fx.m.mu.Lock()
		defer fx.m.mu.Unlock()
		w := &attWork{owed: r.owed}
		r.owed = nil
		return w
	}
	for range 10 {
		fx.setClk(fx.clk.Add(time.Second))
		fx.m.attMaintain(r, takeOwed())
	}
	if o, c := deletes(); o != 0 || c != 0 {
		t.Fatalf("drops queued again, inside the wait: %d at the old mailbox, %d at the current one; want 0, 0", o, c)
	}
	fx.w.mu.Lock()
	fx.w.blobDelErr = nil
	fx.w.mu.Unlock()
	fx.setClk(fx.clk.Add(time.Minute))
	fx.m.attMaintain(r, takeOwed())
	if o, c := deletes(); o != 3 || c != 0 {
		t.Fatalf("drops queued again, after the wait: %d at the old mailbox, %d at the current one; want 3, 0", o, c)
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
	f.m.opt.PollWait = time.Hour // no first-poll spread, and no housekeeping round in the wait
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
	for _, lock := range []string{"idle", "Lock", "Crash", "Lock then Crash"} {
		t.Run(lock, func(t *testing.T) {
			f := newFixture(t)
			cc := &raCollector{}
			f.m.mu.Lock()
			// No first-poll spread, and no housekeeping round in the wait (a
			// round would see the lock within a millisecond): the lock's wake
			// alone ends it.
			f.m.opt.PollWait = time.Hour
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
			case "Lock then Crash": // a second zeroize: the wake is not closed twice
				_ = f.m.Lock(context.Background())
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
// collected again before then; the current mailbox is, every round. A
// skipped collect leaves the part's collected-to and drain point as a
// failed one does.
func TestOldMailboxWaitsItsRetryAfter(t *testing.T) {
	for _, drained := range []bool{false, true} {
		t.Run(fmt.Sprintf("drained=%v", drained), func(t *testing.T) { oldMailboxWaits(t, drained) })
	}
}

func oldMailboxWaits(t *testing.T, drained bool) {
	old, main := &raCollector{}, &countCollector{}
	t0 := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	now := t0
	waits := map[string]time.Time{}
	to := t0.Add(-time.Hour)
	op := &collectPart{mailbox: "old", c: old, to: to, drained: drained}
	c := &multiCollector{parts: []*collectPart{op, {mailbox: "cur", c: main, main: true}},
		from: map[string]*collectPart{}, now: func() time.Time { return now }, idle: time.Millisecond, gone: func(string) {},
		stopped: func(string) bool { return false }, given: func(string, []string) {},
		waitUntil: func(mb string) time.Time { return waits[mb] },
		wait:      func(mb string, until time.Time) { waits[mb] = until }}
	for _, step := range []struct {
		at        time.Duration
		old, main int
	}{{0, 1, 1}, {30 * time.Second, 1, 2}, {59 * time.Second, 1, 3}, {61 * time.Second, 2, 4}} {
		now = t0.Add(step.at)
		if _, err := c.Next(context.Background()); err != nil {
			t.Fatalf("at %v: %v", step.at, err)
		}
		if n := int(old.n.Load()); n != step.old || main.n != step.main {
			t.Fatalf("at %v: old collected %d, current %d; want %d, %d", step.at, n, main.n, step.old, step.main)
		}
		if !op.to.Equal(to) || op.drained != drained {
			t.Fatalf("at %v: the old part's collected-to %v, drained %v moved", step.at, op.to, op.drained)
		}
	}
}

// Through Step: the old mailbox's wait outlives the collector, which a
// failed collect of the current mailbox drops; a refusal other than a 429
// or 5xx sets none.
func TestOldMailboxWaitKeptAcrossSteps(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want int // collects of the old mailbox in 5 steps inside 60 s
	}{
		{"429", relayErr(429, "rate_limited"), 1},
		{"503", relayErr(503, "unavailable"), 1},
		{"400", relayErr(400, "bad_request"), 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx, old, cur := rotated(t)
			re := c.err.(*relayclient.Error)
			re.RetryAfter = 60
			fx.w.mu.Lock()
			fx.w.collectErr[old] = re
			fx.w.collectErr[cur] = relayErr(503, "unavailable") // Step drops the collector each time
			fx.w.collects = nil
			fx.w.mu.Unlock()
			oldCollects := func() int {
				fx.w.mu.Lock()
				defer fx.w.mu.Unlock()
				n := 0
				for _, mb := range fx.w.collects {
					if mb == old {
						n++
					}
				}
				return n
			}
			for i := range 5 {
				fx.setClk(fx.clk.Add(10 * time.Second))
				if _, err := fx.m.Step(context.Background()); err == nil {
					t.Fatalf("step %d: the current mailbox's collect did not fail", i)
				}
			}
			if n := oldCollects(); n != c.want {
				t.Fatalf("old mailbox collected %d times in 50 s, want %d", n, c.want)
			}
			if c.want == 1 {
				fx.setClk(fx.clk.Add(21 * time.Second)) // 61 s after the first step's refusal
				_, _ = fx.m.Step(context.Background())
				if n := oldCollects(); n != 2 {
					t.Fatalf("old mailbox collected %d times after its wait, want 2", n)
				}
			}
		})
	}
}

// A drop is not made, nor queued again, once a later message names its
// blob again: neither a fresh one nor one queued again for a waiting relay.
func TestBlobDropNamedAgainIsKept(t *testing.T) {
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T71"
	d := newDevFixture(t)
	r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
	rel := &deleteCounter{err: &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}}
	now := time.Now()
	name := func(on bool) {
		d.withLock(func(m *Manager) {
			if on {
				m.st.attach().Entries["e1"] = &AttEntry{ID: "e1", Blob: &AttBlob{ID: id}}
			} else {
				delete(m.st.attach().Entries, "e1")
			}
		})
	}
	d.withLock(func(m *Manager) {
		m.opt.AttachClock = func() time.Time { return now }
		rel.Relay = m.relay
		m.relay = rel
		m.att = r
	})
	// Named when its drop comes: not deleted.
	name(true)
	d.m.attMaintain(r, &attWork{drops: []string{id}})
	if rel.n != 0 || len(r.owed) != 0 {
		t.Fatalf("a named blob's drop: %d deletes, %d queued again", rel.n, len(r.owed))
	}
	// Not named: the relay asks to wait, the drop is queued again; named
	// again meanwhile, it is neither deleted after the wait nor queued.
	name(false)
	d.m.attMaintain(r, &attWork{drops: []string{id}})
	if rel.n != 1 || len(r.owed) != 1 {
		t.Fatalf("setup: %d deletes, %d queued again", rel.n, len(r.owed))
	}
	name(true)
	rel.n, rel.err = 0, nil
	now = now.Add(2 * time.Hour)
	d.withLock(func(m *Manager) {})
	w := &attWork{owed: r.owed}
	r.owed = nil
	d.m.attMaintain(r, w)
	if rel.n != 0 || len(r.owed) != 0 {
		t.Fatalf("a drop named again meanwhile: %d deletes, %d queued again", rel.n, len(r.owed))
	}
}

// The drops and discards queued again keep at most attRequeueMax each,
// the newest; and one mailbox's recorded wait leaves another's alone.
func TestBlobRequeueBoundAndPerMailboxWait(t *testing.T) {
	d := newDevFixture(t)
	r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
	d.withLock(func(m *Manager) { m.att = r })
	var owed []attOwedDrop
	var discards []attDiscard
	for i := range attRequeueMax + 100 {
		owed = append(owed, attOwedDrop{id: fmt.Sprint(i), mbs: []string{"a"}})
		discards = append(discards, attDiscard{blob: fmt.Sprint(i)})
	}
	d.m.attRequeue(r, owed, discards)
	if len(r.owed) != attRequeueMax || len(r.discards) != attRequeueMax {
		t.Fatalf("queued again: %d owed, %d discards; want %d each", len(r.owed), len(r.discards), attRequeueMax)
	}
	if r.owed[len(r.owed)-1].id != fmt.Sprint(attRequeueMax+99) || r.owed[0].id != "100" {
		t.Fatalf("kept %s..%s, want the newest", r.owed[0].id, r.owed[len(r.owed)-1].id)
	}
	if !d.m.attAsked(r, "a", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}) {
		t.Fatal("a 429 with retry_after not recorded")
	}
	if !d.m.attWaiting(r, "a") || d.m.attWaiting(r, "b") {
		t.Fatalf("waiting: a %v, b %v; want a only", d.m.attWaiting(r, "a"), d.m.attWaiting(r, "b"))
	}
}
