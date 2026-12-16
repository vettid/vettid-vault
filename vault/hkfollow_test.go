package vault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The first housekeeping round is due exactly one idle round after the
// unlock's batch: on a fake clock (synctest), the owner check's deadline
// having passed at the first refused collect, nothing is held one
// nanosecond before that tick, and at it the hold starts and vault.held
// goes to the app.
func TestTheFirstRoundIsDueExactlyAnIdleRoundAfterTheUnlock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newOCFixture(t)
		const every = time.Minute
		clk := newHKClock(time.Now())
		f.m.mu.Lock()
		rec := f.m.st.OwnerCheck
		rec.LastAt, rec.Deadline = clk.now().Add(-23*time.Hour), clk.now().Add(time.Hour)
		f.m.mu.Unlock()
		r := &refusingRelay{first: func() { clk.add(2 * time.Hour) }} // past the deadline
		f.refuseAll(r, every, clk)
		ctx, cancel := context.WithCancel(t.Context())
		done := f.runAsync(ctx)
		synctest.Wait() // the first collect refused, Run waiting
		if r.collects.Load() != 1 {
			t.Fatalf("%d collects before the wait", r.collects.Load())
		}
		f.m.mu.Lock()
		due := f.m.batchedAt.Add(every)
		f.m.mu.Unlock()
		time.Sleep(time.Until(due) - time.Nanosecond)
		synctest.Wait()
		if f.holdStarted() != 0 || find(f.inbox(f.app)["dev1"], ofType("vault.held")) != nil {
			t.Fatal("held a nanosecond before the first round was due")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if f.holdStarted() != 1 || !f.audited("owner_check.held") {
			t.Fatalf("the hold entered %d times at the first round's tick, or not audited", f.holdStarted())
		}
		if find(f.inbox(f.app)["dev1"], ofType("vault.held")) == nil {
			t.Fatal("vault.held not sent at the first round's tick")
		}
		cancel()
		<-done
	})
}

// ProcessBatch looks at a round's context under the batch's mutex: a round
// whose wait ended meanwhile (Run's end) does nothing (no batch time, no
// Tick), and returns the context's error; with a live context the same
// round runs.
func TestARoundWhoseContextEndedDoesNothing(t *testing.T) {
	f := newOCFixture(t)
	cs := &collectedSeen{}
	f.m.addFeature(cs)
	f.m.mu.Lock()
	before := f.m.batchedAt
	f.m.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.m.ProcessBatch(ctx, idleCollector{vault: f.m}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("a round with an ended context returned %v", err)
	}
	f.m.mu.Lock()
	after := f.m.batchedAt
	f.m.mu.Unlock()
	if !after.Equal(before) || len(cs.seen()) != 0 {
		t.Fatalf("a round with an ended context ran (batch time moved %v, %d feature calls)", !after.Equal(before), len(cs.seen()))
	}
	if err := f.m.ProcessBatch(t.Context(), idleCollector{vault: f.m}, nil); err != nil {
		t.Fatal(err)
	}
	if got := cs.seen(); len(got) != 2 || got[0] || got[1] {
		t.Fatalf("a live round's Tick and BatchEnd saw %v, want [false false]", got)
	}
}

// slowRound is a feature whose first housekeeping round's Tick takes slow,
// recording each round's Tick start and end.
type slowRound struct {
	recSink
	slow   time.Duration
	mu     sync.Mutex
	rounds [][2]time.Time
}

func (s *slowRound) Name() string { return "slow-round" }
func (s *slowRound) Tick(se *Session) {
	if se.Collected() {
		return
	}
	start := time.Now()
	s.mu.Lock()
	first := len(s.rounds) == 0
	s.mu.Unlock()
	if first {
		time.Sleep(s.slow)
	}
	s.mu.Lock()
	s.rounds = append(s.rounds, [2]time.Time{start, time.Now()})
	s.mu.Unlock()
}
func (s *slowRound) BatchEnd(*Session) {}
func (s *slowRound) spans() [][2]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][2]time.Time(nil), s.rounds...)
}

// Through Run: a round that overran its interval is followed by half an
// interval even when the wait it ran in ended meanwhile and a refused poll
// came between (Run keeps the pace across the waits), not at once.
func TestAnOverrunRoundsPauseOutlastsARefusedPoll(t *testing.T) {
	f := newOCFixture(t)
	const every = 400 * time.Millisecond
	// Longer than any transient error's wait (retryWait: at most 1.5 s), so
	// the wait the round ran in is over when it ends.
	sr := &slowRound{slow: 1600 * time.Millisecond}
	f.m.addFeature(sr)
	r := &refusingRelay{err: errors.New("connection reset")}
	f.refuseAll(r, every, newHKClock(time.Now()))
	ctx, cancel := context.WithCancel(t.Context())
	done := f.runAsync(ctx)
	for limit := time.Now().Add(10 * time.Second); len(sr.spans()) < 2 && time.Now().Before(limit); {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	spans := sr.spans()
	if len(spans) < 2 {
		t.Fatalf("%d rounds", len(spans))
	}
	end, next := spans[0][1], spans[1][0]
	between := 0
	for _, at := range r.collectTimes() {
		if at.After(end) && at.Before(next) {
			between++
		}
	}
	if between == 0 {
		t.Fatal("fixture: no refused poll between the overrun round and the next")
	}
	if gap := next.Sub(end); gap < every/2-50*time.Millisecond {
		t.Fatalf("the next round came %v after a round that overran, want half an interval (%v)", gap, every/2)
	}
}
