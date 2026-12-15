package vault

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// refusingRelay is the fixture's relay whose every collect fails with a 429
// asking an hour's retry_after; deposits still go through.
type refusingRelay struct {
	Relay
	collects atomic.Int64
}

type refusedCollector struct {
	fakeCollector
	r *refusingRelay
}

func (c *refusedCollector) Next(context.Context) ([]Message, error) {
	c.r.collects.Add(1)
	return nil, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}
}

func (r *refusingRelay) Collector(context.Context, bool) (Collector, error) {
	return &refusedCollector{r: r}, nil
}

// A relay that refuses every collect with an hour's retry_after holds back
// no housekeeping: once the owner check's deadline passes, Run enters the held
// state and its vault.held reaches the app within an idle round, not after
// the hour; and the relay is asked to collect only once meanwhile.
func TestHousekeepingRunsWhileCollectsAreRefused(t *testing.T) {
	f := newOCFixture(t)
	r := &refusingRelay{Relay: f.m.relay}
	f.m.mu.Lock()
	// The deadline passes only once Run waits out the refused collect (Start's
	// tick at the unlock sees it ahead).
	rec := f.m.st.OwnerCheck
	rec.LastAt, rec.Deadline = time.Now().Add(-24*time.Hour), time.Now().Add(300*time.Millisecond)
	f.m.relay, f.m.collector = r, nil
	f.m.opt.PollWait = 100 * time.Millisecond // an idle round
	f.m.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- f.m.Run(ctx) }()
	time.Sleep(time.Second) // several idle rounds, far short of the hour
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
		t.Fatalf("the hold not entered while collects are refused (started %d)", f.oc.started)
	}
	if find(f.inbox(f.app)["dev1"], ofType("vault.held")) == nil {
		t.Fatal("vault.held not sent while collects are refused")
	}
}
