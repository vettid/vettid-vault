package vault

import (
	"fmt"
	"math"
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
