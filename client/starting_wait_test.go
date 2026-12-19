package client

import (
	"errors"
	"fmt"
	"math"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// The release_starting wait is 1 to 2 s whatever retry_after says: a huge
// one never overflows into a negative wait (a tight loop), and none or a
// negative one is a second.
func TestStartingWaitBounded(t *testing.T) {
	for _, c := range []struct {
		s    int
		want time.Duration
	}{
		{math.MaxInt, 2 * time.Second},
		{math.MaxInt64 / int(time.Second), 2 * time.Second},
		{1 << 40, 2 * time.Second},
		{30, 2 * time.Second},
		{2, 2 * time.Second},
		{1, time.Second},
		{0, time.Second},
		{-1, time.Second},
		{math.MinInt, time.Second},
	} {
		t.Run(fmt.Sprint(c.s), func(t *testing.T) {
			if got := startingWait(c.s); got != c.want {
				t.Fatalf("startingWait(%d) = %v, want %v", c.s, got, c.want)
			}
		})
	}
}

// A failed poll waits the retry_after of its collect's 429 or 5xx (up to
// maxRetryAfter) when it is longer than the backoff, joined with an
// outbox error or not. A retry_after on an outbox deposit's refusal, or
// on a collect refusal other than a 429 or 5xx, does not set the wait.
func TestPollBackoffHonoursRetryAfter(t *testing.T) {
	collect := func(st, s int) error {
		return &collectError{&relayclient.Error{Status: st, Code: "x", RetryAfter: s}}
	}
	for _, c := range []struct {
		s    int
		want time.Duration
	}{
		{math.MaxInt, time.Hour},
		{1 << 40, time.Hour},
		{3601, time.Hour},
		{120, 2 * time.Minute},
		{31, 31 * time.Second},
	} {
		for _, err := range []error{
			collect(429, c.s),
			collect(503, c.s),
			collect(500, c.s),
			collect(599, c.s),
			errors.Join(errors.New("persist"), collect(503, c.s)),
			errors.Join(&relayclient.Error{Status: 403, Code: "token_revoked"}, collect(429, c.s)),
			fmt.Errorf("poll: %w", errors.Join(&relayclient.Error{Status: 429, RetryAfter: 3600}, collect(429, c.s))),
		} {
			if got := PollBackoff(1, err); got != c.want {
				t.Fatalf("PollBackoff(%v) = %v, want %v", err, got, c.want)
			}
		}
	}
	// The backoff alone (full jitter, at most 30 s): no retry_after, a
	// zero or negative one, one on a collect refusal other than 429 or
	// 5xx, one on an outbox deposit's refusal, or none of a collect.
	for _, err := range []error{
		collect(429, 0),
		collect(429, -1),
		collect(429, math.MinInt),
		collect(404, 3600),
		collect(400, 3600),
		collect(499, 3600),
		collect(600, 3600),
		collect(999, 3600),
		collect(202, 3600),
		collect(0, 3600),
		errors.Join(&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}, collect(404, 0)),
		&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600},
		errors.New("persist"),
	} {
		if got := PollBackoff(10, err); got < 0 || got > 30*time.Second {
			t.Fatalf("PollBackoff(%v) = %v, want the backoff", err, got)
		}
	}
}
