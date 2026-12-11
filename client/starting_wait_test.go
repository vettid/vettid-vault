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

// A failed poll waits the relay's retry_after (up to maxRetryAfter) when
// it asks for longer than the backoff, also through a joined error.
func TestPollBackoffHonoursRetryAfter(t *testing.T) {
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
			&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: c.s},
			errors.Join(errors.New("persist"), &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: c.s}),
		} {
			if got := PollBackoff(1, err); got != c.want {
				t.Fatalf("PollBackoff(%d) = %v, want %v", c.s, got, c.want)
			}
		}
	}
	// A poll's joined error: the outbox's refusal (no retry_after) first
	// does not hide the collect's retry_after, wrapped or not.
	for _, err := range []error{
		errors.Join(&relayclient.Error{Status: 403, Code: "token_revoked"}, &relayclient.Error{Status: 429, RetryAfter: 120}),
		errors.Join(errors.Join(&relayclient.Error{Status: 404}), fmt.Errorf("collect: %w", &relayclient.Error{Status: 429, RetryAfter: 120})),
		errors.Join(&relayclient.Error{Status: 429, RetryAfter: 40}, &relayclient.Error{Status: 429, RetryAfter: 120}),
		errors.Join(&relayclient.Error{Status: 429, RetryAfter: 120}, &relayclient.Error{Status: 429, RetryAfter: 40}),
	} {
		if got := PollBackoff(1, err); got != 2*time.Minute {
			t.Fatalf("PollBackoff(%v) = %v, want 2m", err, got)
		}
	}
	// None, zero or negative: the backoff alone (full jitter, at most 30 s).
	for _, s := range []int{0, -1, math.MinInt} {
		if got := PollBackoff(10, &relayclient.Error{Status: 429, RetryAfter: s}); got < 0 || got > 30*time.Second {
			t.Fatalf("PollBackoff(%d) = %v", s, got)
		}
	}
}
