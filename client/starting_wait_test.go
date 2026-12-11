package client

import (
	"fmt"
	"math"
	"testing"
	"time"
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
