package vault

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// refusingRegister is a relay whose registration is refused with err.
type refusingRegister struct {
	Relay
	err error
}

func (r refusingRegister) Register(context.Context) (Limits, error) { return Limits{}, r.err }

// An unlock whose relay registration is refused answers retry with the relay's retry_after of a 429 or 5xx, taken as
// at most 3,600 s; none, a negative one, another status's or one that is not the relay's says nothing of a wait.
func TestUnlockRegisterRefusalSaysHowLongToWait(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want time.Duration
	}{
		{"429 with retry_after", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 120}, 2 * time.Minute},
		{"503 with retry_after", &relayclient.Error{Status: 503, Code: "unavailable", RetryAfter: 30}, 30 * time.Second},
		{"429 without", &relayclient.Error{Status: 429, Code: "rate_limited"}, 0},
		{"huge", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 1 << 40}, time.Hour},
		{"negative", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: -5}, 0},
		{"not the relay's", context.DeadlineExceeded, 0},
		{"403 with retry_after", &relayclient.Error{Status: 403, Code: "forbidden", RetryAfter: 60}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			if err := d.m.Lock(context.Background()); err != nil {
				t.Fatal(err)
			}
			opts := d.opts
			opts.Store = d.store
			inner := opts.Relay
			opts.Relay = func(base string, key ed25519.PrivateKey) Relay { return refusingRegister{inner(base, key), c.err} }
			m, out := altUnlockWith(d, opts, nil)
			if m != nil || out.OK || out.Code != CodeRetry {
				t.Fatalf("not a retry: %+v", out)
			}
			if out.RetryAfter != c.want {
				t.Fatalf("retry after %v, want %v", out.RetryAfter, c.want)
			}
		})
	}
}
