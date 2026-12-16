package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vault/store"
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
		{"500 with retry_after", &relayclient.Error{Status: 500, Code: "internal", RetryAfter: 45}, 45 * time.Second},
		{"599 with retry_after", &relayclient.Error{Status: 599, Code: "x", RetryAfter: 10}, 10 * time.Second},
		{"600 with retry_after", &relayclient.Error{Status: 600, Code: "x", RetryAfter: 10}, 0},
		{"wrapped 429", fmt.Errorf("register: %w", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 90}), 90 * time.Second},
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

// A refused registration changes nothing stored: the state is the same bytes after it, and the next unlock, with
// the relay answering, opens the vault.
func TestAnUnlockAfterARefusedRegistrationOpens(t *testing.T) {
	d := newDevFixture(t)
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	before, _, err := d.store.Get(ctx, store.StateKey(d.vid))
	if err != nil {
		t.Fatal(err)
	}
	opts := d.opts
	opts.Store = d.store
	inner := opts.Relay
	refused := opts
	refused.Relay = func(base string, key ed25519.PrivateKey) Relay {
		return refusingRegister{inner(base, key), &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}}
	}
	if m, out := altUnlockWith(d, refused, nil); m != nil || out.Code != CodeRetry {
		t.Fatalf("not refused: %+v", out)
	}
	after, _, err := d.store.Get(ctx, store.StateKey(d.vid))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused registration changed the stored state")
	}
	m, out := altUnlockWith(d, opts, nil)
	if m == nil || !out.OK {
		t.Fatalf("the unlock after the refusal: %+v", out)
	}
	m.Crash()
}
