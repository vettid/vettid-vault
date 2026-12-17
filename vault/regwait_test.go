package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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
		{"499 with retry_after", &relayclient.Error{Status: 499, Code: "x", RetryAfter: 10}, 0},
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

// A refused registration (a right PIN) changes nothing in the stored state: the state object is the same bytes after
// it. The header holds §11.8's count reset: no failures, header_seq two past the one before (the attempt counted, then
// reset), as the answer reports. The next unlock, with the relay answering, opens the vault.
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
	hdrBefore := headerAt(t, d, testRelease.PCR0)
	m, out := altUnlockWith(d, refused, nil)
	if m != nil || out.Code != CodeRetry {
		t.Fatalf("not refused: %+v", out)
	}
	hdr := headerAt(t, d, testRelease.PCR0)
	if hdr.Backoff.Failures != 0 || !hdr.Backoff.NotBefore.IsZero() {
		t.Fatalf("the header's count after the refusal: %+v, want reset", hdr.Backoff)
	}
	if hdr.HeaderSeq != hdrBefore.HeaderSeq+2 || out.HeaderSeq != hdr.HeaderSeq {
		t.Fatalf("header_seq %d (answer %d), want %d", hdr.HeaderSeq, out.HeaderSeq, hdrBefore.HeaderSeq+2)
	}
	after, _, err := d.store.Get(ctx, store.StateKey(d.vid))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("a refused registration changed the stored state")
	}
	m, out = altUnlockWith(d, opts, nil)
	if m == nil || !out.OK {
		t.Fatalf("the unlock after the refusal: %+v", out)
	}
	m.Crash()
}

// Through the real relay client: a status in the error body never stands for the HTTP status. A 403 whose body says
// 429 with a retry_after is not retried and gives the phone no wait; a 429 whose body says 403 gives its retry_after.
func TestARegistrationRefusalIsJudgedByTheHTTPStatus(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int
		body   string
		calls  int32
		wait   time.Duration
	}{
		{"403 saying 429", 403, `{"status":429,"code":"rate_limited","message":"x","retry_after":1}`, 1, 0}, // 1 s: a wrong retry would sleep it, not give up
		{"429 saying 403", 429, `{"status":403,"code":"forbidden","message":"x","retry_after":3000}`, 1, 3000 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				n.Add(1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			r := NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), srv.Client(), nil)
			ctx, cancel := context.WithTimeout(withRetries(context.Background()), 10*time.Second)
			defer cancel()
			_, err := r.Register(ctx)
			var e *relayclient.Error
			if !errors.As(err, &e) || e.Status != c.status {
				t.Fatalf("err %v, want a relayclient.Error with status %d", err, c.status)
			}
			if got := n.Load(); got != c.calls {
				t.Fatalf("%d calls at the relay, want %d", got, c.calls)
			}
			if got := relayWait(busyRetryAfter(err)); got != c.wait {
				t.Fatalf("wait %v, want %v", got, c.wait)
			}
		})
	}
}
