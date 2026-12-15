package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// Every ClientRelay call makes one attempt unless its context is from
// withRetries: most are made with the vault's lock held, and a relay
// answering with waits must not hold that lock (and the idle lock with it)
// past one request. A deposit is one attempt even with withRetries (Tried,
// 0.88.7 §8.3), and so are the calls relayclient never retries (the claim
// read, the pair-code calls).
func TestRelayCallsOneAttemptUnlessWithRetries(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(503)
		_, _ = w.Write([]byte(`{"code":"unavailable","message":"later"}`))
	}))
	defer srv.Close()
	r := NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32)), srv.Client(), nil)
	poll := r.NewPollCollector(0).(*pollCollector)
	for _, c := range []struct {
		name    string
		retries bool // relayclient retries it, given withRetries
		call    func(context.Context) error
	}{
		{"Register", true, func(ctx context.Context) error { _, err := r.Register(ctx); return err }},
		{"Deposit", false, func(ctx context.Context) error {
			_, err := r.Deposit(ctx, srv.URL, "mbox", "v4.public.x", []byte("p"))
			return err
		}},
		{"Revoke", true, func(ctx context.Context) error { return r.Revoke(ctx, "jti", "x") }},
		{"PutClaim", true, func(ctx context.Context) error { _, _, err := r.PutClaim(ctx, []byte("c"), time.Hour); return err }},
		{"GetClaim", false, func(ctx context.Context) error { _, err := r.GetClaim(ctx, srv.URL, "claim"); return err }},
		{"DeleteClaim", true, func(ctx context.Context) error { return r.DeleteClaim(ctx, "claim") }},
		{"DeleteMailbox", true, r.DeleteMailbox},
		{"PutBlob", true, func(ctx context.Context) error {
			_, _, err := r.PutBlob(ctx, srv.URL, "mbox", "v4.public.x", []byte("b"))
			return err
		}},
		{"GetBlob", true, func(ctx context.Context) error { _, err := r.GetBlob(ctx, "blob"); return err }},
		{"DeleteBlob", true, func(ctx context.Context) error { return r.DeleteBlob(ctx, "blob") }},
		{"ListBlobs", true, func(ctx context.Context) error { _, err := r.ListBlobs(ctx); return err }},
		{"PairCodeSalts", false, func(ctx context.Context) error { _, err := r.PairCodeSalts(ctx); return err }},
		{"Ack", true, func(ctx context.Context) error { return poll.Ack(ctx, "msg") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			n.Store(0)
			if err := c.call(context.Background()); err == nil {
				t.Fatal("a 503 answered as done")
			}
			if got := n.Load(); got != 1 {
				t.Fatalf("%d requests without withRetries, want 1", got)
			}
			if c.name == "Ack" {
				return // a poll collector's acks are always one attempt (pollCollector.once)
			}
			n.Store(0)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := c.call(withRetries(ctx)); err == nil {
				t.Fatal("a 503 answered as done")
			}
			if got := n.Load(); c.retries && got < 2 || !c.retries && got != 1 {
				t.Fatalf("%d requests with withRetries (relayclient retries it: %v)", got, c.retries)
			}
		})
	}
	// The long poll, made without the lock (Step), keeps relayclient's
	// retries.
	n.Store(0)
	if _, err := poll.Next(context.Background()); err == nil {
		t.Fatal("a 503 answered as a batch")
	}
	if got := n.Load(); got < 2 {
		t.Fatalf("%d collect requests, want relayclient's retries", got)
	}
}

// claimVia is the fixture's relay with its claim uploads made by a real
// ClientRelay.
type claimVia struct {
	Relay
	cr *ClientRelay
}

func (r claimVia) PutClaim(ctx context.Context, data []byte, ttl time.Duration) (string, time.Time, error) {
	return r.cr.PutClaim(ctx, data, ttl)
}

// A relay call made with the vault's lock held (here connection.invite.create's
// claim upload, in the batch's handling) to a relay answering 429 with a
// retry_after of 30 s makes one request and returns at once: before, the
// relay client waited it out twice, about a minute with the lock held, and
// the idle lock (idleWatchOnce) waited with it.
func TestLockedRelayCallDoesNotWaitOutRetryAfter(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(429)
		_, _ = w.Write([]byte(`{"code":"rate_limited","message":"later","retry_after":30}`))
	}))
	defer srv.Close()
	d := newDevFixture(t)
	d.m.relay = claimVia{d.m.relay, NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32)), srv.Client(), nil)}
	app := d.self()
	held := make(chan time.Duration, 1)
	go func() {
		// The idle lock's look (idleWatchOnce) takes the same lock.
		time.Sleep(200 * time.Millisecond)
		start := time.Now()
		d.m.mu.Lock()
		held <- time.Since(start)
		d.m.mu.Unlock()
	}()
	start := time.Now()
	id := d.sendAs(app, "connection.invite.create", `{"ttl_seconds":600}`)
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the handling took %v", took)
	}
	if got := n.Load(); got != 1 {
		t.Fatalf("%d requests, want 1", got)
	}
	if r := find(d.inbox(app)[app.peer.ID], reply(id)); errCode(r) != "relay_error" {
		t.Fatalf("answer %+v, want relay_error", r)
	}
	if w := <-held; w > 10*time.Second {
		t.Fatalf("the lock was held %v", w)
	}
}

// registerCtx records whether each registration's context allows
// relayclient's retries.
type registerCtx struct {
	Relay
	retries *[]bool
}

func (r registerCtx) Register(ctx context.Context) (Limits, error) {
	*r.retries = append(*r.retries, ctx.Value(retriesKey{}) != nil)
	return r.Relay.Register(ctx)
}

// An unlock's registration, made before the vault is shared (no lock to
// hold up), keeps relayclient's retries.
func TestUnlockRegisterKeepsRetries(t *testing.T) {
	d := newDevFixture(t)
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts := d.opts
	opts.Store = d.store
	inner := opts.Relay
	var retries []bool
	opts.Relay = func(base string, key ed25519.PrivateKey) Relay { return registerCtx{inner(base, key), &retries} }
	if m, out := altUnlockWith(d, opts, nil); m == nil || !out.OK {
		t.Fatalf("unlock: %+v", out)
	}
	if len(retries) == 0 {
		t.Fatal("no registration")
	}
	for _, r := range retries {
		if !r {
			t.Fatal("the unlock's registration made one attempt")
		}
	}
}
