package calls

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callswire"
)

// serve makes a configuration for a new call at now, as a call.start or an offer does, and waits for the request it
// may start; it reports whether the configuration carried a TURN entry.
func serve(t *testing.T, p *Pool, n *int, now time.Time) bool {
	t.Helper()
	*n++
	servers, _, err := p.Servers(nil, "call-"+strconv.Itoa(*n), now)
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	d := p.done
	p.mu.Unlock()
	if d != nil {
		<-d
	}
	_, turn := turnOf(servers)
	return turn
}

// VAULT-MESSAGING 0.100.28 "Never waiting, almost": a configuration needed while the pool has no usable credential
// asks the issuer at once, even while the vault waits after a failed attempt. This vault does not wait for the
// answer (it answers under its lock), so the call that found the pool empty goes without TURN, and a later call has
// it once that request has succeeded with TURN URLs. The refills the vault makes on its own still wait.
func TestPoolEmptyPoolCallAsksAtOnceGoesWithoutTURNAndALaterCallHasIt(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("refused"))
	p := poolWith(is)
	var calls int
	// Four failed attempts in a row: the vault now waits 30 minutes before refilling on its own.
	for _, at := range []time.Duration{0, time.Minute, 6 * time.Minute, 21 * time.Minute} {
		prime(p, t0.Add(at))
	}
	if n := len(is.asked()); n != 4 {
		t.Fatalf("set-up: %d requests", n)
	}
	// The issuer answers again; a refill on its own still waits.
	is.set(t0.Add(6*time.Hour), nil)
	prime(p, t0.Add(30*time.Minute))
	if n := len(is.asked()); n != 4 {
		t.Fatalf("a refill on its own went inside the wait: %d requests", n)
	}
	// A call asks at once. This vault does not wait for the answer, so this call goes without TURN, and the next
	// one has it.
	if serve(t, p, &calls, t0.Add(30*time.Minute)) {
		t.Fatal("the call that asked got a TURN entry without waiting")
	}
	if a := is.asked(); len(a) != 5 || a[4] != PoolSize {
		t.Fatalf("the call did not ask for a full pool at once: %v", a)
	}
	if !serve(t, p, &calls, t0.Add(30*time.Minute+time.Second)) {
		t.Fatal("the next call has no TURN entry")
	}
	if p.failures != 0 || !p.next.IsZero() {
		t.Fatalf("a success ends the waits: failures %d, next %v", p.failures, p.next)
	}
}

// A call's attempt counts as any other: toward the waits when it fails, and the vault's own refills wait from it.
func TestPoolCallAttemptCountsTowardTheWaits(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	p := poolWith(is)
	var calls int
	prime(p, t0) // fails: the next refill on its own after a minute
	serve(t, p, &calls, t0.Add(30*time.Second))
	if n := len(is.asked()); n != 2 {
		t.Fatalf("the call did not ask inside the minute: %d requests", n)
	}
	if p.failures != 2 {
		t.Fatalf("the call's failed attempt not counted: failures %d", p.failures)
	}
	// The second failure's wait, 5 minutes, runs from the call's attempt.
	prime(p, t0.Add(30*time.Second+5*time.Minute-time.Second))
	if n := len(is.asked()); n != 2 {
		t.Fatalf("a refill on its own before the call's wait ended: %d requests", n)
	}
	prime(p, t0.Add(30*time.Second+5*time.Minute))
	if n := len(is.asked()); n != 3 {
		t.Fatalf("no refill once the call's wait ended: %d requests", n)
	}
}

// Calls with an empty pool stay within the hour's and the day's limits.
func TestPoolCallAsksWithinTheLimits(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	p := poolWith(is)
	var calls int
	for i := range 3 * RequestsPerHour {
		serve(t, p, &calls, t0.Add(time.Duration(i)*time.Second))
	}
	if n := len(is.asked()); n != RequestsPerHour {
		t.Fatalf("%d requests from calls in an hour", n)
	}
	for h := range 20 {
		for i := range 2 * RequestsPerHour {
			serve(t, p, &calls, t0.Add(time.Duration(h+1)*time.Hour+time.Duration(i)*time.Second))
		}
	}
	if n := len(is.asked()); n != RequestsPerDay {
		t.Fatalf("%d requests from calls in a day", n)
	}
}

// Only an empty pool asks past the waits: with a usable credential left, the call takes it and the refill waits.
func TestPoolCallWithACredentialWaits(t *testing.T) {
	is := &fakeIssuer{}
	p := poolWith(is)
	p.turn = []string{"turn:calls.example.org:3478?transport=udp"}
	p.creds = []callswire.Credential{{Username: "u0", Credential: "c", Exp: t0.Add(6 * time.Hour)}}
	p.failures, p.next = 1, t0.Add(time.Minute)
	var calls int
	if !serve(t, p, &calls, t0.Add(10*time.Second)) {
		t.Fatal("the credential left was not given")
	}
	if n := len(is.asked()); n != 0 {
		t.Fatalf("a pool with a usable credential asked inside the wait: %d requests", n)
	}
	// Once it is retired the pool is empty, and the next call asks at once.
	p.Retire("call-1")
	serve(t, p, &calls, t0.Add(20*time.Second))
	if n := len(is.asked()); n != 1 {
		t.Fatalf("an empty pool did not ask at the call: %d requests", n)
	}
}

// Credentials too close to their exp are no credential: a call inside a wait with only those left asks at once.
func TestPoolCallWithOnlyAgedCredentialsAsks(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	p := poolWith(is)
	p.turn = []string{"turn:calls.example.org:3478?transport=udp"}
	p.creds = []callswire.Credential{{Username: "u0", Credential: "c", Exp: t0.Add(UsableFor)}}
	p.failures, p.next = 1, t0.Add(time.Minute)
	var calls int
	if serve(t, p, &calls, t0.Add(10*time.Second)) {
		t.Fatal("a credential in its last 2 hours was given")
	}
	if n := len(is.asked()); n != 1 {
		t.Fatalf("a pool with only aged credentials did not ask at the call: %d requests", n)
	}
}

// Calls inside a wait still start no second request while one is in flight, and a closed pool asks for nothing.
func TestPoolCallInsideAWaitInFlightAndClosed(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	p := poolWith(b)
	p.failures, p.next = 3, t0.Add(30*time.Minute)
	for i := range 3 {
		if _, _, err := p.Servers(nil, "c"+strconv.Itoa(i), t0.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	p.mu.Lock()
	sent, d := len(p.sent), p.done
	p.mu.Unlock()
	if sent != 1 {
		t.Fatalf("%d requests started by calls while one was in flight", sent)
	}
	close(b.release)
	<-d
	c := poolWith(is)
	c.failures, c.next = 3, t0.Add(30*time.Minute)
	c.Zeroize()
	var calls int
	serve(t, c, &calls, t0)
	if n := len(is.asked()); n != 1 {
		t.Fatalf("a closed pool asked at a call: %d requests in all", n)
	}
}

// A call that makes the pool forget its oldest call, retiring the last usable credential, finds the pool empty: it
// asks at once inside a wait, and goes without TURN.
func TestPoolCallThatForgetsTheLastCredentialAsks(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	p := poolWith(is)
	p.turn = []string{"turn:calls.example.org:3478?transport=udp"}
	p.creds = []callswire.Credential{{Username: "u0", Credential: "c", Exp: t0.Add(6 * time.Hour)}}
	p.give("old-0", "u0")
	for i := 1; i < MaxGiven; i++ {
		p.give("old-"+strconv.Itoa(i), "gone")
	}
	p.failures, p.next = 3, t0.Add(30*time.Minute)
	var calls int
	if serve(t, p, &calls, t0.Add(10*time.Second)) {
		t.Fatal("a retired credential was given")
	}
	if a := is.asked(); len(a) != 1 || a[0] != PoolSize {
		t.Fatalf("the call that emptied the pool did not ask at once: %v", a)
	}
}

// noTURNIssuer answers as fakeIssuer does, but lists no TURN URLs.
type noTURNIssuer struct{ *fakeIssuer }

func (f noTURNIssuer) Credentials(ctx context.Context, count int) (*callswire.Answer, error) {
	a, err := f.fakeIssuer.Credentials(ctx, count)
	if a != nil {
		a.TURN = nil
	}
	return a, err
}

// Credentials with no TURN URLs are no usable credential: call.list's ice_pool says 0, the refills on their own
// see a full pool, and a call asks at once (a full pool's worth) inside a wait.
func TestPoolCallWithCredentialsButNoTURNURLsAsks(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	p := poolWith(noTURNIssuer{is})
	prime(p, t0)
	if len(p.creds) != PoolSize || len(p.turn) != 0 {
		t.Fatalf("set-up: %d credentials, turn %v", len(p.creds), p.turn)
	}
	if st, _ := p.Status(nil, t0); st.Usable != 0 {
		t.Fatalf("ice_pool usable %d with no TURN URLs", st.Usable)
	}
	p.failures, p.next = 1, t0.Add(time.Hour)
	prime(p, t0.Add(time.Minute))
	if n := len(is.asked()); n != 1 {
		t.Fatalf("a refill on its own asked with a full pool: %d requests", n)
	}
	var calls int
	if serve(t, p, &calls, t0.Add(2*time.Minute)) {
		t.Fatal("a TURN entry with no TURN URLs")
	}
	if a := is.asked(); len(a) != 2 || a[1] != PoolSize {
		t.Fatalf("the call did not ask at once: %v", a)
	}
}

// A held vault makes no calls (§3.6.3): a configuration with an empty pool inside a wait asks nothing while it is
// held, and asks once the hold ends.
func TestPoolCallWhileHeldAsksNothing(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	p := poolWith(is)
	p.failures, p.next = 3, t0.Add(30*time.Minute)
	h := featuretest.NewHost()
	h.Hold = vault.OwnerCheckHeld
	at := t0.Add(time.Minute)
	if _, _, err := p.Servers(vault.NewSession(context.Background(), h, vault.PeerInfo{}, at, nil), "held", at); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	asked := p.inFlight || len(p.sent) != 0
	p.mu.Unlock()
	if asked || len(is.asked()) != 0 {
		t.Fatal("a held vault's call asked")
	}
	h.Hold = ""
	if _, _, err := p.Servers(vault.NewSession(context.Background(), h, vault.PeerInfo{}, at, nil), "free", at); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	d := p.done
	p.mu.Unlock()
	if d == nil {
		t.Fatal("no request once the hold ended")
	}
	<-d
	if n := len(is.asked()); n != 1 {
		t.Fatalf("%d requests once the hold ended", n)
	}
}
