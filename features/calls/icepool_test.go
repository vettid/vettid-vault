package calls

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callswire"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// scriptIssuer answers each request with the next of its answers (the last one again once they run out), or with
// the error set for it.
type scriptIssuer struct {
	mu      sync.Mutex
	answers []*callswire.Answer
	errs    []error
	n       int
}

func (s *scriptIssuer) Credentials(context.Context, int) (*callswire.Answer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := min(s.n, max(len(s.answers), len(s.errs))-1)
	s.n++
	if i < len(s.errs) && s.errs[i] != nil {
		return nil, s.errs[i]
	}
	if i < len(s.answers) {
		return s.answers[i], nil
	}
	return &callswire.Answer{}, nil
}

func stunOf(servers []callwire.ICEServer) []string {
	for _, s := range servers {
		if s.Username == "" {
			return s.URLs
		}
	}
	return nil
}

var fallbackSTUN = []string{"stun:fallback.example.org:3478"}

// (VAULT-MESSAGING 0.100.24) The STUN URLs are calls_stun until an accepted answer has listed some; then the last
// such answer's, which an answer with none, a failure or a refusal leaves in place.
func TestPoolSTUNFallback(t *testing.T) {
	learned := []string{"stun:calls.example.org:3478"}
	is := &scriptIssuer{
		answers: []*callswire.Answer{nil, nil, {STUN: learned}, {STUN: nil}, nil},
		errs:    []error{errors.New("unreachable"), callswire.ErrResponse, nil, nil, errors.New("unreachable")},
	}
	p := poolWith(is)
	p.STUN = func(*vault.Session) []string { return fallbackSTUN }
	at := t0
	step := func(want []string, what string) {
		t.Helper()
		prime(p, at)
		servers, _, _ := p.Servers(nil, fmt.Sprintf("c%d", is.n), at)
		if got := stunOf(servers); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: STUN %v, want %v", what, got, want)
		}
		at = at.Add(time.Hour) // past every backoff and the hour's count
	}
	step(fallbackSTUN, "the issuer unreachable since the unlock")
	step(fallbackSTUN, "a refused answer")
	step(learned, "an accepted answer with STUN URLs")
	step(learned, "an accepted answer with none")
	step(learned, "unreachable again")

	// Without calls_stun and without an answer, no STUN entry (as before 0.100.24).
	q := poolWith(&scriptIssuer{errs: []error{errors.New("unreachable")}})
	prime(q, t0)
	if servers, _, _ := q.Servers(nil, "c", t0); len(servers) != 0 {
		t.Fatalf("servers %+v", servers)
	}
}

// (0.100.24) How the last request ended: ok, refused (an answer the vault discarded) or failed (anything else),
// when it ended by the vault's clock; nothing before the first request, and no status without an issuer.
func TestPoolStatus(t *testing.T) {
	issuerErr := &callswire.Error{Status: 429, Code: "busy"}
	is := &scriptIssuer{
		answers: []*callswire.Answer{nil, nil, nil, {TURN: []string{"turn:calls.example.org:3478"},
			Credentials: []callswire.Credential{{Username: "u", Credential: "c", Exp: t0.Add(9 * time.Hour)}}}},
		errs: []error{errors.New("unreachable"), fmt.Errorf("parse: %w", callswire.ErrResponse), issuerErr, nil},
	}
	p := poolWith(is)
	p.Since = func(time.Time) time.Duration { return 3*time.Second + 400*time.Millisecond }
	if st, ok := p.Status(nil, t0); !ok || st.LastFetch != "" || !st.LastAt.IsZero() || st.Usable != 0 {
		t.Fatalf("before any request: %+v %v", st, ok)
	}
	at := t0
	for _, want := range []string{FetchFailed, FetchRefused, FetchFailed, FetchOK} {
		prime(p, at)
		st, ok := p.Status(nil, at)
		if !ok || st.LastFetch != want || !st.LastAt.Equal(at.Add(3*time.Second)) {
			t.Fatalf("at %v: %+v, want %s ended at +3 s", at, st, want)
		}
		at = at.Add(time.Hour)
	}
	if st, _ := p.Status(nil, at); st.Usable != 1 {
		t.Fatalf("usable %d", st.Usable)
	}
	// Credentials without TURN URLs can give no TURN entry: none usable.
	q := poolWith(&scriptIssuer{answers: []*callswire.Answer{{Credentials: []callswire.Credential{{Username: "u", Credential: "c", Exp: t0.Add(9 * time.Hour)}}}}})
	prime(q, t0)
	if st, _ := q.Status(nil, t0); st.Usable != 0 || st.LastFetch != FetchOK {
		t.Fatalf("without TURN URLs: %+v", st)
	}
	if _, ok := (&Pool{}).Status(nil, t0); ok {
		t.Fatal("a status without an issuer")
	}
}

// (0.100.24) call.list carries ice_pool with an issuer, never a URL, username or credential, and none without one.
func TestListIcePool(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	p := poolWith(is)
	prime(p, t0)
	f := New(Options{ICE: p})
	h := featuretest.NewHost()
	h.AddDevice("dev-app", "app")
	r := featuretest.Call(f, h, t0.Add(time.Second), "app", "call.list", `{}`)
	raw := string(r.Body)
	o := r.Obj(t)
	pool, err := o.Object("ice_pool")
	if err != nil {
		t.Fatalf("no ice_pool: %s", raw)
	}
	if n, _ := pool.Uint("usable", 0, 4); n != PoolSize {
		t.Fatalf("usable %d: %s", n, raw)
	}
	if s, _ := pool.String("last_fetch"); s != FetchOK {
		t.Fatalf("last_fetch %q: %s", s, raw)
	}
	if !pool.Has("last_fetch_at") {
		t.Fatalf("no last_fetch_at: %s", raw)
	}
	for _, secret := range []string{"turn:", "stun:", "calls.example.org", `"u1"`, "credential", "username"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("%q in %s", secret, raw)
		}
	}
	// No issuer (a release without calls_url): no ice_pool.
	g := New(Options{})
	r = featuretest.Call(g, h, t0, "app", "call.list", `{}`)
	if strings.Contains(string(r.Body), "ice_pool") {
		t.Fatalf("ice_pool without an issuer: %s", r.Body)
	}
}

// (0.100.24) TURN does not depend on STUN: with TURN URLs and a usable credential a configuration has its TURN
// entry, even when no answer has listed STUN URLs and the release has no calls_stun.
func TestPoolTURNWithoutSTUN(t *testing.T) {
	turn := []string{"turn:calls.example.org:3478"}
	p := poolWith(&scriptIssuer{answers: []*callswire.Answer{{TURN: turn,
		Credentials: []callswire.Credential{{Username: "u", Credential: "c", Exp: t0.Add(6 * time.Hour)}}}}})
	prime(p, t0)
	servers, exp, _ := p.Servers(nil, "c", t0)
	if len(servers) != 1 || servers[0].Username != "u" || strings.Join(servers[0].URLs, ",") != turn[0] {
		t.Fatalf("servers %+v", servers)
	}
	if !exp.Equal(t0.Add(6 * time.Hour)) {
		t.Fatalf("exp %v", exp)
	}
}

// (0.100.24) The hour's limit is a sliding hour, not a clock hour: requests spread over a clock hour's boundary
// still count, and each slot opens again exactly one hour after its request.
func TestPoolHourIsSliding(t *testing.T) {
	is := &fakeIssuer{}
	p := poolWith(&emptyIssuer{is})
	base := t0.Add(40 * time.Minute) // 12:40, so the hour's requests run past 13:00
	for i := range RequestsPerHour {
		prime(p, base.Add(time.Duration(i)*time.Minute))
	}
	if n := len(is.asked()); n != RequestsPerHour {
		t.Fatalf("%d requests", n)
	}
	for _, at := range []time.Duration{21 * time.Minute, time.Hour - time.Second} {
		prime(p, base.Add(at))
		if n := len(is.asked()); n != RequestsPerHour {
			t.Fatalf("asked at +%v, within the hour of the first request", at)
		}
	}
	prime(p, base.Add(time.Hour))
	if n := len(is.asked()); n != RequestsPerHour+1 {
		t.Fatalf("at exactly an hour after the first request: %d", n)
	}
	prime(p, base.Add(time.Hour))
	if n := len(is.asked()); n != RequestsPerHour+1 {
		t.Fatal("the second slot opened before an hour after its request")
	}
}

// (0.100.24) ice_pool's usable counts only the credentials a configuration can still use: one whose exp is
// UsableFor (2 h) away or less no longer counts.
func TestPoolStatusUsableFor(t *testing.T) {
	p := poolWith(&fakeIssuer{exp: t0.Add(6 * time.Hour)})
	prime(p, t0)
	if st, _ := p.Status(nil, t0.Add(4*time.Hour-time.Second)); st.Usable != PoolSize {
		t.Fatalf("just before the 2 h rule: usable %d", st.Usable)
	}
	if st, _ := p.Status(nil, t0.Add(4*time.Hour)); st.Usable != 0 {
		t.Fatalf("at 2 h before exp: usable %d", st.Usable)
	}
}
