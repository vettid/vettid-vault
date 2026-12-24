package calls

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// VAULT-MESSAGING 0.100.29 §10.10 "Never waiting, almost" and "Placing a call": a call.start that finds the pool
// with no usable credential and a request in flight is answered once that request ends (success or failure) or
// 2 s have passed; the call is placed then, after every check again.

// waitSide is a caller's vault over a pool asking is, with no usable credential.
type waitSide struct {
	f  *Feature
	h  *featuretest.Host
	p  *Pool
	ek []byte
}

func newWaitSide(is vault.CallsIssuer, wait time.Duration) *waitSide {
	p := poolWith(is)
	f := New(Options{ICE: p, StartWait: wait})
	h := featuretest.NewHost()
	h.AddConnection("c1")
	h.AddDevice("dev-app", "app")
	sk, _ := suite.GeneratePrivateKey()
	return &waitSide{f: f, h: h, p: p, ek: sk.Public().Bytes()}
}

// start sends a call.start for a new call id from dev-app; it returns the id and the result.
func (w *waitSide) start(at time.Time) (string, featuretest.Result) {
	id := newCallID("c1")
	return id, featuretest.Call(w.f, w.h, at, "app", "call.start", startBodyID("c1", id, w.ek))
}

func (w *waitSide) offers() int { return len(w.h.SentOfType("call.offer")) }

// The call that finds the pool empty waits for the request it starts and gets TURN: no offer goes during the wait;
// once the request ends the call is placed with a TURN entry, and its credential is retired.
func TestStartWaitsForTheRequestAndHasTURN(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, r := w.start(t0)
	if r.Code != "deferred" || len(w.h.Waits) != 1 {
		t.Fatalf("the call.start did not wait: %q, %d waits", r.Code, len(w.h.Waits))
	}
	if w.offers() != 0 {
		t.Fatal("an offer went before the wait ended")
	}
	if _, ok := w.f.Get(id); ok {
		t.Fatal("the call is recorded before the wait ended")
	}
	close(b.release)
	out := w.h.RunWaits(t0.Add(time.Second), false)
	if len(out) != 1 || !out[0].OK() {
		t.Fatalf("answer after the wait: %+v", out)
	}
	if _, turn := turnOf(cfgServers(t, out[0].Body)); !turn {
		t.Fatal("the call that waited has no TURN entry")
	}
	if out[0].HeldForCall != id {
		t.Fatalf("the answer with TURN is not held for its call: %q", out[0].HeldForCall)
	}
	if w.offers() != 1 {
		t.Fatalf("%d offers after the wait", w.offers())
	}
	if c, ok := w.f.Get(id); !ok || c.State != StateRinging {
		t.Fatalf("the call after the wait: %+v", c)
	}
	if a := is.asked(); len(a) != 1 || a[0] != PoolSize {
		t.Fatalf("requests: %v", a)
	}
	if len(w.p.given) != 0 || len(w.p.creds) != PoolSize-1 {
		t.Fatalf("the placed call's credential was not retired: given %v, %d credentials", w.p.given, len(w.p.creds))
	}
}

// A request that fails ends the wait at once (it does not run to 2 s), the call is placed without TURN, and the
// configuration made after the wait starts no second request: in an outage, one request per call.
func TestStartWaitEndsWhenTheRequestFailsOneRequestPerCall(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	w := newWaitSide(is, 5*time.Second)
	for i := range 3 {
		at := t0.Add(time.Duration(i) * time.Minute)
		id, r := w.start(at)
		if r.Code != "deferred" {
			t.Fatalf("call %d did not wait: %q", i, r.Code)
		}
		begun := time.Now()
		out := w.h.RunWaits(at, false)
		if d := time.Since(begun); d > 3*time.Second {
			t.Fatalf("a failed request did not end the wait: %v", d)
		}
		if len(out) != 1 || !out[0].OK() {
			t.Fatalf("call %d: %+v", i, out)
		}
		if _, turn := turnOf(cfgServers(t, out[0].Body)); turn {
			t.Fatal("a TURN entry with no credential")
		}
		if n := sentCount(w.p); n != i+1 {
			t.Fatalf("call %d: %d requests, want one per call", i, n)
		}
		// Ended, so the next call is not busy.
		w.h.Reset()
		featuretest.Call(w.f, w.h, at.Add(time.Second), "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	}
}

// With the request still out after the bound, the wait ends and the call is placed without TURN; the request goes
// on, and a later call has its credential.
func TestStartWaitBoundedRequestGoesOn(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, 20*time.Millisecond)
	id, r := w.start(t0)
	if r.Code != "deferred" {
		t.Fatal(r.Code)
	}
	out := w.h.RunWaits(t0.Add(2*time.Second), false)
	if len(out) != 1 || !out[0].OK() {
		t.Fatalf("%+v", out)
	}
	if _, turn := turnOf(cfgServers(t, out[0].Body)); turn {
		t.Fatal("TURN before the request ended")
	}
	if w.offers() != 1 {
		t.Fatal("the call was not placed at the bound")
	}
	w.p.mu.Lock()
	inFlight, d := w.p.inFlight, w.p.done
	w.p.mu.Unlock()
	if !inFlight {
		t.Fatal("the request did not go on after the bound")
	}
	close(b.release)
	<-d
	featuretest.Call(w.f, w.h, t0.Add(3*time.Second), "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	_, r = w.start(t0.Add(4 * time.Second))
	if !r.OK() {
		t.Fatalf("a call with a credential in the pool waited: %q", r.Code)
	}
	if _, turn := turnOf(cfgServers(t, r.Body)); !turn {
		t.Fatal("the later call has no TURN entry")
	}
	if n := len(is.asked()); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// A pool with a usable credential, or with nothing in flight (a held vault, the limits spent), does not wait.
func TestStartDoesNotWaitWithACredentialOrNothingInFlight(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	w := newWaitSide(is, time.Minute)
	prime(w.p, t0)
	if _, r := w.start(t0); !r.OK() || len(w.h.Waits) != 0 {
		t.Fatalf("a pool with credentials waited: %q", r.Code)
	}
	is2 := &fakeIssuer{}
	is2.set(time.Time{}, errors.New("down"))
	w2 := newWaitSide(is2, time.Minute)
	w2.p.mu.Lock()
	for i := range RequestsPerHour {
		w2.p.sent = append(w2.p.sent, t0.Add(-time.Duration(i)*time.Minute))
	}
	w2.p.mu.Unlock()
	if _, r := w2.start(t0); !r.OK() || len(w2.h.Waits) != 0 {
		t.Fatalf("a call waited with nothing in flight: %q", r.Code)
	}
	// A host that cannot wait: placed at once.
	b := &blockingIssuer{fakeIssuer: &fakeIssuer{exp: t0.Add(6 * time.Hour)}, release: make(chan struct{})}
	defer close(b.release)
	w3 := newWaitSide(b, time.Minute)
	w3.h.NoWaits = true
	if _, r := w3.start(t0); !r.OK() || w3.offers() != 1 {
		t.Fatalf("a host that cannot wait: %q, %d offers", r.Code, w3.offers())
	}
}

// Its device's call.end during the wait: no offer, no call recorded, the call.start answered exists; the call id
// stays used (a later call.start with it is exists), also after a flush and unlock.
func TestStartWaitEndedByItsDevice(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, r := w.start(t0)
	if r.Code != "deferred" {
		t.Fatal(r.Code)
	}
	// Another device's call.end for it changes nothing; its own does.
	w.h.AddDevice("dev-desktop", "desktop")
	featuretest.Call(w.f, w.h, t0, "desktop", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	if len(w.f.withdrawn) != 0 {
		t.Fatal("another device's call.end withdrew the call")
	}
	if r := featuretest.Call(w.f, w.h, t0, "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	// The device stays busy until the wait ends: a redial meanwhile starts no second wait.
	if _, r := w.start(t0); r.Code != "busy" {
		t.Fatalf("a redial during the ended call's wait: %q", r.Code)
	}
	close(b.release)
	out := w.h.RunWaits(t0.Add(time.Second), false)
	if len(out) != 1 || out[0].Code != "exists" {
		t.Fatalf("answer after the call.end: %+v", out)
	}
	if w.offers() != 0 {
		t.Fatal("an offer went for a call its device ended")
	}
	if _, ok := w.f.Get(id); ok {
		t.Fatal("a call ended during the wait is recorded")
	}
	if len(w.h.SentOfType("call.end")) != 0 || len(w.h.Activities) != 0 {
		t.Fatalf("a call never placed told or recorded something: %+v %+v", w.h.SentOfType("call.end"), w.h.Activities)
	}
	if r := featuretest.Call(w.f, w.h, t0.Add(2*time.Second), "app", "call.start", startBodyID("c1", id, w.ek)); r.Code != "exists" {
		t.Fatalf("the ended call id used again: %q", r.Code)
	}
	g := New(Options{ICE: w.p})
	featuretest.RoundTrip(t, w.f, g)
	if r := featuretest.Call(g, w.h, t0.Add(3*time.Second), "app", "call.start", startBodyID("c1", id, w.ek)); r.Code != "exists" {
		t.Fatalf("the ended call id used again after an unlock: %q", r.Code)
	}
}

// not_encrypted from the caller's own device during the wait is refused (bad_request) and ends nothing: the call is
// placed after the wait.
func TestStartWaitNotEncryptedFromTheCallerEndsNothing(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, _ := w.start(t0)
	if r := featuretest.Call(w.f, w.h, t0, "app", "call.end", `{"call_id":"`+id+`","reason":"not_encrypted"}`); r.Code != "bad_request" {
		t.Fatalf("not_encrypted from the caller during the wait: %q", r.Code)
	}
	close(b.release)
	if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || !out[0].OK() || w.offers() != 1 {
		t.Fatalf("not placed: %+v", out)
	}
}

// One wait per device: its second call.start meanwhile is busy; a call.start with the waiting call's id from
// another device is exists. The call is placed once.
func TestStartWaitOnePerDevice(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, _ := w.start(t0)
	if _, r := w.start(t0); r.Code != "busy" {
		t.Fatalf("a second call.start from the device during the wait: %q", r.Code)
	}
	w.p.mu.Lock()
	sent := len(w.p.sent)
	w.p.mu.Unlock()
	if sent != 1 {
		t.Fatalf("the refused call.start asked the pool: %d requests", sent)
	}
	w.h.AddDevice("dev-desktop", "desktop")
	if r := featuretest.Call(w.f, w.h, t0, "desktop", "call.start", startBodyID("c1", id, w.ek)); r.Code != "exists" {
		t.Fatalf("the waiting call's id from another device: %q", r.Code)
	}
	close(b.release)
	if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || !out[0].OK() || w.offers() != 1 {
		t.Fatalf("%+v, %d offers", out, w.offers())
	}
}

// Everything is checked again after the wait: a call that began meanwhile makes it busy, and calls turned off for
// the connection make it calls_off; neither places a call.
func TestStartWaitChecksAgain(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, _ := w.start(t0)
	w.f.mu.Lock()
	w.f.calls["other"] = &Call{ID: "other", Conn: "c1", Dir: DirIn, State: StateRinging, Created: t0, Exp: t0.Add(OfferTTL)}
	w.f.mu.Unlock()
	close(b.release)
	if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || out[0].Code != "busy" || w.offers() != 0 {
		t.Fatalf("busy after the wait: %+v", out)
	}
	if _, ok := w.f.Get(id); ok {
		t.Fatal("recorded")
	}
	w2 := newWaitSide(&blockingIssuer{fakeIssuer: &fakeIssuer{exp: t0.Add(6 * time.Hour)}, release: make(chan struct{})}, 10*time.Millisecond)
	w2.start(t0)
	w2.f.mu.Lock()
	w2.f.off["c1"] = true
	w2.f.mu.Unlock()
	if out := w2.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || out[0].Code != "calls_off" || w2.offers() != 0 {
		t.Fatalf("calls_off after the wait: %+v", out)
	}
	close(w2.p.Issuer(nil).(*blockingIssuer).release)
}

// cfgServers is the servers of an answer's ICE configuration.
func cfgServers(t *testing.T, body []byte) []callwire.ICEServer {
	t.Helper()
	c, err := callwire.ParseICEConfig(mustCfg(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return c.Servers
}

// (0.100.29) The pool asks past the waits once per call: Wait starts the request for a call; after it failed, that
// call's configuration asks nothing more, and another call's asks at once.
func TestPoolWaitAsksOncePerCall(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	p := poolWith(is)
	d := p.Wait(nil, "call-a", t0)
	if d == nil {
		t.Fatal("no request in flight to wait on")
	}
	<-d
	if _, _, err := p.Servers(nil, "call-a", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	again := p.inFlight
	p.mu.Unlock()
	if again || len(is.asked()) != 1 {
		t.Fatalf("the call's configuration after its wait asked again: %d requests", len(is.asked()))
	}
	n := 0
	serve(t, p, &n, t0.Add(2*time.Second))
	if len(is.asked()) != 2 {
		t.Fatalf("another call did not ask at once: %d requests", len(is.asked()))
	}
}

// A call.start refused when the wait ends (the vault judging it again: a hold begun meanwhile, say) leaves its call id
// free: the same call.start once the check has passed is not exists.
func TestStartWaitRefusedLeavesTheIDFree(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	id, _ := w.start(t0)
	close(b.release)
	w.h.RefuseWaits = "owner_check_required"
	if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || out[0].Code != "owner_check_required" {
		t.Fatalf("%+v", out)
	}
	w.h.RefuseWaits = ""
	if r := featuretest.Call(w.f, w.h, t0.Add(time.Minute), "app", "call.start", startBodyID("c1", id, w.ek)); !r.OK() {
		t.Fatalf("the call id after a refused wait: %q", r.Code)
	}
	if len(w.f.withdrawn) != 0 || len(w.f.waiting) != 0 {
		t.Fatalf("waiting %v, withdrawn %v", w.f.waiting, w.f.withdrawn)
	}
}

// Two calls wait on one request, which fails; the call that did not start it asks once after its wait, and the one
// that started it asks nothing more, whichever goes first: one request per call.
func TestStartWaitTwoCallsOneRequestEach(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	w.h.AddDevice("dev-desktop", "desktop")
	x, _ := w.start(t0)
	y := newCallID("c1")
	sig, _ := callwire.SignShare(featuretest.DeviceKey("dev-desktop"), callwire.ShareMessage(callwire.RoleOffer, y, "video", w.ek))
	body := `{"connection_id":"c1","call_id":"` + y + `","media":"video","sdp":"` + strings.ReplaceAll(sdpOffer, "\r\n", `\r\n`) +
		`","ek":"` + b64(w.ek) + `","ek_sig":"` + b64(sig) + `"}`
	if r := featuretest.Call(w.f, w.h, t0, "desktop", "call.start", body); r.Code != "deferred" {
		t.Fatalf("the second call did not wait: %q", r.Code)
	}
	if len(w.h.Waits) != 2 {
		t.Fatalf("%d waits", len(w.h.Waits))
	}
	waitX, waitY := w.h.Waits[0], w.h.Waits[1]
	close(b.release)
	// The second call's wait ends first; its own request fails before the first call's wait ends.
	w.h.Waits = []*featuretest.Wait{waitY}
	if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || !out[0].OK() {
		t.Fatalf("second call: %+v", out)
	}
	w.p.mu.Lock()
	d := w.p.done
	w.p.mu.Unlock()
	<-d
	// Ended, so the first call's configuration is made after its wait.
	featuretest.Call(w.f, w.h, t0.Add(time.Second), "desktop", "call.end", `{"call_id":"`+y+`","reason":"hangup"}`)
	w.h.Waits = []*featuretest.Wait{waitX}
	out := w.h.RunWaits(t0.Add(2*time.Second), false)
	if len(out) != 1 || !out[0].OK() {
		t.Fatalf("first call: %+v", out)
	}
	if _, ok := w.f.Get(x); !ok {
		t.Fatal("the first call was not placed")
	}
	// Counted as the pool starts them (the issuer records a request only once it has run).
	w.p.mu.Lock()
	n := len(w.p.sent)
	w.p.mu.Unlock()
	if n != 2 {
		t.Fatalf("%d requests for two calls, want 2", n)
	}
}

// sentCount is the requests the pool has started (the issuer records one only once it has run).
func sentCount(p *Pool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.sent)
}

// A device's second call.start while its first waits is busy before the pool is asked: also once the first's
// request has ended (a credential in the pool) and before its wait's end has run.
func TestStartWaitBusyBeforeThePool(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
	w := newWaitSide(b, time.Minute)
	w.start(t0)
	w.p.mu.Lock()
	d := w.p.done
	w.p.mu.Unlock()
	close(b.release)
	<-d
	id2, r := w.start(t0.Add(time.Second))
	if r.Code != "busy" {
		t.Fatalf("the device's second call.start: %q", r.Code)
	}
	if _, ok := w.f.Get(id2); ok || w.offers() != 0 {
		t.Fatal("the second call was placed while the first waits")
	}
	if out := w.h.RunWaits(t0.Add(2*time.Second), false); len(out) != 1 || !out[0].OK() || w.offers() != 1 {
		t.Fatalf("the first call: %+v", out)
	}
}

// A call its device ended during the wait is exists after it, whatever else changed meanwhile: calls turned off for
// the connection, or the connection gone. Nothing is placed.
func TestStartWaitWithdrawnIsExistsFirst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(w *waitSide)
	}{
		{"calls off", func(w *waitSide) {
			w.f.mu.Lock()
			w.f.off["c1"] = true
			w.f.mu.Unlock()
		}},
		{"connection gone", func(w *waitSide) { delete(w.h.Conns, "c1") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
			b := &blockingIssuer{fakeIssuer: is, release: make(chan struct{})}
			w := newWaitSide(b, time.Minute)
			id, r := w.start(t0)
			if r.Code != "deferred" {
				t.Fatal(r.Code)
			}
			if r := featuretest.Call(w.f, w.h, t0, "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`); !r.OK() {
				t.Fatal(r.Code)
			}
			tc.change(w)
			close(b.release)
			if out := w.h.RunWaits(t0.Add(time.Second), false); len(out) != 1 || out[0].Code != "exists" || w.offers() != 0 {
				t.Fatalf("after the wait: %+v, %d offers", out, w.offers())
			}
		})
	}
}

// (0.100.29) Only a call that waits is remembered as having asked: other calls' configurations (incoming calls'),
// however many, never push it out, so its configuration after the wait asks nothing more.
func TestPoolOtherCallsDoNotForgetAWaitingCall(t *testing.T) {
	is := &fakeIssuer{}
	is.set(time.Time{}, errors.New("down"))
	p := poolWith(is)
	d := p.Wait(nil, "call-a", t0)
	if d == nil {
		t.Fatal("no request in flight to wait on")
	}
	<-d
	at := t0
	for i := range MaxGiven + 1 {
		at = at.Add(5 * time.Minute)
		n := sentCount(p)
		if _, _, err := p.Servers(nil, "in-"+strconv.Itoa(i), at); err != nil {
			t.Fatal(err)
		}
		// Counted as it starts, so a request that has already ended is still seen.
		if sentCount(p) != n+1 {
			t.Fatalf("incoming call %d did not ask", i)
		}
		p.mu.Lock()
		dn := p.done
		p.mu.Unlock()
		<-dn
	}
	before := sentCount(p)
	if _, _, err := p.Servers(nil, "call-a", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if sentCount(p) != before {
		t.Fatalf("the waiting call's configuration asked again after %d other calls", MaxGiven+1)
	}
}

// The current behavior with an issuer that answers no TURN URLs: the pool never has a usable credential, so each
// call.start waits for its own request (one per call) and is placed without TURN once it ends.
func TestStartWaitIssuerWithNoTURNURLs(t *testing.T) {
	is := &fakeIssuer{exp: t0.Add(6 * time.Hour)}
	w := newWaitSide(noTURNIssuer{is}, 5*time.Second)
	for i := range 3 {
		at := t0.Add(time.Duration(i) * time.Minute)
		id, r := w.start(at)
		if r.Code != "deferred" {
			t.Fatalf("call %d did not wait: %q", i, r.Code)
		}
		began := time.Now()
		out := w.h.RunWaits(at, false)
		if el := time.Since(began); el > 3*time.Second {
			t.Fatalf("call %d: the wait ran %v, not ended by its request", i, el)
		}
		if len(out) != 1 || !out[0].OK() {
			t.Fatalf("call %d: %+v", i, out)
		}
		if _, turn := turnOf(cfgServers(t, out[0].Body)); turn {
			t.Fatal("a TURN entry with no TURN URLs")
		}
		if n := sentCount(w.p); n != i+1 {
			t.Fatalf("call %d: %d requests, want one per call", i, n)
		}
		w.h.Reset()
		featuretest.Call(w.f, w.h, at.Add(time.Second), "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	}
}

// (0.100.29) Unset, the wait's bound is §10.10's 2 s.
func TestStartWaitDefaultBound(t *testing.T) {
	if f := New(Options{}); f.startWait != 2*time.Second || StartWait != 2*time.Second {
		t.Fatalf("bound %v (StartWait %v), want 2s", f.startWait, StartWait)
	}
}
