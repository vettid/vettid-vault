//go:build devenclave && e2e

package e2e

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/features/all"
	"github.com/vettid/vettid-vault/features/calls"
	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callswire"
)

// gatedIssuer is a calling service whose every request waits for the test's word, whatever the request's own
// time limit (so a slow hold cannot end the wait first): true answers with TURN credentials, false fails. done
// releases any request left at the test's end.
type gatedIssuer struct {
	turnIssuer
	word  chan bool
	done  chan struct{}
	calls atomic.Int32
}

func (g *gatedIssuer) Credentials(ctx context.Context, count int) (*callswire.Answer, error) {
	g.calls.Add(1)
	select {
	case ok := <-g.word:
		if !ok {
			return nil, errors.New("down")
		}
		return g.turnIssuer.Credentials(ctx, count)
	case <-g.done:
		return nil, errors.New("test over")
	}
}

// asking waits until the issuer has had n requests.
func (g *gatedIssuer) asking(t *testing.T, n int32) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); g.calls.Load() < n; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the issuer had %d requests, want %d", g.calls.Load(), n)
		}
	}
}

// say gives the request waiting at the issuer its answer; none waiting within a few seconds fails the test.
func (g *gatedIssuer) say(t *testing.T, ok bool) {
	t.Helper()
	select {
	case g.word <- ok:
	case <-time.After(5 * time.Second):
		t.Fatal("no request waiting at the issuer")
	}
}

// waitingCalls makes the vault's calls feature, at every opening, one over a pool asking is whose call.start waits
// up to bound: long, so that the test ends each wait itself.
func waitingCalls(is vault.CallsIssuer, bound time.Duration) func(*all.Set, []vault.Feature) []vault.Feature {
	return func(fs *all.Set, l []vault.Feature) []vault.Feature {
		c := calls.New(calls.Options{ICE: &calls.Pool{Issuer: func(*vault.Session) vault.CallsIssuer { return is }}, StartWait: bound})
		for i, f := range l {
			if f == vault.Feature(fs.Calls) {
				l[i] = c
			}
		}
		fs.Calls = c
		return l
	}
}

// waitEnds is a vault option that reports each deferred wait's end (vault.Hooks.WaitEnded) on the channel it
// returns, once the vault has answered the request or not.
func waitEnds() (func(*vault.Options), <-chan struct{}) {
	ch := make(chan struct{}, 8)
	return func(o *vault.Options) {
		o.Hooks.WaitEnded = func(string, string) {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}, ch
}

// waitEnded waits for a deferred wait to end (waitEnds); none within d fails the test.
func waitEnded(t *testing.T, ch <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(d):
		t.Fatal("the wait did not end")
	}
}

// startWaitVaults is A, whose pool asks is, connected to B, with a desktop that has a session; A's pool has failed
// its first request, so it is empty with nothing in flight: the next call.start asks and waits.
func startWaitVaults(t *testing.T, tweak func(*vault.Options)) (a, b *testVault, desk *client.Device, aConn string, is *gatedIssuer) {
	t.Helper()
	r := relaytest.Start(t, nil)
	is = &gatedIssuer{turnIssuer: turnIssuer{name: "a"}, word: make(chan bool), done: make(chan struct{})}
	t.Cleanup(func() { close(is.done) })
	a = newTestVaultWrapped(t, r.URL, "a", nil, tweak, waitingCalls(is, time.Minute))
	b = newTestVault(t, r.URL, "b", nil)
	desk = pairDesktop(t, a, r.URL)
	aConn, _ = connect(t, a, b, 600)
	is.asking(t, 1)
	is.say(t, false)
	return a, b, desk, aConn, is
}

type started struct {
	call *client.Call
	err  error
}

// startAsync places a call from d; the result comes on the channel.
func startAsync(ctx context.Context, d *client.Device, conn string) <-chan started {
	out := make(chan started, 1)
	go func() {
		c, err := d.CallStart(ctx, conn, "audio", "v=0 offer")
		out <- started{c, err}
	}()
	return out
}

// noOffer checks that b's app gets no call.offer for a while.
func noOffer(t *testing.T, b *testVault) {
	t.Helper()
	short, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := b.app.WaitEvent(short, "call.offer", nil); err == nil {
		t.Fatal("the callee got an offer")
	}
}

// VAULT-MESSAGING 0.100.29 §10.10 through the Manager and the real calls feature: a call.start that finds the pool
// empty waits for the request it starts, without the vault's lock, and is placed with TURN once it ends; the one
// request is the call's only one.
func TestCallStartWaitsThroughTheManager(t *testing.T) {
	a, b, desk, aConn, is := startWaitVaults(t, nil)
	ctx := ctxT(t, 60*time.Second)
	res := startAsync(ctx, desk, aConn)
	is.asking(t, 2)
	// The vault answers others meanwhile: the wait holds no lock.
	mustOK(t, a.request(a.app, "call.list", `{}`))
	is.say(t, true)
	got := <-res
	if got.err != nil {
		t.Fatal(got.err)
	}
	defer got.call.Destroy()
	if !hasTURNEntry(got.call.ICE) {
		t.Fatalf("the call that waited has no TURN entry: %+v", got.call.ICE.Servers)
	}
	waitEvent(t, b.app, "call.offer", has("call_id", got.call.ID))
	if n := is.calls.Load(); n != 2 {
		t.Fatalf("%d requests, want the unlock's and the call's", n)
	}
}

// A lock during the wait answers nothing and places nothing: the request then ends, the wait with it, and the
// device's call.start times out.
func TestCallStartWaitThenLocked(t *testing.T) {
	tweak, ended := waitEnds()
	a, b, _, aConn, is := startWaitVaults(t, tweak)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := startAsync(ctx, a.app, aConn)
	is.asking(t, 2)
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if err := a.manager().Lock(ctxT(t, 30*time.Second)); err != nil {
		t.Fatalf("lock: %v", err)
	}
	is.say(t, false)
	// The wait ends now, and the vault has decided by then: from here the device waits 8 s more for an answer.
	waitEnded(t, ended, 10*time.Second)
	select {
	case got := <-res:
		t.Fatalf("the call.start ended as the wait did: %v", got.err)
	case <-time.After(8 * time.Second):
	}
	cancel()
	got := <-res
	if got.err == nil {
		got.call.Destroy()
	}
	if !errors.Is(got.err, context.Canceled) || client.Code(got.err) != "" {
		t.Fatalf("a vault locked during the wait answered the call.start: %v", got.err)
	}
	noOffer(t, b)
}

// A hold begun during the wait is owner_check_required, as dispatch would answer then; nothing is placed.
func TestCallStartWaitThenHeld(t *testing.T) {
	clk := &ocClock{}
	a, b, desk, aConn, is := startWaitVaults(t, func(o *vault.Options) { o.OwnerCheckClock = clk.Now })
	ctx := ctxT(t, 60*time.Second)
	res := startAsync(ctx, desk, aConn)
	is.asking(t, 2)
	clk.add(25 * time.Hour)
	waitEvent(t, a.app, "vault.held", nil)
	is.say(t, true)
	got := <-res
	if client.Code(got.err) != "owner_check_required" {
		t.Fatalf("a call.start whose wait ended in a hold: %v", got.err)
	}
	noOffer(t, b)
}

// A device unlinked during its wait gets no answer once the request ends, and nothing is placed: its call.start
// times out.
func TestCallStartWaitThenDeviceGone(t *testing.T) {
	tweak, ended := waitEnds()
	a, b, desk, aConn, is := startWaitVaults(t, tweak)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := startAsync(ctx, desk, aConn)
	is.asking(t, 2)
	mustOK(t, a.request(a.app, "device.unlink", `{"device_id":"`+desk.DeviceID()+`"}`))
	is.say(t, true)
	waitEnded(t, ended, 10*time.Second)
	select {
	case got := <-res:
		t.Fatalf("the call.start ended as the wait did: %v", got.err)
	case <-time.After(8 * time.Second):
	}
	cancel()
	got := <-res
	if got.err == nil {
		got.call.Destroy()
	}
	if !errors.Is(got.err, context.Canceled) || client.Code(got.err) != "" {
		t.Fatalf("an unlinked device's call.start was answered: %v", got.err)
	}
	noOffer(t, b)
}
