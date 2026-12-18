package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// A keep-alive that a relay-key rotation's collector holds back for its
// order (§3.4.1 "Order of processing") has been collected but not handled:
// while one of the current mailbox is held, no batch is Collected, so call
// liveness (features/calls, VAULT-MESSAGING §10.10) does not judge the
// device's silence by it.

// liveFeature judges a device's keep-alives as the calls feature does
// (features/calls/liveness.go): test.ka is a keep-alive; Tick, in a
// Collected batch, starts the count again after a gap of more than
// liveGap; BatchEnd, in a Collected batch, ends the call (failedAt) past
// liveSilence of silence.
type liveFeature struct {
	recSink
	mu       sync.Mutex
	alive    time.Time // the latest keep-alive handled, or the count's start
	lastTick time.Time
	failedAt time.Time
	handled  int
}

const (
	liveSilence = 90 * time.Second // calls.KeepaliveSilence
	liveGap     = 30 * time.Second // calls.CollectGap
)

func (f *liveFeature) Name() string { return "live" }
func (f *liveFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.ka", From: []string{KindApp}}}
}
func (f *liveFeature) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alive = s.Now()
	f.handled++
	return nil, nil
}
func (f *liveFeature) Tick(s *Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !s.Collected() {
		return
	}
	now := s.Now()
	if !f.lastTick.IsZero() && now.Sub(f.lastTick) > liveGap && f.alive.Before(now) {
		f.alive = now
	}
	f.lastTick = now
}
func (f *liveFeature) BatchEnd(s *Session) {
	if !s.Collected() {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if now := s.Now(); f.failedAt.IsZero() && now.Sub(f.alive) > liveSilence {
		f.failedAt = now
	}
}

func (f *liveFeature) state() (failedAt time.Time, handled int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failedAt, f.handled
}

// liveFx is a rotated vault (old and current mailbox collected) with a
// liveFeature counting from now, and the app's keep-alives.
type liveFx struct {
	*rotFx
	cur, old string
	live     *liveFeature
	n        int
}

func newLiveFx(t *testing.T) *liveFx {
	fx, old, cur := rotated(t)
	lf := &liveFx{rotFx: fx, old: old, cur: cur, live: &liveFeature{}}
	fx.step() // the rotation collector's first rounds
	fx.step()
	fx.do(func(m *Manager) {
		lf.live.alive = m.now()
		m.addFeature(lf.live)
	})
	return lf
}

// keepalive deposits a keep-alive from the app in the current mailbox, at
// the vault's clock.
func (fx *liveFx) keepalive() {
	fx.t.Helper()
	fx.n++
	at := fx.clk
	id, _ := envelope.NewULID(at)
	var sender string
	var raw []byte
	fx.do(func(m *Manager) {
		sender = relayauth.EncodeKey(m.st.Devices["dev1"].Relay.PK)
	})
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ka", TS: at, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.w.mu.Lock()
	fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: fmt.Sprintf("01KA%08d", fx.n), Sender: sender,
		DepositedAt: at.UTC().Format(time.RFC3339Nano), Payload: raw})
	fx.w.mu.Unlock()
}

// run moves the clock by step for d, a step each time, with a keep-alive
// every 30 s while ka.
func (fx *liveFx) run(d, step time.Duration, ka bool) {
	fx.t.Helper()
	end := fx.clk.Add(d)
	next := fx.clk
	for fx.clk.Before(end) {
		if ka && !fx.clk.Before(next) {
			fx.keepalive()
			next = fx.clk.Add(30 * time.Second)
		}
		fx.step()
		fx.setClk(fx.clk.Add(step))
	}
}

// During a rotation every message of the current mailbox is held at least
// 90 s (collectedToWindow): a device that sends its keep-alives every
// 30 s is never judged silent, and every one is handled. Its last
// keep-alive before the hold was handled 25 s before the next one's
// deposit, so that one, handled about 90 s later, comes after 115 s.
func TestARotationsHoldDoesNotEndALiveCall(t *testing.T) {
	fx := newLiveFx(t)
	fx.run(25*time.Second, 5*time.Second, false)
	fx.run(10*time.Minute, 5*time.Second, true)
	failedAt, handled := fx.live.state()
	if !failedAt.IsZero() {
		t.Fatalf("a live device's call ended at %v, during the rotation's hold", failedAt)
	}
	if handled < 15 {
		t.Fatalf("%d keep-alives handled in 10 minutes, want the held ones given (setup)", handled)
	}
}

// An old mailbox whose relay asked to wait an hour holds every message of
// the current mailbox for that hour: no live call ends for it, nor at the
// release, when the held keep-alives are handled and the count starts
// again (the gap in collecting).
func TestAnHourLongHoldDoesNotEndALiveCall(t *testing.T) {
	fx := newLiveFx(t)
	fx.w.mu.Lock()
	fx.w.collectErr[fx.old] = &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}
	fx.w.mu.Unlock()
	fx.run(30*time.Second, 5*time.Second, true) // the 429: its wait starts
	fx.w.mu.Lock()
	delete(fx.w.collectErr, fx.old)
	fx.w.mu.Unlock()
	_, before := fx.live.state()
	sent := fx.n
	fx.run(time.Hour-2*time.Minute, 20*time.Second, true) // within the wait
	sent = fx.n - sent
	if failedAt, handled := fx.live.state(); !failedAt.IsZero() || handled != before {
		t.Fatalf("during the hour's wait: ended at %v, %d keep-alives handled (want none, all held)", failedAt, handled-before)
	}
	fx.run(7*time.Minute, 5*time.Second, true) // past the wait's end
	failedAt, handled := fx.live.state()
	if !failedAt.IsZero() {
		t.Fatalf("a live device's call ended at %v, at the hour's release", failedAt)
	}
	if handled-before < sent {
		t.Fatalf("%d keep-alives handled after the release, want at least the wait's %d (setup)", handled-before, sent)
	}
}

// A device that is really silent still ends its call: once nothing of the
// current mailbox is held, the batches count again, the gap starts the
// count, and 90 s of silence after it ends the call.
func TestASilentDeviceEndsOnceTheHoldClears(t *testing.T) {
	fx := newLiveFx(t)
	fx.run(3*time.Minute, 5*time.Second, true)
	if failedAt, _ := fx.live.state(); !failedAt.IsZero() {
		t.Fatalf("setup: ended at %v while the device was live", failedAt)
	}
	silent := fx.clk
	fx.run(10*time.Minute, 5*time.Second, false)
	failedAt, _ := fx.live.state()
	if failedAt.IsZero() {
		t.Fatal("a silent device's call never ended")
	}
	// The last keep-alive is held about 90 s, then 90 s of silence: the
	// call ends within a step or two of 180 s after the device fell silent,
	// and not before 90 s of silence after its last keep-alive's handling.
	if d := failedAt.Sub(silent); d < 2*liveSilence-30*time.Second || d > 2*liveSilence+30*time.Second {
		t.Fatalf("a silent device's call ended %v after its last keep-alive's deposit, want about %v", d, 2*liveSilence)
	}
}

// Only a held message of the current mailbox makes a batch not Collected:
// one of an old mailbox, held for its order, carries no keep-alive (they
// arrive in the current one), and the batch that polled the current
// mailbox counts.
func TestOnlyAHeldMessageOfTheCurrentMailboxIsNotCollected(t *testing.T) {
	for _, held := range []string{"old", "current"} {
		t.Run(held, func(t *testing.T) {
			fx, old, cur := rotated(t)
			cs := &collectedSeen{}
			fx.do(func(m *Manager) { m.addFeature(cs) })
			fx.step()
			fx.step()
			from := len(cs.seen())
			mb := old
			if held == "current" {
				mb = cur
			}
			fx.w.put(mb, "01KB00000000000000000000A", fx.clk, []byte("x"))
			if n := fx.step(); n != 0 {
				t.Fatalf("setup: %d processed, want the message held", n)
			}
			fx.do(func(m *Manager) {
				if !holdsMailbox(m.collector, mb) {
					t.Fatalf("setup: the %s mailbox's message is not held", held)
				}
			})
			got := cs.seen()[from:]
			want := held == "old"
			if len(got) != 2 || got[0] != want || got[1] != want {
				t.Fatalf("a held message of the %s mailbox: Tick and BatchEnd saw %v, want [%v %v]", held, got, want, want)
			}
		})
	}
}
