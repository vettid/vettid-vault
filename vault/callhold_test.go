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
// order (§3.4.1 "Order of processing") has reached the vault but not been
// handled: call liveness (features/calls, VAULT-MESSAGING §10.10) judges
// the device's silence at Session.HandledThrough, the start of the
// earliest collect whose message is still held.

// liveFeature judges a device's keep-alives as the calls feature does
// (features/calls/liveness.go): test.ka is a keep-alive, counted when
// handled; Tick, in a Collected batch, starts the count again after a gap
// of more than liveGap; BatchEnd, in a Collected batch, ends the call
// (failedAt) past liveSilence of silence by HandledThrough.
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
	return []TypeSpec{{Type: "test.ka", Ephemeral: true, From: []string{KindApp}}}
}
func (f *liveFeature) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.alive = s.HandledAt()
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
	if f.failedAt.IsZero() && s.HandledThrough().Sub(f.alive) > liveSilence {
		f.failedAt = s.Now()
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
func (fx *liveFx) keepalive() { fx.keepaliveIn(fx.cur) }

// keepaliveIn deposits a keep-alive from the app in mailbox mb: ephemeral,
// with call.keepalive's exp (30 s, §10.10).
func (fx *liveFx) keepaliveIn(mb string) { fx.keepaliveExp(mb, fx.clk.Add(30*time.Second)) }

// keepaliveExp deposits a keep-alive from the app in mailbox mb with exp.
func (fx *liveFx) keepaliveExp(mb string, exp time.Time) {
	fx.t.Helper()
	fx.n++
	at := fx.clk
	id, _ := envelope.NewULID(at)
	var sender string
	var raw []byte
	fx.do(func(m *Manager) {
		sender = relayauth.EncodeKey(m.st.Devices["dev1"].Relay.PK)
	})
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ka", TS: at, Exp: exp, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.w.mu.Lock()
	fx.w.queue[mb] = append(fx.w.queue[mb], Message{MsgID: fmt.Sprintf("01KA%08d", fx.n), Sender: sender,
		DepositedAt: at.UTC().Format(time.RFC3339Nano), Payload: raw})
	fx.w.mu.Unlock()
}

// run moves the clock by step for d, a step each time, with a keep-alive
// every 30 s while ka, and another peer's message in the current mailbox
// every traffic (0: none).
func (fx *liveFx) run(d, step time.Duration, ka bool) { fx.runWith(d, step, ka, 0) }

func (fx *liveFx) runWith(d, step time.Duration, ka bool, traffic time.Duration) {
	fx.t.Helper()
	end := fx.clk.Add(d)
	next, nextT := fx.clk, fx.clk
	for fx.clk.Before(end) {
		if ka && !fx.clk.Before(next) {
			fx.keepalive()
			next = fx.clk.Add(30 * time.Second)
		}
		if traffic > 0 && !fx.clk.Before(nextT) {
			fx.n++
			fx.w.put(fx.cur, fmt.Sprintf("01KT%08d", fx.n), fx.clk, []byte("x"))
			nextT = fx.clk.Add(traffic)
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
// release, when the held keep-alives are handled (each judged by its exp
// at its collect's start) and the count goes on from them.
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

// At a rotation's onset a device that has not followed the address update
// yet deposits its keep-alives in the old mailbox, held as the current
// one's are: none of them counts as silence either.
func TestAKeepaliveHeldInTheOldMailboxDoesNotEndALiveCall(t *testing.T) {
	fx := newLiveFx(t)
	fx.run(25*time.Second, 5*time.Second, false)
	end := fx.clk.Add(10 * time.Minute)
	next := fx.clk
	for fx.clk.Before(end) {
		if !fx.clk.Before(next) {
			fx.keepaliveIn(fx.old)
			next = fx.clk.Add(30 * time.Second)
		}
		fx.step()
		fx.setClk(fx.clk.Add(5 * time.Second))
	}
	failedAt, handled := fx.live.state()
	if !failedAt.IsZero() {
		t.Fatalf("a live device's call ended at %v, its keep-alives held in the old mailbox", failedAt)
	}
	if handled < 15 {
		t.Fatalf("%d keep-alives handled in 10 minutes, want the held ones given (setup)", handled)
	}
}

// A device that is really silent still ends its call during a rotation,
// with the current mailbox quiet and with another peer's message every
// minute (each held in its turn): the silence runs to the earliest held
// collect, so other traffic does not put it off. Its last keep-alive is
// handled about 90 s after its deposit; the call ends 90 s of silence
// later, plus at most one hold.
func TestASilentDeviceEndsDuringARotation(t *testing.T) {
	for _, traffic := range []time.Duration{0, time.Minute} {
		t.Run(fmt.Sprint(traffic), func(t *testing.T) {
			fx := newLiveFx(t)
			fx.runWith(3*time.Minute, 5*time.Second, true, traffic)
			if failedAt, _ := fx.live.state(); !failedAt.IsZero() {
				t.Fatalf("setup: ended at %v while the device was live", failedAt)
			}
			last := fx.clk.Add(-30 * time.Second) // at most this long ago
			fx.runWith(10*time.Minute, 5*time.Second, false, traffic)
			failedAt, _ := fx.live.state()
			if failedAt.IsZero() {
				t.Fatal("a silent device's call never ended")
			}
			lo, hi := last.Add(2*liveSilence), last.Add(30*time.Second+3*liveSilence+30*time.Second)
			if failedAt.Before(lo) || failedAt.After(hi) {
				t.Fatalf("a silent device's call ended %v after its last keep-alive's deposit (at most 30 s before %v), want %v to %v",
					failedAt.Sub(last), last.Add(30*time.Second), lo.Sub(last), hi.Sub(last))
			}
		})
	}
}

// throughSeen records each BatchEnd's time and HandledThrough.
type throughSeen struct {
	recSink
	mu       sync.Mutex
	now, thr []time.Time
}

func (f *throughSeen) Name() string { return "through-seen" }
func (f *throughSeen) BatchEnd(s *Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now, f.thr = append(f.now, s.Now()), append(f.thr, s.HandledThrough())
}
func (f *throughSeen) last() (now, thr time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now[len(f.now)-1], f.thr[len(f.thr)-1]
}

// HandledThrough is the batch's time while nothing is held, and while
// messages are held for their order the start of the earliest collect that
// brought one, of any mailbox; once they are given, the time again.
func TestHandledThroughIsTheEarliestHeldCollect(t *testing.T) {
	fx, old, cur := rotated(t)
	ts := &throughSeen{}
	fx.do(func(m *Manager) { m.addFeature(ts) })
	fx.step()
	fx.step()
	if now, thr := ts.last(); !thr.Equal(now) {
		t.Fatalf("nothing held: HandledThrough %v, want the batch's time %v", thr, now)
	}
	first := fx.clk
	fx.w.put(old, "01KB00000000000000000000A", first, []byte("x"))
	fx.step()
	if _, thr := ts.last(); !thr.Equal(first) {
		t.Fatalf("an old mailbox's message held: HandledThrough %v, want its collect's start %v", thr, first)
	}
	fx.setClk(first.Add(20 * time.Second))
	fx.w.put(cur, "01KB00000000000000000000B", fx.clk, []byte("x"))
	fx.step()
	if now, thr := ts.last(); !thr.Equal(first) || !now.After(first) {
		t.Fatalf("a later collect's message held too: HandledThrough %v, want the earliest collect's start %v", thr, first)
	}
	fx.setClk(first.Add(5 * time.Minute))
	for i := 0; i < 4; i++ {
		fx.step()
	}
	if now, thr := ts.last(); !thr.Equal(now) {
		t.Fatalf("all given: HandledThrough %v, want the batch's time %v", thr, now)
	}
}

// A held message's collect counts from its start, not its return: a long
// poll that brings a keep-alive deposited while it waited does not count
// its wait as silence.
func TestHandledThroughCountsFromTheCollectsStart(t *testing.T) {
	fx, _, cur := rotated(t)
	ts := &throughSeen{}
	fx.do(func(m *Manager) { m.addFeature(ts) })
	fx.step()
	fx.step()
	start := fx.clk
	fx.w.mu.Lock()
	fx.w.onCollect = func(mb string) {
		if mb == cur {
			fx.setClk(start.Add(20 * time.Second)) // the long poll's wait
			fx.w.put(cur, "01KC00000000000000000000A", fx.clk, []byte("x"))
		}
	}
	fx.w.mu.Unlock()
	fx.step()
	fx.w.mu.Lock()
	fx.w.onCollect = nil
	fx.w.mu.Unlock()
	if now, thr := ts.last(); !thr.Equal(start) || !now.After(start) {
		t.Fatalf("HandledThrough %v (batch at %v), want the long poll's start %v", thr, now, start)
	}
}

// A device that has not followed the address update deposits its
// keep-alives in the old mailbox, whose relay then asks to wait an hour:
// they are not collected, and the current mailbox is quiet (nothing held).
// The old mailbox's latest collect bounds HandledThrough, so its silence is
// not judged past it until the old mailbox is collected again, and then the
// keep-alives count.
func TestKeepalivesInAWaitedOldMailboxDoNotEndALiveCall(t *testing.T) {
	fx := newLiveFx(t)
	fx.w.mu.Lock()
	fx.w.collectErr[fx.old] = &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}
	fx.w.mu.Unlock()
	end := fx.clk.Add(10 * time.Minute)
	next := fx.clk
	for fx.clk.Before(end) {
		if !fx.clk.Before(next) {
			fx.keepaliveIn(fx.old)
			next = fx.clk.Add(30 * time.Second)
		}
		fx.step()
		fx.setClk(fx.clk.Add(5 * time.Second))
	}
	if failedAt, handled := fx.live.state(); !failedAt.IsZero() || handled != 0 {
		t.Fatalf("during the old mailbox's wait: ended at %v, %d handled (want neither)", failedAt, handled)
	}
}

// A held message's exp is judged at the start of the collect that brought
// it: one still valid then is handled though its exp has passed by the
// batch that gives it; one already expired then is dropped.
func TestAHeldMessagesExpIsJudgedAtItsCollect(t *testing.T) {
	for _, valid := range []bool{true, false} {
		t.Run(fmt.Sprint(valid), func(t *testing.T) {
			fx := newLiveFx(t)
			exp := fx.clk.Add(30 * time.Second)
			if !valid {
				exp = fx.clk.Add(-time.Second)
			}
			fx.keepaliveExp(fx.cur, exp)
			fx.run(3*time.Minute, 5*time.Second, false)
			_, handled := fx.live.state()
			if want := map[bool]int{true: 1, false: 0}[valid]; handled != want {
				t.Fatalf("exp %v after its collect: %d handled, want %d", exp.Sub(fx.clk.Add(-3*time.Minute)), handled, want)
			}
		})
	}
}

// adopt keeps a held message's collect start, and of two copies (one held
// here already, a redelivery) the earlier.
func TestAdoptKeepsTheEarliestCollect(t *testing.T) {
	t0 := time.Now().UTC()
	mk := func() *multiCollector {
		return &multiCollector{parts: []*collectPart{{mailbox: "cur", main: true, to: t0.Add(time.Hour)}},
			from: map[string]*collectPart{}, now: func() time.Time { return t0 }}
	}
	live, dropped := mk(), mk()
	dp, lp := dropped.parts[0], live.parts[0]
	dropped.held = []heldMsg{{msg: Message{MsgID: "A"}, part: dp, got: t0}, {msg: Message{MsgID: "B"}, part: dp, got: t0.Add(time.Second)}}
	live.held = []heldMsg{{msg: Message{MsgID: "A"}, part: lp, got: t0.Add(time.Minute)}}
	live.adopt(dropped)
	got := map[string]time.Time{}
	for _, h := range live.held {
		got[h.msg.MsgID] = h.got
	}
	if !got["A"].Equal(t0) || !got["B"].Equal(t0.Add(time.Second)) || len(got) != 2 {
		t.Fatalf("held after adopt: %v, want A at %v and B a second later", got, t0)
	}
	if h := live.horizon(); !h.Equal(t0) {
		t.Fatalf("horizon %v, want the earliest collect %v", h, t0)
	}
}

// A mailbox that left the set (its stop, mailbox_unknown, one lent by
// adopt, never collected) does not bound the horizon; each one still
// collected does, by its latest collect that returned fewer than max.
func TestHorizonCountsTheMailboxesStillCollected(t *testing.T) {
	t0 := time.Now().UTC()
	c := &multiCollector{parts: []*collectPart{
		{mailbox: "cur", main: true, to: t0.Add(-collectedToWindow)},
		{mailbox: "old", to: t0.Add(-time.Minute - collectedToWindow)},
		{mailbox: "lent", gone: true},
	}, from: map[string]*collectPart{}, now: func() time.Time { return t0 }}
	if h := c.horizon(); !h.Equal(t0.Add(-time.Minute)) {
		t.Fatalf("horizon %v, want the old mailbox's latest collect %v", h, t0.Add(-time.Minute))
	}
	c.parts[1].gone = true
	if h := c.horizon(); !h.Equal(t0) {
		t.Fatalf("with only the current mailbox collected: horizon %v, want its latest collect %v", h, t0)
	}
}

// A new collector of several mailboxes takes each mailbox's latest short
// collect under the one before (Manager.shortSeen) as its horizon's bound
// until its own collect passes it: one whose first collect of an old
// mailbox waits or fails judges silence up to that time, not none at all.
func TestANewCollectorStartsFromTheLatestShortCollects(t *testing.T) {
	fx, old, cur := rotated(t)
	fx.step()
	fx.step()
	t0 := fx.clk.Add(-time.Minute)
	fx.do(func(m *Manager) {
		if m.shortSeen[old].IsZero() || m.shortSeen[cur].IsZero() {
			t.Fatalf("the batches kept no latest short collect: %v", m.shortSeen)
		}
		m.shortSeen = map[string]time.Time{old: t0, cur: t0.Add(30 * time.Second)}
		mc, ok := m.rotationCollector(context.Background(), nil).(*multiCollector)
		if !ok {
			t.Fatal("setup: no collector of several mailboxes")
		}
		defer mc.Close()
		if h := mc.horizon(); !h.Equal(t0) {
			t.Fatalf("a new collector's horizon %v, want the old mailbox's latest short collect %v", h, t0)
		}
	})
}

// A held message's exp is judged at the start of the collect that brought
// it, not its return: a long poll that brings a keep-alive deposited while
// it waited, whose exp passes before the poll returns, is handled.
func TestAHeldMessagesExpCountsFromTheCollectsStart(t *testing.T) {
	fx := newLiveFx(t)
	start := fx.clk
	fx.w.mu.Lock()
	fx.w.onCollect = func(mb string) {
		if mb == fx.cur {
			fx.keepaliveExp(fx.cur, start.Add(10*time.Second))
			fx.setClk(start.Add(20 * time.Second)) // the long poll's wait
			fx.w.mu.Lock()
			fx.w.onCollect = nil
			fx.w.mu.Unlock()
		}
	}
	fx.w.mu.Unlock()
	fx.run(3*time.Minute, 5*time.Second, false)
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("%d handled: a keep-alive whose exp passed during the long poll that brought it was dropped", handled)
	}
}

// A keep-alive whose exp passed before its mailbox was collected (an old
// mailbox under a relay's wait) is dropped, though it was valid at its
// deposit: exp is judged at the vault's collect, never at deposited_at.
func TestAMessageExpiredBeforeItsCollectIsDropped(t *testing.T) {
	fx := newLiveFx(t)
	fx.w.mu.Lock()
	fx.w.collectErr[fx.old] = &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60}
	fx.w.mu.Unlock()
	fx.run(10*time.Second, 5*time.Second, false) // the 429: its wait starts
	fx.w.mu.Lock()
	delete(fx.w.collectErr, fx.old)
	fx.w.mu.Unlock()
	fx.keepaliveIn(fx.old) // exp in 30 s, the old mailbox collected after the wait
	fx.run(5*time.Minute, 5*time.Second, false)
	if _, handled := fx.live.state(); handled != 0 {
		t.Fatalf("%d handled: a keep-alive whose exp passed before its collect was taken", handled)
	}
}
