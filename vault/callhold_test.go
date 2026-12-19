package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
// of more than liveGap (between its batches, or Session.CollectGap);
// BatchEnd, in a Collected batch, ends the call (failedAt) past
// liveSilence of silence by HandledThrough (the 12 h bound is the calls
// feature's own, tested there).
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
	if (!f.lastTick.IsZero() && now.Sub(f.lastTick) > liveGap || s.CollectGap() > liveGap) && f.alive.Before(now) {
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

// wait has the old mailbox's relay answer err (nil: answer again).
func (fx *liveFx) wait(err error) {
	fx.w.mu.Lock()
	defer fx.w.mu.Unlock()
	if err == nil {
		delete(fx.w.collectErr, fx.old)
		return
	}
	fx.w.collectErr[fx.old] = err
}

// keepaliveExp deposits a keep-alive from the app in mailbox mb with exp.
func (fx *liveFx) keepaliveExp(mb string, exp time.Time) []byte {
	fx.t.Helper()
	return fx.keepaliveTS(mb, fx.clk, exp)
}

// keepaliveTS deposits a keep-alive from the app in mailbox mb with ts and
// exp, and returns its payload (to deposit a copy, depositCopy).
func (fx *liveFx) keepaliveTS(mb string, ts, exp time.Time) []byte {
	fx.t.Helper()
	id, _ := envelope.NewULID(ts)
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ka", TS: ts, Exp: exp, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		fx.t.Fatal(err)
	}
	fx.depositCopy(mb, raw)
	return raw
}

// depositCopy deposits payload raw from the app in mailbox mb, under a new
// msg_id, at the vault's clock.
func (fx *liveFx) depositCopy(mb string, raw []byte) {
	fx.t.Helper()
	fx.n++
	var sender string
	fx.do(func(m *Manager) {
		sender = relayauth.EncodeKey(m.st.Devices["dev1"].Relay.PK)
	})
	fx.w.mu.Lock()
	fx.w.queue[mb] = append(fx.w.queue[mb], Message{MsgID: fmt.Sprintf("01KA%08d", fx.n), Sender: sender,
		DepositedAt: fx.clk.UTC().Format(time.RFC3339Nano), Payload: raw})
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
// release: the old mailbox's gap starts the count again, and the held
// keep-alives collected within EphemeralDedupe count (each judged by its
// exp at its collect's start).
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
	// Those collected more than EphemeralDedupe before their release are
	// refused (a copy could be handled twice); the later ones count, and the
	// old mailbox's gap started the count again at its collect.
	if n := handled - before; n == 0 || n >= sent {
		t.Fatalf("%d keep-alives handled after the release, want the last %v's of the wait's %d only", n, EphemeralDedupe, sent)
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
	fx.do(func(m *Manager) {
		mc := m.collector.(*multiCollector)
		mc.mu.Lock()
		defer mc.mu.Unlock()
		if i := mc.heldIndex("01KC00000000000000000000A"); i < 0 || !mc.held[i].got.Equal(start) {
			t.Fatalf("the held message's collect start: index %d, want %v", i, start)
		}
	})
}

// A held message's ts is judged at its handling (only its exp at its
// collect's start): one whose ts is too far ahead at its collect, but not
// at its handling, is taken.
func TestAHeldMessagesTSIsJudgedAtItsHandling(t *testing.T) {
	fx := newLiveFx(t)
	ts := fx.clk.Add(envelope.MaxClockSkewFuture + 30*time.Second)
	fx.keepaliveTS(fx.cur, ts, ts.Add(time.Hour))
	fx.run(3*time.Minute, 5*time.Second, false)
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("%d handled: a held message's ts was judged at its collect", handled)
	}
}

// A device that has not followed the address update deposits its
// keep-alives in the old mailbox, whose relay asks to wait (429 with
// retry_after 300 s) or fails (503 for 4 minutes). They are not collected
// meanwhile, and the current mailbox is quiet (nothing held): the old
// mailbox's latest collect bounds HandledThrough, so its silence is not
// judged past it. Once it is collected again, the keep-alives deposited
// during the wait are past their exp and dropped; the gap its collect ends
// (Session.CollectGap) starts the count again, and those that follow count.
func TestKeepalivesInAWaitedOldMailboxDoNotEndALiveCall(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		d    time.Duration
	}{
		{"429", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 300}, 10 * time.Second},
		{"503", &relayclient.Error{Status: 503, Code: "unavailable"}, 4 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLiveFx(t)
			fx.wait(tc.err)
			next := fx.clk
			ka := func(d time.Duration) {
				for end := fx.clk.Add(d); fx.clk.Before(end); fx.setClk(fx.clk.Add(5 * time.Second)) {
					if !fx.clk.Before(next) {
						fx.keepaliveIn(fx.old)
						next = fx.clk.Add(30 * time.Second)
					}
					fx.step()
				}
			}
			ka(tc.d)
			fx.wait(nil) // the 429's own wait runs on (300 s); the 503s end
			ka(10 * time.Minute)
			if failedAt, handled := fx.live.state(); !failedAt.IsZero() || handled == 0 {
				t.Fatalf("ended at %v, %d handled: want a live call, its later keep-alives counted", failedAt, handled)
			}
		})
	}
}

// A copy of an ephemeral message collected within its exp but held longer
// than the dedupe remembers the first copy's handling (EphemeralDedupe) is
// refused: it would be handled twice.
func TestAHeldCopyPastTheDedupeIsNotHandledAgain(t *testing.T) {
	fx := newLiveFx(t)
	raw := fx.keepaliveExp(fx.cur, fx.clk.Add(2*time.Hour)) // a long exp
	fx.run(3*time.Minute, 5*time.Second, false)
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("setup: the first copy: %d handled", handled)
	}
	fx.wait(&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600})
	fx.run(10*time.Second, 5*time.Second, false) // the old mailbox's wait starts: everything held
	fx.depositCopy(fx.cur, raw)                  // within its exp, held behind the wait
	fx.wait(nil)
	fx.run(30*time.Minute, 20*time.Second, false)
	fx.do(func(m *Manager) { m.prune() }) // a state write's prune: the first copy's mark is past EphemeralDedupe
	fx.run(35*time.Minute, 20*time.Second, false)
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("a copy held past the dedupe was handled again: %d handled", handled)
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
		if m.shortSeen[old].short.IsZero() || m.shortSeen[cur].short.IsZero() || m.shortSeen[old].ok.IsZero() {
			t.Fatalf("the batches kept no latest collects: %v", m.shortSeen)
		}
		m.shortSeen = map[string]partSeen{old: {short: t0, ok: t0}, cur: {short: t0.Add(30 * time.Second), ok: t0}}
		mc, ok := m.rotationCollector(context.Background(), nil).(*multiCollector)
		if !ok {
			t.Fatal("setup: no collector of several mailboxes")
		}
		defer mc.Close()
		if h := mc.horizon(); !h.Equal(t0) {
			t.Fatalf("a new collector's horizon %v, want the old mailbox's latest short collect %v", h, t0)
		}
		for _, p := range mc.parts {
			if !p.okAt.Equal(t0) {
				t.Fatalf("part %s: gap start %v, want the one seen before %v", p.mailbox, p.okAt, t0)
			}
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

// The collectors of a collector of several mailboxes make one attempt per
// collect: a 503 is not retried inside it, so the collect's start (which a
// held message's exp is judged at) is that of the attempt that answered.
func TestACollectorOfSeveralCollectsOnce(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"code":"unavailable"}`))
	}))
	defer srv.Close()
	r := NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{13}, 32)), srv.Client(), nil)
	defer r.Close()
	for _, once := range []bool{false, true} {
		pc := r.NewPollCollector(0).(*pollCollector)
		if once {
			collectOnce([]*collectPart{{mailbox: "m", c: pc}})
		}
		mu.Lock()
		requests = 0
		mu.Unlock()
		if _, err := pc.Next(context.Background()); err == nil {
			t.Fatal("setup: the 503 was not returned")
		}
		mu.Lock()
		n := requests
		mu.Unlock()
		if once && n != 1 || !once && n < 2 {
			t.Fatalf("collect once %v: %d requests", once, n)
		}
	}
}

// A copy collected before its exp and held under EphemeralDedupe (so not
// refused as held too long) is still caught when the first copy was
// handled more than EphemeralDedupe before it: the first copy's mark is
// kept until EphemeralDedupe past its exp (ephemeralKeep).
func TestAHeldCopyWithinTheDedupeIsNotHandledAgain(t *testing.T) {
	fx := newLiveFx(t)
	t0 := fx.clk
	raw := fx.keepaliveExp(fx.cur, t0.Add(4*time.Minute))
	fx.run(3*time.Minute+50*time.Second, 5*time.Second, false) // the first copy handled about 90 s in
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("setup: the first copy: %d handled", handled)
	}
	fx.wait(&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 570})
	fx.depositCopy(fx.cur, raw) // collected before its exp, held behind the wait
	fx.run(10*time.Second, 5*time.Second, false)
	fx.wait(nil)
	fx.run(8*time.Minute, 20*time.Second, false)
	fx.do(func(m *Manager) { m.prune() }) // a state write's prune, past the first copy's handling plus EphemeralDedupe
	fx.run(5*time.Minute, 5*time.Second, false)
	if _, handled := fx.live.state(); handled != 1 {
		t.Fatalf("a held copy within the dedupe was handled again: %d handled", handled)
	}
}

// A device that has not followed the address update keeps depositing in
// the old mailbox through a 2-hour outage of its relay. Once it answers, a
// backlog drains max at a time every 25 s: the gap ends only at the old
// mailbox's first collect that returns fewer than max, where its recent
// keep-alives are, so the live call does not end meanwhile.
func TestABacklogDrainDoesNotEndALiveCall(t *testing.T) {
	fx := newLiveFx(t)
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	next := fx.clk
	ka := func(d, step time.Duration) {
		for end := fx.clk.Add(d); fx.clk.Before(end); fx.setClk(fx.clk.Add(step)) {
			if !fx.clk.Before(next) {
				fx.keepaliveIn(fx.old)
				next = fx.clk.Add(30 * time.Second)
			}
			fx.step()
		}
	}
	ka(2*time.Hour, 30*time.Second) // 240 waiting: drained in 8 rounds, longer than the 90 s count
	fx.wait(nil)
	ka(15*time.Minute, 25*time.Second)
	if failedAt, handled := fx.live.state(); !failedAt.IsZero() || handled == 0 {
		t.Fatalf("ended at %v, %d handled: a backlog's drain ended a live call", failedAt, handled)
	}
}

// A collector built with no earlier collect of a mailbox known (an unlock,
// a restart mid-rotation) whose old mailbox fails from its first poll: the
// part counts its gap from its creation, so the first collect that returns
// ends one, and the live call does not end.
func TestAMailboxNeverCollectedCountsItsGapFromTheCollector(t *testing.T) {
	fx := newLiveFx(t)
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.do(func(m *Manager) {
		m.shortSeen = nil // as after a restart
		m.dropCollector()
	})
	next := fx.clk
	for end := fx.clk.Add(4 * time.Minute); fx.clk.Before(end); fx.setClk(fx.clk.Add(5 * time.Second)) {
		if !fx.clk.Before(next) {
			fx.keepaliveIn(fx.old)
			next = fx.clk.Add(30 * time.Second)
		}
		fx.step()
		if fx.clk.Sub(end) > -3*time.Minute {
			fx.do(func(m *Manager) {
				if mc, ok := m.collector.(*multiCollector); ok {
					for _, p := range mc.parts {
						if p.okAt.IsZero() {
							t.Fatalf("part %s has no gap start", p.mailbox)
						}
					}
				}
			})
		}
	}
	fx.wait(nil)
	for end := fx.clk.Add(5 * time.Minute); fx.clk.Before(end); fx.setClk(fx.clk.Add(5 * time.Second)) {
		if !fx.clk.Before(next) {
			fx.keepaliveIn(fx.old)
			next = fx.clk.Add(30 * time.Second)
		}
		fx.step()
	}
	if failedAt, handled := fx.live.state(); !failedAt.IsZero() || handled == 0 {
		t.Fatalf("ended at %v, %d handled: a mailbox never collected ended a live call", failedAt, handled)
	}
}

// rotationCollector's parts collect once each (collectOnce wired in).
func TestRotationCollectorPartsCollectOnce(t *testing.T) {
	fx, _, _ := rotated(t)
	r := NewClientRelay("http://127.0.0.1:1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{14}, 32)), http.DefaultClient, nil)
	defer r.Close()
	pc := r.NewPollCollector(0).(*pollCollector)
	fx.do(func(m *Manager) {
		mc, ok := m.rotationCollector(context.Background(), pc).(*multiCollector)
		if !ok {
			t.Fatal("setup: no collector of several mailboxes")
		}
		defer mc.Close()
		if !pc.oneAttempt {
			t.Fatal("the current mailbox's collector retries inside a collector of several")
		}
	})
}

// An ephemeral mark is kept EphemeralDedupe past its handling or its exp,
// whichever is later, the exp counting at most ephemeralExpKeep past the
// handling; with rotation off, EphemeralDedupe past its handling, as
// before.
func TestEphemeralKeep(t *testing.T) {
	h := time.Now().UTC()
	for _, c := range []struct {
		exp, want time.Time
	}{
		{h.Add(-time.Minute), h.Add(EphemeralDedupe)},
		{h.Add(30 * time.Second), h.Add(30*time.Second + EphemeralDedupe)},
		{h.Add(ephemeralExpKeep), h.Add(ephemeralExpKeep + EphemeralDedupe)},
		{h.Add(100 * 24 * time.Hour), h.Add(ephemeralExpKeep + EphemeralDedupe)},
	} {
		if got := ephemeralKeep(h, c.exp, true); !got.Equal(c.want) {
			t.Errorf("exp %v after handling: kept until %v after, want %v", c.exp.Sub(h), got.Sub(h), c.want.Sub(h))
		}
		if got := ephemeralKeep(h, c.exp, false); !got.Equal(h.Add(EphemeralDedupe)) {
			t.Errorf("rotation off, exp %v after handling: kept until %v after, want %v", c.exp.Sub(h), got.Sub(h), EphemeralDedupe)
		}
	}
}

// cannedCollector answers each collect with the next of its batches.
type cannedCollector struct{ batches [][]Message }

func (c *cannedCollector) Next(context.Context) ([]Message, error) {
	if len(c.batches) == 0 {
		return nil, nil
	}
	b := c.batches[0]
	c.batches = c.batches[1:]
	return b, nil
}
func (c *cannedCollector) Ack(context.Context, string) error { return nil }
func (c *cannedCollector) Close() error                      { return nil }

// A mailbox's gap ends at its first collect that returns fewer than max:
// a full one (a backlog drained max at a time) leaves it open.
func TestAGapEndsAtTheFirstShortCollect(t *testing.T) {
	now := time.Now().UTC()
	full := make([]Message, MaxBatch)
	for i := range full {
		full[i] = Message{MsgID: fmt.Sprintf("01KF%08d", i), DepositedAt: now.Add(-time.Hour).Format(time.RFC3339Nano)}
	}
	old := &collectPart{mailbox: "old", c: &cannedCollector{batches: [][]Message{full, {{MsgID: "01KG00000001", DepositedAt: now.Format(time.RFC3339Nano)}}}},
		okAt: now.Add(-5 * time.Minute)}
	main := &collectPart{mailbox: "cur", c: &cannedCollector{}, main: true, okAt: now}
	c := &multiCollector{parts: []*collectPart{old, main}, from: map[string]*collectPart{}, now: func() time.Time { return now },
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := c.takeGap(); g != 0 {
		t.Fatalf("a full collect ended a gap of %v", g)
	}
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if g := c.takeGap(); g != 5*time.Minute {
		t.Fatalf("the first short collect ended a gap of %v, want 5m", g)
	}
}

// With relay-key rotation off (a single mailbox), an ephemeral mark is
// kept EphemeralDedupe past its handling, as before, whatever its exp;
// with rotation on, past its exp (at most ephemeralExpKeep).
func TestAnEphemeralMarkWithRotationOff(t *testing.T) {
	for _, rotation := range []bool{false, true} {
		fx := newRotFx(t)
		lf := &liveFx{rotFx: fx, cur: fx.mailbox(), live: &liveFeature{}}
		fx.do(func(m *Manager) {
			m.opt.RelayKeyRotation = rotation
			lf.live.alive = m.now()
			m.addFeature(lf.live)
		})
		handled := fx.clk
		lf.keepaliveExp(lf.cur, handled.Add(30*time.Minute))
		fx.step()
		if _, n := lf.live.state(); n != 1 {
			t.Fatalf("rotation %v: setup: %d handled", rotation, n)
		}
		want := handled.Add(EphemeralDedupe)
		if rotation {
			want = handled.Add(30*time.Minute + EphemeralDedupe)
		}
		fx.do(func(m *Manager) {
			if len(m.ephemeralSeen) != 1 {
				t.Fatalf("rotation %v: %d marks", rotation, len(m.ephemeralSeen))
			}
			for _, until := range m.ephemeralSeen {
				if d := until.Sub(want); d < -time.Millisecond || d > time.Millisecond { // exp is carried in ms
					t.Fatalf("rotation %v: kept until %v after its handling, want %v", rotation, until.Sub(handled), want.Sub(handled))
				}
			}
		})
	}
}
