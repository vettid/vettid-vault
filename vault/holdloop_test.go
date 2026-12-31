package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// heldKeepalive deposits a keep-alive in the current mailbox while the old
// one's collects fail, and steps until it is held for order.
func heldKeepalive(t *testing.T) *liveFx {
	t.Helper()
	fx := newLiveFx(t)
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	fx.keepaliveExp(fx.cur, fx.clk.Add(time.Hour))
	fx.run(30*time.Second, 5*time.Second, false)
	held := false
	fx.do(func(m *Manager) {
		if mc, ok := m.collector.(*multiCollector); ok {
			held = mc.holds()
		}
	})
	if !held {
		t.Fatal("setup: nothing held")
	}
	return fx
}

// A release by the limit during Run's wait whose state write fails does
// not end Run (the vault stays unlocked): the wait goes on, as after a
// housekeeping round's failed write (roundErr).
func TestALimitBatchsFailedWriteDoesNotEndRunsWait(t *testing.T) {
	fx := heldKeepalive(t)
	_, before := fx.live.state()
	fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute)) // past its limit
	fx.fs.setFail(1000)
	var wake <-chan struct{}
	fx.do(func(m *Manager) { wake = m.runWake })
	var pace hkPace
	ok, err := fx.m.waitWithHousekeeping(context.Background(), wake, 100*time.Millisecond, &pace)
	if err != nil || !ok {
		t.Fatalf("Run's wait ended: %v %v", ok, err)
	}
	fx.do(func(m *Manager) {
		if m.locked {
			t.Fatal("the vault locked")
		}
	})
	if _, after := fx.live.state(); after <= before {
		t.Fatalf("no release in the wait: handled %d, before %d", after, before)
	}
}

// A lock between two collects: the collector's release judges nothing
// (no state to judge by) and lets nothing go; no panic.
func TestALockBetweenCollectsReleasesNothing(t *testing.T) {
	fx := heldKeepalive(t)
	var mc *multiCollector
	fx.do(func(m *Manager) { mc = m.collector.(*multiCollector) })
	fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute))
	fx.do(func(m *Manager) { m.zeroize() })
	if out := mc.release(); len(out) != 0 {
		t.Fatalf("released while locked: %v", out)
	}
}

// A release by the limit before a mailbox's collect makes the next round
// poll the current mailbox first, so releases do not put its long poll
// off round after round.
func TestALimitReleaseBeforeAPollPutsTheCurrentMailboxFirst(t *testing.T) {
	t0 := testNow().UTC()
	now := t0
	oldC, curC := &holdCountCollector{}, &holdCountCollector{}
	old, cur := &collectPart{mailbox: "old", c: oldC}, &collectPart{mailbox: "cur", c: curC, main: true}
	c := &multiCollector{parts: []*collectPart{old, cur}, from: map[string]*collectPart{}, now: func() time.Time { return now },
		stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {}}
	c.held = []heldMsg{{msg: Message{MsgID: "01A", Sender: "k"}, part: cur, at: t0, got: t0}}
	now = t0.Add(HoldForOrderMax)
	// The release at Next's top takes it; make a second one due only before
	// the round's mailboxes: held, its limit passing as the round starts.
	if out, _ := c.Next(context.Background()); len(out) != 1 {
		t.Fatalf("setup: %v", out)
	}
	c.held = []heldMsg{{msg: Message{MsgID: "01B", Sender: "k"}, part: cur, at: t0, got: t0.Add(time.Second)}}
	now = t0.Add(time.Second) // not due at the top ...
	clock := 0
	c.now = func() time.Time { // ... but by the first mailbox's check
		clock++
		if clock > 2 {
			return t0.Add(time.Second + HoldForOrderMax)
		}
		return now
	}
	if out, _ := c.Next(context.Background()); len(out) != 1 || !c.currentFirst {
		t.Fatalf("a release before a poll: %v, current first %v", out, c.currentFirst)
	}
	c.now = func() time.Time { return t0.Add(time.Hour) }
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if curC.n == 0 {
		t.Fatal("the current mailbox was not polled in the next round")
	}
}

// tickCollector counts its collects and runs onNext in each.
type tickCollector struct {
	fakeCollector
	n      int
	onNext func()
}

func (c *tickCollector) Next(context.Context) ([]Message, error) {
	c.n++
	if c.onNext != nil {
		c.onNext()
	}
	return nil, nil
}

// The other way round (§3.4.1 "When the limit acts"): a round that polls
// the current mailbox first, with a limit passing during each of its long
// polls, so that the check before the old mailbox lets a message go every
// round. The next round then keeps the base order, and the old mailbox is
// polled as often as the current one.
func TestALimitReleaseAfterTheCurrentPollKeepsTheBaseOrder(t *testing.T) {
	t0 := testNow().UTC()
	now := t0.Add(HoldForOrderMax)
	oldC, curC := &tickCollector{}, &tickCollector{}
	curC.onNext = func() { now = now.Add(30 * time.Second) } // a long poll, a limit passing in it
	old, cur := &collectPart{mailbox: "old", c: oldC}, &collectPart{mailbox: "cur", c: curC, main: true}
	c := &multiCollector{parts: []*collectPart{old, cur}, from: map[string]*collectPart{}, now: func() time.Time { return now },
		stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {}}
	for i := range 40 {
		got := t0.Add(time.Duration(i)*30*time.Second + 15*time.Second)
		c.held = append(c.held, heldMsg{msg: Message{MsgID: fmt.Sprintf("01A%03d", i), Sender: "k"}, part: cur, at: got, got: got})
	}
	c.currentFirst = true // a limit passed during the old mailbox's poll
	for range 30 {
		if _, err := c.Next(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if oldC.n+1 < curC.n {
		t.Fatalf("the old mailbox polled %d times, the current one %d", oldC.n, curC.n)
	}
}

// A message kept back whose key becomes known goes at once: the wait to
// the next limit is none, and the check of the limit releases it, though
// no held message has a limit of its own any more.
func TestAKeptMessageWhoseKeyIsKnownGoesAtOnce(t *testing.T) {
	t0 := testNow().UTC()
	known := false
	p := &collectPart{mailbox: "a", c: &fakeCollector{}}
	c := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: func() time.Time { return t0 },
		senderOf: func(string) (string, bool) { return "dev", known }}
	c.held = []heldMsg{{msg: Message{MsgID: "01K", Sender: "kx"}, part: p, at: t0, got: t0, kept: true}}
	if c.dueNow() || c.keptKnown() {
		t.Fatal("due before its key is known")
	}
	known = true
	if !c.dueNow() {
		t.Fatal("its key known: not due")
	}
	if out := c.release(); len(out) != 1 {
		t.Fatalf("released %v", out)
	}
}

// Adopting a message the collector holds already (a redelivery collected
// here too) keeps the dropped collector's keeping back, earlier collect
// and earlier ordering time: it gets no limit again, and keeps its place.
func TestAdoptKeepsAKeptCopysMarkAndTimes(t *testing.T) {
	t0 := testNow().UTC()
	dp := &collectPart{mailbox: "a", c: &fakeCollector{}}
	dropped := &multiCollector{parts: []*collectPart{dp}, from: map[string]*collectPart{"01X": dp},
		held: []heldMsg{{msg: Message{MsgID: "01X", Sender: "kx"}, part: dp, at: t0, got: t0, kept: true}}}
	lp := &collectPart{mailbox: "a", c: &fakeCollector{}}
	live := &multiCollector{parts: []*collectPart{lp}, from: map[string]*collectPart{"01X": lp},
		held: []heldMsg{{msg: Message{MsgID: "01X", Sender: "kx"}, part: lp, at: t0.Add(time.Minute), got: t0.Add(time.Minute)}}}
	live.adopt(dropped)
	if len(live.held) != 1 {
		t.Fatalf("held %d copies", len(live.held))
	}
	h := live.held[0]
	if !h.kept || !h.got.Equal(t0) || !h.at.Equal(t0) {
		t.Fatalf("adopted copy: kept %v, got %v, at %v", h.kept, h.got, h.at)
	}
}

// A message kept back holds back only its own key in a dropped collector's
// release (releaseBy): another sender's message behind it goes.
func TestReleaseByHoldsBackOnlyTheKeptKey(t *testing.T) {
	t0 := testNow().UTC()
	p := &collectPart{mailbox: "a", c: &fakeCollector{}}
	q := &collectPart{mailbox: "b", c: &fakeCollector{}} // collected past nothing: no proof
	c := &multiCollector{parts: []*collectPart{p, q}, from: map[string]*collectPart{}}
	c.held = []heldMsg{
		{msg: Message{MsgID: "01K", Sender: "kx"}, part: p, at: t0, got: t0, kept: true},
		{msg: Message{MsgID: "01B", Sender: "kb"}, part: p, at: t0.Add(time.Second), got: t0},
		{msg: Message{MsgID: "01K2", Sender: "kx"}, part: p, at: t0.Add(2 * time.Second), got: t0},
	}
	out := c.releaseBy(func(heldMsg) (time.Time, bool) { return time.Time{}, false })
	if len(out) != 1 || out[0].MsgID != "01B" {
		t.Fatalf("released %v, want the other sender's only", out)
	}
}

// A release by the limit leaves the mailboxes' proof alone: collected-to,
// the drain points and the proof flags stay as they were; the batch is no
// collect and no drained round.
func TestALimitBatchLeavesTheProofAlone(t *testing.T) {
	fx := heldKeepalive(t)
	type pst struct {
		to             time.Time
		proof, drained bool
	}
	snap := func(mc *multiCollector) map[string]pst {
		mc.mu.Lock()
		defer mc.mu.Unlock()
		out := map[string]pst{}
		for _, p := range mc.parts {
			out[p.mailbox] = pst{p.to, p.proof, p.drained}
		}
		return out
	}
	var mc *multiCollector
	fx.do(func(m *Manager) { mc = m.collector.(*multiCollector) })
	before := snap(mc)
	fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute))
	if done, err := fx.m.releaseByLimit(context.Background()); !done || err != nil {
		t.Fatalf("release by the limit: %v %v", done, err)
	}
	after := snap(mc)
	for mb, b := range before {
		if after[mb] != b {
			t.Fatalf("%s: proof changed by the limit: %+v -> %+v", mb, b, after[mb])
		}
	}
	if mc.collectedRound() || mc.drainedAll() {
		t.Fatal("the limit's batch counted as a collect or a drained round")
	}
}

// The keep-back points of an hs.init (§3.4.1 "Kept back"): a reconnect from
// a relay key the vault knows for no one, and an hs.init whose sender is
// not its from.relay.pk and is known for no one, are kept back when taken
// before their proof, before anything is judged or audited; refused as
// before otherwise.
func TestHsInitKeptBackForAnUnknownKey(t *testing.T) {
	fx := newLiveFx(t)
	for _, c := range []struct {
		name     string
		mismatch bool
	}{{"reconnect from an unknown key", false}, {"sender is not from.relay.pk", true}} {
		t.Run(c.name, func(t *testing.T) {
			sender, _, _ := ed25519.GenerateKey(nil)
			announced := sender
			if c.mismatch {
				announced, _, _ = ed25519.GenerateKey(nil)
			}
			_, ik, _ := ed25519.GenerateKey(nil)
			kseed := make([]byte, 32)
			_, _ = rand.Read(kseed)
			kem, err := suite.NewPrivateKey(kseed)
			if err != nil {
				t.Fatal(err)
			}
			var raw []byte
			fx.do(func(m *Manager) {
				var eid [suite.EpochIDSize]byte
				ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
					Purpose: handshake.PurposeReconnect, Ctx: handshake.EpochCtx(eid), Identity: ik, StaticKEM: kem.Public(), Token: "v4.public.x", ReconnectToken: "v4.public.y",
					Relay:       handshake.RelayAddr{URL: "https://relay.test", Mailbox: handshake.MailboxID(announced), PK: announced},
					ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: m.keys.relay.Public().(ed25519.PublicKey),
					Policy: handshake.PolicyVaultToVault, Now: m.now(),
				})
				if err != nil {
					t.Fatal(err)
				}
				raw = ini.Envelope()
			})
			fx.do(func(m *Manager) {
				m.mayKeepBack = true
				d := m.handleInit(context.Background(), raw, sender, nil, false, m.now())
				m.mayKeepBack = false
				if d != keptBack {
					t.Fatalf("before its proof: %v, want kept back", d)
				}
				if d := m.handleInit(context.Background(), raw, sender, nil, false, m.now()); d == keptBack {
					t.Fatal("kept back though it may not be")
				}
			})
		})
	}
}

// The limit acts on a dropped collector before the next one adopts what
// it holds (§3.4.1 "When the limit acts"): handOff processes a held
// message whose limit has passed, though its mailbox is collected past
// nothing.
func TestHandOffChecksTheLimitBeforeAdopting(t *testing.T) {
	fx := heldKeepalive(t)
	_, before := fx.live.state()
	fx.do(func(m *Manager) { m.dropCollector() }) // it holds: handed off
	fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute))
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, handled := fx.live.state(); handled != before+1 {
		t.Fatalf("the dropped collector's message past its limit: %d handled", handled-before)
	}
}

// The idle collector's pause ends at the limit of a dropped collector's
// held message (§3.4.1: every wait between collects ends at the earliest
// limit).
func TestIdlePauseEndsAtADroppedCollectorsLimit(t *testing.T) {
	fx := heldKeepalive(t)
	fx.do(func(m *Manager) { m.dropCollector() })
	fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := (idleCollector{wait: time.Hour, vault: fx.m}).Next(ctx); err != nil {
		t.Fatalf("the idle pause ran on past a held message's limit: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the idle pause ran %v past a held message's limit", d)
	}
}

// expAtFeature records the held messages of an ExpAtCollect type it gets.
type expAtFeature struct {
	recSink
	mu   sync.Mutex
	got  int
	held time.Time
}

func (f *expAtFeature) Name() string { return "expat" }
func (f *expAtFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.expat", ExpAtCollect: true, From: []string{KindApp}}}
}
func (f *expAtFeature) Handle(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got++
	f.held = s.HeldFrom()
	return nil, nil
}

// A message of an ExpAtCollect type (call.offer's flag) held for order past
// its exp is judged by its exp at the start of its first collect, alive
// then: it reaches its handler, with HeldFrom, after the limit releases it.
func TestExpAtCollectJudgesAHeldMessageAtItsCollect(t *testing.T) {
	fx := newLiveFx(t)
	f := &expAtFeature{}
	fx.do(func(m *Manager) { m.addFeature(f) })
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	id, _ := envelope.NewULID(fx.clk)
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.expat", TS: fx.clk, Exp: fx.clk.Add(45 * time.Second), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	fx.depositCopy(fx.cur, raw)
	fx.run(HoldForOrderMax+time.Minute, 5*time.Second, false) // released by the limit, long past its exp
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.got != 1 || f.held.IsZero() {
		t.Fatalf("handled %d, held from %v", f.got, f.held)
	}
}

// orderFeature records the inner ids of test.ord in the order handled;
// test.known makes key K known, as a device's own record (a stand-in for
// an update that introduces a sender's next key).
type orderFeature struct {
	recSink
	m     *Manager
	k     ed25519.PublicKey
	mu    sync.Mutex
	order []string
	all   []string // every message handled, the update ("known") too
}

func (f *orderFeature) Name() string { return "order" }
func (f *orderFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.ord", From: []string{KindApp}}, {Type: "test.known", From: []string{KindApp}}}
}
func (f *orderFeature) Handle(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch in.Type {
	case "test.ord":
		f.order = append(f.order, in.ID)
		f.all = append(f.all, in.ID)
	case "test.known": // with m.mu held, in the batch
		f.all = append(f.all, "known")
		d := *f.m.st.Devices["dev1"]
		d.ID = "dev2"
		d.Relay.PK = f.k
		f.m.st.Devices["dev2"] = &d
		f.m.sessions["dev2"] = f.m.sessions["dev1"]
	}
	return nil, nil
}

// §3.4.1 "Taken one at a time", through ProcessBatch: K1 under a key known
// for no one is kept back; a later message of the same batch makes the key
// known; K2 under it, taken next, finds K1 still held as an earlier message
// of its sender, and K1 goes first, in that same batch: the key counts at
// once.
func TestTakenOneAtATimeAKeyMadeKnownMidBatch(t *testing.T) {
	fx := newLiveFx(t)
	k, _, _ := ed25519.GenerateKey(nil)
	f := &batchOrderFeature{orderFeature: orderFeature{m: fx.m, k: k}}
	fx.do(func(m *Manager) { m.addFeature(f) })
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	seal := func(typ string, at time.Time) ([]byte, string) {
		id, _ := envelope.NewULID(at)
		raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: at, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
		if err != nil {
			t.Fatal(err)
		}
		return raw, id
	}
	put := func(raw []byte, sender ed25519.PublicKey, at time.Time) {
		fx.n++
		fx.w.mu.Lock()
		fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: fmt.Sprintf("01KO%08d", fx.n), Sender: relayauth.EncodeKey(sender),
			DepositedAt: at.UTC().Format(time.RFC3339Nano), Payload: raw})
		fx.w.mu.Unlock()
	}
	var dev1 ed25519.PublicKey
	fx.do(func(m *Manager) { dev1 = m.st.Devices["dev1"].Relay.PK })
	r1, k1 := seal("test.ord", fx.clk)
	put(r1, k, fx.clk)
	ru, _ := seal("test.known", fx.clk.Add(time.Second))
	put(ru, dev1, fx.clk.Add(time.Second))
	r2, k2 := seal("test.ord", fx.clk.Add(2*time.Second))
	put(r2, k, fx.clk.Add(2*time.Second))
	fx.run(HoldForOrderMax+time.Minute, 5*time.Second, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if fmt.Sprint(f.order) != fmt.Sprint([]string{k1, k2}) {
		t.Fatalf("handled %v, want K1 then K2 (%s %s)", f.order, k1, k2)
	}
	// The key counts at once: both go in the batch that made it known.
	if fmt.Sprint(f.batches) != fmt.Sprint([][]string{{"known", k1, k2}}) {
		t.Fatalf("batches %v, want the update, K1 and K2 in one", f.batches)
	}
}

// The keep-back point of an hs.resp (§3.4.1 "Kept back"): an answer to the
// vault's own handshake from a relay key that is neither the one the
// handshake pinned nor known for anyone is kept back before its proof,
// before it is opened; dropped as before otherwise.
func TestHsRespKeptBackForAnUnknownKey(t *testing.T) {
	fx := newLiveFx(t)
	pinned, _, _ := ed25519.GenerateKey(nil)
	sender, _, _ := ed25519.GenerateKey(nil)
	_, rik, _ := ed25519.GenerateKey(nil)
	kseed := make([]byte, 32)
	_, _ = rand.Read(kseed)
	rkem, err := suite.NewPrivateKey(kseed)
	if err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
			Purpose: handshake.PurposeConnection, Ctx: "invite-1", Identity: m.keys.ik, StaticKEM: m.keys.kem.Public(), Relay: m.ownAddr(),
			Token: "v4.public.x", ResponderIK: rik.Public().(ed25519.PublicKey), ResponderEK: rkem.Public(), ResponderRelayKey: pinned,
			Policy: handshake.PolicyVaultToVault, Now: m.now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		m.st.Outgoing["o1"] = &OutgoingHS{PeerID: "nobody", Purpose: handshake.PurposeConnection}
		m.outgoing["o1"] = ini
		m.mayKeepBack = true
		d := m.handleResp(context.Background(), "o1", []byte("not opened"), sender, m.now())
		m.mayKeepBack = false
		if d != keptBack {
			t.Fatalf("before its proof: %v, want kept back", d)
		}
		if _, ok := m.st.Outgoing["o1"]; !ok {
			t.Fatal("the handshake was dropped")
		}
		if d := m.handleResp(context.Background(), "o1", []byte("not opened"), sender, m.now()); d == keptBack {
			t.Fatal("kept back though it may not be")
		}
	})
}

// The hold through the real loop (Step, Next, the limit's checks,
// ProcessBatch) with a fake relay and clock: the app's messages go into
// both mailboxes at random while the old mailbox's collects fail and
// recover, and the clock moves by uneven steps. Every message is handled
// once the mailboxes collect again. While no failure lasts long enough for
// a limit to pass (short), the proof always comes first and the vault
// handles them exactly in their order ((deposited_at, msg_id), whichever
// mailbox). With longer failures the limit may let a later message go
// while an earlier one of the same sender is still uncollected in the
// failing mailbox: the residual the text accepts (§3.4.1), so only
// completeness is checked then.
func TestHoldThroughTheRealLoop(t *testing.T) {
	for _, short := range []bool{true, false} {
		for seed := range uint64(10) {
			holdLoopRun(t, seed, short)
		}
	}
}

func holdLoopRun(t *testing.T, seed uint64, short bool) {
	t.Helper()
	rng := mrand.New(mrand.NewPCG(seed, 7))
	fx := newLiveFx(t)
	f := &orderFeature{m: fx.m}
	fx.do(func(m *Manager) { m.addFeature(f) })
	var dev1 ed25519.PublicKey
	fx.do(func(m *Manager) { dev1 = m.st.Devices["dev1"].Relay.PK })
	type dep struct {
		at time.Time
		id string // the relay's msg_id
		in string // the inner id
	}
	var deps []dep
	failing := false
	var failedAt time.Time
	maxFail := 4 * time.Minute // well inside HoldForOrderMax, the window and a step
	for step := range 150 {
		flip := rng.IntN(8) == 0 && step < 120
		if short && failing && fx.clk.Sub(failedAt) >= maxFail {
			flip = true // short: no failure lasts past maxFail, to the end too
		}
		if flip {
			failing = !failing
			if failing {
				failedAt = fx.clk
				fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
			} else {
				fx.wait(nil)
			}
		}
		for range rng.IntN(3) {
			mb := []string{fx.old, fx.cur}[rng.IntN(2)]
			id, _ := envelope.NewULID(fx.clk)
			raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ord", TS: fx.clk, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
			if err != nil {
				t.Fatal(err)
			}
			fx.n++
			mid := fmt.Sprintf("01KR%08d", fx.n)
			fx.w.mu.Lock()
			fx.w.queue[mb] = append(fx.w.queue[mb], Message{MsgID: mid, Sender: relayauth.EncodeKey(dev1),
				DepositedAt: fx.clk.UTC().Format(time.RFC3339Nano), Payload: raw})
			fx.w.mu.Unlock()
			deps = append(deps, dep{fx.clk, mid, id})
		}
		fx.step()
		d := time.Duration(5+rng.IntN(120)) * time.Second
		if short {
			d = time.Duration(5+rng.IntN(25)) * time.Second
		}
		fx.setClk(fx.clk.Add(d))
	}
	fx.wait(nil)
	fx.run(5*time.Minute, 5*time.Second, false)
	sort.SliceStable(deps, func(i, j int) bool {
		if !deps[i].at.Equal(deps[j].at) {
			return deps[i].at.Before(deps[j].at)
		}
		return msgIDBefore(deps[i].id, deps[j].id)
	})
	want := make([]string, len(deps))
	for i, d := range deps {
		want[i] = d.in
	}
	f.mu.Lock()
	got := append([]string(nil), f.order...)
	f.mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("seed %d short %v: handled %d of %d", seed, short, len(got), len(want))
	}
	if short && fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("seed %d: out of order with short failures:\n got %v\nwant %v", seed, got, want)
	}
	if !short {
		sg, sw := append([]string(nil), got...), append([]string(nil), want...)
		sort.Strings(sg)
		sort.Strings(sw)
		if fmt.Sprint(sg) != fmt.Sprint(sw) {
			t.Fatalf("seed %d: a message handled twice or not at all", seed)
		}
	}
}

// batchOrderFeature is orderFeature that also records how many messages
// each batch handled.
type batchOrderFeature struct {
	orderFeature
	ends    []int      // len(order) at each batch's end
	batches [][]string // every message handled, by batch
}

func (f *batchOrderFeature) BatchEnd(*Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	last := 0
	if len(f.ends) > 0 {
		last = f.ends[len(f.ends)-1]
	}
	if n := len(f.order); n != last {
		f.ends = append(f.ends, n) // a batch that handled some
	}
	seen := 0
	for _, b := range f.batches {
		seen += len(b)
	}
	if len(f.all) > seen {
		f.batches = append(f.batches, append([]string(nil), f.all[seen:]...))
	}
}

// At most a batch (§8.3), also with earlier messages taken one at a time
// (§3.4.1): 40 messages kept back under a key known for no one, the
// message that makes it known, and one more under that key. The batch
// that takes the kept ones before the last takes no more than MaxBatch;
// what does not fit, the last message included, goes at a later release,
// in order.
func TestTakenEarlierFitsTheBatch(t *testing.T) {
	fx := newLiveFx(t)
	k, _, _ := ed25519.GenerateKey(nil)
	f := &batchOrderFeature{orderFeature: orderFeature{m: fx.m, k: k}}
	fx.do(func(m *Manager) { m.addFeature(f) })
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	seal := func(typ string, at time.Time) ([]byte, string) {
		id, _ := envelope.NewULID(at)
		raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: at, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
		if err != nil {
			t.Fatal(err)
		}
		return raw, id
	}
	put := func(raw []byte, sender ed25519.PublicKey, at time.Time) {
		fx.n++
		fx.w.mu.Lock()
		fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: fmt.Sprintf("01KO%08d", fx.n), Sender: relayauth.EncodeKey(sender),
			DepositedAt: at.UTC().Format(time.RFC3339Nano), Payload: raw})
		fx.w.mu.Unlock()
	}
	var dev1 ed25519.PublicKey
	fx.do(func(m *Manager) { dev1 = m.st.Devices["dev1"].Relay.PK })
	var want []string
	at := fx.clk
	for i := 0; i < 40; i++ {
		r, id := seal("test.ord", at)
		put(r, k, at)
		want = append(want, id)
		at = at.Add(time.Millisecond)
	}
	ru, _ := seal("test.known", at)
	put(ru, dev1, at)
	at = at.Add(time.Millisecond)
	rl, last := seal("test.ord", at)
	put(rl, k, at)
	want = append(want, last)
	fx.run(HoldForOrderMax+2*time.Minute, 5*time.Second, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if fmt.Sprint(f.order) != fmt.Sprint(want) {
		t.Fatalf("handled %d in %v, want %d in order", len(f.order), f.order, len(want))
	}
	prev := 0
	for _, n := range f.ends {
		if n-prev > MaxBatch {
			t.Fatalf("a batch handled %d (ends %v), more than %d", n-prev, f.ends, MaxBatch)
		}
		prev = n
	}
}

// Neither mailbox is put off round after round by the limit's releases
// (§3.4.1 "When the limit acts"), through the real loop: the app sends a
// message every 10 s, the current mailbox's collects are long polls of 10
// to 25 s, and the old one answers retry_after for 20 minutes, its failing
// collects taking 5 to 15 s, so messages wait for their limit, which
// passes during the polls. Once the old mailbox answers again, both are
// polled at least every 2 minutes, and every message is handled.
func TestNoMailboxIsPutOffByTheLimit(t *testing.T) {
	for seed := range uint64(10) {
		noPutOffRun(t, seed)
	}
}

func noPutOffRun(t *testing.T, seed uint64) {
	t.Helper()
	rng := mrand.New(mrand.NewPCG(seed, 11))
	fx := newLiveFx(t)
	f := &orderFeature{m: fx.m}
	fx.do(func(m *Manager) { m.addFeature(f) })
	var dev1 ed25519.PublicKey
	fx.do(func(m *Manager) { dev1 = m.st.Devices["dev1"].Relay.PK })
	sent := 0
	nextSend := fx.clk
	send := func() { // with the clock at or past nextSend
		for !fx.clk.Before(nextSend) {
			id, _ := envelope.NewULID(nextSend)
			raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ord", TS: nextSend, Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
			if err != nil {
				t.Error(err)
				return
			}
			fx.n++
			fx.w.mu.Lock()
			fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: fmt.Sprintf("01KS%08d", fx.n), Sender: relayauth.EncodeKey(dev1),
				DepositedAt: nextSend.UTC().Format(time.RFC3339Nano), Payload: raw})
			fx.w.mu.Unlock()
			sent++
			nextSend = nextSend.Add(10 * time.Second)
		}
	}
	polls := map[string][]time.Time{}
	var pmu sync.Mutex
	oldFails := true
	fx.w.mu.Lock()
	fx.w.onCollect = func(mb string) {
		pmu.Lock()
		polls[mb] = append(polls[mb], fx.clk)
		pmu.Unlock()
		switch {
		case mb == fx.cur:
			fx.setClk(fx.clk.Add(time.Duration(10+rng.IntN(16)) * time.Second)) // the long poll's wait
		case oldFails:
			fx.setClk(fx.clk.Add(time.Duration(5+rng.IntN(11)) * time.Second)) // a failing collect's time
		default:
			fx.setClk(fx.clk.Add(time.Duration(1+rng.IntN(3)) * time.Second))
		}
		send()
	}
	fx.w.mu.Unlock()
	defer func() {
		fx.w.mu.Lock()
		fx.w.onCollect = nil
		fx.w.mu.Unlock()
	}()
	loop := func(d time.Duration) {
		end := fx.clk.Add(d)
		for fx.clk.Before(end) {
			send()
			fx.step()
			fx.setClk(fx.clk.Add(time.Second))
		}
	}
	fx.wait(&relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60})
	loop(20 * time.Minute)
	fx.wait(nil)
	pmu.Lock()
	oldFails = false
	pmu.Unlock()
	back := fx.clk
	loop(time.Hour)
	pmu.Lock()
	defer pmu.Unlock()
	for _, mb := range []string{fx.old, fx.cur} {
		last := back
		for _, at := range append(polls[mb], fx.clk) {
			if at.Before(back) {
				continue
			}
			if gap := at.Sub(last); gap > 2*time.Minute {
				t.Fatalf("seed %d: mailbox %s not polled for %v, from %v after the old one answered again", seed, mb, gap, last.Sub(back))
			}
			last = at
		}
	}
	fx.w.mu.Lock()
	fx.w.onCollect = nil
	fx.w.mu.Unlock()
	fx.run(5*time.Minute, 5*time.Second, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.order) != sent {
		t.Fatalf("seed %d: handled %d of %d", seed, len(f.order), sent)
	}
}

// A lock during a real Step, between two collects of one round, while
// the collector holds a message kept back under a key known for no one and
// a keep-alive, whose limit passes in the first collect or not: the round
// judges no sender (no state to judge by), lets nothing go and acks
// nothing; the Step ends with the lock.
func TestALockDuringARealStepLetsNothingGo(t *testing.T) {
	for _, due := range []bool{true, false} {
		lockDuringStep(t, due)
	}
}

func lockDuringStep(t *testing.T, due bool) {
	t.Helper()
	fx, _, _ := keptBackHeld(t)
	fx.keepaliveExp(fx.cur, fx.clk.Add(time.Hour))
	fx.run(30*time.Second, 5*time.Second, false)
	kept, held := false, 0
	fx.do(func(m *Manager) {
		mc := m.collector.(*multiCollector)
		mc.mu.Lock()
		defer mc.mu.Unlock()
		held = len(mc.held)
		for _, h := range mc.held {
			kept = kept || h.kept
		}
	})
	if !kept || held < 2 {
		t.Fatalf("setup: kept back %v, held %d", kept, held)
	}
	_, before := fx.live.state()
	_, acksBefore := fx.worldLog()
	locked := false
	fx.w.mu.Lock()
	fx.w.onCollect = func(string) {
		if locked {
			return // the round's first collect only, whichever mailbox
		}
		locked = true
		if due {
			fx.setClk(fx.clk.Add(HoldForOrderMax + time.Minute)) // the keep-alive's limit passes
		}
		if err := fx.m.Lock(context.Background()); err != nil {
			t.Errorf("lock: %v", err)
		}
	}
	fx.w.mu.Unlock()
	_, err := fx.m.Step(context.Background())
	fx.w.mu.Lock()
	fx.w.onCollect = nil
	fx.w.mu.Unlock()
	if !locked {
		t.Fatal("setup: no mailbox was polled")
	}
	if !errors.Is(err, ErrLocked) {
		t.Fatalf("due %v: the step: %v, want ErrLocked", due, err)
	}
	if _, after := fx.live.state(); after != before {
		t.Fatalf("due %v: handled %d after the lock, %d before", due, after, before)
	}
	if _, acks := fx.worldLog(); len(acks) != len(acksBefore) {
		t.Fatalf("due %v: acked after the lock: %v", due, acks[len(acksBefore):])
	}
}

// keptBackHeld has the collector hold a keep-alive from the app under a
// relay key the vault knows for no one, kept back past its limit while the
// old mailbox's collects fail; it returns that key and the relay msg_id.
func keptBackHeld(t *testing.T) (*liveFx, ed25519.PublicKey, string) {
	t.Helper()
	fx := newLiveFx(t)
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	newPK, _, _ := ed25519.GenerateKey(nil) // a key the vault knows for no one
	id, _ := envelope.NewULID(fx.clk)
	raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ka", TS: fx.clk, Exp: fx.clk.Add(time.Hour), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	fx.n++
	msgID := fmt.Sprintf("01KL%08d", fx.n)
	fx.w.mu.Lock()
	fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: msgID, Sender: relayauth.EncodeKey(newPK),
		DepositedAt: fx.clk.UTC().Format(time.RFC3339Nano), Payload: raw})
	fx.w.mu.Unlock()
	fx.run(HoldForOrderMax+time.Minute, 5*time.Second, false) // past its limit: kept back
	kept := false
	fx.do(func(m *Manager) {
		mc := m.collector.(*multiCollector)
		mc.mu.Lock()
		defer mc.mu.Unlock()
		for _, h := range mc.held {
			kept = kept || h.msg.MsgID == msgID && h.kept
		}
	})
	if !kept {
		t.Fatal("setup: not kept back")
	}
	return fx, newPK, msgID
}

// keyKnown makes the app's relay key pk: its device's update processed.
func (fx *liveFx) keyKnown(pk ed25519.PublicKey) {
	fx.do(func(m *Manager) { m.st.Devices["dev1"].Relay.PK = pk })
}

// A message kept back whose key becomes known goes at once (§3.4.1 "Kept
// back"), with no limit of its own to wait for and no collect: through
// Run's wait (waitWithHousekeeping, its check of the limit), and through
// releaseByLimit itself.
func TestAKeptMessageWhoseKeyBecomesKnownGoesInRunsWait(t *testing.T) {
	for _, via := range []string{"run's wait", "releaseByLimit"} {
		fx, pk, msgID := keptBackHeld(t)
		_, before := fx.live.state()
		fx.keyKnown(pk)
		switch via {
		case "run's wait":
			var wake <-chan struct{}
			fx.do(func(m *Manager) { wake = m.runWake })
			var pace hkPace
			if ok, err := fx.m.waitWithHousekeeping(context.Background(), wake, 100*time.Millisecond, &pace); err != nil || !ok {
				t.Fatalf("%s: the wait: %v %v", via, ok, err)
			}
		case "releaseByLimit":
			if done, err := fx.m.releaseByLimit(context.Background()); err != nil || !done {
				t.Fatalf("%s: released %v, %v", via, done, err)
			}
		}
		_, acks := fx.worldLog()
		if _, after := fx.live.state(); after != before+1 || !slices.Contains(acks, fx.cur+"/"+msgID) {
			t.Fatalf("%s: handled %d, acked %v", via, after-before, slices.Contains(acks, fx.cur+"/"+msgID))
		}
	}
}

// The idle pause ends for a message kept back whose key becomes known, in
// a collector the vault dropped (§3.4.1: every wait between collects ends
// for the limit's check, which lets it go at once).
func TestTheIdlePauseEndsForAKeptMessageWhoseKeyIsKnown(t *testing.T) {
	fx, pk, _ := keptBackHeld(t)
	fx.do(func(m *Manager) { m.dropCollector() })
	fx.keyKnown(pk)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := (idleCollector{wait: time.Hour, vault: fx.m}).Next(ctx); err != nil {
		t.Fatalf("the idle pause ran on: %v", err)
	}
}

// With several old mailboxes (two to five), a limit passing during the
// first old one's collect and during each long poll of the current one: a
// release just before an old mailbox's turn must not put it off round
// after round, whichever it is. The old ones are polled cyclically from the
// one a release put off, so each gets its turn.
func TestALimitReleaseDoesNotPutOffAnyOldMailbox(t *testing.T) {
	for olds := 2; olds <= 5; olds++ {
		t0 := testNow().UTC()
		now := t0.Add(HoldForOrderMax)
		var parts []*collectPart
		var oldCs []*tickCollector
		for i := range olds {
			c := &tickCollector{}
			if i == 0 {
				c.onNext = func() { now = now.Add(30 * time.Second) } // a slow collect, a limit passing in it
			}
			oldCs = append(oldCs, c)
			parts = append(parts, &collectPart{mailbox: fmt.Sprintf("old%d", i), c: c})
		}
		curC := &tickCollector{onNext: func() { now = now.Add(30 * time.Second) }} // a long poll, a limit passing in it
		parts = append(parts, &collectPart{mailbox: "cur", c: curC, main: true})
		c := &multiCollector{parts: parts, from: map[string]*collectPart{}, now: func() time.Time { return now },
			stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {}}
		for i := range 400 {
			got := t0.Add(time.Duration(i)*30*time.Second + 15*time.Second)
			c.held = append(c.held, heldMsg{msg: Message{MsgID: fmt.Sprintf("01A%04d", i), Sender: "k"}, part: parts[olds], at: got, got: got})
		}
		for range 300 {
			if _, err := c.Next(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		lo, hi := oldCs[0].n, oldCs[0].n
		var ns []int
		for _, oc := range oldCs {
			lo, hi = min(lo, oc.n), max(hi, oc.n)
			ns = append(ns, oc.n)
		}
		if lo == 0 || hi > 2*lo+1 {
			t.Fatalf("%d old mailboxes polled %v times, the current one %d: one is put off", olds, ns, curC.n)
		}
	}
}

// A message held again in its batch (a keep-alive among them) is not
// handled: the batch's handled-through time goes back to its collect's
// start, for the sessions after it and the batch's end.
func TestHeldAgainKeepsTheHandledThroughBeforeIt(t *testing.T) {
	fx := heldKeepalive(t)
	fx.do(func(m *Manager) {
		mc := m.collector.(*multiCollector)
		mc.mu.Lock()
		h := mc.held[0]
		mc.held = mc.held[1:]
		mc.lastHeld = map[string]heldMsg{h.msg.MsgID: h}
		mc.mu.Unlock()
		for _, kept := range []bool{false, true} {
			m.horizon = h.got.Add(time.Minute) // the batch's, computed after the release
			if kept {
				mc.mu.Lock()
				mc.held = nil
				mc.mu.Unlock()
			}
			m.holdAgainIn(mc, h.msg.MsgID, kept)
			if !m.horizon.Equal(h.got) || !mc.isHeld(h.msg.MsgID) {
				t.Fatalf("kept %v: horizon %v, want its collect %v; held %v", kept, m.horizon, h.got, mc.isHeld(h.msg.MsgID))
			}
		}
		m.horizon = time.Time{}
	})
}

// The check before each mailbox's collect (§3.4.1 "When the limit acts"):
// a limit that passes during one mailbox's collect lets its message go
// before the next mailbox's collect, not after it.
func TestALimitPassingInARoundGoesBeforeTheLongPoll(t *testing.T) {
	t.Run("before the current mailbox", func(t *testing.T) { limitInARound(t, false) })
	t.Run("before an old mailbox", func(t *testing.T) { limitInARound(t, true) })
}

// limitInARound: the first mailbox's collect takes past the held message's
// limit (the old one's, or with currentFirst the current one's long poll);
// the message goes before the next mailbox's collect.
func limitInARound(t *testing.T, currentFirst bool) {
	t0 := testNow().UTC()
	now := t0
	oldC, curC := &tickCollector{}, &tickCollector{}
	first, next := oldC, curC
	if currentFirst {
		first, next = curC, oldC
	}
	first.onNext = func() { now = now.Add(HoldForOrderMax + 2*time.Second) } // its limit passes during this collect
	old, cur := &collectPart{mailbox: "old", c: oldC}, &collectPart{mailbox: "cur", c: curC, main: true}
	c := &multiCollector{parts: []*collectPart{old, cur}, from: map[string]*collectPart{}, now: func() time.Time { return now },
		stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {}}
	c.held = []heldMsg{{msg: Message{MsgID: "01A", Sender: "k"}, part: cur, at: t0, got: t0.Add(time.Second)}}
	c.currentFirst = currentFirst
	out, err := c.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || first.n != 1 || next.n != 0 {
		t.Fatalf("released %v after %d collects of the next mailbox, want it before", out, next.n)
	}
}

// Run's wait ends at the earliest limit among the held messages (§3.4.1):
// with the relay's wait far longer, the held message goes once its limit
// passes, not when the relay's wait ends.
func TestRunsWaitEndsAtTheLimit(t *testing.T) {
	fx := heldKeepalive(t)
	_, before := fx.live.state()
	var lim time.Time
	fx.do(func(m *Manager) {
		at, ok := m.collector.(*multiCollector).nextLimit()
		if !ok {
			t.Fatal("setup: no limit")
		}
		lim = at
	})
	fx.setClk(lim.Add(-200 * time.Millisecond)) // the limit 200 ms ahead, by the vault's clock
	var wake <-chan struct{}
	fx.do(func(m *Manager) {
		wake = m.runWake
		m.opt.PollWait = 30 * time.Second // housekeeping every 30 s, as in production about
	})
	go func() {
		time.Sleep(300 * time.Millisecond) // the vault's clock moves past it meanwhile
		fx.setClk(lim.Add(time.Second))
	}()
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var pace hkPace
		_, _ = fx.m.waitWithHousekeeping(context.Background(), wake, 20*time.Second, &pace)
	}()
	for {
		if _, after := fx.live.state(); after > before {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the held message did not go at its limit during Run's wait")
		}
		time.Sleep(20 * time.Millisecond)
	}
	fx.do(func(m *Manager) { m.zeroize() }) // ends the wait
	<-done
}

// The rest of an idle pause the limit ended early (pauseIdle) ends at
// once for a message kept back whose key is known now, and at the next
// held message's limit; it goes without a collect.
func TestTheRestOfAnIdlePauseEndsForTheLimitAndAKnownKey(t *testing.T) {
	for _, why := range []string{"key known", "limit"} {
		t0 := testNow().UTC()
		real0 := time.Now()
		clock := func() time.Time { return t0.Add(time.Since(real0)) } // the vault's clock moves with the real one
		oldC, curC := &tickCollector{}, &tickCollector{}
		old, cur := &collectPart{mailbox: "old", c: oldC}, &collectPart{mailbox: "cur", c: curC, main: true}
		c := &multiCollector{parts: []*collectPart{old, cur}, from: map[string]*collectPart{}, now: clock,
			stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {},
			senderOf: func(k string) (string, bool) { return "s", k == "known" }}
		switch why {
		case "key known":
			c.held = []heldMsg{{msg: Message{MsgID: "01A", Sender: "known"}, part: cur, at: t0, got: t0, kept: true}}
		case "limit":
			c.held = []heldMsg{{msg: Message{MsgID: "01A", Sender: "known"}, part: cur, at: t0, got: t0.Add(100*time.Millisecond - HoldForOrderMax)}}
		}
		c.idleEnd = time.Now().Add(time.Hour)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		out, err := c.Next(ctx)
		cancel()
		if err != nil || len(out) != 1 || oldC.n+curC.n != 0 {
			t.Fatalf("%s: released %v, %v, after %d collects", why, out, err, oldC.n+curC.n)
		}
	}
}

// The 10 ms floor in Run's wait (§3.4.1 "When the limit acts"): a wake for
// a limit that released nothing, because the clock was read just before
// it, waits at least heldPollFloor before the next look, rather than
// polling the clock hard.
func TestRunsWaitDoesNotPollTheLimitHard(t *testing.T) {
	fx := heldKeepalive(t)
	var lim time.Time
	fx.do(func(m *Manager) {
		at, ok := m.collector.(*multiCollector).nextLimit()
		if !ok {
			t.Fatal("setup: no limit")
		}
		lim = at
	})
	fx.setClk(lim.Add(-time.Nanosecond)) // a nanosecond before it, the clock still
	var reads atomic.Int64
	var wake <-chan struct{}
	fx.do(func(m *Manager) {
		wake = m.runWake
		m.opt.PollWait = 30 * time.Second
		now := m.now
		m.now = func() time.Time { reads.Add(1); return now() }
	})
	var pace hkPace
	if _, err := fx.m.waitWithHousekeeping(context.Background(), wake, 300*time.Millisecond, &pace); err != nil {
		t.Fatal(err)
	}
	if n := reads.Load(); n > 1000 {
		t.Fatalf("the clock read %d times in a 300 ms wait", n)
	}
}

// A collector dropped during its collect that holds nothing then, and
// keeps a message of its batch back (a key known for no one, before its
// proof): it is handed off, and Step does not close it after the batch.
func TestStepDoesNotCloseACollectorItsBatchKeptAMessageIn(t *testing.T) {
	fx := newLiveFx(t)
	fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"})
	fx.run(30*time.Second, 5*time.Second, false)
	msg := fx.sealedUnknown(t, "01KDROP0000000000000000000")
	fx.w.mu.Lock()
	fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], msg)
	fx.w.mu.Unlock()
	fx.run(time.Minute, 5*time.Second, false) // collected and held
	var mc *multiCollector
	var lim time.Time
	fx.do(func(m *Manager) {
		mc = m.collector.(*multiCollector)
		at, ok := mc.nextLimit()
		if !ok || !mc.isHeld(msg.MsgID) {
			t.Fatal("setup: not held")
		}
		lim = at
	})
	fx.setClk(lim.Add(-time.Second))
	fired := false
	fx.w.mu.Lock()
	fx.w.onCollect = func(mb string) {
		if mb != fx.old || fired {
			return
		}
		fired = true
		fx.setClk(lim.Add(time.Second)) // its limit passes during this collect
		fx.do(func(m *Manager) { m.dropCollector() })
	}
	closesBefore := fx.w.closes[fx.old] + fx.w.closes[fx.cur]
	fx.w.mu.Unlock()
	if _, err := fx.m.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.w.mu.Lock()
	fx.w.onCollect = nil
	closes := fx.w.closes[fx.old] + fx.w.closes[fx.cur]
	fx.w.mu.Unlock()
	if !fired {
		t.Fatal("setup: the old mailbox was not collected")
	}
	var handed bool
	fx.do(func(m *Manager) { handed = m.handedOff(mc) })
	if !mc.isHeld(msg.MsgID) || !handed || closes != closesBefore {
		t.Fatalf("held %v, handed off %v, collectors closed %d", mc.isHeld(msg.MsgID), handed, closes-closesBefore)
	}
}

// A message kept back has no limit of its own (§3.4.1 "Kept back"): past
// its 8 minutes it gives nextLimit nothing, so it does not end every wait
// at once; another held message's limit still counts.
func TestNextLimitSkipsKeptMessages(t *testing.T) {
	t0 := testNow().UTC()
	c := &multiCollector{now: func() time.Time { return t0 }}
	c.held = []heldMsg{{msg: Message{MsgID: "01K"}, at: t0.Add(-time.Hour), got: t0.Add(-time.Hour), kept: true}}
	if at, ok := c.nextLimit(); ok {
		t.Fatalf("a kept message gave a limit: %v", at)
	}
	c.held = append(c.held, heldMsg{msg: Message{MsgID: "01L"}, at: t0, got: t0})
	if at, ok := c.nextLimit(); !ok || !at.Equal(t0.Add(HoldForOrderMax)) {
		t.Fatalf("limit %v %v, want the other message's", at, ok)
	}
}
