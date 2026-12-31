package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"sort"
	"sync"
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
	start := time.Now()
	if _, err := (idleCollector{wait: time.Hour, vault: fx.m}).Next(context.Background()); err != nil {
		t.Fatal(err)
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
	case "test.known": // with m.mu held, in the batch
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
// of its sender, and K1 goes first.
func TestTakenOneAtATimeAKeyMadeKnownMidBatch(t *testing.T) {
	fx := newLiveFx(t)
	k, _, _ := ed25519.GenerateKey(nil)
	f := &orderFeature{m: fx.m, k: k}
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
