package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// VAULT-MESSAGING 0.86.0 (§6.3.1, §3.4.1) scenarios against the real code:
// two vaults in process, a shared clock, and a relay the test controls
// message by message (deliver, hold, lose). The scenarios are those of the
// executable model (vettid-vault trust-model, internal/trustmodel at
// 641ef63) that this release's rules fix. Both sides run release 29
// (VAULT-MESSAGING 0.87.1: no path toward an earlier release).

type r29Fx struct {
	t   *testing.T
	d   [3]*devFixture // sides 0 and 1; 2: an old copy (startCopy)
	id  [3]string
	clk time.Time
	got [3][]string // test.note bodies each side received
	// gotIDs counts the test.notes each side handled, by inner id (the
	// random pair's oracle: each exactly once).
	gotIDs [3]map[string]int
	sink   [3]*recSink // each side's activity
	// notesInState keeps the count in each vault's state instead (the
	// random pair: a crash before the batch's write loses the handling with
	// the rest of it, and the redelivery handles it again, once).
	notesInState bool
}

// rpNotesKey is where notesInState keeps the counts (st.Features).
const rpNotesKey = "test.notes.handled"

// newR29Fx connects two vaults (side 0 the inviter) on a shared clock.
func newR29Fx(t *testing.T) *r29Fx {
	t.Helper()
	f := &r29Fx{t: t, clk: testNow().UTC().Truncate(time.Millisecond)}
	a, b := newVaultPair(t)
	f.d = [3]*devFixture{a, b}
	for s, d := range f.d[:2] {
		s := s
		d.m.now = func() time.Time { return f.clk }
		// The relay stub mints on the scenario's clock too (as the random
		// pair does): otherwise a token minted after f.advance carries a
		// wall-clock exp, already past on the vault's clock (0.88.2:
		// carried tokens are judged by their exp, R29-T1).
		d.relay.mu.Lock()
		d.relay.now = func() time.Time { return f.clk }
		d.relay.mu.Unlock()
		d.m.register(TypeSpec{Type: "test.note", From: []string{KindConnection}, Connections: PeersBoth},
			HandlerFunc(func(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
				f.got[s] = append(f.got[s], string(in.Body))
				f.handled(s, in)
				return nil, nil
			}))
		f.sink[s] = &recSink{}
		d.m.features = append(d.m.features, f.sink[s])
	}
	_, link := a.linkFor(t, time.Hour)
	r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	cid := bodyStr(t, r, "connection_id")
	pump(t, b, a)
	pump(t, a, b)
	b.appInbox()
	pump(t, b, a)
	aPend := event(a.appInbox(), "connection.request.pending")
	a.request(t, "connection.approve", `{"pending_id":"`+bodyStr(t, aPend, "pending_id")+`"}`)
	pump(t, a, b)
	b.request(t, "connection.approve", `{"connection_id":"`+cid+`"}`)
	pump(t, b, a)
	for s, d := range f.d[:2] {
		for id, p := range d.m.st.Connections {
			f.id[s] = id
			if p.State != PeerActive {
				t.Fatal("not connected")
			}
		}
		d.appInbox()
	}
	f.settle()
	// From here on the scenario's batches drain as a vault's do (0.100.6
	// §12.2): the first one completes the unlock's drain.
	f.d[0].liveDrain, f.d[1].liveDrain = true, true
	if r29ContentFull {
		// §7.5: content full on both sides from here (TestStateEvidenceContentFull).
		for _, d := range f.d[:2] {
			d.m.mu.Lock()
			d.m.dirty = true
			_ = d.m.persist(context.Background(), false)
			d.m.opt.StateLimit = d.m.stateUsed()
			d.m.mu.Unlock()
		}
	}
	return f
}

// r29ContentFull: newR29Fx leaves content full (§7.5's evidence tests).
var r29ContentFull bool

// handled counts a test.note side s's handler ran, by its inner id.
func (f *r29Fx) handled(s int, in *envelope.Inner) {
	if f.notesInState {
		m := f.m(s)
		ids := f.handledIDs(s)
		ids[in.ID]++
		m.st.Features[rpNotesKey], _ = json.Marshal(ids)
		m.dirty = true
		return
	}
	if f.gotIDs[s] == nil {
		f.gotIDs[s] = map[string]int{}
	}
	f.gotIDs[s][in.ID]++
}

// handledIDs is side s's count of handled test.notes by inner id.
func (f *r29Fx) handledIDs(s int) map[string]int {
	if !f.notesInState {
		if f.gotIDs[s] == nil {
			f.gotIDs[s] = map[string]int{}
		}
		return f.gotIDs[s]
	}
	ids := map[string]int{}
	if m := f.m(s); m.st != nil {
		_ = json.Unmarshal(m.st.Features[rpNotesKey], &ids)
	}
	return ids
}

func (f *r29Fx) p(s int) *Peer           { return f.d[s].m.st.Connections[f.id[s]] }
func (f *r29Fx) m(s int) *Manager        { return f.d[s].m }
func (f *r29Fx) advance(d time.Duration) { f.clk = f.clk.Add(d) }
func (f *r29Fx) pk(s int) ed25519.PublicKey {
	return f.d[s].m.keys.relay.Public().(ed25519.PublicKey)
}

// do runs fn on side s's vault under its lock, then flushes and drains.
func (f *r29Fx) do(s int, fn func(m *Manager, p *Peer)) {
	f.t.Helper()
	m := f.m(s)
	m.mu.Lock()
	fn(m, f.p(s))
	if err := m.flushThenDrain(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	m.mu.Unlock()
}

// kinds of deposit, as the receiving side sees them.
const (
	kAny = iota
	kHSInit
	kHSResp
	kHSFin
	kConfirm
	kNote
	kRotate
	kOther
)

// kindOf classifies a deposit from side from to side to.
func (f *r29Fx) kindOf(from, to int, env *envelope.Envelope) int {
	m := f.m(to)
	if env.Mode() == envelope.ModeSealed {
		if m.lookupKEM(env.RecipientKid()) != nil {
			return kHSInit
		}
		return kHSResp
	}
	if m.awaitingByKids(env, f.pk(from)) != "" {
		return kHSFin
	}
	kr := m.sessions[f.id[to]]
	if kr == nil {
		return kOther
	}
	in, _, err := kr.Open(env, f.clk)
	if err != nil {
		return kOther
	}
	switch in.Type {
	case handshake.TypeInit:
		return kHSInit
	case handshake.TypeConfirm:
		return kConfirm
	case "test.note":
		return kNote
	case "identity.rotate":
		return kRotate
	}
	return kOther
}

// deliver moves from's deposits of kind k to to (kAny: all), in one batch.
func (f *r29Fx) deliver(from, to, k int) int {
	f.t.Helper()
	fm := f.m(from)
	fm.mu.Lock()
	_ = fm.flushThenDrain(context.Background())
	fm.mu.Unlock()
	return pumpOnly(f.t, f.d[from], f.d[to], func(env *envelope.Envelope) bool { return k == kAny || f.kindOf(from, to, env) == k })
}

// lose removes from's deposits of kind k to to without delivering them.
func (f *r29Fx) lose(from, to, k int) int {
	f.t.Helper()
	fm := f.m(from)
	fm.mu.Lock()
	_ = fm.flushThenDrain(context.Background())
	fm.mu.Unlock()
	d := f.d[from]
	d.relay.mu.Lock()
	defer d.relay.mu.Unlock()
	n := 0
	kept := d.relay.deposits[:0]
	for _, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err == nil && dep.mailbox == f.m(to).st.Relay.Mailbox && (k == kAny || f.kindOf(from, to, env) == k) {
			n++
			continue
		}
		kept = append(kept, dep)
	}
	d.relay.deposits = kept
	return n
}

// settle delivers everything both ways until nothing moves (the apps'
// inboxes are emptied).
func (f *r29Fx) settle() {
	f.t.Helper()
	for i := 0; i < 12; i++ {
		n := f.deliver(0, 1, kAny) + f.deliver(1, 0, kAny)
		f.d[0].appInbox()
		f.d[1].appInbox()
		if n == 0 {
			return
		}
	}
}

// tick runs a batch with nothing in it on side s (housekeeping, timers)
// as the first short collect after an unlock.
func (f *r29Fx) tick(s int) {
	f.t.Helper()
	if err := f.d[s].batch(nil); err != nil {
		f.t.Fatal(err)
	}
}

// note sends test.note from side s.
func (f *r29Fx) note(s int, body string) {
	f.do(s, func(m *Manager, p *Peer) { m.sendTo(p, "test.note", json.RawMessage(`{"n":"`+body+`"}`), f.clk) })
}

func (f *r29Fx) cur(s int) []byte { return f.p(s).LastEpochID }

// longTokens makes the tokens each side holds outlive the scenario (the
// model's longTokens): the standing tokens' 30 days are not under test, and
// a real vault renews them meanwhile (§7.2).
func (f *r29Fx) longTokens() {
	for s := 0; s < 2; s++ {
		p := f.p(s)
		p.Standing.Exp = f.clk.Add(365 * 24 * time.Hour)
		p.Reconnect.Exp = f.clk.Add(365 * 24 * time.Hour)
	}
}

func (f *r29Fx) dump() {
	for s := 0; s < 2; s++ {
		for _, a := range f.m(s).st.Audit {
			f.t.Logf("side %d: %s", s, a.Event)
		}
	}
}

func (f *r29Fx) sameEpoch() bool { return bytes.Equal(f.cur(0), f.cur(1)) }

// talks checks that a message goes each way and is handled.
func (f *r29Fx) talks() {
	f.t.Helper()
	n0, n1 := len(f.got[0]), len(f.got[1])
	f.note(0, "ping")
	f.note(1, "pong")
	f.settle()
	if len(f.got[1]) != n1+1 || len(f.got[0]) != n0+1 {
		f.t.Fatalf("messages not handled both ways: %d->%d, %d->%d", n1, len(f.got[1]), n0, len(f.got[0]))
	}
}

func (f *r29Fx) rekey(s int) {
	f.do(s, func(m *Manager, p *Peer) { m.startRekey(p, f.clk) })
}

// auditedRef reports whether side s audited ev with ref (0.88.7: the
// message's inner id).
func (f *r29Fx) auditedRef(s int, ev, ref string) bool {
	for _, a := range f.m(s).st.Audit {
		if a.Event == ev && a.Ref == ref {
			return true
		}
	}
	return false
}

func (f *r29Fx) audited(s int, ev string) bool {
	for _, a := range f.m(s).st.Audit {
		if a.Event == ev {
			return true
		}
	}
	return false
}

// --- the initiator's pending epoch ---

// Model: TestScenarioA (lost confirm) and the plain case. A rekey's
// epoch is pending at the initiator after hs.fin; it keeps sending in the
// current epoch, which the responder still reads; the responder's
// hs.confirm makes it current.
func TestR29PendingThenConfirmed(t *testing.T) {
	f := newR29Fx(t)
	e0 := append([]byte(nil), f.cur(0)...)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	if f.p(0).Pending == nil || !bytes.Equal(f.cur(0), e0) {
		t.Fatal("the initiator's new epoch is not pending")
	}
	// Sent while pending: under the current epoch.
	f.note(0, "while-pending")
	f.deliver(0, 1, kHSFin)
	if bytes.Equal(f.cur(1), e0) {
		t.Fatal("the responder did not activate at hs.fin")
	}
	f.deliver(0, 1, kNote)
	if len(f.got[1]) != 1 {
		t.Fatal("a message the initiator sent while pending was lost")
	}
	// One at hs.fin, one again for the batch holding a message under the
	// confirmed (not current) epoch.
	if n := f.deliver(1, 0, kConfirm); n < 1 {
		t.Fatalf("hs.confirm deposits: %d", n)
	}
	if f.p(0).Pending != nil || !f.sameEpoch() {
		t.Fatal("hs.confirm did not make the pending epoch current")
	}
	f.talks()
}

// Model: TestScenarioALostConfirm: hs.confirm is lost; any later message
// from the responder under the new epoch confirms.
func TestR29LostConfirmAnyMessageConfirms(t *testing.T) {
	f := newR29Fx(t)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	f.deliver(0, 1, kHSFin)
	if f.lose(1, 0, kConfirm) != 1 {
		t.Fatal("no hs.confirm to lose")
	}
	f.note(1, "under-new")
	f.deliver(1, 0, kNote)
	if f.p(0).Pending != nil || !f.sameEpoch() || len(f.got[0]) != 1 {
		t.Fatal("a message under the pending epoch did not confirm it")
	}
}

// Finding C regression: the initiator's hs.fin is lost. Release 28 split
// the pair (the initiator active on the new epoch, the responder never).
// Now the initiator's epoch stays pending, both keep talking in the old
// one, and after B the initiator reconnects naming its current epoch,
// which the responder accepts: the pair ends on one epoch.
func TestR29FindingCLostFinNoSplit(t *testing.T) {
	f := newR29Fx(t)
	e0 := append([]byte(nil), f.cur(0)...)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	if f.lose(0, 1, kHSFin) != 1 {
		t.Fatal("no hs.fin to lose")
	}
	if !bytes.Equal(f.cur(0), e0) || !bytes.Equal(f.cur(1), e0) {
		t.Fatal("an epoch moved without its hs.fin")
	}
	f.talks() // still on the old epoch, both ways
	// B passes (judged after a short collect): abandon and reconnect.
	f.advance(PendingLife + time.Hour)
	f.tick(0)
	f.tick(1)
	if f.p(0).Pending != nil {
		t.Fatal("B passed and the epoch is still pending")
	}
	f.settle()
	if !f.sameEpoch() || bytes.Equal(f.cur(0), e0) {
		t.Fatalf("the pair did not end on one new epoch")
	}
	f.talks()
}

// Model: TestScenarioAUndepositableAnswer (rule J): a rekey from a peer
// whose standing token the vault holds has expired is not answered; the
// vault reconnects instead.
func TestR29UndepositableAnswerReconnects(t *testing.T) {
	f := newR29Fx(t)
	f.do(1, func(m *Manager, p *Peer) { p.Standing.Exp = f.clk.Add(-time.Minute) })
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	if f.answerCount(1) != 0 || !f.audited(1, "rekey_undepositable") {
		t.Fatal("an undepositable rekey was answered")
	}
	if !f.m(1).hasOutgoing(f.id[1], handshake.PurposeReconnect) {
		t.Fatal("no reconnect after an undepositable answer")
	}
}

func (f *r29Fx) answerCount(s int) int {
	n := 0
	for _, aw := range f.m(s).st.Awaiting {
		if aw.New == nil {
			n++
		}
	}
	return n
}

// §6.5 (0.86.0): no rekey while an own epoch is pending.
func TestR29NoRekeyWhilePending(t *testing.T) {
	f := newR29Fx(t)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	f.rekey(0)
	if f.m(0).hasOutgoing(f.id[0], handshake.PurposeRekey) {
		t.Fatal("a rekey started while the vault's epoch is pending")
	}
}

// §6.3.1 "Crossing": the initiator, holding a pending epoch, drops a rekey
// from the responder under the current epoch whose ts is not later than
// the hs.resp it processed.
func TestR29CrossingRekeyWhilePendingDropped(t *testing.T) {
	f := newR29Fx(t)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	// Side 1's own rekey, made now (before its answer's ts would matter):
	// sealed with the same clock as its hs.resp.
	f.do(1, func(m *Manager, p *Peer) {
		// An answer awaits hs.fin, so the rekey block holds side 1 back;
		// force one past it to model a peer that crossed.
		kr := m.sessions[p.ID]
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeRekey, Identity: m.keys.ik,
			StaticKEM: m.keys.kem.Public(), Relay: m.ownAddr(), ResponderIK: p.IK, ResponderRelayKey: p.Relay.PK,
			Current: kr.Current(), Policy: policyFor(p.Kind), Now: f.clk.Add(-time.Second)})
		if err != nil {
			t.Fatal(err)
		}
		m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope()}, f.clk)
	})
	f.deliver(1, 0, kHSResp)
	if f.p(0).Pending == nil {
		t.Fatal("not pending")
	}
	f.deliver(1, 0, kHSInit)
	if !f.audited(0, "rekey_crossing_pending") || f.p(0).Pending == nil {
		t.Fatal("a crossing rekey with an earlier ts was not dropped")
	}
}

// --- rule E ---

// Model: TestFindingE_* / F7. The responder activated E1 at hs.fin but the
// initiator never confirmed it (its pending epoch passed B); the
// initiator's reconnect names E0, the responder's confirmed epoch, which
// is accepted; at its hs.fin rule E destroys E1, and both end on E2.
func TestR29RuleEReconnectNamingConfirmed(t *testing.T) {
	f := newR29Fx(t)
	e0 := append([]byte(nil), f.cur(0)...)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	f.deliver(0, 1, kHSFin)
	e1 := append([]byte(nil), f.cur(1)...)
	if f.lose(1, 0, kConfirm) != 1 {
		t.Fatal("no hs.confirm")
	}
	f.longTokens()
	if !bytes.Equal(f.p(1).confirmedID(), e0) {
		t.Fatal("the responder's confirmed epoch moved at hs.fin")
	}
	f.advance(PendingLife + time.Hour)
	f.tick(1) // no hs.confirm again: nothing arrived under E0
	f.lose(1, 0, kConfirm)
	f.tick(0)
	f.settle()
	if !f.sameEpoch() || bytes.Equal(f.cur(0), e0) || bytes.Equal(f.cur(0), e1) {
		t.Fatal("not on one new epoch")
	}
	if e := f.p(1).epochMeta(e1); e == nil || !e.Destroyed {
		f.dump()
		t.Fatal("rule E did not destroy the unconfirmed epoch")
	}
	f.talks()
}

// §6.3.1 rule E's evidence: an authenticated message with a later ts under
// an epoch rule E destroyed suspends (ref epoch), toward every peer (model:
// TestFindingE_ConfirmedEpochHidesForkEvidence). (The gated iteration of
// the former TestR29RuleEEvidence; 0.87.1 has no gate.)
func TestR29RuleEEvidenceSuspends(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.do(1, func(m *Manager, p *Peer) {
		e := p.epochMeta(p.LastEpochID)
		e.Destroyed, e.DestroyTS = true, f.clk.Add(-time.Hour)
	})
	f.note(0, "late")
	f.deliver(0, 1, kNote)
	if !f.suspendedRef(1, "epoch") || len(f.got[1]) != 0 {
		f.dump()
		t.Fatal("a later message under a destroyed epoch did not suspend")
	}
}

// rotate rotates side s's identity.
func (f *r29Fx) rotate(s int) {
	f.t.Helper()
	f.do(s, func(m *Manager, _ *Peer) {
		if err := m.rotateIdentity(f.clk); err != nil {
			f.t.Fatal(err)
		}
	})
}

// Model: TestRotateTwicePeerMissesFirst, 29<>29. Side 0 rotates twice;
// side 1 misses the first identity.rotate. The second carries the whole
// chain (S8), so side 1 follows both; the pair rekeys and talks.
func TestR29RotateTwicePeerMissesFirst(t *testing.T) {
	f := newR29Fx(t)
	f.rotate(0)
	if f.lose(0, 1, kRotate) != 1 {
		t.Fatal("no identity.rotate to lose")
	}
	f.lose(0, 1, kHSInit) // the rekey under the first new ik is lost too
	f.rotate(0)
	f.settle()
	f.advance(time.Hour)
	f.tick(0)
	f.tick(1)
	f.settle()
	if !bytes.Equal(f.p(1).IK, f.m(0).keys.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("side 1 did not reach side 0's ik")
	}
	if !f.sameEpoch() {
		t.Fatal("not on one epoch")
	}
	// A rekey under the new ik happened (S8 parses at the peer, review H1):
	// the current epoch is signed by side 0's newest ik on both sides.
	if f.p(0).OwnChainAtEpoch != len(f.m(0).st.Rotations) {
		t.Fatalf("side 0's epoch signed by own chain %d of %d", f.p(0).OwnChainAtEpoch, len(f.m(0).st.Rotations))
	}
	if e := f.p(1).epochMeta(f.cur(1)); e == nil || !bytes.Equal(e.Signer, f.m(0).keys.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("side 1's current epoch is not signed by side 0's new ik")
	}
	if f.audited(1, "rekey_rejected") {
		t.Fatal("a rekey with rotations was refused")
	}
	f.talks()
}

// S5 (0.86.0): at the vault's own rotation, an answer awaiting hs.fin is
// dropped (the initiator then abandons its pending epoch when it follows
// the link) and the pair converges.
// Model: TestGateDisagreementS5Repaired's gated half.
func TestR29S5DropsAnswer(t *testing.T) {
	f := newR29Fx(t)
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	if f.answerCount(1) != 1 || f.p(0).Pending == nil {
		t.Fatal("setup")
	}
	f.rotate(1) // the responder rotates while its answer awaits hs.fin
	if f.answerCount(1) != 0 {
		t.Fatal("the answer was kept across the rotation")
	}
	f.settle()
	f.advance(time.Hour)
	f.tick(0)
	f.tick(1)
	f.settle()
	if f.p(0).Pending != nil || !f.sameEpoch() {
		t.Fatal("did not converge")
	}
	if !bytes.Equal(f.p(0).IK, f.m(1).keys.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("the link was not followed")
	}
	f.talks()
}

// The lower th1 decides crossing handshakes of different purposes (§6.5,
// 0.86.0): an own reconnect with the higher th1 is abandoned when the
// peer's rekey crosses it.
func TestR29LowerTh1AcrossPurposes(t *testing.T) {
	for try := 0; try < 50; try++ {
		f := newR29Fx(t)
		f.rekey(0)
		f.do(1, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
		var rc, rk []byte
		for _, og := range f.m(1).st.Outgoing {
			rc = og.Th1
		}
		for _, og := range f.m(0).st.Outgoing {
			rk = og.Th1
		}
		if bytes.Compare(rc, rk) <= 0 {
			continue // want the reconnect's th1 higher
		}
		f.deliver(0, 1, kHSInit)
		if f.m(1).hasOutgoing(f.id[1], handshake.PurposeReconnect) {
			t.Fatal("the higher-th1 reconnect was kept against a crossing rekey")
		}
		f.settle()
		f.advance(time.Minute)
		f.tick(0)
		f.tick(1)
		f.settle()
		if !f.sameEpoch() {
			t.Fatal("not on one epoch")
		}
		return
	}
	t.Skip("no th1 order found")
}
