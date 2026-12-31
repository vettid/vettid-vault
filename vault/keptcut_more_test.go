package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// cutOf is the kept-line cut-off the epoch record id names, if any.
func (p *Peer) cutOf(id []byte) *KeptCut {
	if e := p.epochMeta(id); e != nil {
		return p.keptCut(e.Cut)
	}
	return nil
}

// keptCutFixed is the start of TestKeptLineCutOffEndsTheEpochFromBeforeTheSplit:
// a resolve keeping ik1, P's reconnect at ik1 finished, and its first
// other message under the new epoch fixing the cut-off at svc-500. It
// returns the fixture and the epoch from before the split.
func keptCutFixed(t *testing.T) (*ikl, *handshake.Epoch) {
	t.Helper()
	f := newIKL(t, "")
	pre := f.cur
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	og := f.outgoingFor(handshake.PurposeReconnect)
	if len(og) != 1 {
		t.Fatalf("setup: %d reconnects after the resolve", len(og))
	}
	var env []byte
	m.mu.Lock()
	for _, e := range m.st.Outbox {
		if e.ID == og[0].InitOutbox {
			env = e.Payload
		}
	}
	m.mu.Unlock()
	f.off += time.Minute
	fr := f.finOf(f.answer(og[0], env, f.k1, nil))
	if fr == nil {
		t.Fatal("setup: the reconnect at ik1 was not finished")
	}
	f.off += time.Minute
	conf, _ := f.sealUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.deliverID(conf, f.stJTI, "svc-500")
	preID := pre.ID()
	if c := f.p.cutOf(preID[:]); c == nil || c.Msg != "svc-500" {
		t.Fatalf("setup: the cut-off was not fixed: %+v", c)
	}
	return f, pre
}

// §3.4.1 "Epochs at a resolve": past the cut-off every message under an
// epoch from before the split is refused superseded_epoch, a rekey's
// hs.init included (the copy holding the dropped key holds that epoch's
// keys, and the kept ik is public): it does not reach the rekey's own
// checks, which would take it for a fork and suspend. An hs.fin goes on to
// its own checks.
func TestKeptLineCutOffRefusesAnHsInit(t *testing.T) {
	f, pre := keptCutFixed(t)
	m := f.d.m
	f.off += time.Minute
	ini, _ := f.sealUnder(pre, handshake.TypeInit, f.now())
	refusals := m.peerKeyRefusals
	f.deliverID(ini, f.stJTI, "svc-501")
	if m.peerKeyRefusals != refusals+1 || !f.refusedWith("superseded_epoch") {
		t.Fatal("an hs.init under the epoch from before the split, past the cut-off, was not refused superseded_epoch")
	}
	if f.p.Fork != nil || f.p.Conflict != nil || f.p.suspended() {
		t.Fatal("it suspended the connection")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	preID := pre.ID()
	meta := f.p.epochMeta(preID[:])
	m.relayAt, m.msgID = f.now(), "svc-502"
	if m.keptLine(f.p, meta, &envelope.Inner{Type: handshake.TypeFin}) {
		t.Fatal("an hs.fin under it was refused by the cut-off")
	}
	if !m.keptLine(f.p, meta, &envelope.Inner{Type: handshake.TypeResp}) {
		t.Fatal("an hs.resp under it, past the cut-off, was not refused")
	}
}

// §3.4.1 "Epochs at a resolve": a kept-line hs.fin that reaches the epoch
// checks (P delivers its hs.fin again, under the epoch it established)
// fixes no cut-off: a message under the epoch from before the split after
// it is still taken.
func TestKeptLineCutOffNotFixedByAnHsFinAgain(t *testing.T) {
	f := newIKL(t, "")
	pre := f.cur
	preID := pre.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	for _, og := range f.outgoingFor(handshake.PurposeReconnect) {
		m.mu.Lock()
		m.abandonOutgoing(og.ID, f.now())
		m.mu.Unlock()
	}
	f.off += time.Minute
	ini := f.initiate(preID[:], f.now(), nil)
	f.deliver(ini.Envelope(), "")
	res := f.respOf(ini)
	if res == nil {
		t.Fatal("setup: P's reconnect at ik1 was not answered")
	}
	f.deliver(res.Fin, f.stJTI)
	f.dropConfirm(res.Epoch)
	if newID := res.Epoch.ID(); f.p.epochMeta(newID[:]) == nil {
		t.Fatal("setup: the new epoch has no record")
	}
	f.off += time.Minute
	f.deliverID(res.Fin, f.stJTI, "svc-600") // again: now under an epoch it knows
	if c := f.p.cutOf(preID[:]); c != nil {
		t.Fatalf("an hs.fin delivered again fixed the cut-off: %+v", c)
	}
	f.off += time.Minute
	late, lateID := f.sealUnder(pre, "message.deliver", f.now())
	f.deliverID(late, f.stJTI, "svc-601")
	if !f.taken(lateID) {
		t.Fatal("a message under the epoch from before the split was refused with no cut-off fixed")
	}
}

// §3.4.1 "Epochs at a resolve": every epoch from before the split is
// marked at the resolve, not only the current one; one the dropped key
// signed is rejected instead.
func TestEveryEpochFromBeforeTheSplitMarked(t *testing.T) {
	f := newIKL(t, "")
	m := f.d.m
	kr := rcKey(t, 0x30)
	older, byKR := []byte("ik0 older epoch."), []byte("kr signed epoch.")
	m.mu.Lock()
	at := f.now().Add(-time.Hour)
	f.p.Epochs = append([]EpochMeta{
		{ID: older, Signer: f.ik0(), EstAt: at, Superseded: at},
		{ID: byKR, Signer: kr.ik.Public().(ed25519.PublicKey), EstAt: at, Superseded: at},
	}, f.p.Epochs...)
	m.mu.Unlock()
	cur := f.cur.ID()
	f.resolvedTo1(kr)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, id := range [][]byte{older, cur[:]} {
		if e := f.p.epochMeta(id); e == nil || !e.PreSplit || e.Rejected {
			t.Fatalf("epoch %x from before the split: %+v", id, e)
		}
	}
	if e := f.p.epochMeta(byKR); e == nil || !e.Rejected || e.PreSplit {
		t.Fatalf("the dropped key's epoch: %+v", e)
	}
}

// §3.4.1 Terms, "Cut-off": in the cut-off's own mailbox by msg_id, in
// another by deposited_at; the message at the cut-off, and one in another
// mailbox deposited at the same time, are not after it. One whose deposit
// time is unknown counts as after it.
func TestKeptCutAfter(t *testing.T) {
	at := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	c := &KeptCut{Mailbox: "mA", Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", At: at}
	for _, x := range []struct {
		name    string
		at      time.Time
		msg, mb string
		after   bool
	}{
		{"same mailbox, the cut-off itself", at, "01JB2Z6V9K3M4N5P6Q7R8S9T0V", "mA", false},
		{"same mailbox, earlier", at.Add(time.Hour), "01JB2Z6V9K3M4N5P6Q7R8S9T0A", "mA", false},
		{"same mailbox, later", at.Add(-time.Hour), "01JB2Z6V9K3M4N5P6Q7R8S9T0W", "mA", true},
		{"another mailbox, the same time", at, "x", "mB", false},
		{"another mailbox, earlier", at.Add(-time.Nanosecond), "x", "mB", false},
		{"another mailbox, later", at.Add(time.Nanosecond), "x", "mB", true},
		{"another mailbox, no deposit time", time.Time{}, "x", "mB", true},
	} {
		if got := c.after(x.at, x.msg, x.mb); got != x.after {
			t.Errorf("%s: after %v, want %v", x.name, got, x.after)
		}
	}
}

// keptLine: an epoch signed by an ancestor of the kept ik (on the kept
// line, not from before the split) fixes the cut-off, and the state is to
// be written; a message that fixes it is acked after that write.
func TestKeptLineFromAnAncestor(t *testing.T) {
	f := newIKL(t, "")
	preID := f.cur.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !f.p.ancestor(f.ik0()) {
		t.Fatal("setup: ik0 is not an ancestor of the kept ik")
	}
	m.dirty, m.keptFixed = false, false
	byAncestor := &EpochMeta{ID: []byte("ik0 on the line."), Signer: f.ik0()}
	if m.keptLine(f.p, byAncestor, &envelope.Inner{Type: "message.deliver"}) || f.p.cutOf(preID[:]) == nil {
		t.Fatal("an epoch signed by an ancestor on the kept line did not fix the cut-off")
	}
	if !m.dirty || !m.keptFixed {
		t.Fatalf("fixed, but written %v, acked after the write %v", m.dirty, m.keptFixed)
	}
}

// The order of the checks before a message is taken: under an epoch from
// before the split, past its cut-off, a destroyed, ended or demoted epoch
// is judged as such first (§6.3.1, R29-K9, §3.4.1), not as superseded.
func TestKeptLineCutOffAfterTheEpochChecks(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(e *EpochMeta, at time.Time)
		want func(f *ikl) bool
	}{
		{"destroyed", func(e *EpochMeta, at time.Time) { e.Destroyed, e.DestroyTS = true, at },
			func(f *ikl) bool { return !f.refusedWith("superseded_epoch") }},
		{"ended", func(e *EpochMeta, _ time.Time) { e.Ended = true },
			func(f *ikl) bool { return f.p.Fork != nil && !f.refusedWith("superseded_epoch") }},
		// (These deliveries carry no deposit time: the position is by msg_id.)
		{"demoted, deposited after its link", func(e *EpochMeta, _ time.Time) { e.Demoted, e.DemotedMsg = true, "svc-500" },
			func(f *ikl) bool { return f.refusedWith("ancestor_ik") && !f.refusedWith("superseded_epoch") }},
		{"demoted, deposited before its link", func(e *EpochMeta, _ time.Time) { e.Demoted, e.DemotedMsg = true, "svc-900" },
			func(f *ikl) bool { return f.p.Fork != nil && !f.refusedWith("superseded_epoch") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, pre := keptCutFixed(t)
			m := f.d.m
			preID := pre.ID()
			m.mu.Lock()
			c.set(f.p.epochMeta(preID[:]), f.now())
			m.mu.Unlock()
			f.off += time.Minute
			late, lateID := f.sealUnder(pre, "message.deliver", f.now())
			f.deliverID(late, f.stJTI, "svc-501")
			if f.taken(lateID) || !c.want(f) {
				t.Fatal("not judged by its own check first")
			}
		})
	}
}

// At a resolve the relay key's provenance is judged before the proposed
// chain: a resolve that would be refused as not admissible, with a
// followed key lacking provenance, records a relay fork instead.
func TestResolveProvenanceBeforeTheChain(t *testing.T) {
	f := newIKL(t, "")
	x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	// No path from the current ik to x (as "no path" in
	// TestResolveRefusalSaysWhy), and a relay key followed with no
	// provenance.
	f.p.Seen = append(f.p.Seen, rcLink(t, x, a).Marshal())
	f.p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{PK: rkPub(rkKey(0x40))}}}
	if !m.rotationConflict(f.p, rcLink(t, x, b), f.now()) || f.p.Conflict == nil {
		t.Fatal("setup: no conflict")
	}
	err := f.resolveTo(rcPub(a))
	if err != errNotFound || f.p.RelayFork == nil || len(f.d.audits("identity.rotate_resolve_refused")) != 0 {
		t.Fatalf("not a relay fork first: %v, fork %v", err, f.p.RelayFork != nil)
	}
}

// §6.6 at a resolve: the history's accounting follows what the resolve
// does to it, the room the dropped entries free included.
func TestHistoryAtResolveAccounted(t *testing.T) {
	f := newIKL(t, "service")
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	at := f.now().Add(-time.Hour)
	f.p.History = append(f.p.History,
		EpochRecord{ID: []byte("no signer 1, 16."), Activated: at, Superseded: at},
		EpochRecord{ID: []byte("no signer 2, 16."), Activated: at, Superseded: at})
	before := historyBytes(f.p.History)
	grown := m.acctContact(f.p.ID)
	m.historyAtResolve(f.p)
	after := historyBytes(f.p.History)
	if after >= before {
		t.Fatalf("setup: nothing dropped (%d, %d)", before, after)
	}
	if got := m.acctContact(f.p.ID) - grown; got != after-before {
		t.Fatalf("content moved by %d, the history by %d", got, after-before)
	}
	if !bytes.Equal(f.p.History[len(f.p.History)-1].Signer, f.ik0()) {
		t.Fatal("setup: the signed entry was not kept")
	}
}

// §3.4.1 "Epochs at a resolve": the cut-off is recorded in the write that
// accepts the message that fixes it, an ephemeral one too: that message is
// acked only after the write. A write that fails leaves it unacked; after a
// restart from the stored state (no cut-off) its redelivery fixes the same
// cut-off, and is acked after that write.
func TestKeptLineCutOffEphemeralAckedAfterTheWrite(t *testing.T) {
	f := newIKL(t, "")
	pre := f.cur
	preID := pre.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	og := f.outgoingFor(handshake.PurposeReconnect)
	if len(og) != 1 {
		t.Fatalf("setup: %d reconnects after the resolve", len(og))
	}
	var env []byte
	m.mu.Lock()
	for _, e := range m.st.Outbox {
		if e.ID == og[0].InitOutbox {
			env = e.Payload
		}
	}
	m.addFeature(&ephSink{})
	m.mu.Unlock()
	f.off += time.Minute
	fr := f.finOf(f.answer(og[0], env, f.k1, nil))
	if fr == nil {
		t.Fatal("setup: the reconnect at ik1 was not finished")
	}
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	eph, err := fr.Epoch.Seal(&envelope.Inner{ID: id, Type: "x.eph", TS: f.now(), Exp: f.now().Add(time.Minute), Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	msg := []Message{{MsgID: "svc-500", Sender: relayauth.EncodeKey(f.n.addr.PK), JTI: f.stJTI, Payload: eph}}

	failWrites(f.d, 1<<20)
	col := &fakeCollector{}
	if err := m.ProcessBatch(context.Background(), col, msg); err == nil {
		t.Fatal("setup: the batch's write did not fail")
	}
	m.mu.Lock()
	inMemory := f.p.cutOf(preID[:])
	m.mu.Unlock()
	if len(col.acked) != 0 || inMemory == nil {
		t.Fatalf("acked %v before the write; cut-off in memory %+v", col.acked, inMemory)
	}

	m.Crash()
	m2, _, err := Unlock(context.Background(), UnlockParams{Options: f.d.opts, VaultID: f.d.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Crash()
	m2.mu.Lock()
	m2.addFeature(&ephSink{})
	p2 := m2.st.Connections[f.p.ID]
	stored := p2.epochMeta(preID[:])
	m2.mu.Unlock()
	if stored == nil || !stored.PreSplit || p2.keptCut(stored.Cut) != nil {
		t.Fatalf("setup: the stored state's epoch from before the split: %+v", stored)
	}
	col2 := &fakeCollector{}
	if err := m2.ProcessBatch(context.Background(), col2, msg); err != nil {
		t.Fatal(err)
	}
	m2.mu.Lock()
	c := p2.cutOf(preID[:])
	m2.mu.Unlock()
	if c == nil || c.Msg != "svc-500" || len(col2.acked) != 1 || col2.acked[0] != "svc-500" {
		t.Fatalf("after the restart: cut-off %+v, acked %v", c, col2.acked)
	}
}

// §7.5: a superseded epoch record whose keys are gone is slim: its
// kept-line mark and cut-off go together (no message opens under it); a
// record whose epoch is still named keeps both.
func TestSlimEpochDropsTheCutOffWithTheKeys(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	p.KeptCuts = []KeptCut{{N: 1, Mailbox: "m", Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", At: now}, {N: 2, Mailbox: "m", Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T0W", At: now}}
	gone := []byte("keys gone, 16 b.")
	p.Epochs = append(p.Epochs, EpochMeta{ID: gone, Superseded: now, Signer: bytes.Repeat([]byte{1}, 32), PreSplit: true, Cut: 2})
	named := p.epochMeta(p.LastEpochID)
	named.PreSplit, named.Cut = true, 1
	d.m.dirty = false
	d.m.slimEpochs(p)
	if e := p.epochMeta(gone); e == nil || e.PreSplit || e.Cut != 0 || e.Signer == nil {
		t.Fatalf("a record whose keys are gone: %+v", e)
	}
	if len(p.KeptCuts) != 1 || p.KeptCuts[0].N != 1 || !d.m.dirty {
		t.Fatalf("the cut-offs no record names are not dropped: %+v (written %v)", p.KeptCuts, d.m.dirty)
	}
	if e := p.epochMeta(p.LastEpochID); !e.PreSplit || p.keptCut(e.Cut) == nil {
		t.Fatalf("the current epoch's record: %+v", e)
	}
}

// §7.5 with §3.4.1 "Epochs at a resolve": in a full vault (content at L),
// the message that fixes a cut-off is taken and the cut-off set, though
// the epoch records begin to name it: what goes past the flat upkeep is
// content, and bookkeeping is never refused for it. A later message under
// the epoch from before the split is still judged by it.
func TestKeptLineCutOffInAFullVault(t *testing.T) {
	f := newIKL(t, "")
	pre := f.cur
	preID := pre.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	og := f.outgoingFor(handshake.PurposeReconnect)
	if len(og) != 1 {
		t.Fatalf("setup: %d reconnects after the resolve", len(og))
	}
	var env []byte
	m.mu.Lock()
	for _, e := range m.st.Outbox {
		if e.ID == og[0].InitOutbox {
			env = e.Payload
		}
	}
	m.mu.Unlock()
	f.off += time.Minute
	fr := f.finOf(f.answer(og[0], env, f.k1, nil))
	if fr == nil {
		t.Fatal("setup: the reconnect at ik1 was not finished")
	}
	m.mu.Lock()
	// The contact's upkeep past the flat amount, so its reservation has no
	// room left: the cut-off it brings is taken past it, as content.
	upkeep := func() int {
		m.exportLive()
		raw, _ := json.Marshal(m.st)
		acc, err := m.measureAccounts(raw)
		if err != nil {
			t.Fatal(err)
		}
		return acc.reserved[f.p.ID] - acc.answers[f.p.ID]
	}
	for i := 0; upkeep() <= stateFlatUpkeep+1024; i++ {
		for range 16 {
			m.st.Issued = append(m.st.Issued, IssuedToken{Acct: AcctContent, For: f.p.ID, JTI: fmt.Sprintf("pad-%05d", i), Kind: TokStanding,
				Sub: relayauth.EncodeKey(f.n.addr.PK), PeerID: f.p.ID, Exp: m.now().Add(30 * 24 * time.Hour)})
			i++
		}
	}
	m.dirty = true
	if err := m.persist(context.Background(), false); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.opt.StateLimit = m.stateUsed() // content full to the last byte
	before := upkeep()
	m.mu.Unlock()
	full := sbAudits(f.d, "full")

	f.off += time.Minute
	// P's hs.confirm under the new epoch: its first kept-line message.
	msg, _ := f.sealUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	col := &fakeCollector{}
	if err := m.ProcessBatch(context.Background(), col, []Message{{MsgID: "svc-500", Sender: relayauth.EncodeKey(f.n.addr.PK), JTI: f.stJTI, Payload: msg}}); err != nil {
		t.Fatalf("the batch: %v", err)
	}
	m.mu.Lock()
	c := f.p.cutOf(preID[:])
	used, l := m.stateUsed(), m.stateLimit()
	m.mu.Unlock()
	if c == nil || c.Msg != "svc-500" || len(col.acked) != 1 {
		t.Fatalf("in a full vault: the cut-off %+v, acked %v", c, col.acked)
	}
	t.Logf("content %d of L %d after the cut-off", used, l)
	if n := sbAudits(f.d, "full"); n != full {
		t.Fatalf("%d refusals for room", n-full)
	}
	m.mu.Lock()
	after := upkeep()
	m.mu.Unlock()
	if before <= stateFlatUpkeep || after <= before || used <= l {
		t.Fatalf("the upkeep went %d to %d (flat %d), content %d of L %d: the cut-off was not taken past the reservation", before, after, stateFlatUpkeep, used, l)
	}
	f.off += time.Minute
	late, lateID := f.sealUnder(pre, "message.deliver", f.now())
	f.deliverID(late, f.stJTI, "svc-501")
	if f.taken(lateID) || !f.refusedWith("superseded_epoch") {
		t.Fatal("a message under the epoch from before the split, past the cut-off, was not refused")
	}
}

// One message fixes one cut-off for every epoch marked at a resolve,
// stored once; a later resolve's epochs get their own, and each epoch is
// judged by the one it names (two resolves in a row).
func TestKeptCutsOnceAndApart(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	at := d.m.now()
	mk := func(b byte) []byte {
		id := bytes.Repeat([]byte{b}, 16)
		p.Epochs = append(p.Epochs, EpochMeta{ID: id, Signer: bytes.Repeat([]byte{1}, 32), PreSplit: true})
		return id
	}
	fix := func(at time.Time, msg string) {
		d.m.relayAt, d.m.msgID = at, msg
		kept := &EpochMeta{ID: bytes.Repeat([]byte{0x70}, 16), Signer: p.IK}
		if d.m.keptLine(p, kept, &envelope.Inner{Type: "message.deliver"}) {
			t.Fatal("a kept-line message refused")
		}
	}
	a1, a2 := mk(0x41), mk(0x42) // the first resolve
	fix(at, "m-10")
	if len(p.KeptCuts) != 1 || p.epochMeta(a1).Cut != p.epochMeta(a2).Cut {
		t.Fatalf("one message fixed %d cut-offs: %+v", len(p.KeptCuts), p.KeptCuts)
	}
	b1 := mk(0x51) // the second resolve
	fix(at.Add(time.Hour), "m-20")
	if len(p.KeptCuts) != 2 || p.epochMeta(b1).Cut == p.epochMeta(a1).Cut {
		t.Fatalf("the second resolve's cut-off: %+v", p.KeptCuts)
	}
	if c := p.cutOf(a1); c == nil || c.Msg != "m-10" {
		t.Fatalf("the first resolve's epoch moved to %+v", c)
	}
	// A message deposited between the two cut-offs: past the first,
	// before the second.
	d.m.relayAt, d.m.msgID = at.Add(30*time.Minute), "m-15"
	in := &envelope.Inner{Type: "message.deliver"}
	if !d.m.keptLine(p, p.epochMeta(a1), in) {
		t.Fatal("under the first resolve's epoch, past its cut-off: taken")
	}
	if d.m.keptLine(p, p.epochMeta(b1), in) {
		t.Fatal("under the second resolve's epoch, before its cut-off: refused")
	}
	// The first resolve's epochs go with their keys, and their cut-off with
	// them; a third resolve's cut-off takes a number no other has had, not
	// the second's.
	eps := p.Epochs[:0]
	for _, e := range p.Epochs {
		if !bytes.Equal(e.ID, a1) && !bytes.Equal(e.ID, a2) {
			eps = append(eps, e)
		}
	}
	p.Epochs = eps
	if !p.dropUnnamedCuts() || len(p.KeptCuts) != 1 {
		t.Fatalf("the first resolve's cut-off kept: %+v", p.KeptCuts)
	}
	c1 := mk(0x61)
	fix(at.Add(2*time.Hour), "m-30")
	if len(p.KeptCuts) != 2 || p.epochMeta(c1).Cut == p.epochMeta(b1).Cut {
		t.Fatalf("the third resolve's cut-off shares a number: %+v", p.KeptCuts)
	}
	if b, c := p.cutOf(b1), p.cutOf(c1); b == nil || b.Msg != "m-20" || c == nil || c.Msg != "m-30" {
		t.Fatalf("the second resolve's epoch judged by %+v, the third's by %+v", b, c)
	}
}
