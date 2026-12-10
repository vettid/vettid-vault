package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// §3.4.1 "Epochs at a resolve" (0.100.3; vettid-vault #354's finding). Rule C
// lets the carrier choose the order: ik0 -> kr arrives first and is followed
// (an epoch with the copy holding kr), then ik0 -> ik1 shows the conflict, and
// the member keeps ik1 at connection.rotation.resolve. In the resolve's write:
//   - the kr epoch is marked rejected at resolve, and nothing is sealed
//     under it any more (it is held as a demoted current epoch is);
//   - a message the rejected copy sends under it is refused rejected_ik, not
//     taken, and suspends nothing;
//   - the vault's own next message to the connection is not sealed under it:
//     it is held, and the reconnect after a demotion names the newest epoch
//     that is not rejected (here ik0's, from before the split).
//
// Before 0.100.3 the kr epoch stayed current: the copy's messages were taken
// and the vault's were sealed to it.
func TestResolveRejectsTheDroppedSuccessorsEpoch(t *testing.T) {
	f := newIKL(t, "")
	kr := rcKey(t, 0x30)
	krIK := kr.ik.Public().(ed25519.PublicKey)
	first := append([]byte(nil), f.p.LastEpochID...) // ik0's epoch, from before the split
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now()) // the copy confirms: its epoch is current
	krEpoch := fr.Epoch.ID()
	if !bytes.Equal(f.p.IK, krIK) || !bytes.Equal(f.p.LastEpochID, krEpoch[:]) {
		t.Fatal("setup: the vault is not at kr with its epoch current")
	}
	m := f.d.m
	m.mu.Lock()
	m.queueConfirm(f.p, f.now()) // an hs.confirm under the kr epoch, not yet deposited
	var confirm *OutboxEntry
	for _, e := range m.st.Outbox {
		if e.Confirm && e.PeerID == f.p.ID && !e.Done && e.Held == nil {
			confirm = e
		}
	}
	if confirm == nil {
		m.mu.Unlock()
		t.Fatal("setup: no hs.confirm queued")
	}
	if !m.rotationConflict(f.p, f.r1, f.now()) || f.p.Conflict == nil {
		m.mu.Unlock()
		t.Fatal("setup: no conflict")
	}
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	_, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(f.ik1())+`"}`))
	m.mu.Unlock()
	if err != nil || f.p.Conflict != nil || !f.p.rejected(krIK) || !bytes.Equal(f.p.IK, f.ik1()) {
		t.Fatalf("setup: the resolve did not keep ik1 and reject kr: %v", err)
	}

	// 1. The kr epoch is rejected at resolve, and held: nothing is sealed under it.
	e := f.p.epochMeta(krEpoch[:])
	if e == nil || !e.Rejected || e.Unseated {
		t.Fatalf("the kr epoch was not marked rejected at resolve: %+v", e)
	}
	if !m.currentDemoted(f.p) {
		t.Fatal("the vault may still seal under the rejected epoch")
	}
	if pre := f.p.epochMeta(first); pre == nil || pre.Rejected || pre.Unseated {
		t.Fatalf("ik0's epoch, not current at the resolve, was marked: %+v", pre)
	}

	// The reconnect after a demotion names ik0's epoch, never the rejected one.
	og2 := f.outgoingFor(handshake.PurposeReconnect)
	if len(og2) != 1 || !bytes.Equal(og2[0].Named, first) {
		t.Fatalf("the reconnect after the resolve: %d, naming the epoch before the split: %v", len(og2), len(og2) == 1 && bytes.Equal(og2[0].Named, first))
	}
	if !confirm.Done || confirm.Held != nil {
		t.Fatal("the hs.confirm under the rejected epoch was kept to be sealed again")
	}
	f.noRekeyUnderCurrent()

	// 2. A message the rejected copy sends under it is refused rejected_ik, and suspends nothing.
	f.off += 2 * time.Minute
	refusals := m.peerKeyRefusals
	id := f.sendUnder(fr.Epoch, "message.deliver", f.now())
	for k := range m.st.SeenInner {
		if strings.HasSuffix(k, "|"+id) {
			t.Fatal("the rejected copy's message under its epoch was taken")
		}
	}
	if m.peerKeyRefusals != refusals+1 || !f.refusedWith("rejected_ik") {
		t.Fatal("the rejected copy's message was not refused rejected_ik")
	}
	if f.p.Fork != nil || f.p.Conflict != nil || f.p.suspended() {
		t.Fatal("a message under a rejected epoch suspended the connection")
	}

	// 3. The vault's own next message is not sealed under the rejected epoch: it is held.
	for f.takeFor(func(*envelope.Envelope) bool { return true }) != nil {
	}
	m.mu.Lock()
	m.sendTo(f.p, "profile.update", []byte(`{}`), f.now())
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	if raw := f.takeFor(func(e *envelope.Envelope) bool { return e.Mode() == envelope.ModeSession }); raw != nil {
		if e, err := envelope.Parse(raw); err == nil {
			if in, err := fr.Epoch.Open(e); err == nil {
				t.Fatalf("the vault sealed %s under the rejected epoch", in.Type)
			}
		}
	}
}

// resolveKeeping1 records the conflict ik0 -> ik1 against the chain the vault
// followed and has the member keep ik1 (connection.rotation.resolve).
func (f *ikl) resolveKeeping1() {
	f.t.Helper()
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.rotationConflict(f.p, f.r1, f.now()) || f.p.Conflict == nil {
		f.t.Fatal("setup: no conflict")
	}
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	if _, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(f.ik1())+`"}`)); err != nil || f.p.Conflict != nil {
		f.t.Fatalf("setup: resolve: %v", err)
	}
}

// §3.4.1 "Epochs at a resolve", "Epochs from before the split": the vault
// followed ik0 -> ik1, then ik0 -> kr shows the conflict and the member keeps
// ik1. The current epoch, signed by ik0 (the conflict's old_ik), is P's, but
// the copy holding kr holds its keys too: it is unseated, not rejected.
// Nothing more is sealed under it, and the reconnect after a demotion names
// it (it stays a reconnect's ctx). Messages under it are still taken until
// the kept-line cut-off (a later change).
func TestResolveUnseatsTheCurrentEpochFromBeforeTheSplit(t *testing.T) {
	f := newIKL(t, "")
	cur := append([]byte(nil), f.p.LastEpochID...)
	f.resolvedTo1(rcKey(t, 0x30))
	e := f.p.epochMeta(cur)
	if e == nil || !e.Unseated || e.Rejected {
		t.Fatalf("the current epoch from before the split: %+v", e)
	}
	if !f.d.m.currentDemoted(f.p) {
		t.Fatal("the vault may still seal under the unseated epoch")
	}
	og := f.outgoingFor(handshake.PurposeReconnect)
	if len(og) != 1 || !bytes.Equal(og[0].Named, cur) {
		t.Fatalf("the reconnect after the resolve: %d, naming the unseated epoch: %v", len(og), len(og) == 1 && bytes.Equal(og[0].Named, cur))
	}
	f.noRekeyUnderCurrent()
	f.off += time.Minute
	id := f.sendUnder(f.cur, "message.deliver", f.now())
	taken := false
	for k := range f.d.m.st.SeenInner {
		if strings.HasSuffix(k, "|"+id) {
			taken = true
		}
	}
	if !taken {
		t.Fatal("P's message under the epoch from before the split was refused")
	}
}

// §3.4.1 "Epochs at a resolve", "Later links from the dropped line": after
// the member kept ik1, a link from the rejected kr is no second successor of
// kr (rule C), even with another link from kr already kept as seen: no
// conflict, nothing kept as seen, and the identity.rotate carrying it is
// refused rejected_ik.
func TestALaterLinkFromARejectedKeyIsNoConflict(t *testing.T) {
	f := newIKL(t, "")
	kr, ks, kx := rcKey(t, 0x30), rcKey(t, 0x50), rcKey(t, 0x70)
	f.resolvedTo1(kr)
	m := f.d.m
	m.mu.Lock()
	f.p.Seen = append(f.p.Seen, rcLink(t, kr, ks).Marshal())
	seen := len(f.p.Seen)
	m.mu.Unlock()
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	body := strictjson.NewBuilder().Raw("rotation", rcLink(t, kr, kx).Marshal()).Bytes()
	raw, err := f.cur.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: f.now(), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(raw, f.stJTI)
	if f.p.Conflict != nil || f.p.suspended() {
		t.Fatal("a link from a rejected key was taken as a second successor")
	}
	if len(f.p.Seen) != seen || !bytes.Equal(f.p.IK, f.ik1()) {
		t.Fatal("a link from a rejected key was kept as seen or followed")
	}
	if !f.refusedWith("rejected_ik") {
		t.Fatal("the identity.rotate carrying it was not refused rejected_ik")
	}
}

// §3.4.1 Terms and "Epochs at a resolve": a key reached only through the
// dropped successor is rejected too. The vault followed ik0 -> kr and then kr
// -> kr2; the member keeps ik1. kr2 is rejected, and an epoch kr2 signed is
// marked rejected at resolve along with kr's.
func TestResolveRejectsTheWholeDroppedLine(t *testing.T) {
	f := newIKL(t, "")
	kr, kr2 := rcKey(t, 0x30), rcKey(t, 0x50)
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.rotateBy(fr.Epoch, rcLink(t, kr, kr2), kr2, 2)
	krEpoch := fr.Epoch.ID()
	kr2ID := []byte("an epoch kr2 signed, 32 bytes..")
	m := f.d.m
	m.mu.Lock()
	f.p.Epochs = append(f.p.Epochs, EpochMeta{ID: kr2ID, Signer: kr2.ik.Public().(ed25519.PublicKey)})
	m.mu.Unlock()
	f.resolveKeeping1()
	if !f.p.rejected(kr2.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("kr2, reached only through kr, is not rejected")
	}
	for _, id := range [][]byte{krEpoch[:], kr2ID} {
		if e := f.p.epochMeta(id); e == nil || !e.Rejected {
			t.Fatalf("an epoch of the dropped line was not marked rejected: %+v", e)
		}
	}
}

// §3.4.1 "Epochs at a resolve": an epoch rejected at a resolve is never a
// reconnect's ctx (refused), even when it is the current or the confirmed
// one, and never fork evidence; one unseated at a resolve stays a ctx.
func TestARejectedEpochIsNoReconnectCtx(t *testing.T) {
	for _, c := range []struct {
		name            string
		rejected, unset bool
		refuse          bool
	}{
		{"rejected", true, false, true},
		{"unseated", false, true, false},
		{"neither", false, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIKL(t, "")
			m := f.d.m
			m.mu.Lock()
			defer m.mu.Unlock()
			e := f.p.epochMeta(f.p.LastEpochID)
			e.Rejected, e.Unseated = c.rejected, c.unset
			_, _, fork, refuse := m.classifyCtx086(f.p, handshake.EpochCtx(epochIDOf(e.ID)), nil)
			if refuse != c.refuse || fork {
				t.Fatalf("refuse %v fork %v, want refuse %v", refuse, fork, c.refuse)
			}
		})
	}
}

// noRekeyUnderCurrent checks that, with the reconnect the resolve started
// abandoned, no rekey is started under the current epoch (rejected or
// unseated at the resolve: never rekeyed).
func (f *ikl) noRekeyUnderCurrent() {
	f.t.Helper()
	started := f.outgoingFor(handshake.PurposeReconnect)
	m := f.d.m
	m.mu.Lock()
	for _, og := range started {
		m.abandonOutgoing(og.ID, f.now())
	}
	m.dropRekey(f.p.ID)
	m.startRekey(f.p, f.now())
	m.mu.Unlock()
	if n := len(f.outgoingFor(handshake.PurposeRekey)); n != 0 {
		f.t.Fatalf("%d rekeys started under an epoch the resolve took out of use", n)
	}
}
