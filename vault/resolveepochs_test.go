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
)

// (GC #22513, step 1: the finding, before any fix) A resolve that rejects a
// successor the vault had already followed leaves the epoch that successor's
// copy established current. Rule C lets the carrier choose the order: ik0 ->
// kr arrives first and is followed (an epoch with the copy holding kr), then
// ik0 -> ik1 shows the conflict, and the member keeps ik1 at
// connection.rotation.resolve. hRotationResolve sets p.Rejected, the chain
// and p.IK, and touches no epoch, so:
//   - the kr epoch stays the current one (not demoted, destroyed or
//     superseded);
//   - a message the rejected copy sends under it is taken (Table A and the
//     peer-key checks pass it);
//   - the vault's own next message to the connection is sealed under it, so
//     the rejected copy can read it.
//
// This test pins that behaviour as it is today. The fix (step 2, after the
// lead's erratum to VAULT-MESSAGING §3.4.1) flips each of the three checks
// below.
func TestResolveLeavesTheRejectedSuccessorsEpochCurrent(t *testing.T) {
	f := newIKL(t, "")
	kr := rcKey(t, 0x30)
	krIK := kr.ik.Public().(ed25519.PublicKey)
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

	// 1. The kr epoch is still current: not demoted, destroyed, abandoned or superseded.
	if !bytes.Equal(f.p.LastEpochID, krEpoch[:]) {
		t.Fatal("finding changed: the kr epoch is no longer the current one")
	}
	for _, e := range f.p.Epochs {
		if bytes.Equal(e.ID, krEpoch[:]) && (e.Demoted || e.Destroyed || e.Abandoned || !e.Superseded.IsZero()) {
			t.Fatalf("finding changed: the kr epoch was ended at the resolve: %+v", e)
		}
	}

	// 2. A message the rejected copy sends under it is taken.
	f.off += 2 * time.Minute
	refusals := m.peerKeyRefusals
	id := f.sendUnder(fr.Epoch, "message.deliver", f.now())
	taken := false
	for k := range m.st.SeenInner {
		if strings.HasSuffix(k, "|"+id) {
			taken = true
		}
	}
	if !taken || m.peerKeyRefusals != refusals {
		t.Fatal("finding changed: the rejected copy's message under its epoch was refused")
	}

	// 3. The vault's own next message to the connection is sealed under that epoch: the rejected copy reads it.
	for f.takeFor(func(*envelope.Envelope) bool { return true }) != nil {
	}
	m.mu.Lock()
	m.sendTo(f.p, "profile.update", []byte(`{}`), f.now())
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	raw := f.takeFor(func(e *envelope.Envelope) bool { return e.Mode() == envelope.ModeSession })
	if raw == nil {
		t.Fatal("setup: the vault sent nothing")
	}
	e, err := envelope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if in, err := fr.Epoch.Open(e); err != nil || in.Type != "profile.update" {
		t.Fatalf("finding changed: the rejected copy cannot read the vault's next message (%v)", err)
	}
}
