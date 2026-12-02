package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// refusedRejected reports whether a message was refused as made from a key
// the member rejected (§3.4.1 Table B, drop.peer_key rejected_ik).
func (f *ikl) refusedRejected() bool {
	for _, a := range f.d.audits("drop.peer_key") {
		if a.Ref == "rejected_ik" {
			return true
		}
	}
	return false
}

// rejectSuccessor records k as a successor of ik0 the member dropped at
// connection.rotation.resolve (p.Rejected).
func (f *ikl) rejectSuccessor(k rcKeys) {
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik0(), NewIK: k.ik.Public().(ed25519.PublicKey)})
}

// An answer whose links lead to a key the member rejected (§3.4.1 Table B,
// the Rejected row of the hs.resp column) is refused: rejected_ik, nothing
// taken, no epoch, no follow, no hs.fin. The handshake, pinned to the
// current key, is not started again.
func TestAnAnswerLinkingToARejectedIKIsRefused(t *testing.T) {
	t.Run("reconnect", func(t *testing.T) {
		f := newIKL(t, "")
		k2 := rcKey(t, 0x30)
		f.rejectSuccessor(k2)
		og, env := f.ownReconnect()
		last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
		r := f.answer(og, env, k2, []*handshake.Rotation{rcLink(t, f.k0, k2)})
		if !bytes.Equal(f.p.IK, f.ik0()) || len(f.p.Chain) != 0 || !bytes.Equal(f.p.LastEpochID, last) ||
			f.p.Pending != nil || len(f.p.Epochs) != epochs || f.finOf(r) != nil {
			t.Fatal("the answer linking to a rejected key was followed or opened an epoch")
		}
		if !f.refusedRejected() {
			t.Fatal("not refused rejected_ik")
		}
		if n := len(f.outgoingFor(handshake.PurposeReconnect)); n != 0 {
			t.Fatalf("%d reconnects after the refusal: one pinned to the current key was started again", n)
		}
	})
	t.Run("rekey", func(t *testing.T) {
		f := newIKL(t, "")
		k2 := rcKey(t, 0x30)
		f.rejectSuccessor(k2)
		m := f.d.m
		m.mu.Lock()
		m.dropRekey(f.p.ID)
		m.startRekey(f.p, f.now())
		m.flushThenDrain(context.Background())
		m.mu.Unlock()
		var raw []byte
		for {
			b := f.takeFor(func(env *envelope.Envelope) bool { return env.Mode() == envelope.ModeSession })
			if b == nil {
				break
			}
			raw = b // the newest: the rekey's hs.init
		}
		if raw == nil {
			t.Fatal("setup: no rekey hs.init")
		}
		last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
		pi, err := handshake.OpenRekeyInit(raw, f.cur, f.now())
		if err != nil {
			t.Fatal(err)
		}
		_, renv, err := pi.Respond(handshake.ResponderConfig{Identity: k2.ik, Policy: policyFor(KindConnection),
			CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(), KnownInitiatorIK: m.keys.ik.Public().(ed25519.PublicKey),
			Rotations: []*handshake.Rotation{rcLink(t, f.k0, k2)}, Now: f.now(), Features: []string{"zz_rejected"}})
		if err != nil {
			t.Fatal(err)
		}
		f.deliver(renv, f.stJTI)
		if !bytes.Equal(f.p.IK, f.ik0()) || len(f.p.Chain) != 0 || !bytes.Equal(f.p.LastEpochID, last) ||
			f.p.Pending != nil || len(f.p.Epochs) != epochs {
			t.Fatal("the rekey answer linking to a rejected key was followed or opened an epoch")
		}
		if !f.refusedRejected() || len(f.outgoingFor(handshake.PurposeRekey)) != 0 {
			t.Fatal("not refused rejected_ik, or the rekey started again")
		}
		if f.hasFeature("zz_rejected") {
			t.Fatal("features were taken from the refused hs.resp")
		}
	})
}

// An hs.fin to an answer the vault made from a key the member has since
// rejected (§3.4.1 Table B, the Rejected row of the hs.fin column) is
// refused: rejected_ik, no epoch, the answer's tokens revoked.
func TestAnHsFinToARejectedIKIsRefused(t *testing.T) {
	f := newIKL(t, "")
	ini := f.initiate(f.p.LastEpochID, f.now(), nil)
	f.deliver(ini.Envelope(), "")
	cur, stJTI := f.cur, f.stJTI
	res := f.respOf(ini)
	if res == nil {
		t.Fatal("not answered")
	}
	f.cur, f.stJTI = cur, stJTI
	var issued []IssuedToken
	for _, a := range f.d.m.st.Awaiting {
		issued = a.Issued
	}
	last := append([]byte(nil), f.p.LastEpochID...)
	// The answer's key (ik0) is now one the member rejected.
	f.d.m.mu.Lock()
	f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: bytes.Repeat([]byte{0x77}, ed25519.PublicKeySize), NewIK: f.ik0()})
	f.d.m.mu.Unlock()
	f.deliver(res.Fin, f.stJTI)
	if !bytes.Equal(f.p.LastEpochID, last) || f.awaiting() != 0 {
		t.Fatal("the hs.fin to a rejected key opened an epoch or kept the answer")
	}
	if !f.refusedRejected() {
		t.Fatal("not refused rejected_ik")
	}
	for _, tk := range issued {
		if !f.revoked(tk.JTI) {
			t.Fatal("a token of the refused answer was not revoked")
		}
	}
}
