package vault

import (
	"testing"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §3.4.2 RK7, "a message Q has accepted" (owner decision a, GC #26996): a
// message is accepted once it opens under the epoch and passes Tables A
// and B. A rekey hs.init from a later relay key (K') by the stored ik,
// which passes both, and then fails its own checks on its links (they do
// not resolve from the stored ik: audited rekey_rejected, not
// drop.peer_key) still closes the earlier key's pass: the hs.confirm from
// K under that epoch is then refused superseded_relay.
func TestRK7RejectedRekeyStillCloses(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	confirm, _ := f.rk7Confirm()
	before := len(f.d[0].audits("drop.rekey_rejected"))
	f.process(0, f.rk7RekeyInit(true))
	if n := len(f.d[0].audits("drop.rekey_rejected")) - before; n != 1 {
		t.Fatalf("setup: %d rekey_rejected for the hs.init, want 1", n)
	}
	if n := len(f.d[0].audits("drop.peer_key")); n != 0 {
		t.Fatalf("setup: the hs.init was refused as a peer key (%d drop.peer_key)", n)
	}
	if n := len(f.p(0).RelayClosures); n != 1 {
		t.Fatalf("%d RK7 closures after a rekey_rejected hs.init from K'; want 1 (accepted: it passed Tables A and B)", n)
	}
	f.process(0, confirm)
	if f.superseded() != 1 {
		t.Fatal("the hs.confirm from K was not refused superseded_relay after the rekey_rejected hs.init from K'")
	}
}

// The control: the same rekey hs.init without the stray link is not
// refused, so the link is what the refusal above is for (not the sender,
// the ts or the body).
func TestRK7RejectedRekeyControl(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rk7Confirm()
	before := len(f.d[0].audits("drop.rekey_rejected"))
	f.process(0, f.rk7RekeyInit(false))
	if n := len(f.d[0].audits("drop.rekey_rejected")) - before; n != 0 {
		t.Fatalf("%d rekey_rejected for the hs.init without the stray link", n)
	}
	if n := len(f.d[0].audits("drop.peer_key")); n != 0 {
		t.Fatalf("refused as a peer key (%d drop.peer_key)", n)
	}
}

// rk7RekeyInit is side 1's rekey hs.init under the current epoch from K'
// (the key rkFollow moved side 0 to), by its stored ik; with stray, it
// carries a link to that ik from another key, which does not resolve from
// it. Taken as side 0 receives it, deposited with K'.
func (f *r29Fx) rk7RekeyInit(stray bool) Message {
	f.t.Helper()
	kp := rkKey(0xa7) // rkFollow's K'
	if !suite.EqualPublic(f.p(0).Relay.PK, rkPub(kp)) {
		f.t.Fatal("setup: side 0 is not at rkFollow's K'")
	}
	f.do(1, func(m *Manager, p *Peer) {
		var rots []*handshake.Rotation
		if stray {
			other, err := suite.GenerateIdentity()
			if err != nil {
				f.t.Fatal(err)
			}
			bad, err := handshake.NewRotation(other, m.keys.ik, m.keys.kem.Public()) // to the stored ik, not from it
			if err != nil {
				f.t.Fatal(err)
			}
			rots = []*handshake.Rotation{bad}
		}
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeRekey, Identity: m.keys.ik,
			StaticKEM: m.keys.kem.Public(), Relay: rkAddr(kp), ResponderIK: p.IK, ResponderRelayKey: p.Relay.PK,
			Rotations: rots, Current: m.sessions[p.ID].Current(), Policy: policyFor(p.Kind), Now: f.clk})
		if err != nil {
			f.t.Fatal(err)
		}
		m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope()}, f.clk)
	})
	init := f.rkTake(kHSInit, "rk-0800")
	init.Sender = relayauth.EncodeKey(f.p(0).Relay.PK) // deposited with K', the current key
	return init
}
