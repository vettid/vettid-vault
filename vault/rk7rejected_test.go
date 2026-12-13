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
	stray, err := suite.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	f := newR29Fx(t)
	f.longTokens()
	confirm, _ := f.rk7Confirm()
	f.do(1, func(m *Manager, p *Peer) {
		bad, err := handshake.NewRotation(stray, m.keys.ik, m.keys.kem.Public()) // a link to the stored ik, not from it
		if err != nil {
			t.Fatal(err)
		}
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeRekey, Identity: m.keys.ik,
			StaticKEM: m.keys.kem.Public(), Relay: rkAddr(rkKey(0xa7)), ResponderIK: p.IK, ResponderRelayKey: p.Relay.PK,
			Rotations: []*handshake.Rotation{bad}, Current: m.sessions[p.ID].Current(), Policy: policyFor(p.Kind), Now: f.clk})
		if err != nil {
			t.Fatal(err)
		}
		m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope()}, f.clk)
	})
	init := f.rkTake(kHSInit, "rk-0800")
	init.Sender = relayauth.EncodeKey(f.p(0).Relay.PK) // deposited with K', the current key
	before := len(f.d[0].audits("drop.rekey_rejected"))
	f.process(0, init)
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
