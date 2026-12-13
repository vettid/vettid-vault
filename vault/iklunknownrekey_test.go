package vault

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// unknownLinks are the link shapes of an hs.init whose from.ik kx is not
// known: none, links not from the stored ik, and valid links from the
// stored ik that reach another key.
func unknownLinks() map[string]func(f *ikl, kx rcKeys) []*handshake.Rotation {
	return map[string]func(f *ikl, kx rcKeys) []*handshake.Rotation{
		"no links": func(*ikl, rcKeys) []*handshake.Rotation { return nil },
		"links not from the stored ik": func(f *ikl, kx rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, rcKey(f.t, 0x51), kx)}
		},
		"links reaching another key": func(f *ikl, kx rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, f.k0, rcKey(f.t, 0x52))}
		},
	}
}

// §3.4.1 Table B, the hs.init column's Unknown row, for a rekey (owner
// decision a, GC #26790): a rekey hs.init whose from.ik is neither the
// stored ik nor reached from it through the links it carries is audited
// drop.peer_key unknown_ik, once, and not also rekey_rejected. As before,
// nothing is minted, answered or left waiting and the identity and epochs
// do not move; and, the rekey being authenticated under its epoch, its
// features are still taken (§10.8).
func TestARekeyFromAnUnknownIKIsAuditedUnknown(t *testing.T) {
	for name, links := range unknownLinks() {
		t.Run(name, func(t *testing.T) {
			f := newIKL(t, "")
			kx := rcKey(t, 0x50)
			ik, last, epochs := append([]byte(nil), f.p.IK...), append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
			before := f.mints()
			ini := f.initFrom(handshake.PurposeRekey, kx, links(f, kx))
			if n := len(f.d.audits("drop.peer_key")); n != 1 || !f.refusedWith("unknown_ik") {
				t.Fatalf("%d drop.peer_key, unknown_ik %v; want one unknown_ik", n, f.refusedWith("unknown_ik"))
			}
			if n := f.count("rekey_rejected"); n != 0 {
				t.Fatalf("also audited rekey_rejected (%d)", n)
			}
			if !f.hasFeature("zz_init") {
				t.Fatal("the features of a rekey refused unknown_ik were not taken")
			}
			if n := f.mints() - before; n != 0 {
				t.Fatalf("%d tokens minted for the refused hs.init", n)
			}
			if f.answered(ini) || f.awaiting() != 0 {
				t.Fatal("answered, or an awaiting answer kept")
			}
			if !bytes.Equal(f.p.IK, ik) || !bytes.Equal(f.p.LastEpochID, last) || len(f.p.Epochs) != epochs || f.p.Pending != nil {
				t.Fatal("the refused hs.init moved the identity or an epoch")
			}
		})
	}
}

// A rekey from the stored ik whose carried links do not resolve from it is
// not Unknown (knownIK judges the ik alone): it keeps its refusal,
// rekey_rejected, with no drop.peer_key, and gives its features.
func TestARekeyFromTheStoredIKWithBadLinksStaysRekeyRejected(t *testing.T) {
	f := newIKL(t, "")
	before := f.mints()
	ini := f.initFrom(handshake.PurposeRekey, f.k0, []*handshake.Rotation{rcLink(t, rcKey(t, 0x53), f.k0)})
	if n := f.count("rekey_rejected"); n != 1 {
		t.Fatalf("%d rekey_rejected; want 1", n)
	}
	if n := len(f.d.audits("drop.peer_key")); n != 0 {
		t.Fatalf("also audited drop.peer_key (%d)", n)
	}
	if !f.hasFeature("zz_init") {
		t.Fatal("the features of a rekey refused rekey_rejected were not taken")
	}
	if f.answered(ini) || f.awaiting() != 0 || f.mints() != before {
		t.Fatal("answered, minted for, or an awaiting answer kept")
	}
}

// §3.4.2 RK7 records the messages accepted under an epoch; a rekey refused
// by Table B's Unknown row is not accepted (as for the Rejected and
// Ancestor rows): one from a later relay key closes nothing, and the
// hs.confirm from the earlier key still passes.
func TestRK7UnknownIKRekeyClosesNothing(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	confirm, _ := f.rk7Confirm()
	f.do(1, func(m *Manager, p *Peer) {
		forged := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x6c}, 32))
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeRekey, Identity: forged,
			StaticKEM: m.keys.kem.Public(), Relay: rkAddr(rkKey(0xa7)), ResponderIK: p.IK, ResponderRelayKey: p.Relay.PK,
			Current: m.sessions[p.ID].Current(), Policy: policyFor(p.Kind), Now: f.clk})
		if err != nil {
			t.Fatal(err)
		}
		m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope()}, f.clk)
	})
	init := f.rkTake(kHSInit, "rk-0800") // from K' (rkFollow's), as its relay key says
	init.Sender = relayauth.EncodeKey(f.p(0).Relay.PK) // deposited with K', the current key
	f.process(0, init)
	if f.refusedFor("unknown_ik") != 1 || len(f.p(0).RelayClosures) != 0 {
		t.Fatalf("unknown_ik %d, closures %d: not refused unknown_ik, or recorded as accepted", f.refusedFor("unknown_ik"), len(f.p(0).RelayClosures))
	}
	f.process(0, confirm)
	if f.superseded() != 0 {
		t.Fatal("a rekey refused unknown_ik closed the earlier key's pass")
	}
}
