package vault

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// initFrom is an hs.init of purpose from keys k carrying links, as the peer
// at k would start it, delivered to the vault; it returns the initiator.
func (f *ikl) initFrom(purpose handshake.Purpose, k rcKeys, links []*handshake.Rotation) *handshake.Initiator {
	f.t.Helper()
	cfg := handshake.InitiatorConfig{
		Purpose: purpose, Identity: k.ik, StaticKEM: k.kem.Public(), Relay: f.n.addr, Rotations: links,
		ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(),
		Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_init"},
	}
	jti := f.stJTI
	if purpose == handshake.PurposeReconnect {
		id, _ := envelope.NewULID(f.now())
		cfg.Ctx, cfg.ID = handshake.EpochCtx(epochIDOf(f.p.LastEpochID)), id
		cfg.Token, cfg.ReconnectToken = f.mint(), f.mintReconnect()
		cfg.ResponderEK = f.d.m.keys.kem.Public()
		jti = ""
	} else {
		cfg.Current = f.cur
	}
	ini, err := handshake.NewInitiator(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	f.deliver(ini.Envelope(), jti)
	return ini
}

// answered reports whether the vault deposited an hs.resp to ini.
func (f *ikl) answered(ini *handshake.Initiator) bool {
	return f.takeFor(func(env *envelope.Envelope) bool {
		return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
	}) != nil
}

// count is how many audit entries of event the vault has.
func (f *ikl) count(event string) int {
	n := 0
	for _, a := range f.d.m.Audit() {
		if a.Event == event {
			n++
		}
	}
	return n
}

// §3.4.1 Table B, the hs.init column's Unknown row, for a reconnect (§6.6,
// 0.100.3): an hs.init whose from.ik is neither the stored ik nor reached
// from it through the links it carries is refused unknown_ik, once, before
// anything is taken from it or issued to it: no token is minted, no hs.resp
// deposited, no awaiting answer kept and no features noted. It is not also
// audited reconnect_refused (only the Ancestor cell adds it).
func TestAReconnectFromAnUnknownIKIsRefusedFirst(t *testing.T) {
	{
		purpose := handshake.PurposeReconnect
		for name, links := range map[string]func(f *ikl, kx rcKeys) []*handshake.Rotation{
			"no links": func(*ikl, rcKeys) []*handshake.Rotation { return nil },
			// A link to kx from a key the vault never had: not from ik0.
			"links not from the stored ik": func(f *ikl, kx rcKeys) []*handshake.Rotation {
				return []*handshake.Rotation{rcLink(f.t, rcKey(f.t, 0x41), kx)}
			},
			// A valid link from ik0, to a key other than from.ik.
			"links reaching another key": func(f *ikl, kx rcKeys) []*handshake.Rotation {
				return []*handshake.Rotation{rcLink(f.t, f.k0, rcKey(f.t, 0x42))}
			},
		} {
			t.Run(name, func(t *testing.T) {
				f := newIKL(t, "")
				kx := rcKey(t, 0x40)
				ik, last, epochs := append([]byte(nil), f.p.IK...), append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
				before := f.mints()
				ini := f.initFrom(purpose, kx, links(f, kx))
				if n := len(f.d.audits("drop.peer_key")); n != 1 || !f.refusedWith("unknown_ik") {
					t.Fatalf("%d drop.peer_key, unknown_ik %v; want one unknown_ik", n, f.refusedWith("unknown_ik"))
				}
				if n := f.count("reconnect_refused"); n != 0 {
					t.Fatalf("also audited reconnect_refused (%d)", n)
				}
				if n := f.mints() - before; n != 0 {
					t.Fatalf("%d tokens minted for the refused hs.init", n)
				}
				if f.answered(ini) || f.awaiting() != 0 || f.hasFeature("zz_init") {
					t.Fatal("answered, or an awaiting answer or its features kept")
				}
				if !bytes.Equal(f.p.IK, ik) || !bytes.Equal(f.p.LastEpochID, last) || len(f.p.Epochs) != epochs || f.p.Pending != nil {
					t.Fatal("the refused hs.init moved the identity or an epoch")
				}
			})
		}
	}
}

// The other side of the Unknown row: an hs.init from the stored ik, or
// from the ik its links reach from the stored one (Table B's Current and
// Reached rows), is never refused unknown_ik: it is answered. (A rekey too,
// whose path judges the rows in rekeyPrecheck.)
func TestAnInitFromAKnownIKIsNotUnknown(t *testing.T) {
	for _, purpose := range []handshake.Purpose{handshake.PurposeReconnect, handshake.PurposeRekey} {
		for _, reached := range []bool{false, true} {
			name := string(purpose) + "/current"
			if reached {
				name = string(purpose) + "/reached"
			}
			t.Run(name, func(t *testing.T) {
				f := newIKL(t, "")
				k, links := f.k0, []*handshake.Rotation(nil)
				if reached {
					k, links = f.k1, []*handshake.Rotation{f.r1}
				}
				ini := f.initFrom(purpose, k, links)
				if n := len(f.d.audits("drop.peer_key")); n != 0 {
					t.Fatalf("refused (%d drop.peer_key)", n)
				}
				if !f.answered(ini) || !f.hasFeature("zz_init") {
					t.Fatal("not answered, or its features not noted")
				}
			})
		}
	}
}

// RK8: a reconnect announcing a relay key with links, from an unknown ik,
// whose tokens are also of another mailbox (rule T would refuse them
// token_unusable): the Unknown row comes first, as the Rejected and
// Ancestor rows do, so it is refused unknown_ik alone.
func TestAnRK8ReconnectFromAnUnknownIKIsRefusedBeforeRuleT(t *testing.T) {
	f := rkPair(t)
	k, k1, kx := f.m(1).keys.relay, rkKey(rkK1), rcKey(t, 0x43)
	_, init := f.rk8InitWith(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k, "rk-1000", func(c *handshake.InitiatorConfig) {
		c.Identity, c.StaticKEM = kx.ik, kx.kem.Public()
	})
	f.process(0, init)
	if f.refusedFor("unknown_ik") != 1 || f.refusedFor("token_unusable") != 0 || len(f.m(0).st.Awaiting) != 0 {
		t.Fatalf("unknown_ik %d, token_unusable %d, awaiting %d; want 1, 0, 0",
			f.refusedFor("unknown_ik"), f.refusedFor("token_unusable"), len(f.m(0).st.Awaiting))
	}
}
