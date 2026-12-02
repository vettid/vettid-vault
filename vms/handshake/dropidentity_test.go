package handshake

import (
	"bytes"
	"reflect"
	"sync"
	"testing"
)

// DropIdentity makes a live initiator what RestoreInitiatorVerifyOnly makes
// of its exported state, field for field: no identity key, the same
// configuration, ephemeral key, hs.init and transcript. It signs nothing,
// and it still verifies an hs.resp as evidence (no hs.fin).
func TestDropIdentityIsTheVerifyOnlyRestore(t *testing.T) {
	for _, purpose := range []Purpose{PurposeConnection, PurposeRekey} {
		t.Run(string(purpose), func(t *testing.T) {
			i, r := newParty(t, 0x10), newParty(t, 0x20)
			cfg := initCfg(i, r, PurposeConnection)
			if purpose == PurposeRekey {
				ei, _ := runHandshake(t, i, r, PurposeConnection)
				// As the vault's rekeys are: a pinned suite and the responder's chain known.
				r2 := newParty(t, 0x30)
				link, err := NewRotation(r.ik, r2.ik, r2.kem.Public())
				if err != nil {
					t.Fatal(err)
				}
				cfg = InitiatorConfig{Purpose: PurposeRekey, Identity: i.ik, StaticKEM: i.kem.Public(), Relay: i.addr,
					ResponderIK: r.pub(), ResponderRelayKey: r.relayPK(), Current: ei, Policy: PolicyVaultToVault, Now: t0,
					Features: []string{"hs_confirm"}, PinnedSuite: ei.Suite(), KnownResponderChain: []*Rotation{link}}
			}
			live, err := NewInitiator(cfg)
			if err != nil {
				t.Fatal(err)
			}
			is, err := live.Export()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := RestoreInitiatorVerifyOnly(roundTrip(t, is))
			if err != nil {
				t.Fatal(err)
			}
			live.DropIdentity()
			if live.cfg.Identity != nil || live.SignsWith(i.ik) || live.Done() {
				t.Fatal("still holds or signs with the identity key, or ended")
			}
			if !reflect.DeepEqual(live.cfg, restored.cfg) {
				t.Fatalf("configuration differs:\n live     %+v\n restored %+v", live.cfg, restored.cfg)
			}
			if !reflect.DeepEqual(live.body, restored.body) {
				t.Fatal("hs.init differs")
			}
			if !live.eph.Public().Equal(restored.eph.Public()) || !bytes.Equal(live.env, restored.env) || live.th1 != restored.th1 ||
				!bytes.Equal(live.ks, restored.ks) || !bytes.Equal(live.nI, restored.nI) ||
				live.verifyOnly != restored.verifyOnly || live.done != restored.done {
				t.Fatal("state differs from the verify-only restore")
			}
			if purpose != PurposeConnection {
				return
			}
			// Evidence only: the answer is verified, nothing is signed.
			p, err := OpenInit(live.Envelope(), r.lookup, t0)
			if err != nil {
				t.Fatal(err)
			}
			_, respEnv, err := p.Respond(respCfg(i, r, PurposeConnection))
			if err != nil {
				t.Fatal(err)
			}
			res, err := live.HandleResp(respEnv, r.relayPK(), t0)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Epoch.Destroy()
			if res.Fin != nil || res.Inner == nil || res.Inner.Type != TypeResp {
				t.Fatal("a dropped identity signed an hs.fin")
			}
		})
	}
}

// The getters read cfg under the lock DropIdentity writes it under: run
// with -race (the vault's CI does), an unlocked read is reported.
func TestDropIdentityAndTheGettersDoNotRace(t *testing.T) {
	i, r := newParty(t, 0x10), newParty(t, 0x20)
	live, err := NewInitiator(initCfg(i, r, PurposeConnection))
	if err != nil {
		t.Fatal(err)
	}
	// Each getter on its own goroutine, so one's lock orders nothing of the
	// other's read.
	var wg sync.WaitGroup
	for _, get := range []func(){func() { _ = live.Purpose() }, func() { _ = live.ResponderRelayKey() }} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 100; n++ {
				get()
			}
		}()
	}
	live.DropIdentity()
	wg.Wait()
	if live.Purpose() != PurposeConnection || !bytes.Equal(live.ResponderRelayKey(), r.relayPK()) {
		t.Fatal("the kept fields changed")
	}
}
