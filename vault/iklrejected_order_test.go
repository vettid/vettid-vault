package vault

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// The place of a reconnect hs.init's Rejected row (§3.4.1 Table B) in
// respondReconnect: after rule C, the relay evidence and the identity-link
// gate, so that what they record (a conflict, a relay fork) is kept and a
// refusal they make keeps its own reason; and before the features, the
// tokens and the answer, so that nothing is taken from it or issued to it.

// mints is how many tokens the vault has minted.
func (f *ikl) mints() int {
	f.d.relay.mu.Lock()
	defer f.d.relay.mu.Unlock()
	return f.d.relay.minted
}

// A reconnect from the rejected key whose links show a new conflict (a
// third successor of ik0, then on to the rejected key): rule C records the
// conflict first, as for any message; the hs.init is not answered.
func TestRejectedRowAfterRuleC(t *testing.T) {
	f := newIKL(t, "")
	kr, kz := rcKey(t, 0x30), rcKey(t, 0x60)
	f.resolvedTo1(kr)
	f.n.ik, f.n.kem = kr.ik, kr.kem
	ini := f.initiate(f.p.LastEpochID, f.now(), []*handshake.Rotation{rcLink(t, f.k0, kz), rcLink(t, kz, kr)})
	f.deliver(ini.Envelope(), "")
	if f.p.Conflict == nil {
		t.Fatal("rule C did not record the conflict")
	}
	if f.refusedWith("rejected_ik") || f.respOf(ini) != nil || f.awaiting() != 0 {
		t.Fatal("judged by the Rejected row before rule C, or answered")
	}
}

// A reconnect from the rejected key takes nothing: no features (§10.8:
// only after steps 1 to 4 pass) and no token is minted for it.
func TestRejectedInitTakesNoFeaturesAndMintsNothing(t *testing.T) {
	f := newIKL(t, "")
	kr := rcKey(t, 0x30)
	f.resolvedTo1(kr)
	m := f.d.m
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeReconnect, Ctx: handshake.EpochCtx(epochIDOf(f.p.LastEpochID)),
		Identity: kr.ik, StaticKEM: kr.kem.Public(), Relay: f.n.addr, Token: f.mint(), ReconnectToken: f.mintReconnect(),
		Rotations:   []*handshake.Rotation{rcLink(t, f.k1, kr)},
		ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: f.vaultPK(),
		Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_rejected"},
	})
	if err != nil {
		t.Fatal(err)
	}
	before := f.mints()
	f.deliver(ini.Envelope(), "")
	if !f.refusedWith("rejected_ik") || f.respOf(ini) != nil || f.awaiting() != 0 {
		t.Fatal("not refused rejected_ik, or answered")
	}
	if f.hasFeature("zz_rejected") {
		t.Fatal("features were taken from the refused hs.init")
	}
	if n := f.mints() - before; n != 0 {
		t.Fatalf("%d tokens minted for the refused hs.init", n)
	}
}

// A reconnect from ks, a key reached only through the rejected one (§3.4.1
// Terms), whose links do not resolve from the stored ik (the rejected
// copy's own): refused rejected_ik, with no features taken and no token
// minted.
func TestAReconnectFromAKeyReachedThroughARejectedOneIsRefused(t *testing.T) {
	for name, links := range map[string]func(f *ikl, kr, ks rcKeys) []*handshake.Rotation{
		"its link only": func(f *ikl, kr, ks rcKeys) []*handshake.Rotation { return []*handshake.Rotation{rcLink(f.t, kr, ks)} },
		"the copy's chain": func(f *ikl, kr, ks rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, f.k0, kr), rcLink(f.t, kr, ks)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newIKL(t, "")
			kr, ks := rcKey(t, 0x30), rcKey(t, 0x50)
			f.resolvedTo1(kr)
			m := f.d.m
			ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
				Purpose: handshake.PurposeReconnect, Ctx: handshake.EpochCtx(epochIDOf(f.p.LastEpochID)),
				Identity: ks.ik, StaticKEM: ks.kem.Public(), Relay: f.n.addr, Token: f.mint(), ReconnectToken: f.mintReconnect(),
				Rotations:   links(f, kr, ks),
				ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: f.vaultPK(),
				Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_rejected"},
			})
			if err != nil {
				t.Fatal(err)
			}
			before := f.mints()
			f.deliver(ini.Envelope(), "")
			if f.respOf(ini) != nil || f.awaiting() != 0 || !bytes.Equal(f.p.IK, f.ik1()) {
				t.Fatal("answered, or followed")
			}
			if f.hasFeature("zz_rejected") || f.mints() != before {
				t.Fatal("features taken or tokens minted")
			}
			// The copy's chain carries its dropped statement (ik0 -> kr): §6.6
			// "Replay" refuses it first (rotation_rejected), by rule C.
			if name == "the copy's chain" {
				if !f.d.audited("rotation_rejected") {
					t.Fatal("not refused as a replay of the dropped statement")
				}
				return
			}
			if !f.refusedWith("rejected_ik") {
				t.Fatal("not refused rejected_ik")
			}
			// Table B: only the Ancestor cell adds reconnect_refused to a
			// refused reconnect; a rejected_ik one carries none.
			for _, a := range m.Audit() {
				if a.Event == "reconnect_refused" {
					t.Fatal("a reconnect refused rejected_ik audited reconnect_refused")
				}
			}
		})
	}
}

// RK8: a reconnect from a rejected key whose relay link is a second
// successor of a relay key already seen still suspends the connection (a
// relay fork), as rule C's evidence comes first.
func TestRejectedRowAfterRelayForkEvidence(t *testing.T) {
	f := rkPair(t)
	k, k1, k3 := f.m(1).keys.relay, rkKey(rkK1), rkKey(rkK3)
	_, a := f.rk8Init(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k1, "rk-1000")
	f.process(0, a)
	// Side 1's ik as a key the member rejected (put in by hand: the row
	// only needs the key to be rejected).
	f.p(0).Rejected = append(f.p(0).Rejected, RejectedSuccessor{NewIK: append([]byte(nil), f.p(0).IK...)})
	_, b := f.rk8Init(k3, []*handshake.RelayLink{rkLink(t, k, k3)}, k3, "rk-1001")
	f.process(0, b)
	if f.p(0).RelayFork == nil || !f.p(0).suspended() {
		t.Fatal("the relay fork's evidence was not taken")
	}
	if f.refusedFor("rejected_ik") != 0 {
		t.Fatal("judged by the Rejected row before the relay evidence")
	}
}

// A reconnect from an earlier relay key after its cut-off whose identity
// links lead on to a rejected key (ik -> nk -> k2, k2 rejected as another
// key's successor) keeps the identity-link gate's reason
// (superseded_relay), and the ik does not move.
func TestRejectedRowAfterIdentityLinkGate(t *testing.T) {
	f := rkPair(t)
	k1 := rkKey(rkK1)
	f.rkFollowTo(k1)
	ik := append([]byte(nil), f.p(0).IK...)
	link, nk := f.copyLink()
	k2, other := rcKey(t, 0x70), rcKey(t, 0x71)
	f.p(0).Rejected = append(f.p(0).Rejected, RejectedSuccessor{
		OldIK: append([]byte(nil), other.ik.Public().(ed25519.PublicKey)...),
		NewIK: append([]byte(nil), k2.ik.Public().(ed25519.PublicKey)...),
	})
	_, init := f.rk8InitWith(k1, []*handshake.RelayLink{rkLink(t, f.m(1).keys.relay, k1)}, k1, "rk-1000", func(c *handshake.InitiatorConfig) {
		c.Identity, c.StaticKEM = k2.ik, k2.kem.Public()
		c.Rotations = []*handshake.Rotation{link, rcLink(t, rcKeys{ik: nk}, k2)}
	})
	f.process(0, init)
	if !bytes.Equal(f.p(0).IK, ik) || len(f.m(0).st.Awaiting) != 0 {
		t.Fatal("the ik moved, or the hs.init was answered")
	}
	if f.refusedFor("superseded_relay") != 1 || f.refusedFor("rejected_ik") != 0 {
		t.Fatalf("superseded_relay %d, rejected_ik %d", f.refusedFor("superseded_relay"), f.refusedFor("rejected_ik"))
	}
}
