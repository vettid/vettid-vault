package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// refusedWith reports whether a message was refused for reason (§3.4.1
// Table B, drop.peer_key).
func (f *ikl) refusedWith(reason string) bool {
	for _, a := range f.d.audits("drop.peer_key") {
		if a.Ref == reason {
			return true
		}
	}
	return false
}

// resolvedTo1 is a rejected successor as it really comes about: the peer
// rotates ik0 to ik1 (followed), a second successor ik0 to kr shows a
// conflict (rule C), and the member keeps ik1 at
// connection.rotation.resolve, so kr is rejected (p.Rejected). Every
// handshake of before is abandoned with the conflict.
func (f *ikl) resolvedTo1(kr rcKeys) {
	f.t.Helper()
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	if !m.rotationConflict(f.p, rcLink(f.t, f.k0, kr), f.now()) || f.p.Conflict == nil {
		m.mu.Unlock()
		f.t.Fatal("setup: no conflict")
	}
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	_, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(f.ik1())+`"}`))
	m.mu.Unlock()
	if err != nil || f.p.Conflict != nil || !f.p.rejected(kr.ik.Public().(ed25519.PublicKey)) {
		f.t.Fatalf("setup: resolve: %v", err)
	}
}

// An answer whose links lead to a key the member rejected (§3.4.1 Table B,
// the Rejected row of the hs.resp column) is refused rejected_ik; one whose
// links pass through it to another key is refused rejected_ik too (§3.4.1
// Terms: a key reached only through a rejected one is Rejected). Nothing is
// followed or taken (no features), no epoch, no hs.fin, the tokens the
// hs.init carried are revoked, and the handshake, pinned to the current
// key, is not started again.
func TestAnAnswerLinkingToARejectedIKIsRefused(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		links        func(f *ikl, kr, ks rcKeys) ([]*handshake.Rotation, rcKeys)
	}{
		{"to the rejected key", "rejected_ik", func(f *ikl, kr, _ rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr)}, kr
		}},
		{"through the rejected key", "rejected_ik", func(f *ikl, kr, ks rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr), rcLink(f.t, kr, ks)}, ks
		}},
		// Fresh links that come back to a key left, or reach an ancestor:
		// not followed (ik_rollback).
		{"back to a key left", "ik_rollback", func(f *ikl, _, ks rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, ks), rcLink(f.t, ks, f.k1), rcLink(f.t, f.k1, ks)}, ks
		}},
		{"through an ancestor", "ik_rollback", func(f *ikl, _, ks rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, ks), rcLink(f.t, ks, f.k0), rcLink(f.t, f.k0, f.k1), rcLink(f.t, f.k1, ks)}, ks
		}},
	} {
		t.Run("reconnect, "+c.name, func(t *testing.T) {
			f := newIKL(t, "")
			kr, ks := rcKey(t, 0x30), rcKey(t, 0x50)
			f.resolvedTo1(kr)
			f.respFeatures = []string{"zz_refused"}
			og, env := f.ownReconnect()
			issued := og.Issued
			last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
			links, signer := c.links(f, kr, ks)
			r := f.answer(og, env, signer, links)
			if !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 || !bytes.Equal(f.p.LastEpochID, last) ||
				f.p.Pending != nil || len(f.p.Epochs) != epochs || f.finOf(r) != nil {
				t.Fatal("the answer was followed or opened an epoch")
			}
			if !f.refusedWith(c.reason) {
				t.Fatalf("not refused %s", c.reason)
			}
			for _, tk := range issued {
				if !f.revoked(tk.JTI) {
					t.Fatal("a token the hs.init carried was not revoked")
				}
			}
			if n := len(f.outgoingFor(handshake.PurposeReconnect)); n != 0 {
				t.Fatalf("%d reconnects after the refusal: one pinned to the current key was started again", n)
			}
			if f.hasFeature("zz_refused") {
				t.Fatal("features were taken from the refused hs.resp")
			}
		})
	}
	t.Run("rekey, to the rejected key", func(t *testing.T) {
		f := newIKL(t, "")
		kr := rcKey(t, 0x30)
		f.resolvedTo1(kr)
		m := f.d.m
		started := f.outgoingFor(handshake.PurposeReconnect) // the reconnect the resolve started
		m.mu.Lock()
		// (0.100.3, §3.4.1 "Epochs at a resolve") The resolve unseated the
		// current epoch (ik0's, from before the split): nothing is sealed
		// under it and it is never rekeyed (startRekey), so Q reconnects.
		// The reconnect the resolve started is abandoned. This case is about
		// the answer's links, so the epoch is taken as seated again, as one
		// of the kept line would be once the reconnect lands.
		f.p.epochMeta(f.p.LastEpochID).Unseated = false
		for _, og := range started {
			m.abandonOutgoing(og.ID, f.now())
		}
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
		_, renv, err := pi.Respond(handshake.ResponderConfig{Identity: kr.ik, Policy: policyFor(KindConnection),
			CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(), KnownInitiatorIK: m.keys.ik.Public().(ed25519.PublicKey),
			Rotations: []*handshake.Rotation{rcLink(t, f.k1, kr)}, Now: f.now(), Features: []string{"zz_rejected"}})
		if err != nil {
			t.Fatal(err)
		}
		f.deliver(renv, f.stJTI)
		if !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 || !bytes.Equal(f.p.LastEpochID, last) ||
			f.p.Pending != nil || len(f.p.Epochs) != epochs {
			t.Fatal("the rekey answer was followed or opened an epoch")
		}
		if !f.refusedWith("rejected_ik") || len(f.outgoingFor(handshake.PurposeRekey)) != 0 {
			t.Fatal("not refused rejected_ik, or the rekey started again")
		}
		if f.hasFeature("zz_rejected") {
			t.Fatal("features were taken from the refused hs.resp")
		}
	})
}

// An hs.init from a key the member rejected (§3.4.1 Table B, the Rejected
// row of the hs.init column), or with links that pass through one, is
// refused before anything is answered or issued.
func TestAnInitFromARejectedIKIsRefused(t *testing.T) {
	for _, c := range []struct {
		name, reason string
		links        func(f *ikl, kr, ks rcKeys) ([]*handshake.Rotation, rcKeys)
	}{
		{"from the rejected key", "rejected_ik", func(f *ikl, kr, _ rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr)}, kr
		}},
		{"through the rejected key", "rejected_ik", func(f *ikl, kr, ks rcKeys) ([]*handshake.Rotation, rcKeys) {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr), rcLink(f.t, kr, ks)}, ks
		}},
		{"from the rejected key, no links", "rejected_ik", func(_ *ikl, kr, _ rcKeys) ([]*handshake.Rotation, rcKeys) {
			return nil, kr
		}},
	} {
		t.Run("reconnect, "+c.name, func(t *testing.T) {
			f := newIKL(t, "")
			kr, ks := rcKey(t, 0x30), rcKey(t, 0x50)
			f.resolvedTo1(kr)
			links, signer := c.links(f, kr, ks)
			f.n.ik, f.n.kem = signer.ik, signer.kem
			ini := f.initiate(f.p.LastEpochID, f.now(), links)
			f.deliver(ini.Envelope(), "")
			if f.respOf(ini) != nil || f.awaiting() != 0 {
				t.Fatal("the hs.init was answered")
			}
			if !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 || !f.refusedWith(c.reason) {
				t.Fatalf("not refused %s, or followed", c.reason)
			}
		})
	}
	// The rejected copy's own rekeys (its dropped statement ik0 to kr, or no
	// links: neither resolves from ik1) are refused rejected_ik too, ahead of
	// the identity checks, and audited once (drop.peer_key, not also
	// rekey_rejected).
	for _, c := range []struct {
		name  string
		links func(f *ikl, kr rcKeys) []*handshake.Rotation
	}{
		{"its own link", func(f *ikl, kr rcKeys) []*handshake.Rotation { return []*handshake.Rotation{rcLink(f.t, f.k0, kr)} }},
		{"no links", func(*ikl, rcKeys) []*handshake.Rotation { return nil }},
		{"a link from ik1", func(f *ikl, kr rcKeys) []*handshake.Rotation { return []*handshake.Rotation{rcLink(f.t, f.k1, kr)} }},
		// From ks, a key reached only through the rejected one (§3.4.1 Terms).
		{"to ks through it from ik1", func(f *ikl, kr rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr), rcLink(f.t, kr, rcKey(f.t, 0x50))}
		}},
		{"to ks, its link only", func(f *ikl, kr rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, kr, rcKey(f.t, 0x50))}
		}},
		// Not a chain to ks at all: a link whose new_ik is the rejected key.
		{"to ks, a link to it from ik1", func(f *ikl, kr rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, f.k1, kr)}
		}},
		{"to ks, the copy's chain", func(f *ikl, kr rcKeys) []*handshake.Rotation {
			return []*handshake.Rotation{rcLink(f.t, f.k0, kr), rcLink(f.t, kr, rcKey(f.t, 0x50))}
		}},
	} {
		t.Run("rekey from the rejected key, "+c.name, func(t *testing.T) {
			f := newIKL(t, "")
			kr := rcKey(t, 0x30)
			f.resolvedTo1(kr)
			from := kr
			if strings.HasPrefix(c.name, "to ks") {
				from = rcKey(t, 0x50)
			}
			ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
				Purpose: handshake.PurposeRekey, Identity: from.ik, StaticKEM: from.kem.Public(), Relay: f.n.addr,
				Rotations:   c.links(f, kr),
				ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(), Current: f.cur,
				Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_rejected"},
			})
			if err != nil {
				t.Fatal(err)
			}
			f.deliver(ini.Envelope(), f.stJTI)
			if f.takeFor(func(env *envelope.Envelope) bool {
				return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
			}) != nil || f.awaiting() != 0 {
				t.Fatal("the rekey hs.init was answered")
			}
			if !bytes.Equal(f.p.IK, f.ik1()) || !f.refusedWith("rejected_ik") {
				t.Fatal("not refused rejected_ik, or followed")
			}
			if n := len(f.d.audits("drop.peer_key")); n != 1 {
				t.Fatalf("drop.peer_key audited %d times", n)
			}
			for _, e := range f.d.m.st.Audit {
				if e.Event == "rekey_rejected" {
					t.Fatal("also audited rekey_rejected")
				}
			}
			if f.hasFeature("zz_rejected") {
				t.Fatal("features were taken from the refused rekey hs.init")
			}
		})
	}
}

// The kept successor's ordinary answer, carrying the link already
// followed (ik0 -> ik1), is taken with its features (the feature gate
// refuses nothing the refusal does not).
func TestAnAnswerFromTheKeptKeyKeepsItsFeatures(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	if !bytes.Equal(f.p.IK, f.ik1()) {
		t.Fatal("setup: ik1 not current")
	}
	f.respFeatures = []string{"zz_kept"}
	og, env := f.ownReconnect()
	f.answer(og, env, f.k1, []*handshake.Rotation{f.r1})
	if !f.hasFeature("zz_kept") {
		t.Fatal("the kept key's answer lost its features")
	}
}

// An ordinary rekey hs.init (from the current key) is answered and its
// features are taken, once its precheck passed.
func TestARekeyFromTheCurrentKeyGivesItsFeatures(t *testing.T) {
	f := newIKL(t, "")
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeRekey, Identity: f.k0.ik, StaticKEM: f.k0.kem.Public(), Relay: f.n.addr,
		ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(), Current: f.cur,
		Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_rekey"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(ini.Envelope(), f.stJTI)
	if f.awaiting() != 1 {
		t.Fatal("setup: the rekey hs.init was not answered")
	}
	if !f.hasFeature("zz_rekey") {
		t.Fatal("an answered rekey hs.init's features were not taken")
	}
}

// (GC #22629) A rekey hs.init from a key the vault does not know, refused by
// Table B's Unknown row (unknown_ik, owner decision a, GC #26790), still
// gives its features, as §10.8 counts them: only the Rejected and Ancestor
// rows give none. (A refusal outside Table B, rekey_rejected:
// TestARekeyFromTheStoredIKWithBadLinksStaysRekeyRejected.)
func TestARekeyRefusedUnknownGivesItsFeatures(t *testing.T) {
	f := newIKL(t, "")
	ku := rcKey(t, 0x48)
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeRekey, Identity: ku.ik, StaticKEM: ku.kem.Public(), Relay: f.n.addr,
		ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(), Current: f.cur,
		Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_unknown"},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(ini.Envelope(), f.stJTI)
	if f.awaiting() != 0 || !f.refusedWith("unknown_ik") || f.d.audited("rekey_rejected") {
		t.Fatal("setup: not refused unknown_ik alone")
	}
	if !f.hasFeature("zz_unknown") {
		t.Fatal("the features of a rekey refused unknown_ik were not taken")
	}
}

// An answer from the current key is taken, features and all, whatever its
// fresh links (they are not followed): the feature gate is the refusal's own
// condition, which judges links only for an answer from another key.
func TestAnAnswerFromTheCurrentKeyWithCyclicLinksKeepsItsFeatures(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	ka := rcKey(t, 0x45)
	f.respFeatures = []string{"zz_current"}
	og, env := f.ownReconnect()
	f.answer(og, env, f.k1, []*handshake.Rotation{f.r1, rcLink(t, f.k1, ka), rcLink(t, ka, f.k1)})
	if !f.hasFeature("zz_current") {
		t.Fatal("the current key's answer lost its features")
	}
}

// (GC #22629) The links already followed are not judged by the feature
// gates: an answer from a new key k2 carrying [k0->k1, k1->k2], with k0->k1
// followed, is taken and keeps its features.
func TestAnAnswerCarryingFollowedLinksKeepsItsFeatures(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	k2 := rcKey(t, 0x46)
	f.respFeatures = []string{"zz_prefix"}
	og, env := f.ownReconnect()
	f.answer(og, env, k2, []*handshake.Rotation{f.r1, rcLink(t, f.k1, k2)})
	if !bytes.Equal(f.p.IK, k2.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("setup: the answer's fresh link was not followed")
	}
	if !f.hasFeature("zz_prefix") {
		t.Fatal("the answer lost its features")
	}
}

// The same at an hs.fin: an hs.init from k2 carrying [k0->k1, k1->k2], with
// k0->k1 followed, is answered and its hs.fin taken with its features.
func TestAnHsFinCarryingFollowedLinksKeepsItsFeatures(t *testing.T) {
	for _, purpose := range []handshake.Purpose{handshake.PurposeReconnect, handshake.PurposeRekey} {
		t.Run(string(purpose), func(t *testing.T) {
			f := newIKL(t, "")
			f.rotate(f.cur)
			k2 := rcKey(t, 0x47)
			cfg := handshake.InitiatorConfig{
				Purpose: purpose, Identity: k2.ik, StaticKEM: k2.kem.Public(), Relay: f.n.addr,
				Rotations:   []*handshake.Rotation{f.r1, rcLink(t, f.k1, k2)},
				ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(),
				Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_fin"},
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
				t.Fatal(err)
			}
			f.deliver(ini.Envelope(), jti)
			resp := f.takeFor(func(env *envelope.Envelope) bool {
				return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
			})
			if resp == nil {
				t.Fatal("setup: not answered")
			}
			res, err := ini.HandleResp(resp, f.vaultPK(), f.now())
			if err != nil {
				t.Fatal(err)
			}
			if res.Resp.Token != "" {
				jti = f.jtiOf(res.Resp.Token, f.vaultPK())
			}
			f.d.m.mu.Lock()
			f.p.PeerFeatures = nil // the hs.init's, taken when it was answered
			f.d.m.mu.Unlock()
			f.deliver(res.Fin, jti)
			if !bytes.Equal(f.p.IK, k2.ik.Public().(ed25519.PublicKey)) {
				t.Fatal("setup: the hs.fin was not taken")
			}
			if !f.hasFeature("zz_fin") {
				t.Fatal("the hs.fin lost its features")
			}
		})
	}
}

// An hs.fin whose answered hs.init carried links coming back to a key left
// (ik0 -> ks -> ik0 -> ks): the backstop refuses it (ik_rollback), and its
// features are not taken.
func TestAnHsFinWhoseLinksComeBackToAKeyLeftIsRefused(t *testing.T) {
	for _, purpose := range []handshake.Purpose{handshake.PurposeReconnect, handshake.PurposeRekey} {
		t.Run(string(purpose), func(t *testing.T) {
			f := newIKL(t, "")
			ks := rcKey(t, 0x40)
			links := []*handshake.Rotation{rcLink(t, f.k0, ks), rcLink(t, ks, f.k0), rcLink(t, f.k0, ks)}
			cfg := handshake.InitiatorConfig{
				Purpose: purpose, Identity: ks.ik, StaticKEM: ks.kem.Public(), Relay: f.n.addr, Rotations: links,
				ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(),
				Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_fin"},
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
				t.Fatal(err)
			}
			f.deliver(ini.Envelope(), jti)
			resp := f.takeFor(func(env *envelope.Envelope) bool {
				return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
			})
			if resp == nil {
				t.Fatal("setup: not answered (the backstop is reached only through an answered hs.init)")
			}
			res, err := ini.HandleResp(resp, f.vaultPK(), f.now())
			if err != nil {
				t.Fatal(err)
			}
			if res.Resp.Token != "" {
				jti = f.jtiOf(res.Resp.Token, f.vaultPK())
			}
			f.d.m.mu.Lock()
			f.p.PeerFeatures = nil // the hs.init's, taken when it was answered
			f.d.m.mu.Unlock()
			f.deliver(res.Fin, jti)
			if !bytes.Equal(f.p.IK, f.ik0()) || len(f.p.Chain) != 0 {
				t.Fatal("the links were followed")
			}
			if !f.refusedWith("ik_rollback") {
				t.Fatal("not refused ik_rollback")
			}
			if f.hasFeature("zz_fin") {
				t.Fatal("features were taken from the refused hs.fin")
			}
		})
	}
}

// An hs.fin to an answer the vault made from a key the member has since
// rejected (§3.4.1 Table B, the Rejected row of the hs.fin column) is
// refused: rejected_ik, no epoch, the answer's tokens revoked. A backstop:
// a resolve abandons every answer, and an hs.init from a rejected key is
// refused, so the state is put in by hand.
func TestAnHsFinToARejectedIKIsRefused(t *testing.T) {
	// The Ancestor row's exemptions (an answer of the replaced line, one
	// kept as fork evidence) are not the Rejected row's.
	for _, c := range []struct {
		name string
		mark func(aw *AwaitingHS)
	}{
		{"an answer", func(*AwaitingHS) {}},
		{"an answer kept as fork evidence", func(aw *AwaitingHS) { aw.Reconnect.Fork = true }},
		{"an answer of the replaced line", func(aw *AwaitingHS) { aw.Replaced = true }},
	} {
		t.Run(c.name, func(t *testing.T) { hsFinToRejected(t, c.mark) })
	}
}

func hsFinToRejected(t *testing.T, mark func(aw *AwaitingHS)) {
	f := newIKL(t, "")
	m := f.d.m
	id, _ := envelope.NewULID(f.now())
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeReconnect, Ctx: handshake.EpochCtx(epochIDOf(f.p.LastEpochID)),
		Identity: f.n.ik, StaticKEM: f.n.kem.Public(), Relay: f.n.addr, Token: f.mint(), ReconnectToken: f.mintReconnect(),
		ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: f.vaultPK(),
		Policy: policyFor(KindConnection), Now: f.now(), ID: id, Features: []string{"zz_fin"},
	})
	if err != nil {
		t.Fatal(err)
	}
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
	// The answer's key (ik0) is now one the member rejected. The hs.init's
	// features were taken when it was answered: forgotten, so that only the
	// hs.fin's (the same list) could bring them back.
	f.d.m.mu.Lock()
	f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: bytes.Repeat([]byte{0x77}, ed25519.PublicKeySize), NewIK: f.ik0()})
	f.p.PeerFeatures = nil
	for _, aw := range f.d.m.st.Awaiting {
		mark(aw)
	}
	f.d.m.mu.Unlock()
	f.deliver(res.Fin, f.stJTI)
	if !bytes.Equal(f.p.LastEpochID, last) || f.awaiting() != 0 {
		t.Fatal("the hs.fin to a rejected key opened an epoch or kept the answer")
	}
	if !f.refusedWith("rejected_ik") {
		t.Fatal("not refused rejected_ik")
	}
	if f.hasFeature("zz_fin") {
		t.Fatal("features were taken from the refused hs.fin")
	}
	for _, tk := range issued {
		if !f.revoked(tk.JTI) {
			t.Fatal("a token of the refused answer was not revoked")
		}
	}
}

// The hs.fin paths' backstop: links of an answered hs.init that pass
// through a key rejected since (put in by hand: a resolve abandons every
// answer) are not followed at the hs.fin (rejected_ik), and no epoch opens.
func TestAnHsFinWhoseLinksPassAKeyRejectedSinceIsRefused(t *testing.T) {
	for _, purpose := range []handshake.Purpose{handshake.PurposeReconnect, handshake.PurposeRekey} {
		t.Run(string(purpose), func(t *testing.T) {
			f := newIKL(t, "")
			kx := rcKey(t, 0x40)
			links := []*handshake.Rotation{rcLink(t, f.k0, kx), rcLink(t, kx, f.k1)}
			cfg := handshake.InitiatorConfig{
				Purpose: purpose, Identity: f.k1.ik, StaticKEM: f.k1.kem.Public(), Relay: f.n.addr, Rotations: links,
				ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(),
				Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_fin"},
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
				t.Fatal(err)
			}
			f.deliver(ini.Envelope(), jti)
			resp := f.takeFor(func(env *envelope.Envelope) bool {
				return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
			})
			if resp == nil {
				t.Fatal("setup: not answered")
			}
			res, err := ini.HandleResp(resp, f.vaultPK(), f.now())
			if err != nil {
				t.Fatal(err)
			}
			if res.Resp.Token != "" {
				jti = f.jtiOf(res.Resp.Token, f.vaultPK())
			}
			last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
			f.d.m.mu.Lock()
			var issued []IssuedToken
			for _, a := range f.d.m.st.Awaiting {
				issued = append(issued, a.Issued...)
			}
			f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik0(), NewIK: kx.ik.Public().(ed25519.PublicKey)})
			// The hs.init's features were taken when it was answered: forgotten, so
			// that only the hs.fin's (the same list) could bring them back.
			f.p.PeerFeatures = nil
			f.d.m.mu.Unlock()
			f.deliver(res.Fin, jti)
			if f.hasFeature("zz_fin") {
				t.Fatal("features were taken from the refused hs.fin")
			}
			if f.awaiting() != 0 {
				t.Fatal("the refused answer was kept")
			}
			for _, tk := range issued {
				if !f.revoked(tk.JTI) {
					t.Fatal("a token of the refused answer was not revoked")
				}
			}
			if !bytes.Equal(f.p.IK, f.ik0()) || len(f.p.Chain) != 0 || !bytes.Equal(f.p.LastEpochID, last) || len(f.p.Epochs) != epochs {
				t.Fatal("the links were followed or an epoch opened")
			}
			if !f.refusedWith("rejected_ik") {
				t.Fatal("not refused rejected_ik")
			}
		})
	}
}
