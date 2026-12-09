package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// A connection never returns to an identity key it rotated away from
// (VAULT-MESSAGING §3.4, §6.5, §6.6). A handshake pinned to the peer's old
// ik (our hs.init named it, or our hs.resp awaits an hs.fin signed with it)
// that is still open when the vault follows identity.rotate could otherwise
// be finished by an old copy of the peer (lost phone data, a replayed
// backup) that still holds the old ik, the old KEM and the relay key: the
// vault would take the old ik back and open an epoch with that copy.

// ikl is svcFx with the peer's first keys k0 and its next keys k1, and the
// link r1 from k0 to k1.
type ikl struct {
	*svcFx
	k0, k1 rcKeys
	r1     *handshake.Rotation
	// respFeatures is the inner `features` of the hs.resp answer sends.
	respFeatures []string
}

func newIKL(t *testing.T, kind string) *ikl {
	t.Helper()
	f := newSvcFx(t, kind)
	f.build(1)
	f.at(2 * time.Hour)
	k0 := rcKeys{ik: f.n.ik, kem: f.n.kem}
	k1 := rcKey(t, 0x20)
	return &ikl{svcFx: f, k0: k0, k1: k1, r1: rcLink(t, k0, k1)}
}

func (f *ikl) ik0() ed25519.PublicKey { return f.k0.ik.Public().(ed25519.PublicKey) }
func (f *ikl) ik1() ed25519.PublicKey { return f.k1.ik.Public().(ed25519.PublicKey) }

// rotate is the peer rotating to k1: identity.rotate sealed under ep, which
// the vault follows. From then on the fixture's peer is at k1.
func (f *ikl) rotate(ep *handshake.Epoch) {
	f.t.Helper()
	f.rotateBy(ep, f.r1, f.k1, 1)
}

// rotateBy is the peer rotating by link to keys to: identity.rotate sealed
// under ep, which the vault follows, its chain then chain links long. From
// then on the fixture's peer is at to.
func (f *ikl) rotateBy(ep *handshake.Epoch, link *handshake.Rotation, to rcKeys, chain int) {
	f.t.Helper()
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	body := strictjson.NewBuilder().Raw("rotation", link.Marshal()).Bytes()
	raw, err := ep.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: f.now(), Body: body})
	if err != nil {
		f.t.Fatal(err)
	}
	f.deliver(raw, f.stJTI)
	if !bytes.Equal(f.p.IK, to.ik.Public().(ed25519.PublicKey)) || len(f.p.Chain) != chain {
		f.t.Fatal("identity.rotate not followed")
	}
	f.n.ik, f.n.kem = to.ik, to.kem
}

// learnWithoutHandler moves the connection to k1 as a rotation learned
// other than through identity.rotate would (no handshake is touched).
func (f *ikl) learnWithoutHandler() {
	f.d.m.mu.Lock()
	f.p.IK, f.p.KEM, f.p.Chain = f.ik1(), f.k1.kem.Public().Bytes(), rawLinks(f.r1)
	f.d.m.mu.Unlock()
}

// ownReconnect makes the vault start its own reconnect and returns its
// record and hs.init.
func (f *ikl) ownReconnect() (*OutgoingHS, []byte) {
	f.t.Helper()
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	f.p.Reconnect = HeldToken{Token: f.mint(), Exp: f.now().Add(24 * time.Hour)}
	m.startReconnect(f.p, f.now())
	for _, og := range m.st.Outgoing {
		if og.Purpose != handshake.PurposeReconnect {
			continue
		}
		for _, e := range m.st.Outbox {
			if e.ID == og.InitOutbox {
				return og, e.Payload
			}
		}
	}
	f.t.Fatal("no reconnect of the vault's own")
	return nil, nil
}

// answer is the peer at keys k answering the vault's reconnect hs.init with
// rotations rots; it delivers the hs.resp on the standing token the hs.init
// carried and returns the peer's responder.
func (f *ikl) answer(og *OutgoingHS, env []byte, k rcKeys, rots []*handshake.Rotation) *handshake.Responder {
	f.t.Helper()
	pi, err := handshake.OpenInit(env, func(kid suite.Kid) *suite.PrivateKey {
		for _, x := range []rcKeys{f.k0, f.k1} {
			if kid.Equal(x.kem.Public().Kid()) {
				return x.kem
			}
		}
		return nil
	}, f.now())
	if err != nil {
		f.t.Fatal(err)
	}
	r, renv, err := pi.Respond(handshake.ResponderConfig{Identity: k.ik, Token: f.mint(), ReconnectToken: f.mint(),
		Policy: policyFor(KindConnection), CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(),
		KnownInitiatorIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ExpectedCtx: pi.Init().Ctx, Rotations: rots, Now: f.now(), Features: f.respFeatures})
	if err != nil {
		f.t.Fatal(err)
	}
	jti := ""
	for _, it := range og.Issued {
		if it.Kind == TokStanding {
			jti = it.JTI
		}
	}
	f.deliver(renv, jti)
	return r
}

// finOf takes the vault's hs.fin to r's handshake (nil when none was sent).
func (f *ikl) finOf(r *handshake.Responder) *handshake.FinResult {
	f.t.Helper()
	f.d.m.mu.Lock()
	f.d.m.flushThenDrain(context.Background())
	f.d.m.mu.Unlock()
	rk, _ := r.Kids()
	fin := f.takeFor(func(env *envelope.Envelope) bool {
		return env.Mode() == envelope.ModeSession && env.RecipientKid().Equal(rk)
	})
	if fin == nil {
		return nil
	}
	fr, err := r.HandleFin(fin, f.vaultPK(), f.now())
	if err != nil {
		f.t.Fatal(err)
	}
	return fr
}

// refusedAncestor reports whether a message was refused as signed by a key
// the connection rotated away from (§3.4.1 Table B, drop.peer_key ancestor_ik).
func (f *ikl) refusedAncestor() bool {
	for _, a := range f.d.audits("drop.peer_key") {
		if a.Ref == "ancestor_ik" {
			return true
		}
	}
	return false
}

// pinnedTo counts the vault's open handshakes of purpose pinned to ik.
func (f *ikl) pinnedTo(purpose handshake.Purpose, ik ed25519.PublicKey) int {
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	n := 0
	for _, og := range f.d.m.st.Outgoing {
		if og.Purpose == purpose && suite.EqualPublic(og.Init.ResponderIK, ik) {
			n++
		}
	}
	return n
}

func (f *ikl) outgoingFor(purpose handshake.Purpose) []*OutgoingHS {
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	var out []*OutgoingHS
	for _, og := range f.d.m.st.Outgoing {
		if og.Purpose == purpose {
			out = append(out, og)
		}
	}
	return out
}

// The attack on the vault's own reconnect: pinned to the peer's ik0, the
// peer rotates and the vault follows, then an old copy of the peer at ik0
// answers the hs.init.
func TestReconnectNeverRollsBackTheIK(t *testing.T) {
	t.Run("following identity.rotate restarts the reconnect under ik1", func(t *testing.T) {
		f := newIKL(t, "")
		og, env := f.ownReconnect()
		last := append([]byte(nil), f.p.LastEpochID...)
		f.rotate(f.cur)

		// The reconnect pinned to ik0 is gone, its tokens revoked, and a new
		// one pinned to ik1 is open.
		m := f.d.m
		m.mu.Lock()
		_, kept := m.st.Outgoing[og.ID]
		var renewed *OutgoingHS
		for id, o := range m.st.Outgoing {
			if o.Purpose == handshake.PurposeReconnect && id != og.ID && suite.EqualPublic(o.Init.ResponderIK, f.ik1()) {
				renewed = o
			}
		}
		m.mu.Unlock()
		if kept || renewed == nil {
			t.Fatalf("the reconnect under ik0 was kept (%v) or none was started under ik1", kept)
		}
		for _, tk := range og.Issued {
			if !f.revoked(tk.JTI) {
				t.Fatal("a token of the reconnect under ik0 was not revoked")
			}
		}

		// The old copy answers the first hs.init: nothing changes.
		r := f.answer(og, env, f.k0, nil)
		if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) || f.finOf(r) != nil {
			t.Fatal("the old copy's hs.resp rolled the identity back or opened an epoch")
		}
		if !f.d.audited("unknown_kid") {
			t.Fatal("the old copy's hs.resp was not audited as for no open handshake")
		}

		// The real peer at ik1 answers the new one: it completes.
		renv := f.takeFor(func(env *envelope.Envelope) bool {
			return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(f.k1.kem.Public().Kid())
		})
		if renv == nil {
			t.Fatal("the reconnect under ik1 was not deposited")
		}
		r = f.answer(renewed, renv, f.k1, nil)
		fr := f.finOf(r)
		if fr == nil {
			t.Fatal("the reconnect under ik1 did not complete")
		}
		f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now()) // the peer confirms: the epoch activates (§6.3.1)
		nid := fr.Epoch.ID()
		if !bytes.Equal(f.p.LastEpochID, nid[:]) || !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 {
			t.Fatal("the reconnect under ik1 did not activate")
		}
	})

	t.Run("a hs.resp verified under an ancestor ik is refused (backstop)", func(t *testing.T) {
		f := newIKL(t, "")
		og, env := f.ownReconnect()
		last := append([]byte(nil), f.p.LastEpochID...)
		epochs := len(f.p.Epochs)
		f.learnWithoutHandler()
		r := f.answer(og, env, f.k0, nil)
		if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.KEM, f.k1.kem.Public().Bytes()) || len(f.p.Chain) != 1 ||
			!bytes.Equal(f.p.LastEpochID, last) || f.p.Pending != nil || len(f.p.Epochs) != epochs || f.finOf(r) != nil {
			t.Fatal("the old copy's hs.resp rolled the identity back or opened an epoch")
		}
		if f.pinnedTo(handshake.PurposeReconnect, f.ik0()) != 0 {
			t.Fatal("the reconnect pinned to ik0 was left open")
		}
		if f.pinnedTo(handshake.PurposeReconnect, f.ik1()) != 1 {
			t.Fatal("no reconnect was started again under ik1")
		}
		if !f.refusedAncestor() {
			t.Fatal("not refused ancestor_ik")
		}
		for _, tk := range og.Issued {
			if !f.revoked(tk.JTI) {
				t.Fatal("a token of the refused reconnect was not revoked")
			}
		}
	})

	t.Run("a rekey pinned to ik0 is restarted under ik1", func(t *testing.T) {
		f := newIKL(t, "")
		m := f.d.m
		m.mu.Lock()
		m.startRekey(f.p, f.now())
		m.mu.Unlock()
		old := f.outgoingFor(handshake.PurposeRekey)
		if len(old) != 1 {
			t.Fatal("setup: no rekey")
		}
		f.rotate(f.cur)
		now := f.outgoingFor(handshake.PurposeRekey)
		m.mu.Lock()
		ok := len(now) == 1 && now[0].ID != old[0].ID && suite.EqualPublic(m.st.Outgoing[now[0].ID].Init.ResponderIK, f.ik1())
		m.mu.Unlock()
		if !ok {
			t.Fatal("the rekey under ik0 was kept or none started under ik1")
		}
	})
}

// A reconnect whose hs.resp carries the peer's rotations (the vault still at
// ik0, the peer at ik1) is the legitimate way to learn them (§6.6): it is
// accepted and the vault moves to ik1.
func TestReconnectCarryingRotationsAccepted(t *testing.T) {
	f := newIKL(t, "")
	og, env := f.ownReconnect()
	r := f.answer(og, env, f.k1, []*handshake.Rotation{f.r1})
	fr := f.finOf(r)
	if fr == nil || f.refusedAncestor() {
		t.Fatal("the reconnect carrying rotations was refused")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now()) // the peer confirms: the epoch activates (§6.3.1)
	nid := fr.Epoch.ID()
	if !bytes.Equal(f.p.LastEpochID, nid[:]) || !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 {
		t.Fatal("the vault did not move to ik1")
	}
	// A reconnect after it, pinned to ik1, completes as usual.
	og, env = f.ownReconnect()
	if f.finOf(f.answer(og, env, f.k1, nil)) == nil || !bytes.Equal(f.p.IK, f.ik1()) {
		t.Fatal("the next reconnect under ik1 did not complete")
	}
}

// The attack on an answer of the vault's: it answered the peer's reconnect
// or rekey made at ik0, the peer rotates and the vault follows, then the old
// copy sends the hs.fin.
func TestAnswerNeverFinishedUnderAnAncestorIK(t *testing.T) {
	// reconnect: the peer's reconnect at ik0, answered; the hs.fin held.
	reconnect := func(f *ikl) (*handshake.Result, []IssuedToken) {
		f.t.Helper()
		ini := f.initiate(f.p.LastEpochID, f.now(), nil)
		f.deliver(ini.Envelope(), "")
		cur, stJTI := f.cur, f.stJTI
		res := f.respOf(ini)
		if res == nil {
			f.t.Fatal("not answered")
		}
		f.cur, f.stJTI = cur, stJTI // the epoch in force until the hs.fin
		var issued []IssuedToken
		for _, a := range f.d.m.st.Awaiting {
			issued = a.Issued
		}
		return res, issued
	}
	// rekey: the peer's rekey at ik0, answered; the hs.fin held.
	rekey := func(f *ikl) (*handshake.Result, []IssuedToken) {
		f.t.Helper()
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
			Purpose: handshake.PurposeRekey, Identity: f.n.ik, StaticKEM: f.n.kem.Public(), Relay: f.n.addr,
			ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(), Current: f.cur,
			Policy: policyFor(KindConnection), Now: f.now(),
		})
		if err != nil {
			f.t.Fatal(err)
		}
		f.deliver(ini.Envelope(), f.stJTI)
		resp := f.takeFor(func(env *envelope.Envelope) bool {
			return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
		})
		if resp == nil {
			f.t.Fatal("rekey not answered")
		}
		res, err := ini.HandleResp(resp, f.vaultPK(), f.now())
		if err != nil {
			f.t.Fatal(err)
		}
		var issued []IssuedToken
		for _, a := range f.d.m.st.Awaiting {
			issued = a.Issued
		}
		return res, issued
	}
	for _, c := range []struct {
		name string
		make func(*ikl) (*handshake.Result, []IssuedToken)
	}{{"reconnect", reconnect}, {"rekey", rekey}} {
		t.Run(c.name+": following identity.rotate abandons the answer", func(t *testing.T) {
			f := newIKL(t, "")
			res, issued := c.make(f)
			last := append([]byte(nil), f.p.LastEpochID...)
			f.rotate(f.cur)
			if f.awaiting() != 0 {
				t.Fatal("the answer to ik0 was kept")
			}
			for _, tk := range issued {
				if !f.revoked(tk.JTI) {
					t.Fatal("a token of the abandoned answer was not revoked")
				}
			}
			f.deliver(res.Fin, f.stJTI) // the old copy's hs.fin
			if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) {
				t.Fatal("the old copy's hs.fin rolled the identity back or opened an epoch")
			}
		})
		t.Run(c.name+": an hs.fin signed with an ancestor ik is refused (backstop)", func(t *testing.T) {
			f := newIKL(t, "")
			res, issued := c.make(f)
			last := append([]byte(nil), f.p.LastEpochID...)
			f.learnWithoutHandler()
			f.deliver(res.Fin, f.stJTI)
			if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) {
				t.Fatal("the old copy's hs.fin opened an epoch")
			}
			if !f.refusedAncestor() || f.awaiting() != 0 {
				t.Fatal("not refused ancestor_ik")
			}
			for _, tk := range issued {
				if !f.revoked(tk.JTI) {
					t.Fatal("a token of the refused answer was not revoked")
				}
			}
		})
	}

	// An answer the peer made at ik1 carrying its rotation, while the vault
	// was still at ik0, is kept when the vault then follows identity.rotate:
	// its hs.fin is signed with ik1, no ancestor.
	t.Run("an answer to the rotated peer is kept", func(t *testing.T) {
		f := newIKL(t, "")
		cur, stJTI := f.cur, f.stJTI
		f.n.ik, f.n.kem = f.k1.ik, f.k1.kem
		ini := f.initiate(f.p.LastEpochID, f.now(), []*handshake.Rotation{f.r1})
		f.deliver(ini.Envelope(), "")
		res := f.respOf(ini)
		if res == nil {
			t.Fatal("not answered")
		}
		f.cur, f.stJTI = cur, stJTI
		f.rotate(f.cur)
		if f.awaiting() != 1 {
			t.Fatal("the answer to ik1 was abandoned")
		}
		f.deliver(res.Fin, f.stJTI)
		nid := res.Epoch.ID()
		if !bytes.Equal(f.p.LastEpochID, nid[:]) || !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 {
			t.Fatal("the reconnect from ik1 did not complete")
		}
	})
}

// The rekey's hs.resp from an old copy, after a rotation learned without
// identity.rotate (backstop): refused ancestor_ik, nothing taken, no epoch,
// its tokens revoked.
func TestARekeyAnswerUnderAnAncestorIKIsRefused(t *testing.T) {
	f := newIKL(t, "")
	m := f.d.m
	m.mu.Lock()
	m.startRekey(f.p, f.now())
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	og := f.outgoingFor(handshake.PurposeRekey)
	if len(og) != 1 {
		t.Fatal("setup: no rekey")
	}
	raw := f.takeFor(func(env *envelope.Envelope) bool { return env.Mode() == envelope.ModeSession })
	if raw == nil {
		t.Fatal("setup: no rekey hs.init")
	}
	last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
	f.learnWithoutHandler()
	pi, err := handshake.OpenRekeyInit(raw, f.cur, f.now())
	if err != nil {
		t.Fatal(err)
	}
	_, renv, err := pi.Respond(handshake.ResponderConfig{Identity: f.k0.ik, Policy: policyFor(KindConnection),
		CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(), KnownInitiatorIK: m.keys.ik.Public().(ed25519.PublicKey), Now: f.now(),
		Features: []string{"zz_old_copy"}})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(renv, f.stJTI)
	if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) || f.p.Pending != nil || len(f.p.Epochs) != epochs {
		t.Fatal("the old copy's rekey answer rolled the identity back or opened an epoch")
	}
	if !f.refusedAncestor() || f.pinnedTo(handshake.PurposeRekey, f.ik0()) != 0 {
		t.Fatal("not refused ancestor_ik, or the rekey pinned to ik0 left open")
	}
	if f.pinnedTo(handshake.PurposeRekey, f.ik1()) != 1 {
		t.Fatal("no rekey was started again under ik1")
	}
	if f.hasFeature("zz_old_copy") {
		t.Fatal("features were taken from the refused hs.resp")
	}
}

// An answer to a handshake pinned to the current key whose links lead back
// to a key the connection rotated away from (ik1 to ik0, signed by ik0) is
// refused: on main it took the connection back to ik0. The handshake,
// pinned to the current key, is not started again (H5: once per change of
// the current ik), so the same answer cannot make it start over.
func TestAnAnswerLinkingBackToAnAncestorIKIsRefused(t *testing.T) {
	back := func(f *ikl) *handshake.Rotation { return rcLink(f.t, f.k1, f.k0) }
	t.Run("reconnect", func(t *testing.T) {
		f := newIKL(t, "")
		f.rotate(f.cur)
		for _, og := range f.outgoingFor(handshake.PurposeReconnect) {
			f.d.m.mu.Lock()
			f.d.m.abandonOutgoing(og.ID, f.now())
			f.d.m.mu.Unlock()
		}
		og, env := f.ownReconnect()
		if f.pinnedTo(handshake.PurposeReconnect, f.ik1()) != 1 {
			t.Fatal("setup: the reconnect is not pinned to ik1")
		}
		last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
		r := f.answer(og, env, f.k0, []*handshake.Rotation{back(f)})
		if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) || f.p.Pending != nil ||
			len(f.p.Epochs) != epochs || f.finOf(r) != nil {
			t.Fatal("the answer linking back took the connection to ik0 or opened an epoch")
		}
		if !f.refusedAncestor() {
			t.Fatal("not refused ancestor_ik")
		}
		if n := len(f.outgoingFor(handshake.PurposeReconnect)); n != 0 {
			t.Fatalf("%d reconnects after the refusal: one pinned to the current key was started again", n)
		}
	})
	t.Run("rekey", func(t *testing.T) {
		f := newIKL(t, "")
		f.rotate(f.cur)
		m := f.d.m
		m.mu.Lock()
		m.dropRekey(f.p.ID)
		m.startRekey(f.p, f.now())
		m.flushThenDrain(context.Background())
		m.mu.Unlock()
		if f.pinnedTo(handshake.PurposeRekey, f.ik1()) != 1 {
			t.Fatal("setup: the rekey is not pinned to ik1")
		}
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
		_, renv, err := pi.Respond(handshake.ResponderConfig{Identity: f.k0.ik, Policy: policyFor(KindConnection),
			CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(), KnownInitiatorIK: m.keys.ik.Public().(ed25519.PublicKey),
			Rotations: []*handshake.Rotation{back(f)}, Now: f.now()})
		if err != nil {
			t.Fatal(err)
		}
		f.deliver(renv, f.stJTI)
		if !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.LastEpochID, last) || f.p.Pending != nil || len(f.p.Epochs) != epochs {
			t.Fatal("the rekey answer linking back took the connection to ik0 or opened an epoch")
		}
		if !f.refusedAncestor() || len(f.outgoingFor(handshake.PurposeRekey)) != 0 {
			t.Fatal("not refused ancestor_ik, or the rekey started again")
		}
	})
}

// An answer kept as fork evidence (§6.6), pinned to ik0, survives the
// rotation (H5 keeps it); its hs.fin under ik0 then suspends the
// connection as fork evidence, not refused as an ancestor key (§3.4.1
// Table B: a fork-evidence answer suspends).
func TestAForkAnswerUnderAnAncestorIKStillSuspends(t *testing.T) {
	f := newIKL(t, "")
	ini := f.initiate(f.p.LastEpochID, f.now(), nil)
	f.deliver(ini.Envelope(), "")
	cur, stJTI := f.cur, f.stJTI
	res := f.respOf(ini)
	if res == nil {
		t.Fatal("not answered")
	}
	f.cur, f.stJTI = cur, stJTI
	f.d.m.mu.Lock()
	n := 0
	for _, aw := range f.d.m.st.Awaiting {
		if aw.Reconnect != nil {
			aw.Reconnect.Fork = true
			n++
		}
	}
	f.d.m.mu.Unlock()
	if n != 1 {
		t.Fatal("setup: no reconnect answer")
	}
	f.rotate(f.cur)
	if f.awaiting() != 1 {
		t.Fatal("the fork answer was not kept at the rotation")
	}
	f.deliver(res.Fin, f.stJTI)
	if f.p.Fork == nil || !f.p.suspended() {
		t.Fatal("the fork answer's hs.fin did not suspend the connection")
	}
	if f.refusedAncestor() {
		t.Fatal("the fork answer's hs.fin was refused as an ancestor key")
	}
}

// hasFeature reports whether the connection recorded name among the
// features it advertised (§10.8).
func (f *ikl) hasFeature(name string) bool {
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	for _, n := range f.p.PeerFeatures {
		if n == name {
			return true
		}
	}
	return false
}

// §3.4.1 Table B, the hs.init column's Ancestor row: the peer is at ik1, and
// an old copy at ik0 starts a reconnect or a rekey, with no links or with
// links leading back from ik1 to ik0. The hs.init is refused ancestor_ik
// (a reconnect also reconnect_refused, §6.6) before anything is minted or
// sent: no hs.resp is deposited, no token is issued, nothing of it is
// recorded (features, an epoch, an awaiting answer), and the connection
// stays at ik1. (Before, it was answered with fresh tokens and only its
// hs.fin was refused.) The same for a grand-ancestor: the peer at ik2 after
// ik0 -> ik1 -> ik2, the old copy at ik0, its back-link ik2 -> ik0.
func TestAnInitLinkingBackToAnAncestorIKNeverFinishes(t *testing.T) {
	for _, purpose := range []handshake.Purpose{handshake.PurposeReconnect, handshake.PurposeRekey} {
		for _, grand := range []bool{false, true} {
			for _, backLink := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/grand=%v/back-link=%v", purpose, grand, backLink), func(t *testing.T) {
					f := newIKL(t, "")
					f.rotate(f.cur)
					now := f.k1
					back := []*handshake.Rotation{rcLink(t, f.k1, f.k0)}
					if grand {
						k2 := rcKey(t, 0x60)
						f.rotateBy(f.cur, rcLink(t, f.k1, k2), k2, 2)
						now = k2
						// One link from ik2 back to ik0: a chain ik2 -> ik1 -> ik0
						// would give ik1 a second successor, which rule C takes
						// first as a rotation conflict.
						back = []*handshake.Rotation{rcLink(t, k2, f.k0)}
					}
					last, epochs := append([]byte(nil), f.p.LastEpochID...), len(f.p.Epochs)
					cfg := handshake.InitiatorConfig{
						Purpose: purpose, Identity: f.k0.ik, StaticKEM: f.k0.kem.Public(), Relay: f.n.addr,
						ResponderIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(),
						Policy: policyFor(KindConnection), Now: f.now(), Features: []string{"zz_init"},
					}
					if backLink {
						cfg.Rotations = back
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
					// Refused once, by its reason (and a reconnect once more as
					// reconnect_refused), not again by a later check.
					if n := len(f.d.audits("drop.peer_key")); n != 1 || !f.refusedAncestor() {
						t.Fatalf("the old copy's hs.init: %d drop.peer_key, ancestor_ik %v; want one ancestor_ik", n, f.refusedAncestor())
					}
					want := 0
					if purpose == handshake.PurposeReconnect {
						want = 1
					}
					n := 0
					for _, a := range f.d.m.Audit() {
						if a.Event == "reconnect_refused" {
							n++
						}
					}
					if n != want {
						t.Fatalf("reconnect_refused audited %d times, want %d", n, want)
					}
					if resp := f.takeFor(func(env *envelope.Envelope) bool {
						return env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(ini.EphKid())
					}); resp != nil {
						t.Fatal("the old copy's hs.init was answered")
					}
					// Nothing was minted: a handshake's tokens live in its awaiting
					// answer (State.Issued only at activation), and there is none.
					if f.awaiting() != 0 || f.hasFeature("zz_init") {
						t.Fatal("the refused hs.init left an awaiting answer or its features")
					}
					if !bytes.Equal(f.p.IK, now.ik.Public().(ed25519.PublicKey)) || !bytes.Equal(f.p.LastEpochID, last) || len(f.p.Epochs) != epochs || f.p.Pending != nil {
						t.Fatal("the old copy's hs.init moved the identity or an epoch")
					}
				})
			}
		}
	}
}
