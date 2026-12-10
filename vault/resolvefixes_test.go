package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// keepIK1 records the conflict of link with the chain the vault follows and
// has the member keep ik1 (connection.rotation.resolve). The lock is held.
func (f *ikl) keepIK1(link *handshake.Rotation) {
	f.t.Helper()
	m := f.d.m
	if !m.rotationConflict(f.p, link, f.now()) || f.p.Conflict == nil {
		f.t.Fatal("setup: no conflict")
	}
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	if _, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(f.ik1())+`"}`)); err != nil || f.p.Conflict != nil {
		f.t.Fatalf("setup: resolve: %v", err)
	}
}

// sentUnder reports whether a session-mode deposit the peer can open with ep
// carries one of the inner ids (every deposit taken is consumed).
func (f *ikl) sentUnder(ep *handshake.Epoch, ids ...string) bool {
	f.t.Helper()
	found := false
	for {
		raw := f.takeFor(func(e *envelope.Envelope) bool { return e.Mode() == envelope.ModeSession })
		if raw == nil {
			return found
		}
		e, err := envelope.Parse(raw)
		if err != nil {
			continue
		}
		if in, err := ep.Open(e); err == nil {
			for _, id := range ids {
				if in.ID == id {
					found = true
				}
			}
		}
	}
}

// §3.4.1 "Epochs at a resolve": a memory-only message (an ephemeral, say a
// location update) sealed under the current epoch before a resolve that
// unseats it is wiped in the resolve's write and never deposited; one the
// drain meets sealed under a held epoch is not deposited either.
func TestResolveDropsMemoryOnlySendsUnderAHeldEpoch(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	kr := m.sessions[f.p.ID]
	seal := func() (string, []byte) {
		in := &envelope.Inner{ID: m.newID(f.now()), Type: "test.note", TS: f.now(), Body: []byte(`{}`)}
		raw, err := m.sealFor(f.p, kr.Current(), in)
		if err != nil {
			m.mu.Unlock()
			t.Fatal(err)
		}
		return in.ID, raw
	}
	before, raw := seal()
	m.volatile = append(m.volatile, &OutboxEntry{ID: before, Op: OpDeposit, PeerID: f.p.ID, RelayURL: f.p.Relay.URL,
		Mailbox: f.p.Relay.Mailbox, Payload: raw, BestEffort: true, Created: f.now(), SealedUnder: curID(kr)})
	late, raw2 := seal()
	f.keepIK1(rcLink(t, f.k0, rcKey(t, 0x30)))
	for _, e := range m.volatile {
		if e.ID == before {
			m.mu.Unlock()
			t.Fatal("the resolve kept a memory-only send sealed under the unseated epoch")
		}
	}
	// One the drain meets (queued just before the resolve's write, say).
	m.volatile = append(m.volatile, &OutboxEntry{ID: late, Op: OpDeposit, PeerID: f.p.ID, RelayURL: f.p.Relay.URL,
		Mailbox: f.p.Relay.Mailbox, Payload: raw2, BestEffort: true, Created: f.now(), SealedUnder: curID(kr)})
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	if f.sentUnder(f.cur, before, late) {
		t.Fatal("a memory-only send sealed under the unseated epoch was deposited")
	}
}

// The resolve re-holds a durable message sealed under the epoch it takes out
// of use: it is held (not dropped), and once the reconnect after the resolve
// lands it is sealed again under the new epoch with the same inner id. A
// memory-only one sealed under the old epoch is still not sent then, with
// another epoch current.
func TestResolveReholdsAndReseals(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	kr := m.sessions[f.p.ID]
	old := curID(kr)
	id := m.sendTo(f.p, "profile.update", []byte(`{}`), f.now())
	vin := &envelope.Inner{ID: m.newID(f.now()), Type: "test.note", TS: f.now(), Body: []byte(`{}`)}
	vraw, err := m.sealFor(f.p, kr.Current(), vin)
	if id == "" || err != nil {
		m.mu.Unlock()
		t.Fatalf("setup: queue: %q %v", id, err)
	}
	f.keepIK1(rcLink(t, f.k0, rcKey(t, 0x30)))
	var held *OutboxEntry
	for _, e := range m.st.Outbox {
		if e.InnerID == id && !e.Done {
			held = e
		}
	}
	m.mu.Unlock()
	if held == nil || held.Held == nil || held.Payload != nil {
		t.Fatalf("the profile.update was not held at the resolve: %+v", held)
	}
	ogs := f.outgoingFor(handshake.PurposeReconnect)
	if len(ogs) != 1 {
		t.Fatalf("%d reconnects after the resolve", len(ogs))
	}
	var env []byte
	m.mu.Lock()
	for _, e := range m.st.Outbox {
		if e.ID == ogs[0].InitOutbox {
			env = append([]byte(nil), e.Payload...)
		}
	}
	m.mu.Unlock()
	fr := f.finOf(f.answer(ogs[0], env, f.k1, nil))
	if fr == nil {
		t.Fatal("the reconnect after the resolve did not land")
	}
	f.off += time.Minute
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	m.mu.Lock()
	m.volatile = append(m.volatile, &OutboxEntry{ID: vin.ID, Op: OpDeposit, PeerID: f.p.ID, RelayURL: f.p.Relay.URL,
		Mailbox: f.p.Relay.Mailbox, Payload: vraw, BestEffort: true, Created: f.now(), SealedUnder: old})
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	got, stale := false, false
	for {
		raw := f.takeFor(func(e *envelope.Envelope) bool { return e.Mode() == envelope.ModeSession })
		if raw == nil {
			break
		}
		e, err := envelope.Parse(raw)
		if err != nil {
			continue
		}
		if in, err := fr.Epoch.Open(e); err == nil && in.ID == id && in.Type == "profile.update" {
			got = true
		}
		if in, err := f.cur.Open(e); err == nil && in.ID == vin.ID {
			stale = true
		}
	}
	if !got {
		t.Fatal("the held profile.update was not sealed again under the new epoch with its inner id")
	}
	if stale {
		t.Fatal("a memory-only send sealed under the unseated epoch went out after another epoch became current")
	}
}

// §3.4.1, the resolve's rewrite of the chain: the vault followed ik0 -> ik1
// -> k2; a second successor ik0 -> kr shows a conflict and the member keeps
// ik1. The chain, the ik and the kem stay at k2 (nothing rolls back), k2 is
// not rejected, and the peer's later rotation from k2 is followed.
func TestResolveKeepsTheFollowedKeptLine(t *testing.T) {
	f := newIKL(t, "")
	k2, k3 := rcKey(t, 0x60), rcKey(t, 0x90)
	f.rotate(f.cur)
	f.rotateBy(f.cur, rcLink(t, f.k1, k2), k2, 2)
	m := f.d.m
	m.mu.Lock()
	f.keepIK1(rcLink(t, f.k0, rcKey(t, 0x30)))
	ik2 := k2.ik.Public().(ed25519.PublicKey)
	if !bytes.Equal(f.p.IK, ik2) || len(f.p.Chain) != 2 || !bytes.Equal(f.p.KEM, k2.kem.Public().Bytes()) || f.p.rejected(ik2) || f.p.rejected(f.ik1()) {
		m.mu.Unlock()
		t.Fatalf("the resolve rolled the kept line back: chain %d", len(f.p.Chain))
	}
	m.mu.Unlock()
	f.rotateBy(f.cur, rcLink(t, k2, k3), k3, 3)
}

// A dropped line that comes back to the kept line (an honest P never signs
// one): no key the member keeps is rejected, and a followed key equal to
// the chosen new_ik fails repeat (0.100.5 §3.4 "The proposed kept chain").
func TestDroppedLineNeverRejectsTheKeptLine(t *testing.T) {
	f := newIKL(t, "")
	kr, k2 := rcKey(t, 0x30), rcKey(t, 0x60)
	chosen := rcLink(t, f.k0, f.k1)
	p := &Peer{IK: k2.ik.Public().(ed25519.PublicKey), Chain: rawLinks(rcLink(t, f.k0, kr), rcLink(t, kr, f.k1), rcLink(t, f.k1, k2)),
		Conflict: &RotationConflict{OldIK: f.ik0(), Statements: rawLinks(rcLink(t, f.k0, kr), chosen)}}
	pl := proposeKept(p, f.ik0(), chosen.Marshal(), chosen)
	if pl.reason != "repeat" {
		t.Fatalf("reason %q, want repeat", pl.reason)
	}
	for _, l := range pl.line {
		if bytes.Equal(l.NewIK, f.ik1()) || bytes.Equal(l.NewIK, f.ik0()) {
			t.Fatal("a kept key was classified rejected")
		}
	}
}

// The marks survive a reload of the state: after the resolve, the state is
// written and read back; a message the copy sends under its epoch is still
// refused rejected_ik, the current epoch is still held, and the dropped
// line's later keys are still rejected.
func TestResolveMarksSurviveAReload(t *testing.T) {
	f := newIKL(t, "")
	kr, kr2 := rcKey(t, 0x30), rcKey(t, 0x50)
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.rotateBy(fr.Epoch, rcLink(t, kr, kr2), kr2, 2)
	m := f.d.m
	m.mu.Lock()
	f.keepIK1(f.r1)
	pt, err := json.Marshal(m.st)
	if err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(pt, &st); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.st = &st
	f.p = m.st.Connections[f.p.ID]
	held := m.currentDemoted(f.p)
	krID := fr.Epoch.ID()
	e := f.p.epochMeta(krID[:])
	m.mu.Unlock()
	if e == nil || !e.Rejected || !held || !f.p.rejected(kr2.ik.Public().(ed25519.PublicKey)) || len(f.p.RejectedLine) != 1 {
		t.Fatalf("the resolve's marks did not survive the reload: %+v held %v", e, held)
	}
	f.off += time.Minute
	f.sendUnder(fr.Epoch, "message.deliver", f.now())
	if !f.refusedWith("rejected_ik") {
		t.Fatal("after the reload a message under the rejected epoch was not refused rejected_ik")
	}
}

// Rule C first under a rejected epoch: the copy sends a second successor of
// ik0 under its rejected epoch; that is evidence of a conflict with the kept
// line, recorded (the connection suspended), not merely refused.
func TestRuleCFirstUnderARejectedEpoch(t *testing.T) {
	f := newIKL(t, "")
	kr := rcKey(t, 0x30)
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.d.m.mu.Lock()
	f.keepIK1(f.r1)
	f.d.m.mu.Unlock()
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	body := strictjson.NewBuilder().Raw("rotation", rcLink(t, f.k0, rcKey(t, 0x90)).Marshal()).Bytes()
	raw, err := fr.Epoch.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: f.now(), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(raw, f.stJTI)
	if f.p.Conflict == nil {
		t.Fatal("a second successor of ik0 under a rejected epoch was not judged by rule C")
	}
}

// A later link of the dropped line (kr -> kr2, recorded at the resolve) that
// comes again is refused rejected_ik (drop.peer_key), not taken as the
// dropped statement itself.
func TestALaterLinkOfTheDroppedLineIsRefusedRejectedIK(t *testing.T) {
	f := newIKL(t, "")
	kr, kr2 := rcKey(t, 0x30), rcKey(t, 0x50)
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.rotateBy(fr.Epoch, rcLink(t, kr, kr2), kr2, 2)
	f.d.m.mu.Lock()
	f.keepIK1(f.r1)
	f.d.m.mu.Unlock()
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	body := strictjson.NewBuilder().Raw("rotation", rcLink(t, kr, kr2).Marshal()).Bytes()
	raw, err := f.cur.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: f.now(), Body: body})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(raw, f.stJTI)
	if !f.refusedWith("rejected_ik") {
		t.Fatal("a later link of the dropped line was not refused rejected_ik")
	}
	if len(f.d.audits("rotation_rejected")) != 0 {
		t.Fatal("a later link of the dropped line took the dropped statement's path")
	}
}

// fork-by-ctx skips an epoch rejected at a resolve: with it in between, a ctx
// naming an earlier epoch is no fork sign.
func TestForkByCtxSkipsARejectedEpoch(t *testing.T) {
	f := newIKL(t, "")
	a, b, c := []byte("epoch a, sixteen"), []byte("epoch b, sixteen"), []byte("epoch c, sixteen")
	for _, rejected := range []bool{false, true} {
		p := &Peer{IK: f.ik1(), Chain: rawLinks(f.r1), LastEpochID: c, Confirmed: c,
			Epochs: []EpochMeta{{ID: a}, {ID: b, Signer: f.ik0(), Rejected: rejected}, {ID: c}}}
		if got := p.forkEpoch(a, nil); got == rejected {
			t.Fatalf("rejected %v: forkEpoch %v", rejected, got)
		}
	}
}

// Carried tokens of an epoch rejected at a resolve are never adopted.
func TestCarriedTokensOfARejectedEpochAreNotUsable(t *testing.T) {
	now := time.Now()
	for _, rejected := range []bool{false, true} {
		id := []byte("epoch a, sixteen")
		p := &Peer{Epochs: []EpochMeta{{ID: id, Rejected: rejected}}}
		c := &CarriedTokens{Epoch: id, Standing: HeldToken{Token: "t", Exp: now.Add(time.Hour)}, Since: now}
		if p.carriedUsable(c, now) == rejected {
			t.Fatalf("rejected %v: usable %v", rejected, !rejected)
		}
	}
}

// No hs.confirm is queued again under a current epoch the resolve unseated.
func TestNoConfirmUnderAnUnseatedEpoch(t *testing.T) {
	for _, unseated := range []bool{false, true} {
		f := newIKL(t, "")
		m := f.d.m
		m.mu.Lock()
		earlier := []byte("an earlier one..")
		f.p.Epochs = append([]EpochMeta{{ID: earlier}}, f.p.Epochs...)
		cur := f.p.epochMeta(f.p.LastEpochID)
		cur.Mine, cur.Unseated = false, unseated
		f.p.Confirmed = earlier
		f.p.ConfirmAt = time.Time{}
		n := 0
		for _, e := range m.st.Outbox {
			if e.Confirm && !e.Done {
				n++
			}
		}
		m.tickConfirm(f.p, f.now())
		after := 0
		for _, e := range m.st.Outbox {
			if e.Confirm && !e.Done {
				after++
			}
		}
		m.mu.Unlock()
		if (after > n) == unseated {
			t.Fatalf("unseated %v: hs.confirm queued %v", unseated, after > n)
		}
	}
}

// A current epoch signed by a kept key after the split (ik1 here, the vault
// having followed ik0 -> ik1 -> k2) is neither rejected nor unseated: only
// one signed by the conflict's old_ik or an ancestor of it is.
func TestResolveLeavesAKeptLineEpochSeated(t *testing.T) {
	f := newIKL(t, "")
	f.rotate(f.cur)
	f.rotateBy(f.cur, rcLink(t, f.k1, rcKey(t, 0x60)), rcKey(t, 0x60), 2)
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := f.p.epochMeta(f.p.LastEpochID)
	cur.Signer = append([]byte(nil), f.ik1()...) // as if established after P's first rotation
	f.keepIK1(rcLink(t, f.k0, rcKey(t, 0x30)))
	if cur := f.p.epochMeta(f.p.LastEpochID); cur.Unseated || cur.Rejected || m.currentDemoted(f.p) {
		t.Fatalf("a kept-line epoch was taken out of use at the resolve: %+v", cur)
	}
}

// The unseated mark survives a reload of the state.
func TestUnseatedSurvivesAReload(t *testing.T) {
	f := newIKL(t, "")
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	pt, err := json.Marshal(m.st)
	if err != nil {
		t.Fatal(err)
	}
	var st State
	if err := json.Unmarshal(pt, &st); err != nil {
		t.Fatal(err)
	}
	m.st = &st
	f.p = m.st.Connections[f.p.ID]
	if e := f.p.epochMeta(f.p.LastEpochID); e == nil || !e.Unseated || !m.currentDemoted(f.p) {
		t.Fatalf("the unseated mark did not survive the reload: %+v", e)
	}
}

// A demoted current epoch is never rekeyed either (the held rule): Q
// reconnects after a demotion instead.
func TestNoRekeyUnderADemotedEpoch(t *testing.T) {
	f := newIKL(t, "")
	m := f.d.m
	m.mu.Lock()
	m.dropRekey(f.p.ID)
	f.p.epochMeta(f.p.LastEpochID).Demoted = true
	m.startRekey(f.p, f.now())
	m.mu.Unlock()
	if n := len(f.outgoingFor(handshake.PurposeRekey)); n != 0 {
		t.Fatalf("%d rekeys started under a demoted epoch", n)
	}
}

// A conflict of seen links (no followed link for its old_ik): the vault
// follows ik0 -> ik1, has seen ik1 -> a, then ik1 -> b arrives and the
// member keeps a. The whole chain stays, the kept link is appended, and the
// current epoch, signed by ik0 (before the split), is unseated.
func TestResolveOfSeenLinksKeepsTheChain(t *testing.T) {
	f := newIKL(t, "")
	a, b := rcKey(t, 0x60), rcKey(t, 0x90)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, a).Marshal())
	if !m.rotationConflict(f.p, rcLink(t, f.k1, b), f.now()) || f.p.Conflict == nil {
		t.Fatal("setup: no conflict")
	}
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	aik := a.ik.Public().(ed25519.PublicKey)
	if _, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(aik)+`"}`)); err != nil {
		t.Fatal(err)
	}
	if len(f.p.Chain) != 2 || !bytes.Equal(f.p.IK, aik) || !f.p.ancestor(f.ik0()) {
		t.Fatalf("the resolve of seen links dropped the chain: %d links", len(f.p.Chain))
	}
	if e := f.p.epochMeta(f.p.LastEpochID); e == nil || !e.Unseated || !m.currentDemoted(f.p) {
		t.Fatalf("the epoch from before the split was not unseated: %+v", e)
	}
}

// rotateUnder has the peer send identity.rotate carrying link under ep.
func (f *ikl) rotateUnder(ep *handshake.Epoch, link *handshake.Rotation) {
	f.t.Helper()
	f.off += time.Minute
	id, _ := envelope.NewULID(f.now())
	body := strictjson.NewBuilder().Raw("rotation", link.Marshal()).Bytes()
	raw, err := ep.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: f.now(), Body: body})
	if err != nil {
		f.t.Fatal(err)
	}
	f.deliver(raw, f.stJTI)
}

// The dropped copy cannot come back through a link it showed while the
// connection was suspended: Q follows ik0 -> kr (the copy), the real
// ik0 -> ik1 shows the conflict, and while suspended the copy sends kr -> y,
// which rule C keeps as seen. At the resolve (ik1 kept) y is rejected too
// and the link leaves the seen links; two successors of y the copy sends
// later are refused rejected_ik, never a new conflict whose resolve could
// hand the connection to the copy.
func TestResolveRejectsTheSeenDroppedLine(t *testing.T) {
	f := newIKL(t, "")
	kr, y, z1, z2 := rcKey(t, 0x30), rcKey(t, 0x50), rcKey(t, 0x60), rcKey(t, 0x90)
	og, env := f.ownReconnect()
	fr := f.finOf(f.answer(og, env, kr, []*handshake.Rotation{rcLink(t, f.k0, kr)}))
	if fr == nil {
		t.Fatal("setup: the reconnect to kr was not followed")
	}
	f.sendUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	m := f.d.m
	m.mu.Lock()
	if !m.rotationConflict(f.p, f.r1, f.now()) || f.p.Conflict == nil {
		m.mu.Unlock()
		t.Fatal("setup: no conflict")
	}
	m.mu.Unlock()
	f.rotateUnder(fr.Epoch, rcLink(t, kr, y))
	yik := y.ik.Public().(ed25519.PublicKey)
	m.mu.Lock()
	f.p.Seen = append(f.p.Seen, rcLink(t, kr, f.k1).Marshal()) // back to the kept line (an honest P never signs it)
	f.p.Seen = append(f.p.Seen, rcLink(t, kr, f.k0).Marshal()) // back below the kept tip
	w := rcKey(t, 0xb0)
	f.p.Seen = append([]json.RawMessage{rcLink(t, y, w).Marshal()}, f.p.Seen...) // two hops on, listed before kr -> y
	seen := len(f.p.Seen)
	s := m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	if _, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(f.ik1())+`"}`)); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	rejected, left := f.p.rejected(yik), len(f.p.Seen)
	m.mu.Unlock()
	if f.p.rejected(f.ik1()) || f.p.rejected(f.ik0()) {
		t.Fatal("a seen link back to the kept line rejected a kept key")
	}
	if !f.p.rejected(w.ik.Public().(ed25519.PublicKey)) {
		t.Fatal("a seen key two hops past the dropped key was not rejected")
	}
	if seen == 0 || !rejected || left >= seen {
		t.Fatalf("the seen link kr -> y was not rejected at the resolve: seen %d -> %d, y rejected %v", seen, left, rejected)
	}
	f.rotateUnder(fr.Epoch, rcLink(t, y, z1))
	f.rotateUnder(fr.Epoch, rcLink(t, y, z2))
	if f.p.Conflict != nil || !bytes.Equal(f.p.IK, f.ik1()) || !f.refusedWith("rejected_ik") {
		t.Fatal("two successors of a rejected seen key made a new conflict")
	}
}

// The resolve of a conflict on a key the vault has only seen: chain
// ik0 -> ik1 (the current epoch signed by ik1), seen ik1 -> x and x -> a,
// then x -> b. Keeping a splices ik1 -> x in before x -> a, so ik1 stays an
// ancestor and its epoch (whose keys the copy holding x has) is unseated.
// With no seen path from ik1 to x, the resolve is refused and the
// suspension kept.
func TestResolveSplicesTheSeenPath(t *testing.T) {
	for _, c := range []string{"path", "gap", "fork"} {
		gap := c != "path"
		f := newIKL(t, "")
		x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
		f.rotate(f.cur)
		m := f.d.m
		m.mu.Lock()
		cur := f.p.epochMeta(f.p.LastEpochID)
		cur.Signer = append([]byte(nil), f.ik1()...)
		if c == "fork" {
			f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, rcKey(t, 0xa0)).Marshal()) // first: a fork on the way to x
		}
		if c != "gap" {
			f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal())
		}
		f.p.Seen = append(f.p.Seen, rcLink(t, x, a).Marshal())
		if !m.rotationConflict(f.p, rcLink(t, x, b), f.now()) || f.p.Conflict == nil {
			m.mu.Unlock()
			t.Fatal("setup: no conflict")
		}
		s := m.session(f.now())
		s.from = PeerInfo{ID: "app1", Kind: KindApp}
		aik := a.ik.Public().(ed25519.PublicKey)
		seenBefore, rejBefore := len(f.p.Seen), len(f.p.Rejected)+len(f.p.RejectedLine)
		_, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(aik)+`"}`))
		chain, ik, conflict, anc := len(f.p.Chain), f.p.IK, f.p.Conflict, f.p.ancestor(f.ik1())
		seenAfter, rejAfter := len(f.p.Seen), len(f.p.Rejected)+len(f.p.RejectedLine)
		unseated := f.p.epochMeta(f.p.LastEpochID).Unseated
		m.mu.Unlock()
		if gap {
			if err == nil || conflict == nil || chain != 1 || !bytes.Equal(ik, f.ik1()) || seenAfter != seenBefore || rejAfter != rejBefore {
				t.Fatalf("a resolve with a gap was not refused: %v", err)
			}
			continue
		}
		if err != nil || chain != 3 || !bytes.Equal(ik, aik) || !anc || !unseated || seenAfter != seenBefore-2 {
			t.Fatalf("the seen path was not spliced: chain %d, ancestor %v, unseated %v, %v", chain, anc, unseated, err)
		}
	}
}

// A memory-only send records the epoch it was sealed under, at both
// producers: deposited while that epoch is usable, not once it is held. An
// entry for a connection with no epoch recorded is never deposited.
func TestMemoryOnlySendsRecordTheirEpoch(t *testing.T) {
	for _, via := range []string{"sendWith", "depositOnce", "response"} {
		for _, held := range []bool{false, true} {
			f := newIKL(t, "")
			m := f.d.m
			m.mu.Lock()
			var id string
			if via == "sendWith" {
				id = m.sendWith(f.p, "test.note", []byte(`{}`), SendOptions{MemoryOnly: true}, f.now())
			} else if via == "depositOnce" {
				in := &envelope.Inner{ID: m.newID(f.now()), Type: "test.note", TS: f.now(), Body: []byte(`{}`)}
				id = in.ID
				m.depositOnce(f.p, in)
			} else {
				req := &envelope.Inner{ID: m.newID(f.now()), Type: "test.note", TS: f.now(), Body: []byte(`{}`)}
				out := &envelope.Inner{Type: "test.note", Re: req.ID, Status: envelope.StatusOK, Body: []byte(`{}`)}
				m.sendResponse(f.p, req, volatileKey, out, f.now())
				id = out.ID
			}
			if id == "" || len(m.volatile) != 1 {
				m.mu.Unlock()
				t.Fatalf("%s: setup: nothing queued (%d)", via, len(m.volatile))
			}
			if held {
				kr := m.sessions[f.p.ID]
				f.p.epochMeta(curID(kr)).Unseated = true
			}
			m.flushThenDrain(context.Background())
			m.mu.Unlock()
			if got := f.sentUnder(f.cur, id); got == held {
				t.Fatalf("%s held %v: deposited %v", via, held, got)
			}
		}
	}
	f := newIKL(t, "")
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.volatileHeld(&OutboxEntry{PeerID: f.p.ID}) {
		t.Fatal("a connection's memory-only entry with no epoch recorded is not held")
	}
	if !m.volatileHeld(&OutboxEntry{PeerID: f.p.ID, SealedUnder: []byte("an epoch gone...")}) {
		t.Fatal("a connection's memory-only entry sealed under an epoch with no record is not held")
	}
	kr := m.sessions[f.p.ID]
	id := curID(kr)
	var keep []EpochMeta
	for _, e := range f.p.Epochs {
		if !bytes.Equal(e.ID, id) {
			keep = append(keep, e)
		}
	}
	f.p.Epochs = keep
	if m.volatileHeld(&OutboxEntry{PeerID: f.p.ID, SealedUnder: id}) {
		t.Fatal("the current epoch with no record (a state from before records) held its memory-only sends")
	}
}

// The kept chain is checked before anything is written: a resolve whose
// kept chain comes back to a key it passed (a rollback), or reaches a key
// already rejected, is refused (not_found), the suspension kept and
// nothing changed.
func TestResolveRefusesAnUnsoundKeptChain(t *testing.T) {
	for _, c := range []string{"rollback by a seen path", "kept key rejected", "rollback in the suffix"} {
		t.Run(c, func(t *testing.T) {
			f := newIKL(t, "")
			x, b, kr := rcKey(t, 0x30), rcKey(t, 0x90), rcKey(t, 0x50)
			m := f.d.m
			var link *handshake.Rotation
			var want []byte
			switch c {
			case "rollback by a seen path":
				f.rotate(f.cur)
				m.mu.Lock()
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal(), rcLink(t, x, f.k0).Marshal())
				link, want = rcLink(t, x, b), f.ik0()
			case "kept key rejected":
				f.rotate(f.cur)
				m.mu.Lock()
				a := rcKey(t, 0x60)
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal(), rcLink(t, x, a).Marshal())
				f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik0(), NewIK: a.ik.Public().(ed25519.PublicKey)})
				link, want = rcLink(t, x, b), a.ik.Public().(ed25519.PublicKey)
			default:
				m.mu.Lock()
				f.p.Chain = rawLinks(rcLink(t, f.k0, kr), rcLink(t, kr, f.k1), rcLink(t, f.k1, f.k0))
				link, want = f.r1, f.ik1()
			}
			if !m.rotationConflict(f.p, link, f.now()) || f.p.Conflict == nil {
				m.mu.Unlock()
				t.Fatal("setup: no conflict")
			}
			chain, rej, seen, ik := len(f.p.Chain), len(f.p.Rejected)+len(f.p.RejectedLine), len(f.p.Seen), append([]byte(nil), f.p.IK...)
			s := m.session(f.now())
			s.from = PeerInfo{ID: "app1", Kind: KindApp}
			_, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(want)+`"}`))
			same := len(f.p.Chain) == chain && len(f.p.Rejected)+len(f.p.RejectedLine) == rej && len(f.p.Seen) == seen && bytes.Equal(f.p.IK, ik)
			conflict := f.p.Conflict != nil
			m.mu.Unlock()
			if err == nil || !conflict || !same {
				t.Fatalf("not refused with nothing changed: err %v, conflict %v, unchanged %v", err, conflict, same)
			}
		})
	}
}

// admissible names the first failing step: a gap no_path, a key twice
// repeat, a rejected key rejected.
func TestAdmissibleReasons(t *testing.T) {
	k0, k1, k2, k3 := rcKey(t, 0x70), rcKey(t, 0x20), rcKey(t, 0x30), rcKey(t, 0x60)
	pub := func(k rcKeys) []byte { return k.ik.Public().(ed25519.PublicKey) }
	for _, c := range []struct {
		name  string
		chain []json.RawMessage
		rej   keySet
		want  string
	}{
		{"sound", rawLinks(rcLink(t, k0, k1), rcLink(t, k1, k2)), nil, ""},
		{"gap", rawLinks(rcLink(t, k0, k1), rcLink(t, k2, k3)), nil, "no_path"},
		{"repeat", rawLinks(rcLink(t, k0, k1), rcLink(t, k1, k0)), nil, "repeat"},
		{"rejected", rawLinks(rcLink(t, k0, k1), rcLink(t, k1, k2)), keySet{pub(k2)}, "rejected"},
		{"rejected first", rawLinks(rcLink(t, k0, k1)), keySet{pub(k0)}, "rejected"},
		{"gap before rejected", rawLinks(rcLink(t, k0, k1), rcLink(t, k2, k3)), keySet{pub(k3)}, "no_path"},
	} {
		if got := admissible(c.chain, c.rej); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
