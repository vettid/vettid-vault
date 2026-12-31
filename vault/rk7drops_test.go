package vault

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §3.4.2 RK7, "a message Q has accepted" (owner decision a, GC #26996):
// accepted once it opens under the epoch and passes Tables A and B. A
// message Table A refuses closes nothing; a rekey hs.init that passed
// both and is then dropped by the rekey's own rules (not answered) still
// counts.

// A Table A refusal closes nothing, across a chain K0 -> K1 -> K2: a
// message from K1 under the epoch of K0's hs.confirm, deposited after
// K1's own cut-off, is refused superseded_relay, and K0's hs.confirm
// still passes and confirms.
func TestRK7TableARefusalClosesNothing(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	confirm, note := f.rk7Confirm() // K0's cut-off at rkCut, side 0 at K1; the note at rk-0700
	k1, k2 := rkKey(0xa7), rkKey(0xa8)
	f.do(0, func(m *Manager, p *Peer) {
		m.relayAt, m.msgID = f.clk, "rk-0650" // K1's cut-off, before the note
		if err := m.followRelayLinks(p, []*handshake.RelayLink{rkLink(t, k1, k2)}, rkAddr(k2), nil); err != nil {
			t.Fatal(err)
		}
	})
	p := f.p(0)
	if !suite.EqualPublic(p.Relay.PK, rkPub(k2)) || p.relayIndex(f.pk(1)) != 0 || p.relayIndex(rkPub(k1)) != 1 {
		t.Fatal("setup: side 0 is not at K2 with K0 and K1 earlier")
	}
	note.Sender = relayauth.EncodeKey(rkPub(k1)) // from K1, after its cut-off
	f.process(0, note)
	if f.superseded() != 1 {
		t.Fatalf("setup: the note from K1 was not refused by Table A (%d refused)", f.superseded())
	}
	if n := len(f.p(0).RelayClosures); n != 0 {
		t.Fatalf("a message Table A refused was recorded as accepted (%d closures)", n)
	}
	f.process(0, confirm)
	if f.superseded() != 1 || f.p(0).Pending != nil {
		t.Fatal("K0's hs.confirm did not pass and confirm after a message from K1 that Table A refused")
	}
}

// rk7Closes reports whether side 0's RK7 records close the pass of an
// hs.confirm under epoch id from sender.
func (f *r29Fx) rk7Closes(id []byte, sender ed25519.PublicKey) bool {
	f.t.Helper()
	p := f.p(0)
	e := p.epochMeta(id)
	if e == nil {
		f.t.Fatal("setup: no such epoch at side 0")
	}
	return p.rk7Closed(id, e.EstAt, e.EstMsg, sender, false)
}

// rk7Init queues side 1's rekey hs.init under its current epoch, made at
// at past the rekey block (as in TestR29CrossingRekeyWhilePendingDropped),
// whose relay is K' (rkKey(0xa7)), as one deposited with K' carries; it
// returns its th1.
func (f *r29Fx) rk7Init(at time.Time) (th1 [32]byte) {
	f.t.Helper()
	f.do(1, func(m *Manager, p *Peer) {
		ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeRekey, Identity: m.keys.ik,
			StaticKEM: m.keys.kem.Public(), Relay: rkAddr(rkKey(0xa7)), ResponderIK: p.IK, ResponderRelayKey: p.Relay.PK,
			Current: m.sessions[p.ID].Current(), Policy: policyFor(p.Kind), Now: at})
		if err != nil {
			f.t.Fatal(err)
		}
		th1 = ini.Th1()
		m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: ini.Envelope()}, f.clk)
	})
	return th1
}

// rk7Recorded reports whether side 0 keeps an RK7 record of a message from
// key accepted under epoch id (the message's own epoch, not a later one,
// which would close the pass as well).
func (f *r29Fx) rk7Recorded(id []byte, key ed25519.PublicKey) bool {
	for _, r := range f.p(0).RelayClosures {
		if bytes.Equal(r.Epoch, id) && suite.EqualPublic(r.Key, key) {
			return true
		}
	}
	return false
}

// rk7FromK1 makes side 0 follow side 1 from K to K' (rkKey(0xa7)) with
// no RK6, and turns msg into a deposit with K' (later than K).
func (f *r29Fx) rk7FromK1(msg *Message) {
	f.t.Helper()
	kp := rkKey(0xa7)
	f.rkFollowTo(kp)
	if !suite.EqualPublic(f.p(0).Relay.PK, rkPub(kp)) {
		f.t.Fatal("setup: side 0 did not follow")
	}
	msg.Sender = relayauth.EncodeKey(rkPub(kp))
}

// rekey_init_replayed counts: a rekey hs.init from K' that side 0 has
// answered already (marked, as for the first copy of one I re-deposits
// after a crash; that copy's own record is left out, so only the copy
// judged here can close anything) is dropped as replayed and closes K's
// pass under its epoch.
func TestRK7ReplayedRekeyInitCloses(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	id := f.m(0).sessions[f.id[0]].Current().ID()
	th1 := f.rk7Init(f.clk)
	dup := f.rkTake(kHSInit, "rk-0900")
	f.rk7FromK1(&dup)
	f.do(0, func(m *Manager, p *Peer) { m.markInit(AcctContent, p.ID, th1, f.clk) })
	if f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("setup: K's pass is already closed")
	}
	n, a := f.answerCount(0), f.auditCount(0, "rekey_init_replayed")
	f.process(0, dup)
	if f.auditCount(0, "rekey_init_replayed") != a+1 || f.answerCount(0) != n {
		t.Fatal("setup: the copy from K' was not dropped as replayed")
	}
	if !f.rk7Recorded(id[:], rkPub(rkKey(0xa7))) || !f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("a replayed rekey hs.init from K' did not close K's pass under its epoch")
	}
}

// The crossing drop counts: side 0 holds a pending epoch, and side 1's
// rekey under the current epoch, with a ts not later than the hs.resp
// side 0 processed, deposited with K', is dropped rekey_crossing_pending
// and closes K's pass under the current epoch.
func TestRK7CrossingRekeyInitCloses(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	id := f.m(0).sessions[f.id[0]].Current().ID()
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.rk7Init(f.clk.Add(-time.Second))
	f.deliver(1, 0, kHSResp)
	cross := f.rkTake(kHSInit, "rk-0900")
	f.rk7FromK1(&cross)
	if f.p(0).Pending == nil || f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("setup: side 0 holds no pending epoch, or K's pass is already closed")
	}
	a := f.auditCount(0, "rekey_crossing_pending")
	f.process(0, cross)
	if f.auditCount(0, "rekey_crossing_pending") != a+1 || f.p(0).Pending == nil {
		t.Fatal("setup: the crossing rekey from K' was not dropped")
	}
	if !f.rk7Recorded(id[:], rkPub(rkKey(0xa7))) || !f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("a crossing rekey hs.init from K' did not close K's pass under the current epoch")
	}
}

// rekey_not_current_epoch counts: side 1's rekey hs.init under the epoch
// before a completed rekey (made then, delivered after it), deposited
// with K', is not answered and closes K's pass under that epoch.
func TestRK7NotCurrentEpochRekeyInitCloses(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	id := f.m(0).sessions[f.id[0]].Current().ID()
	f.rk7Init(f.clk)
	old := f.rkTake(kHSInit, "rk-0900")
	f.rekey(0)
	if f.deliver(0, 1, kHSInit) != 1 || f.deliver(1, 0, kHSResp) != 1 || f.deliver(0, 1, kHSFin) != 1 || f.deliver(1, 0, kConfirm) != 1 {
		t.Fatal("setup: no rekey")
	}
	if cur := f.m(0).sessions[f.id[0]].Current().ID(); cur == id || f.p(0).Pending != nil {
		t.Fatal("setup: side 0 did not move to the new epoch")
	}
	f.rk7FromK1(&old)
	if f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("setup: K's pass is already closed")
	}
	n, a := f.answerCount(0), f.auditCount(0, "rekey_not_current_epoch")
	f.process(0, old)
	if f.auditCount(0, "rekey_not_current_epoch") != a+1 || f.answerCount(0) != n {
		t.Fatal("setup: the rekey under the earlier epoch was not dropped rekey_not_current_epoch")
	}
	if !f.rk7Recorded(id[:], rkPub(rkKey(0xa7))) || !f.rk7Closes(id[:], f.pk(1)) {
		t.Fatal("a rekey hs.init from K' under a non-current epoch did not close K's pass under it")
	}
}
