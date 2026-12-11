package vault

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// freeOldKey leaves nothing keeping old key 0 but what a test then sets:
// every recipient acknowledged, nothing to deposit, its collects ended and
// the telling queued.
func freeOldKey(t *testing.T, fx *rotFx) {
	t.Helper()
	fx.drain()
	fx.ackAll()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			e.Done = true
		}
		m.st.PendingUnlink = nil
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped, m.st.Relay.Old[i].Collect.TellingDue = m.now(), false
		}
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
	})
}

func oldKeys(fx *rotFx) (n int) {
	fx.do(func(m *Manager) { n = len(m.st.Relay.Old) })
	return n
}

func tickNow(fx *rotFx) {
	fx.do(func(m *Manager) { m.s1Tick(m.now()) })
}

// A vault with devices only: a device still in S1, its old mailbox past
// its collects' stop, keeps the key by its record alone.
func TestOldKeyKeptByARecipientAlone(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	freeOldKey(t, fx)
	fx.do(func(m *Manager) {
		delete(m.st.Connections, fx.connID())
		delete(m.st.Relay.Recipients, fx.connID())
		m.st.Relay.Recipients["dev1"] = &RelayRecipient{KeyFor: encodeRelayKey(pubOf(m.keys.oldRelay[0])), S1Since: m.now()}
	})
	tickNow(fx)
	if oldKeys(fx) != 1 {
		t.Fatal("deleted while a device in S1 names it")
	}
	fx.do(func(m *Manager) { m.st.Relay.Recipients["dev1"].Stale = true })
	tickNow(fx)
	if oldKeys(fx) != 0 {
		t.Fatal("kept once the device's S1 ended")
	}
}

// An undone deposit on the peer's standing token for the old key keeps it.
func TestOldKeyKeptByAStandingToken(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	freeOldKey(t, fx)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-keep")
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "on-standing", Op: OpDeposit, PeerID: c})
	})
	tickNow(fx)
	if oldKeys(fx) != 1 {
		t.Fatal("deleted while a deposit on the standing token would be signed with it")
	}
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			e.Done = true
		}
	})
	tickNow(fx)
	if oldKeys(fx) != 0 {
		t.Fatal("kept once nothing was left to deposit")
	}
}

// Two old keys, the newer kept: only the older goes, and the newer stays
// with its index (key, seed, record).
func TestOldKeyTwoKeysTheNewerKept(t *testing.T) {
	fx := newRotFx(t)
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
	}
	freeOldKey(t, fx)
	var newer string
	fx.do(func(m *Manager) {
		if len(m.st.Relay.Old) != 2 {
			t.Fatalf("setup: %d old keys", len(m.st.Relay.Old))
		}
		newer = encodeRelayKey(pubOf(m.keys.oldRelay[1]))
		m.st.Relay.Recipients["dev1"] = &RelayRecipient{KeyFor: newer, S1Since: m.now()}
	})
	tickNow(fx)
	fx.do(func(m *Manager) {
		if len(m.st.Relay.Old) != 1 || len(m.keys.oldRelay) != 1 {
			t.Fatalf("%d old keys left, want the newer one", len(m.st.Relay.Old))
		}
		if encodeRelayKey(pubOf(m.keys.oldRelay[0])) != newer {
			t.Fatal("the key kept is not the newer one")
		}
		if m.ownKeyRank(newer) != 2 || m.ownKeyRank(m.ownRelaySub()) != 3 {
			t.Fatal("the keys left lost their rotation numbers at the older key's deletion")
		}
	})
}

// Devices only, the telling not queued: nothing waits for it (no peer
// vault), so the key goes.
func TestOldKeyDevicesOnlyIgnoreTheTelling(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	freeOldKey(t, fx)
	fx.do(func(m *Manager) {
		delete(m.st.Connections, fx.connID())
		delete(m.st.Relay.Recipients, fx.connID())
		m.st.Relay.Old[0].Collect.TellingDue = true
	})
	tickNow(fx)
	if oldKeys(fx) != 0 {
		t.Fatal("a vault with devices only kept its key for a telling no one needs")
	}
}

// Nothing is deleted while the vault's own deletion runs, and a nil
// record or an index past the keys keeps (or skips) rather than panics.
func TestOldKeyGuards(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	freeOldKey(t, fx)
	fx.do(func(m *Manager) {
		m.st.Deleting = &Deletion{}
		m.deleteOldKeys(m.now())
		if len(m.st.Relay.Old) != 1 {
			t.Fatal("an old key deleted while the vault's deletion runs")
		}
		m.st.Deleting = nil
		m.st.Relay.Recipients["nil-rec"] = nil
		if !m.oldKeyKept(len(m.keys.oldRelay), m.now()) {
			t.Fatal("an index past the keys is not kept")
		}
		m.deleteOldKeys(m.now())
		if len(m.st.Relay.Old) != 0 {
			t.Fatal("a nil record kept the key")
		}
	})
}

// A panicked vault ticks nothing.
func TestS1TickNotWhenPanicked(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		m.panicErr.Store(&PanicError{Type: "test"})
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		m.panicErr.Store(nil)
		if m.st.Relay.Recipients["dev1"].Stale || m.peer("dev1").State == PeerStale {
			t.Fatal("S1 ended in a panicked vault")
		}
	})
}

// The scaled 30 days: a connection's run and a device's time, each at the
// scaled bound and not before; exactly at it is the end.
func TestS1ScaledThirtyDays(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	t0 := s1Rec(t, fx, c)
	s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		m.opt.TimeScale = 24 // 30 days in 30 hours
		m.s1Tick(t0.Add(30*time.Hour - time.Minute))
		if m.peer(c).State == PeerStale || m.peer("dev1").State == PeerStale {
			t.Fatal("stale before the scaled 30 days")
		}
		m.s1Tick(t0.Add(30 * time.Hour))
		if m.peer(c).State != PeerStale {
			t.Fatal("a connection not stale at the scaled 30 days of its clock")
		}
		if m.peer("dev1").State != PeerStale {
			t.Fatal("a device not stale at the scaled 30 days")
		}
	})
}

// A connection whose clock reaches exactly 30 days ends.
func TestS1ConnectionAtExactlyThirtyDays(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.S1Run, rec.S1At = S1Stale, m.now()
		if !m.s1Ended(m.peer(c), rec, m.now()) {
			t.Fatal("a clock at exactly 30 days did not end S1")
		}
		rec.S1Run = S1Stale - time.Second
		if m.s1Ended(m.peer(c), rec, m.now()) {
			t.Fatal("ended a second before 30 days")
		}
	})
}

// A record whose S1 ended is not ticked again: its clock stays, nothing
// is marked or audited a second time.
func TestS1StaleRecordNotTickedAgain(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		rec := m.st.Relay.Recipients["dev1"]
		if !rec.Stale {
			t.Fatal("setup: not stale")
		}
		at, audits := rec.S1At, len(m.st.Audit)
		m.s1Tick(t0.Add(40 * 24 * time.Hour))
		if !rec.S1At.Equal(at) || len(m.st.Audit) != audits {
			t.Fatal("a stale record was ticked again")
		}
	})
}

// A device not active at S1's end keeps its state; its record ends S1.
func TestS1InactiveDeviceNotMadeStale(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		p := m.peer("dev1")
		p.State = PeerPending
		audits := len(m.st.Audit)
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		if p.State != PeerPending {
			t.Fatalf("an inactive device's state became %v", p.State)
		}
		if !m.st.Relay.Recipients["dev1"].Stale || len(m.st.Audit) != audits {
			t.Fatal("the record did not end S1, or a device_stale was audited")
		}
	})
}

// At the next rotation's restart the record's own later message is kept
// over an earlier activity.
func TestS1RestartKeepsTheRecordsLaterMessage(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.ackKey("dev1")
	var heard time.Time
	fx.do(func(m *Manager) {
		heard = m.now().Add(-time.Hour).Truncate(time.Minute)
		m.st.Relay.Recipients["dev1"].LastAuth = heard
		m.peer("dev1").LastActiveAt = heard.Add(-48 * time.Hour)
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if got := m.st.Relay.Recipients["dev1"].LastAuth; !got.Equal(heard) {
			t.Fatalf("the restarted S1's last message %v, want the record's %v", got, heard)
		}
	})
}

// A full batch is not a drain, even with every mailbox collected to its end.
func TestS1NotDrainedOnAFullBatch(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.s1Drained = false })
	if err := fx.m.ProcessBatch(context.Background(), &fakeCollector{}, waiting(MaxBatch, fx.m.now(), "full")); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if m.s1Drained {
			t.Fatal("a full batch read as drained")
		}
	})
}

// A token for an earlier key never replaces one held for the current key,
// where a token naming an earlier key can be offered: a standing token,
// a carried reconnect token adopted.
func TestReplacesHeldTokCallSites(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 5*24*time.Hour, "cs-cur")
		old := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 20*24*time.Hour, "cs-old")
		p.Standing = cur
		m.offerStanding(p, old, "issued", m.now())
		if p.Standing.Token != cur.Token {
			t.Error("offerStanding: an earlier key's token replaced the current one's")
		}
		rcur := fx.peerTok(m, c, pubOf(m.keys.relay), 5*24*time.Hour, "cs-rcur")
		rold := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 20*24*time.Hour, "cs-rold")
		p.Reconnect = rcur
		// storeIssuedTo is the third site: it takes only a token naming the
		// current key (heldTokenFrom), so the stricter rule cannot differ there.
		m.adoptHeld(p, TokReconnect, &p.Reconnect, rold)
		if p.Reconnect.Token != rcur.Token {
			t.Error("adoptHeld: an earlier key's carried token replaced the current one's")
		}
	})
}

// The no-links check comes before a pending epoch is abandoned: a
// reconnect that cannot start leaves it as it was.
func TestRK8NoLinksKeepsThePendingEpoch(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 100*24*time.Hour, "rc-pend")
		if len(p.LastEpochID) == 0 {
			e := m.sessions[c].Current().ID()
			p.LastEpochID = e[:]
		}
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == c {
				m.abandonOutgoing(k, m.now())
			}
		}
		pend := &PendingEpoch{Purpose: handshake.PurposeRekey, FinAt: m.now()}
		p.Pending = pend
		m.st.Relay.OwnLinks = nil
		m.startReconnect(p, m.now())
		if p.Pending != pend {
			t.Fatal("a reconnect that could not start abandoned the pending epoch")
		}
	})
}

func auditedFx(fx *rotFx, event string) (found bool) {
	fx.do(func(m *Manager) {
		for _, a := range m.st.Audit {
			found = found || a.Event == event
		}
	})
	return found
}

// queueOn queues a deposit to connection c on tok, out of S1 (nothing
// holds it before its deposit), and returns it.
func queueOn(t *testing.T, fx *rotFx, mk func(m *Manager, p *Peer) *OutboxEntry) *OutboxEntry {
	t.Helper()
	c := fx.connID()
	var e *OutboxEntry
	fx.do(func(m *Manager) {
		e = mk(m, m.peer(c))
		m.queueDeposit(e, m.now())
	})
	return e
}

func outOfS1(t *testing.T) *rotFx {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.ackKey(fx.connID())
	fx.quiet() // only the test's own drains (relays6_test.go)
	return fx
}

// A member's message on a token bound to a key the vault does not hold is
// not deposited with another key, and is said not delivered (§8.3).
func TestDepositOnADeletedKeyEnds(t *testing.T) {
	fx := outOfS1(t)
	e := queueOn(t, fx, func(m *Manager, p *Peer) *OutboxEntry {
		return &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("x"),
			Type: "message", Token: rkTok(t, rkKey(0x76), rkPub(rkKey(0x5e)), m.now().Add(time.Hour), "gone-tok")}
	})
	if got := fx.depositedIDs(fx.drain); got[e.ID] {
		t.Fatal("a deposit on a token for a deleted key was made with another key")
	}
	fx.do(func(m *Manager) {
		if !e.Done {
			t.Fatal("the entry did not end")
		}
	})
	if !auditedFx(fx, "undelivered_key_gone") {
		t.Fatal("a member's message ended without being said not delivered")
	}
}

// Upkeep (not a member's message) on such a token ends with an audit, its
// held plaintext wiped.
func TestDepositOnADeletedKeyUpkeepEnds(t *testing.T) {
	fx := outOfS1(t)
	held := []byte("held plaintext")
	fx.do(func(m *Manager) {
		p := m.peer(fx.connID())
		e := &OutboxEntry{ID: "upkeep", Op: OpDeposit, PeerID: p.ID, Type: peerwire.TypeTokenIssued, BestEffort: true, Held: held,
			Token: rkTok(t, rkKey(0x76), rkPub(rkKey(0x5e)), m.now().Add(time.Hour), "gone-up")}
		if !m.depositKeyGone(p, e, e.Token, m.now()) || !e.Done || e.Held != nil {
			t.Fatal("the upkeep deposit did not end")
		}
	})
	if !auditedFx(fx, "deposit_key_gone") {
		t.Fatal("not audited")
	}
	if auditedFx(fx, "undelivered_key_gone") {
		t.Fatal("upkeep said not delivered to the member")
	}
	for _, b := range held {
		if b != 0 {
			t.Fatal("the held plaintext was not wiped")
		}
	}
}

// An open token (sub "*", bound to no sender: an invitation's, a new
// app's) is deposited as before with rotation on.
func TestDepositOnAnOpenTokenGoes(t *testing.T) {
	fx := outOfS1(t)
	e := queueOn(t, fx, func(m *Manager, p *Peer) *OutboxEntry {
		now := m.now()
		tok, err := relayauth.MintToken(rkKey(0x76), relayauth.Claims{Iss: p.Relay.Mailbox, Sub: relayauth.OpenSub, Aud: p.Relay.URL,
			Iat: now.Add(-time.Minute), Exp: now.Add(time.Hour), Jti: "open-tok", Scope: relayauth.ScopeDepositOpen})
		if err != nil {
			t.Fatal(err)
		}
		if sub, ok := tokenSub(tok); !ok || sub != relayauth.OpenSub {
			t.Fatalf("setup: an open token whose sub reads %q, %v", sub, ok)
		}
		return &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("x"),
			Type: "message", Token: tok}
	})
	if got := fx.depositedIDs(fx.drain); !got[e.ID] {
		t.Fatal("a deposit on an open token was not made with rotation on")
	}
	if auditedFx(fx, "undelivered_key_gone") || auditedFx(fx, "deposit_key_gone") {
		t.Fatal("an open token read as a deleted key's")
	}
}

// A token naming the pending key is not one the vault lacks: left alone.
func TestDepositOnThePendingKeyIsLeft(t *testing.T) {
	fx := outOfS1(t)
	var e *OutboxEntry
	fx.do(func(m *Manager) {
		pend := rkKey(0x5f)
		m.keys.pendingRelay = pend
		p := m.peer(fx.connID())
		e = &OutboxEntry{ID: "on-pending", Op: OpDeposit, PeerID: p.ID, Type: "message",
			Token: rkTok(t, rkKey(0x76), rkPub(pend), m.now().Add(time.Hour), "pend-tok")}
		if m.depositKeyGone(p, e, e.Token, m.now()) || e.Done {
			t.Fatal("a token for the pending key was ended")
		}
		m.keys.pendingRelay = nil
		if !m.depositKeyGone(p, e, e.Token, m.now()) {
			t.Fatal("setup: without the pending key it is not ended")
		}
	})
}

// A suspended connection whose S1 ended (its record gone, its token for
// the old key) and that a resolve keeps active becomes stale.
func TestResolveAfterASuspendedS1EndMakesStale(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old, a, b := rkKey(1), rkKey(2), rkKey(3)
		kem, _ := suite.GeneratePrivateKey()
		ra, _ := handshake.NewRotation(old, a, kem.Public())
		rb, _ := handshake.NewRotation(old, b, kem.Public())
		p.IK, p.Chain = rkPub(a), []json.RawMessage{ra.Marshal()}
		if !m.rotationConflict(p, rb, m.now()) || p.Conflict == nil {
			t.Fatal("setup: no identity conflict")
		}
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-susp-end")
		delete(m.st.Relay.Recipients, c) // S1 ended while suspended (GC #20719)
		s := m.session(m.now())
		s.from = PeerInfo{ID: "dev1", Kind: KindApp}
		in := testInner(`{"connection_id":"` + c + `","new_ik":"` + b64(rkPub(a)) + `"}`)
		if _, err := m.hRotationResolve(context.Background(), s, in); err != nil {
			t.Fatal(err)
		}
		if p.suspended() || p.State != PeerStale {
			t.Fatalf("resolved and kept: state %v, want stale", p.State)
		}
	})
}

// One resolved while its record still lives (in S1, or acknowledged) is
// left to S1's own rules.
func TestResolveInS1LeavesItActive(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-in-s1")
		m.staleAfterSuspendedS1(p, m.now())
		if p.State == PeerStale {
			t.Fatal("a connection with its record made stale at the resolve")
		}
		delete(m.st.Relay.Recipients, c)
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "st-cur")
		m.staleAfterSuspendedS1(p, m.now())
		if p.State == PeerStale {
			t.Fatal("a connection holding a token for the current key made stale")
		}
	})
}

// A connection still suspended on fork evidence after the resolve (its
// identity conflict resolved) is not made stale: it stays suspended.
func TestResolveWithAForkLeftStaysSuspended(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Fork = &ForkSuspension{}
		delete(m.st.Relay.Recipients, c)
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-fork")
		m.staleAfterSuspendedS1(p, m.now())
		if p.State == PeerStale {
			t.Fatal("a connection still suspended was made stale")
		}
	})
}

// A locked vault ticks nothing.
func TestS1TickNotWhenLocked(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		m.locked = true
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		m.locked = false
		if m.st.Relay.Recipients["dev1"].Stale {
			t.Fatal("S1 ended in a locked vault")
		}
	})
}
