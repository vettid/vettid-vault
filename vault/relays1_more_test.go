package vault

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// S1's list, its update order, and the deposits made outside the outbox
// (VAULT-MESSAGING §3.4.1 S1).

// depositedIDs runs f and returns the ids of the outbox entries the drain
// deposited (the relay is not called: each is taken as accepted).
func (fx *rotFx) depositedIDs(f func()) map[string]bool {
	fx.t.Helper()
	got := map[string]bool{}
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			got[e.ID] = true
			return true
		}
	})
	f()
	fx.do(func(m *Manager) { m.opt.Hooks.DropDeposit = nil })
	return got
}

// s1Fx is a rotation made, its updates drained, the connection in S1.
func s1Fx(t *testing.T) (*rotFx, string) {
	t.Helper()
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	c := fx.connID()
	fx.do(func(m *Manager) {
		if !m.inS1(c) {
			t.Fatal("setup: the connection is not in S1")
		}
	})
	return fx, c
}

// queueTo queues a stored deposit to the peer id as e, returning its id.
func (fx *rotFx) queueTo(id string, e *OutboxEntry) string {
	fx.t.Helper()
	fx.do(func(m *Manager) {
		p := m.peer(id)
		e.Op, e.PeerID, e.RelayURL, e.Mailbox, e.Payload = OpDeposit, id, p.Relay.URL, p.Relay.Mailbox, []byte("x")
		m.queueDeposit(e, m.now())
	})
	return e.ID
}

// The handshake messages on S1's list (a reconnect's hs.resp and hs.fin,
// hs.confirm) go to a recipient in S1; a rekey's wait.
func TestRelayS1HandshakeList(t *testing.T) {
	fx, c := s1Fx(t)
	confirm := fx.queueTo(c, &OutboxEntry{Confirm: true})
	if got := fx.depositedIDs(fx.drain); !got[confirm] {
		t.Error("hs.confirm waited behind S1")
	}
	rcResp := fx.queueTo(c, &OutboxEntry{Handshake: true})
	rkResp := fx.queueTo(c, &OutboxEntry{Handshake: true})
	rcFin := fx.queueTo(c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-rc")})
	staleFin := fx.queueTo(c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-other")})
	fx.do(func(m *Manager) {
		m.st.Awaiting["aw-rc"] = &AwaitingHS{ID: "aw-rc", PeerID: c, Purpose: handshake.PurposeReconnect, RespOutbox: rcResp, Created: m.now()}
		m.st.Awaiting["aw-rk"] = &AwaitingHS{ID: "aw-rk", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: rkResp, Created: m.now()}
		m.peer(c).Pending = &PendingEpoch{ID: []byte("epoch-rc"), Purpose: handshake.PurposeReconnect, FinAt: m.now()}
	})
	got := fx.depositedIDs(fx.drain)
	for name, id := range map[string]string{"a reconnect's hs.resp": rcResp, "a reconnect's hs.fin": rcFin} {
		if !got[id] {
			t.Errorf("%s waited behind S1", name)
		}
	}
	for name, id := range map[string]string{"a rekey's hs.resp": rkResp, "an hs.fin for another epoch": staleFin} {
		if got[id] {
			t.Errorf("%s went to a recipient in S1", name)
		}
	}
	// A rekey's pending epoch: its hs.fin is not on the list.
	rkFin := fx.queueTo(c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-rk")})
	fx.do(func(m *Manager) {
		m.peer(c).Pending = &PendingEpoch{ID: []byte("epoch-rk"), Purpose: handshake.PurposeRekey, FinAt: m.now()}
	})
	if got := fx.depositedIDs(fx.drain); got[rkFin] {
		t.Error("a rekey's hs.fin went to a recipient in S1")
	}
}

// An update goes only once every earlier deposit to the recipient has had
// a definite answer: one that may have reached the relay unanswered holds
// it; its answer lets it go.
func TestRelayS1UpdateWaitsForAnAnswer(t *testing.T) {
	fx, c := s1Fx(t)
	earlier := fx.queueTo(c, &OutboxEntry{Type: peerwire.TypeTokenIssued})
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == earlier {
				e.Tried, e.NotBefore = true, m.now().Add(time.Hour) // unanswered, its retry later
			}
		}
	})
	var upd string
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd = m.st.Outbox[len(m.st.Outbox)-1].ID
	})
	if got := fx.depositedIDs(fx.drain); got[upd] {
		t.Fatal("the update went while an earlier deposit had no definite answer")
	}
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == earlier {
				e.Done = true // its answer came
			}
		}
	})
	if got := fx.depositedIDs(fx.drain); !got[upd] {
		t.Fatal("the update did not go once the earlier deposit was answered")
	}
}

func (fx *rotFx) depositCount() int {
	fx.w.mu.Lock()
	defer fx.w.mu.Unlock()
	return len(fx.w.deposits)
}

// A memory-only deposit to a recipient in S1 is kept (within the kept
// bounds), not deposited, and goes after its token for the current key.
func TestRelayS1KeepsAMemoryOnlyDeposit(t *testing.T) {
	fx, c := s1Fx(t)
	var calls int
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.volatile = append(m.volatile, &OutboxEntry{ID: "vol1", Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL,
			Mailbox: p.Relay.Mailbox, Payload: []byte("x"), BestEffort: true, Created: m.now()})
	})
	n := fx.depositCount()
	fx.drain()
	fx.do(func(m *Manager) {
		if len(m.volatile) != 1 {
			t.Fatalf("the memory-only deposit was not kept: %d", len(m.volatile))
		}
	})
	if fx.depositCount() != n {
		t.Fatal("a memory-only deposit went to a recipient in S1")
	}
	fx.ackKey(c)
	fx.drain()
	fx.do(func(m *Manager) { calls = len(m.volatile) })
	if calls != 0 || fx.depositCount() == n {
		t.Fatal("the kept deposit did not go after S2")
	}
}

// vault.locking (deposited directly) is not sent to a device in S1.
func TestRelayS1NoLockingNotice(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	var ok map[string]bool
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") {
			t.Fatal("setup: the app is not in S1")
		}
		ok = m.sendLocking(context.Background())
	})
	if ok["dev1"] {
		t.Fatal("vault.locking went to the app in S1")
	}
	fx.ackKey("dev1")
	fx.drain()
	fx.do(func(m *Manager) {
		ok = m.sendLocking(context.Background())
	})
	if !ok["dev1"] {
		t.Fatal("vault.locking did not go to the app after S2")
	}
}

// openReconnect starts the vault's own reconnect to id, giving it a
// reconnect token for the vault's current key first.
func (fx *rotFx) openReconnect(id string) {
	fx.t.Helper()
	fx.do(func(m *Manager) {
		p := m.peer(id)
		exp := m.now().Add(100 * 24 * time.Hour)
		p.Reconnect = HeldToken{Token: rkTok(fx.t, rkKey(0x75), pubOf(m.keys.relay), exp, "rc-"+id), Exp: exp}
		if len(p.LastEpochID) == 0 {
			e := m.sessions[id].Current().ID()
			p.LastEpochID = e[:] // the fixture's epoch, as a handshake records it
		}
		m.startReconnect(p, m.now())
	})
}

// ownReconnect is the vault's own open reconnect to id (nil: none).
func (fx *rotFx) ownReconnect(id string) *OutgoingHS {
	var out *OutgoingHS
	fx.do(func(m *Manager) {
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == id && og.Purpose == handshake.PurposeReconnect {
				c := *og
				out = &c
			}
		}
	})
	return out
}

// S2 (a): the vault's own open reconnect whose hs.init announced the
// earlier key, with no hs.fin sent, is abandoned at the recipient's token
// for the current key and started again, announcing the current key; one
// that announced the current key is kept.
func TestRelayS2RestartsAnOldReconnect(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no reconnect started")
	}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	var oldSub, curSub string
	fx.do(func(m *Manager) { oldSub, curSub = relayauth.EncodeKey(pubOf(m.keys.oldRelay[0])), m.ownRelaySub() })
	// The rotation's ik change started it again at its first write (S5),
	// while the old key was still current: its hs.init announced that key.
	before = fx.ownReconnect(c)
	if before == nil || before.RelaySub != oldSub {
		t.Fatal("setup: no open reconnect announcing the old key after the rotation")
	}
	fx.ackKey(c)
	after := fx.ownReconnect(c)
	if after == nil || after.ID == before.ID || after.RelaySub != curSub {
		t.Fatalf("the reconnect announcing the old key was not started again on the current key: %+v", after)
	}
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == before.InitOutbox && !e.Done {
				t.Fatal("the abandoned reconnect's hs.init is still queued")
			}
		}
	})
}

// S2 (a): a reconnect that announced the current key is not started again,
// and a record without RelaySub is judged by the time it was made.
func TestRelayS2KeepsACurrentReconnect(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.openReconnect(c)
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no reconnect started")
	}
	fx.ackKey(c)
	if after := fx.ownReconnect(c); after == nil || after.ID != before.ID {
		t.Fatal("a reconnect announcing the current key was started again")
	}
	fx.do(func(m *Manager) {
		og := &OutgoingHS{Created: m.st.Relay.Old[0].MadeOld.Add(-time.Second)}
		if m.announcedRank(og) != 0 {
			t.Error("a record made before the second write is not judged the old key's")
		}
		og.Created = m.st.Relay.Old[0].MadeOld
		if m.announcedRank(og) != 1 {
			t.Error("a record made at the second write is not judged the current key's")
		}
	})
}

// signersTo are the mailboxes that signed the deposits to the peer id's
// mailbox from the deposit log's index from on.
func (fx *rotFx) signersTo(id string, from int) []string {
	var mb string
	fx.do(func(m *Manager) { mb = m.peer(id).Relay.Mailbox })
	fx.w.mu.Lock()
	defer fx.w.mu.Unlock()
	var out []string
	for _, d := range fx.w.deposits[from:] {
		if signer, to, _ := strings.Cut(d, ">"); to == mb {
			out = append(out, signer)
		}
	}
	return out
}

// RK4's kept copy: an hs.resp the relay accepted on the standing token,
// whose handshake is open, stays in the outbox, done, marked with the key
// it was deposited with; a carried-token entry is not kept; once its
// handshake closes it goes at the next flush.
func TestRelayS2KeepsAnAcceptedHandshake(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	resp := fx.queueTo(c, &OutboxEntry{Handshake: true})
	carried := fx.queueTo(c, &OutboxEntry{Handshake: true, CarriedTok: true})
	var cur string
	fx.do(func(m *Manager) {
		cur = m.ownRelaySub()
		m.st.Awaiting["aw-rk"] = &AwaitingHS{ID: "aw-rk", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: resp, Created: m.now()}
		m.st.Awaiting["aw-rc"] = &AwaitingHS{ID: "aw-rc", PeerID: c, Purpose: handshake.PurposeReconnect, RespOutbox: carried, Created: m.now()}
		for _, e := range m.st.Outbox {
			if e.ID == carried {
				e.Token = m.peer(c).Standing.Token
			}
		}
	})
	fx.drain()
	fx.drain() // a second flush: a kept entry survives it
	fx.do(func(m *Manager) {
		var gotResp, gotCarried *OutboxEntry
		for _, e := range m.st.Outbox {
			switch e.ID {
			case resp:
				gotResp = e
			case carried:
				gotCarried = e
			}
		}
		if gotResp == nil || !gotResp.Done || gotResp.KeptSub != cur {
			t.Fatalf("the accepted hs.resp is not kept with its key: %+v", gotResp)
		}
		if gotCarried != nil {
			t.Fatal("a carried-token entry is kept for S2's re-deposit")
		}
		delete(m.st.Awaiting, "aw-rk") // its hs.fin came (a write)
		m.dirty = true
	})
	fx.drain()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == resp {
				t.Fatal("kept after its handshake closed")
			}
		}
	})
}

// S2 (b), RK4: at the recipient's token for the current key, an hs.resp
// it holds with the old key, whose handshake is open, is deposited again,
// the same bytes, with the new key; one deposited with the current key
// already is not.
func TestRelayS2RedepositsAnOpenHandshake(t *testing.T) {
	fx, c := s1Fx(t)
	var oldMB string
	fx.do(func(m *Manager) { oldMB = relayauth.MailboxID(pubOf(m.keys.oldRelay[0])) })
	resp := fx.queueTo(c, &OutboxEntry{Handshake: true})
	same := fx.queueTo(c, &OutboxEntry{Handshake: true})
	var payload []byte
	fx.do(func(m *Manager) {
		m.st.Awaiting["aw-1"] = &AwaitingHS{ID: "aw-1", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: resp, Created: m.now()}
		m.st.Awaiting["aw-2"] = &AwaitingHS{ID: "aw-2", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: same, Created: m.now()}
		for _, e := range m.st.Outbox {
			switch e.ID {
			case resp: // accepted with the old key before the second write
				e.Done, e.KeptSub, payload = true, relayauth.EncodeKey(pubOf(m.keys.oldRelay[0])), append([]byte(nil), e.Payload...)
			case same:
				e.Done, e.KeptSub = true, m.ownRelaySub()
			}
		}
	})
	fx.drain()
	n := fx.depositCount()
	var again [][]byte
	var sameAgain bool
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			switch e.ID {
			case resp:
				again = append(again, append([]byte(nil), e.Payload...))
			case same:
				sameAgain = true
			}
			return false
		}
	})
	fx.ackKey(c)
	fx.drain()
	if len(again) != 1 || !bytes.Equal(again[0], payload) {
		t.Fatalf("the hs.resp was deposited again %d times, or not as the same bytes", len(again))
	}
	if sameAgain {
		t.Fatal("an entry deposited with the current key was deposited again")
	}
	if len(fx.signersTo(c, n)) == 0 {
		t.Fatal("nothing deposited to the connection")
	}
	for _, s := range fx.signersTo(c, n) {
		if s == oldMB {
			t.Fatal("the re-deposit was signed with the old key")
		}
	}
}

// RK3: a message on a carried token is deposited with the key its sub
// names while the vault holds it (the old key, after a rotation); when the
// vault no longer holds that key, an hs.resp is dropped with its answer
// and an hs.fin with its pending epoch.
func TestRelayRK3CarriedTokenKey(t *testing.T) {
	fx, c := s1Fx(t)
	var oldMB string
	var exp time.Time
	fx.do(func(m *Manager) {
		oldMB = relayauth.MailboxID(pubOf(m.keys.oldRelay[0]))
		exp = m.now().Add(10 * 24 * time.Hour)
	})
	var held, gone, goneFin string
	fx.do(func(m *Manager) {
		heldTok := rkTok(t, rkKey(0x76), pubOf(m.keys.oldRelay[0]), exp, "carried-old")
		goneTok := rkTok(t, rkKey(0x76), rkPub(rkKey(0x77)), exp, "carried-gone")
		goneFinTok := rkTok(t, rkKey(0x76), rkPub(rkKey(0x77)), exp, "carried-gone-fin")
		p := m.peer(c)
		mk := func(tok string, fin []byte) string {
			e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("x"),
				Token: tok, CarriedTok: true, Handshake: true, FinEpoch: fin}
			m.queueDeposit(e, m.now())
			return e.ID
		}
		held, gone = mk(heldTok, nil), mk(goneTok, nil)
		goneFin = mk(goneFinTok, []byte("epoch-rc"))
		m.st.Awaiting["aw-held"] = &AwaitingHS{ID: "aw-held", PeerID: c, Purpose: handshake.PurposeReconnect, RespOutbox: held, Created: m.now()}
		m.st.Awaiting["aw-gone"] = &AwaitingHS{ID: "aw-gone", PeerID: c, Purpose: handshake.PurposeReconnect, RespOutbox: gone, Created: m.now()}
		p.Pending = &PendingEpoch{ID: []byte("epoch-rc"), Purpose: handshake.PurposeReconnect, FinAt: m.now()}
	})
	n := fx.depositCount()
	var sent []string
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			sent = append(sent, e.ID)
			return false
		}
	})
	fx.drain()
	if !containsStr(sent, held) {
		t.Fatal("the hs.resp on a carried token for the old key was not deposited")
	}
	if containsStr(sent, gone) || containsStr(sent, goneFin) {
		t.Fatal("an entry on a carried token for a key no longer held was deposited")
	}
	signers := fx.signersTo(c, n)
	if len(signers) == 0 || signers[0] != oldMB {
		t.Fatalf("the carried token for the old key was not deposited with it: %v", signers)
	}
	fx.do(func(m *Manager) {
		if _, ok := m.st.Awaiting["aw-gone"]; ok {
			t.Error("the answer whose hs.resp could not go was kept")
		}
		if _, ok := m.st.Awaiting["aw-held"]; !ok {
			t.Error("the answer whose hs.resp went was dropped")
		}
		if p := m.peer(c); p.Pending != nil && bytes.Equal(p.Pending.ID, []byte("epoch-rc")) {
			t.Error("the pending epoch whose hs.fin could not go was kept")
		}
		found := false
		for _, a := range m.st.Audit {
			found = found || a.Event == "carried_key_gone" && a.PeerID == c
		}
		if !found {
			t.Error("the drop was not audited")
		}
	})
}

// An earlier deposit S1 holds (not on its list) that may have reached the
// relay unanswered does not hold the update: it goes again with the new
// key after S2, which needs the update.
func TestRelayS1UpdateNotHeldBehindAnS1Wait(t *testing.T) {
	fx, c := s1Fx(t)
	earlier := fx.queueTo(c, &OutboxEntry{Type: "test.note"})
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == earlier {
				e.Tried = true
			}
		}
	})
	var upd string
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd = m.st.Outbox[len(m.st.Outbox)-1].ID
	})
	got := fx.depositedIDs(fx.drain)
	if !got[upd] {
		t.Fatal("the update waited behind a deposit S1 holds")
	}
	if got[earlier] {
		t.Fatal("the deposit S1 holds went")
	}
}
