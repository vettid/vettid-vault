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
	fx.quiet() // only the test's own drains (relays6_test.go)
	c := fx.connID()
	fx.do(func(m *Manager) {
		if !m.inS1(c) {
			t.Fatal("setup: the connection is not in S1")
		}
	})
	return fx, c
}

// queueTo queues a stored deposit to the peer id as e, returning its id.
// Any state the test sets for it goes in the same lock (queueIn): the
// vault's own loop drains between two of them.
func (fx *rotFx) queueTo(id string, e *OutboxEntry) string {
	fx.t.Helper()
	fx.do(func(m *Manager) { queueIn(m, id, e) })
	return e.ID
}

// queueIn is queueTo under the vault's lock.
func queueIn(m *Manager, id string, e *OutboxEntry) string {
	p := m.peer(id)
	e.Op, e.PeerID, e.RelayURL, e.Mailbox = OpDeposit, id, p.Relay.URL, p.Relay.Mailbox
	if e.Payload == nil {
		e.Payload = []byte("x")
	}
	m.queueDeposit(e, m.now())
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
	var rcResp, rkResp, rcFin, staleFin string
	fx.do(func(m *Manager) {
		rcResp = queueIn(m, c, &OutboxEntry{Handshake: true})
		rkResp = queueIn(m, c, &OutboxEntry{Handshake: true})
		rcFin = queueIn(m, c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-rc")})
		staleFin = queueIn(m, c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-other")})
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
	var rkFin string
	fx.do(func(m *Manager) {
		rkFin = queueIn(m, c, &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-rk")})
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
	var earlier string
	fx.do(func(m *Manager) {
		earlier = queueIn(m, c, &OutboxEntry{Type: peerwire.TypeTokenIssued})
		for _, e := range m.st.Outbox {
			if e.ID == earlier {
				// Unanswered, its retry later, to another mailbox of the
				// recipient's (an address it had): the mailbox order alone
				// does not hold the update behind it.
				e.Tried, e.NotBefore, e.Mailbox = true, m.now().Add(time.Hour), "earlier-mailbox"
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
		if cur := curID(m.sessions[c]); p.epochMeta(cur) == nil {
			p.Epochs = append(p.Epochs, EpochMeta{ID: cur}) // every epoch is recorded (the fixture made none)
		}
		m.volatile = append(m.volatile, &OutboxEntry{ID: "vol1", Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL,
			Mailbox: p.Relay.Mailbox, Payload: []byte("x"), BestEffort: true, Created: m.now(), SealedUnder: curID(m.sessions[c])})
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
		for _, e := range m.st.Outbox {
			if e.PeerID == "dev1" {
				e.Done = true // nothing queued: only S1 keeps vault.locking back
			}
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
	// A record of one the second write could not start again (RK8: an
	// answer of ours awaiting hs.fin, no reconnect token, a demotion), as
	// S2 (a) finds it: only RelaySub is set, the hs.init's bytes are not
	// what S2 judges.
	fx.markOldReconnect(c)
	before = fx.ownReconnect(c)
	if before == nil || before.RelaySub != oldSub {
		t.Fatal("setup: no open reconnect announcing the old key after the rotation")
	}
	fx.ackKey(c)
	// The reconnect token held names the old key, which Q's follow revokes:
	// the restart waits for Q's reconnect token for the current key.
	if og := fx.ownReconnect(c); og == nil || og.ID != before.ID {
		t.Fatal("the reconnect was restarted on a reconnect token for the old key")
	}
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the restart is not owed")
		}
		ht := fx.peerTok(m, c, pubOf(m.keys.relay), 100*24*time.Hour, "rc-cur")
		m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(TokReconnect, ht.Token), m.now())
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the owed restart was not made at the reconnect token")
		}
	})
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
		if m.announcedRank(og) != m.ownKeyRank(encodeRelayKey(pubOf(m.keys.oldRelay[0]))) {
			t.Error("a record made before the second write is not judged the old key's")
		}
		og.Created = m.st.Relay.Old[0].MadeOld
		if m.announcedRank(og) != m.ownKeyRank(m.ownRelaySub()) {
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
	var resp, carried, cur string
	fx.do(func(m *Manager) {
		resp = queueIn(m, c, &OutboxEntry{Handshake: true})
		carried = queueIn(m, c, &OutboxEntry{Handshake: true, CarriedTok: true})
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
	var resp, same string
	var payload []byte
	fx.do(func(m *Manager) {
		resp = queueIn(m, c, &OutboxEntry{Handshake: true})
		same = queueIn(m, c, &OutboxEntry{Handshake: true})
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
		noted := false
		for _, a := range m.st.Audit {
			noted = noted || a.Event == "answer_ended_carried_key_gone"
		}
		if !noted {
			t.Error("the answer's end was not noted with its cause")
		}
	})
}

// An earlier deposit S1 holds (not on its list) that may have reached the
// relay unanswered does not hold the update: it goes again with the new
// key after S2, which needs the update.
func TestRelayS1UpdateNotHeldBehindAnS1Wait(t *testing.T) {
	fx, c := s1Fx(t)
	var earlier string
	fx.do(func(m *Manager) {
		earlier = queueIn(m, c, &OutboxEntry{Type: "test.note"})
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

// S2 (a) abandons nothing for a reconnect that cannot start: with no
// valid reconnect token the open reconnect stays, and the connection is
// not made stale.
func TestRelayS2NoRestartWithoutAReconnectToken(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no open reconnect after the rotation")
	}
	fx.do(func(m *Manager) { m.peer(c).Reconnect = HeldToken{} })
	fx.ackKey(c)
	if after := fx.ownReconnect(c); after == nil || after.ID != before.ID {
		t.Fatal("the open reconnect was abandoned for one that cannot start")
	}
	fx.do(func(m *Manager) {
		if m.peer(c).State == PeerStale {
			t.Fatal("the connection was made stale")
		}
	})
}

// A device under rule C (two successors of one relay key) is sent nothing
// more: its token does not advance its key, so nothing kept is re-armed.
func TestRelayS2NotForARelayConflict(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.do(func(m *Manager) { m.peer("dev1").RelayConflict = &RelayConflict{} })
	fx.ackKey("dev1")
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") {
			t.Fatal("the key for a device under rule C advanced")
		}
	})
}

// At S2 to the current key every update to the recipient ends, a tried
// one included, and an update still owed is not sent.
func TestRelayS2EndsATriedUpdate(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		m.st.Outbox[len(m.st.Outbox)-1].Tried = true
	})
	fx.ackKey(c)
	if n := fx.waitingTo(c, peerwire.TypeRelayAddressUpdate); n != 0 {
		t.Fatalf("%d updates still queued after S2", n)
	}
	got := fx.typesTo(c, func() {
		fx.do(func(m *Manager) {
			m.st.Relay.Recipients[c].UpdateDue = true // owed, as a second write leaves it
			m.sendAddressUpdates(m.now())
		})
		fx.drain()
	})
	if containsStr(got, peerwire.TypeRelayAddressUpdate) {
		t.Fatal("an update was sent to a recipient that already follows")
	}
}

// With rotation off nothing waits for S1, whatever records the state holds.
func TestRelayS1OffWithRotationOff(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		if m.inS1(c) || m.s1Waits(c, &OutboxEntry{Type: "test.note"}) {
			t.Fatal("S1 holds with rotation off")
		}
	})
}

// A token for the key the recipient already holds for the vault changes
// nothing: an untried update stays queued.
func TestRelayS2SameKeyChangesNothing(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd := m.st.Outbox[len(m.st.Outbox)-1]
		n := len(m.st.Outbox)
		tok := rkTok(t, rkKey(0x62), pubOf(m.keys.oldRelay[0]), m.now().Add(time.Hour), "same-key")
		m.s2Advance(m.peer(c), tok, m.now())
		if upd.Done || len(m.st.Outbox) != n {
			t.Fatal("a token for the same key ended the update or queued another")
		}
	})
}

// The kept copy records the key the deposit was signed with: a token whose
// sub names a key the vault does not hold is deposited with the current
// key (relayFor), so that is the key recorded.
func TestRelayS2KeptKeyIsTheSigningKey(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		foreign := rkTok(t, rkKey(0x62), rkPub(rkKey(0x66)), m.now().Add(time.Hour), "foreign")
		if got := m.depositSub(foreign); got != m.ownRelaySub() {
			t.Fatal("a token naming another key is recorded with that key, not the signing one")
		}
		own := rkTok(t, rkKey(0x62), pubOf(m.keys.relay), m.now().Add(time.Hour), "own")
		if got := m.depositSub(own); got != m.ownRelaySub() {
			t.Fatal("a token naming the current key is not recorded with it")
		}
	})
}

// S2's re-deposit is the recipient's own: a kept entry to another peer
// stays as it is.
func TestRelayS2RedepositsOnlyTheRecipients(t *testing.T) {
	fx, c := s1Fx(t)
	var other string
	fx.do(func(m *Manager) {
		other = queueIn(m, "dev1", &OutboxEntry{Handshake: true})
		m.st.Awaiting["aw-dev"] = &AwaitingHS{ID: "aw-dev", PeerID: "dev1", Purpose: handshake.PurposeRekey, RespOutbox: other, Created: m.now()}
		for _, e := range m.st.Outbox {
			if e.ID == other {
				e.Done, e.KeptSub = true, relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
			}
		}
	})
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == other && !e.Done {
				t.Fatal("another peer's kept entry was re-armed")
			}
		}
	})
}

// RK3's drop is for carried tokens only: an entry that names its own token
// without being carried is deposited as before.
func TestRelayRK3OnlyCarried(t *testing.T) {
	fx, c := s1Fx(t)
	var id string
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("x"),
			Type: peerwire.TypeTokenIssued, Token: rkTok(t, rkKey(0x76), pubOf(m.keys.relay), m.now().Add(time.Hour), "own-tok")}
		m.queueDeposit(e, m.now())
		id = e.ID
	})
	if got := fx.depositedIDs(fx.drain); !got[id] {
		t.Fatal("an entry on a token of its own, not carried, was dropped")
	}
}

// A device whose epoch is demoted during S1 (pending the erratum, GC
// #20412): the rekey's messages go to it although it is in S1, and once
// the rekey has made a new epoch its owed update goes at the next unlock.
func TestRelayS1DemotedDeviceGetsItsUpdateAfterTheRekey(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		p := m.st.Devices["dev1"]
		id := m.sessions["dev1"].Current().ID()
		// A device keeps no epoch records today, so none is ever demoted;
		// one is made here (as TestRelayRotUpdateToADemotedDeviceStaysOwed).
		p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.quiet() // only the test's own drains: the runner's would deposit before depositedIDs hooks them
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") || !m.st.Relay.Recipients["dev1"].UpdateDue {
			t.Fatal("setup: the demoted device is not in S1 with its update owed")
		}
	})
	var rekey, fin string
	fx.do(func(m *Manager) {
		rekey = queueIn(m, "dev1", &OutboxEntry{Handshake: true}) // the vault's rekey hs.init
		fin = queueIn(m, "dev1", &OutboxEntry{Handshake: true, FinEpoch: []byte("epoch-rk")})
		m.peer("dev1").Pending = &PendingEpoch{ID: []byte("epoch-rk"), Purpose: handshake.PurposeRekey, FinAt: m.now()}
	})
	got := fx.depositedIDs(fx.drain)
	if !got[rekey] || !got[fin] {
		t.Fatal("a rekey's messages to a device in S1 waited")
	}
	// The rekey made a new epoch: the demotion is over.
	fx.do(func(m *Manager) {
		p := m.st.Devices["dev1"]
		p.Pending = nil
		for i := range p.Epochs {
			p.Epochs[i].Demoted = false
		}
		m.dirty = true
		m.flushThenDrain(context.Background())
	})
	_ = fx.m.Lock(context.Background()) // the next unlock sends the owed update
	m, _, err := fx.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fx.m = m
	updates := fx.captureUpdates()
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	n := 0
	for _, e := range updates() {
		if e.PeerID == "dev1" {
			n++
		}
	}
	if n == 0 {
		t.Fatal("the demoted device's owed update did not go after its rekey")
	}
}

// A connection suspended (a rotation conflict or fork evidence) is sent
// nothing: its token does not advance its key.
func TestRelayS2NotForASuspendedConnection(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) { m.peer(c).Fork = &ForkSuspension{} })
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		if !m.inS1(c) {
			t.Fatal("the key for a suspended connection advanced")
		}
	})
}

// S2 (a) does not restart a reconnect while the current epoch is demoted:
// the demotion's own rules start it (RK1), never one naming that epoch.
func TestRelayS2NoRestartWhileDemoted(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no open reconnect after the rotation")
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), p.LastEpochID...), Demoted: true})
		if !m.currentDemoted(p) {
			t.Fatal("setup: the current epoch is not demoted")
		}
	})
	fx.ackKey(c)
	if after := fx.ownReconnect(c); after == nil || after.ID != before.ID {
		t.Fatal("a reconnect was restarted while the current epoch is demoted")
	}
}

// A re-armed entry goes only once a write stores the adoption that re-armed
// it: after a failed write it waits.
func TestRelayS2ReArmedWaitsForAWrite(t *testing.T) {
	fx, c := s1Fx(t)
	var resp string
	fx.do(func(m *Manager) {
		resp = queueIn(m, c, &OutboxEntry{Handshake: true})
		m.st.Awaiting["aw-1"] = &AwaitingHS{ID: "aw-1", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: resp, Created: m.now()}
		for _, e := range m.st.Outbox {
			if e.ID == resp {
				e.Done, e.KeptSub = true, relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
			}
		}
	})
	fx.drain()
	fx.ackKey(c)
	fx.fs.mu.Lock()
	fx.fs.failState = 1
	fx.fs.mu.Unlock()
	drainAfterFailedWrite := func() {
		fx.do(func(m *Manager) {
			if err := m.persist(context.Background(), false); err == nil {
				t.Fatal("setup: the write did not fail")
			}
			m.drainOutbox(context.Background())
		})
	}
	if got := fx.depositedIDs(drainAfterFailedWrite); got[resp] {
		t.Fatal("the re-armed entry went before a write stored it")
	}
	if got := fx.depositedIDs(fx.drain); !got[resp] {
		t.Fatal("the re-armed entry did not go once a write stored it")
	}
}

// A deletion's last notices are not held by S1: no S2 can come for a
// vault that ends.
func TestRelayS1NotDuringADeletion(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		m.st.Deleting = &Deletion{At: m.now()}
		defer func() { m.st.Deleting = nil }()
		if m.s1Waits(c, &OutboxEntry{Type: peerwire.TypeConnectionRemoved}) {
			t.Fatal("S1 holds a deletion's notice")
		}
	})
}

// markOldReconnect makes the vault's open reconnect to id one whose hs.init
// announced the old key (as one the second write could not start again).
func (fx *rotFx) markOldReconnect(id string) {
	fx.t.Helper()
	fx.do(func(m *Manager) {
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == id && og.Purpose == handshake.PurposeReconnect {
				og.RelaySub = relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
			}
		}
	})
}
