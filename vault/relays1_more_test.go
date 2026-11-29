package vault

import (
	"context"
	"testing"
	"time"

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
