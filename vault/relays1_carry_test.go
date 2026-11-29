package vault

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// Carried over from the relay address update (VAULT-MESSAGING §3.4 (b),
// §3.4.2 RK5): the restamp's drop names the message, and a panic stops the
// updates' queueing.

// An update no longer owed, dropped at its restamp, keeps the message's
// inner id for the record even when the entry was written without one.
func TestRelayRotRestampDropNamesTheMessage(t *testing.T) {
	fx := newRotFx(t)
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(429, "rate_limited")}
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	var id string
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		for _, e := range m.st.Outbox {
			if e.PeerID == "c1" && e.Type == peerwire.TypeRelayAddressUpdate && !e.Done {
				id, e.InnerID, e.Tried = e.InnerID, "", false // as an entry written before 0.88.7
			}
		}
		delete(m.st.Relay.Recipients, "c1")
		m.st.Connections["c1"].Standing.Exp = m.now().Add(30 * 24 * time.Hour)
	})
	if id == "" {
		t.Fatal("setup: no update waiting to the connection")
	}
	fx.setClk(fx.clk.Add(RestampAfter + time.Hour))
	fx.w.mu.Lock()
	fx.w.depositErr = nil
	fx.w.mu.Unlock()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.PeerID == "c1" && e.Type == peerwire.TypeRelayAddressUpdate && !e.Done {
				if !m.ageCheck(e, m.now()) || !e.Done || e.InnerID != id {
					t.Fatalf("the dropped update: done %v, inner id kept %v", e.Done, e.InnerID == id)
				}
				return
			}
		}
		t.Fatal("the update's entry is gone")
	})
}

// panicAtSecondWrite marks the vault panicking during the first state write
// that stores an old relay key (the rotation's second write).
type panicAtSecondWrite struct {
	store.Store
	fx    *rotFx
	fired bool
}

func (p *panicAtSecondWrite) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	// Called by persist on the goroutine holding the vault's lock.
	if m := p.fx.m; !p.fired && strings.HasSuffix(key, "/state") && m.st != nil && len(m.st.Relay.Old) > 0 {
		p.fired = true
		m.MarkPanicking()
	}
	return p.Store.Put(ctx, key, data, ifMatch)
}

// A panic during the second write: nothing is queued after it (the updates
// stay owed), in the attempt and in sendAddressUpdates itself.
func TestRelayRotPanicQueuesNoUpdate(t *testing.T) {
	fx := newRotFx(t)
	ps := &panicAtSecondWrite{fx: fx}
	fx.fs.mu.Lock()
	ps.Store, fx.fs.Store = fx.fs.Store, ps
	fx.fs.mu.Unlock()
	var stored bool
	fx.do(func(m *Manager) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		// The second write is attempted (the first attempt registers, a
		// second completes, as relayKeyStep runs them).
		for range 2 {
			if !ps.fired {
				stored = m.relayKeyAttempt(context.Background(), false)
			}
		}
	})
	if !ps.fired {
		t.Fatal("setup: the second write was not reached")
	}
	if stored {
		t.Fatal("the attempt reported its write stored while panicking")
	}
	fx.do(func(m *Manager) {
		if m.st == nil {
			return // zeroized: nothing queued
		}
		for _, e := range m.st.Outbox {
			if e.Type == peerwire.TypeRelayAddressUpdate {
				t.Fatal("an update was queued after the panic")
			}
		}
		m.sendAddressUpdates(m.now())
		for _, e := range m.st.Outbox {
			if e.Type == peerwire.TypeRelayAddressUpdate {
				t.Fatal("sendAddressUpdates queued an update while panicking")
			}
		}
	})
}

// depositAddressUpdate wipes the plaintext body it made once it is sealed
// (or held as a copy).
func TestRelayRotUpdateBodyIsWiped(t *testing.T) {
	fx := newRotFx(t)
	var bodies [][]byte
	fx.do(func(m *Manager) {
		m.opt.Hooks.UpdateBody = func(b []byte) { bodies = append(bodies, b) } // the slice itself, not a copy
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.opt.Hooks.UpdateBody = nil })
	if len(bodies) == 0 {
		t.Fatal("setup: no update made")
	}
	for _, b := range bodies {
		for _, c := range b {
			if c != 0 {
				t.Fatal("an update's plaintext body was not wiped")
			}
		}
	}
}

// The next key's gate check (§3.4.1 "Who is waited for") with the gate
// closed on the app alone: the rotation made while the key was pending
// carries a recovery's or a transfer's mark, so the app (the event's new
// phone) is not waited for and the next key is drawn; with no such mark it
// is waited for, and the relay-key rotation stays owed.
func TestRelayGateNextKeyExemptsTheAppUnderAMark(t *testing.T) {
	for _, c := range []struct {
		name string
		mark RotationOwed
		next bool
	}{
		{"recovery", RotationOwed{Recovery: "r1"}, true},
		{"transfer", RotationOwed{Transfer: "t1"}, true},
		{"none", RotationOwed{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := newRotFx(t)
			fx.w.rotate = []error{relayErr(503, "")}
			if err := fx.credRotate(); err != nil {
				t.Fatal(err)
			}
			k1 := fx.pendingMailbox()
			if k1 == "" {
				t.Fatal("no pending key")
			}
			fx.shutGate(fx.devPeer.ID) // the app alone
			mark := c.mark
			fx.do(func(m *Manager) { m.st.RotationOwed = &mark })
			if err := fx.m.RotateIdentity(context.Background()); err != nil {
				t.Fatal(err)
			}
			if fx.pendingMailbox() != k1 || fx.owed().RelayKey.IsZero() {
				t.Fatal("the rotation while pending did not owe a relay key")
			}
			fx.setClk(fx.clk.Add(2 * time.Minute))
			fx.batch() // k1 made current: the next key is drawn or not
			var old int
			var pending bool
			fx.do(func(m *Manager) { old, pending = len(m.st.Relay.Old), m.st.Relay.Pending != nil })
			// k1 completed: the first key is old; a next key drawn is pending
			// or, completed in the same batch, made the second old key.
			if old == 0 {
				t.Fatal("k1 not completed")
			}
			if got := pending || old >= 2; got != c.next {
				t.Fatalf("next key drawn %v, want %v (owed %+v)", got, c.next, fx.owed())
			}
			if !c.next && fx.owed().RelayKey.IsZero() {
				t.Fatal("the relay-key rotation is not owed with the gate closed")
			}
		})
	}
}

// A recovery's fresh key meets the relay-key mark (freshKeyAtOpen): with a
// key pending and the mark set, an open whose registration of the
// inherited key is refused registers a fresh key, which clears the mark,
// so making it current draws no next key.
func TestRelayRotFreshKeyAtTheOpenMeetsTheMark(t *testing.T) {
	io := newInheritedOpen(t, func(rw *rotWorld, k, _ string) {
		delete(rw.live, k)
		rw.register = []error{relayErr(400, "bad_request")}
	}) // the fixture checks the mark is set before the open
	rs, owed := io.state()
	if !io.registered(rs.Mailbox) || rs.Mailbox == io.k || rs.Mailbox == io.p {
		t.Fatalf("no fresh key made current: %+v", rs)
	}
	if rs.Pending != nil {
		t.Fatal("a next key is pending after the fresh key")
	}
	if owed != nil && !owed.RelayKey.IsZero() {
		t.Fatal("the relay-key mark is still set after the fresh key")
	}
}
