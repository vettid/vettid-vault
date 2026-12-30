package vault

import (
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// relayMovedFx is a connection in the vault's own S1 toward it, with an
// RK14-held deposit to it when held, ended stale at S1's end; with rk9,
// after an RK9 revocation (S9 at S1's end).
func relayMovedFx(t *testing.T, held, rk9 bool) (*rotFx, string) {
	t.Helper()
	fx := inS1Fx(t)
	c := fx.connID()
	if rk9 {
		e := rcInit(t, fx, c, oldKey0)
		fx.do(func(m *Manager) { m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now()) })
	}
	if held {
		id := fx.queueTo(c, &OutboxEntry{ID: "rk14-held", Type: "message"})
		fx.do(func(m *Manager) {
			for _, e := range m.st.Outbox {
				if e.ID == id {
					// The relay answers mailbox_unknown: RK14 holds it.
					if !m.muRefused(m.peer(c), e, "", m.now()) || !e.RelayHeld || e.Done {
						t.Fatal("setup: the deposit is not held by RK14")
					}
				}
			}
		})
	}
	fx.do(func(m *Manager) {
		if m.holdsRK14(m.peer(c)) != held {
			t.Fatalf("setup: holds RK14 deposits %v, want %v", m.holdsRK14(m.peer(c)), held)
		}
		m.unlockDrain = true
		m.s1Tick(m.st.Relay.Recipients[c].S1Since.Add(S1Cap))
		if m.peer(c).State != PeerStale {
			t.Fatal("setup: S1's end did not make it stale")
		}
	})
	return fx, c
}

// staleReasons is the reason of each connection.stale activity and
// whether it was fed.
func staleReasons(fx *rotFx) (reasons []string, fed []bool) {
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == "connection.stale" {
				reasons, fed = append(reasons, a.Reason), append(fed, a.Feed)
			}
		}
	})
	return reasons, fed
}

// staleEventReason is the reason the connection.event{stale} for c queued
// to the member's app carries ("" for none), and whether one was queued.
// It is read from the app's outbox entry, opened with the app's epoch.
func staleEventReason(t *testing.T, fx *rotFx, c string) (reason string, ok bool) {
	t.Helper()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.Done || e.PeerID != fx.devPeer.ID || e.Type != "connection.event" {
				continue
			}
			env, err := envelope.Parse(e.Payload)
			if err != nil {
				continue
			}
			var kr handshake.Keyring
			kr.Activate(fx.ep, time.Now())
			in, _, err := kr.Open(env, time.Now())
			if err != nil || bodyStr(t, in, "event") != "stale" || bodyStr(t, in, "connection_id") != c {
				continue
			}
			ok = true
			if strings.Contains(string(in.Body), `"reason"`) {
				reason = bodyStr(t, in, "reason")
				if reason == "" {
					t.Fatal("connection.event{stale} has an empty reason key")
				}
			}
		}
	})
	return reason, ok
}

// §3.4.2 RK14 "When both sides' old mailboxes end": S1's end makes the
// connection stale while the vault still holds RK14 deposits to it, so
// its connection.stale item and connection.event carry relay_moved.
func TestS1EndRelayMoved(t *testing.T) {
	fx, c := relayMovedFx(t, true, false)
	if r, fed := staleReasons(fx); len(r) != 1 || r[0] != "relay_moved" || !fed[0] {
		t.Fatalf("connection.stale reasons %q fed %v; want one, relay_moved, fed", r, fed)
	}
	if r, ok := staleEventReason(t, fx, c); !ok || r != "relay_moved" {
		t.Fatalf("connection.event{stale}: sent %v, reason %q; want relay_moved", ok, r)
	}
}

// Without an RK14-held deposit, S1's end is the plain stale: no reason.
func TestS1EndNoHeldNoRelayMoved(t *testing.T) {
	fx, c := relayMovedFx(t, false, false)
	if r, fed := staleReasons(fx); len(r) != 1 || r[0] != "" || !fed[0] {
		t.Fatalf("connection.stale reasons %q fed %v; want one, plain, fed", r, fed)
	}
	if r, ok := staleEventReason(t, fx, c); !ok || r != "" {
		t.Fatalf("connection.event{stale}: sent %v, reason %q; want plain", ok, r)
	}
}

// When S9 at S1's end also applies (RK9), S9's item is shown instead of
// the stale's: connection.stale is audited with relay_moved and no item,
// and its connection.event still carries the reason.
func TestS1EndRelayMovedS9First(t *testing.T) {
	fx, c := relayMovedFx(t, true, true)
	if r, fed := staleReasons(fx); len(r) != 1 || r[0] != "relay_moved" || fed[0] {
		t.Fatalf("connection.stale reasons %q fed %v; want one, relay_moved, not fed", r, fed)
	}
	if n, f := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 || f != 1 {
		t.Fatalf("S9's item: %d, %d fed; want one", n, f)
	}
	if r, ok := staleEventReason(t, fx, c); !ok || r != "relay_moved" {
		t.Fatalf("connection.event{stale}: sent %v, reason %q; want relay_moved", ok, r)
	}
}

// Only an entry to this peer's current mailbox that is still held counts:
// a done one does not, nor one held to another peer.
func TestHoldsRK14OnlyThisPeerUndone(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	id := fx.queueTo(c, &OutboxEntry{ID: "rk14-done", Type: "message"})
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for _, e := range m.st.Outbox {
			if e.ID == id {
				e.RelayHeld, e.Done = true, true
			}
		}
		if m.holdsRK14(p) {
			t.Fatal("a done entry counts as held")
		}
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "rk14-other", Op: OpDeposit, PeerID: "another-peer", Mailbox: p.Relay.Mailbox, RelayHeld: true})
		if m.holdsRK14(p) {
			t.Fatal("another peer's held entry counts for this one")
		}
	})
}

// S9's 24-hour item given in the same batch (no S9 cause at S1's end):
// the stale is audited without its item, with relay_moved, and the event
// carries it.
func TestS1EndRelayMovedS9FedThisBatch(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	id := fx.queueTo(c, &OutboxEntry{ID: "rk14-held", Type: "message"})
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == id {
				m.muRefused(m.peer(c), e, "", m.now())
			}
		}
		p, rec := m.peer(c), m.st.Relay.Recipients[c]
		rec.Stale = true
		m.s1EndStale(p, rec, true, m.now())
	})
	if r, fed := staleReasons(fx); len(r) != 1 || r[0] != "relay_moved" || fed[0] {
		t.Fatalf("connection.stale reasons %q fed %v; want one, relay_moved, not fed", r, fed)
	}
	if r, ok := staleEventReason(t, fx, c); !ok || r != "relay_moved" {
		t.Fatalf("connection.event{stale}: sent %v, reason %q; want relay_moved", ok, r)
	}
}

// A connection already stale gets nothing more at S1's end: no event, no
// item, whatever is held.
func TestS1EndAlreadyStaleNothingMore(t *testing.T) {
	fx, c := relayMovedFx(t, true, false)
	fx.do(func(m *Manager) {
		n := len(fx.sink.got)
		m.s1EndStale(m.peer(c), m.st.Relay.Recipients[c], false, m.now())
		for _, a := range fx.sink.got[n:] {
			if a.Kind == "connection.stale" {
				t.Fatal("a second connection.stale")
			}
		}
	})
}

// A deposit refused at a mailbox the peer has already left waits only for
// the drain to move it (RelayHeld until then): the peer moved, not both,
// so S1's end in between is the plain stale.
func TestS1EndRefusedAtALeftMailboxIsPlain(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	id := fx.queueTo(c, &OutboxEntry{ID: "left-mailbox", Type: "message"})
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for _, e := range m.st.Outbox {
			if e.ID == id {
				e.Mailbox = "a-mailbox-it-left"
				if !m.muRefused(p, e, "", m.now()) || !e.RelayHeld || e.Done {
					t.Fatal("setup: not held for the drain")
				}
			}
		}
		if m.holdsRK14(p) {
			t.Fatal("a deposit refused at a left mailbox counts as RK14's")
		}
		m.unlockDrain = true
		m.s1Tick(m.st.Relay.Recipients[c].S1Since.Add(S1Cap))
	})
	if r, fed := staleReasons(fx); len(r) != 1 || r[0] != "" || !fed[0] {
		t.Fatalf("connection.stale reasons %q fed %v; want one, plain", r, fed)
	}
	if r, ok := staleEventReason(t, fx, c); !ok || r != "" {
		t.Fatalf("connection.event{stale}: sent %v, reason %q; want plain", ok, r)
	}
}

// S1's end with an open hold episode but nothing held (a refused rekey
// can start one) is the plain stale.
func TestS1EndEpisodeAloneIsPlain(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		m.peer(c).RelayHold = &RelayHold{Since: m.now()}
		m.unlockDrain = true
		m.s1Tick(m.st.Relay.Recipients[c].S1Since.Add(S1Cap))
	})
	if r, _ := staleReasons(fx); len(r) != 1 || r[0] != "" {
		t.Fatalf("connection.stale reasons %q; want one, plain", r)
	}
}

// Any other end is the plain stale, also with RK14 deposits held: the
// hold's limit, and a stale outside the vault's own S1.
func TestOtherStaleEndsArePlain(t *testing.T) {
	t.Run("the hold's limit", func(t *testing.T) {
		fx, c, _ := heldFx(t)
		send(t, fx, c, "test.note")
		fx.drain()
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.rk14Ticks(p.RelayHold.Since.Add(HoldLimit))
			if p.State != PeerStale {
				t.Fatal("setup: not stale at the hold's limit")
			}
		})
		if r, _ := staleReasons(fx); len(r) != 1 || r[0] != "" {
			t.Fatalf("connection.stale reasons %q; want one, plain", r)
		}
	})
	t.Run("outside S1, deposits held", func(t *testing.T) {
		fx, c, _ := heldFx(t)
		send(t, fx, c, "test.note")
		fx.drain()
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if m.inS1(c) || !m.holdsRK14(p) {
				t.Fatalf("setup: in S1 %v, held %v", m.inS1(c), m.holdsRK14(p))
			}
			m.markStale(p, m.now()) // the reconnect bound, say
		})
		if r, _ := staleReasons(fx); len(r) != 1 || r[0] != "" {
			t.Fatalf("connection.stale reasons %q; want one, plain", r)
		}
	})
}

// The card's "done when": in the two-vault random pair with relay-key
// rotation, a run in which both sides' old mailboxes end before either
// reached the other ends both sides stale with relay_moved. (The seed is
// one whose run is that case: a change in what the vault asks the relay
// moves the seeded runs, so a seed is chosen again when it no longer is.)
func TestRelayMovedRandomPair(t *testing.T) {
	w := rpRunWorld(t, 6576604136615883446, 40, true, rpModes{relayrot: true})
	for s := range 2 {
		found := false
		for _, a := range w.f.sink[s].got {
			if a.Kind == "connection.stale" && a.Reason == "relay_moved" {
				found = true
			}
		}
		if !found {
			t.Errorf("side %d: no connection.stale with relay_moved", s)
		}
	}
}
