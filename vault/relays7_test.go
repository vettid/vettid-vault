package vault

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// RK14's hold (VAULT-MESSAGING §3.4.2 RK14).

// heldFx is a connection out of S1 whose relay answers mailbox_unknown to
// every deposit at its mailbox (the peer's old mailbox ended), the
// attachment runner stopped (only the test's own drains).
func heldFx(t *testing.T) (*rotFx, string, string) {
	t.Helper()
	fx := outOfS1(t)
	c := fx.connID()
	var mb string
	fx.do(func(m *Manager) {
		mb = m.peer(c).Relay.Mailbox
		for _, e := range m.st.Outbox {
			e.Done = true
		}
	})
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(404, CodeMailboxUnknown)}
	fx.w.mu.Unlock()
	return fx, c, mb
}

// send queues a member's message to c and returns its entry.
func send(t *testing.T, fx *rotFx, c, typ string) *OutboxEntry {
	t.Helper()
	var e *OutboxEntry
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), typ, []byte(`{}`), m.now())
		if len(m.st.Outbox) != n+1 {
			t.Fatal("setup: not queued")
		}
		e = m.st.Outbox[n]
	})
	return e
}

// syncsDuring counts the sync.event entries to the app (dev1) queued while
// f runs (a sync.event queued during a drain waits for the next write, so
// it is still in the outbox).
func syncsDuring(fx *rotFx, f func()) int {
	count := func() (n int) {
		fx.do(func(m *Manager) {
			for _, e := range m.st.Outbox {
				if !e.Done && e.PeerID == "dev1" && e.Type == "sync.event" {
					n++
				}
			}
		})
		return n
	}
	before := count()
	f()
	return count() - before
}

// A member's message refused mailbox_unknown is held: not ended, not a
// failed try, not a reason for stale; relay_held{since} shows in
// connection.list, with connection.changed; the drain does not send it
// again while held.
func TestRK14MailboxUnknownHolds(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	if syncsDuring(fx, fx.drain) != 1 {
		t.Fatal("relay_held's appearance sent no connection.changed")
	}
	var since time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if e.Done || !e.RelayHeld || e.Tried {
			t.Fatalf("not held (done %v held %v tried %v)", e.Done, e.RelayHeld, e.Tried)
		}
		if p.State != PeerActive || p.RC != nil {
			t.Fatal("made stale, or counted as a failed try")
		}
		if p.RelayHold == nil || p.RelayHold.Over {
			t.Fatal("no hold episode")
		}
		since = p.RelayHold.Since
		list := string(peerJSON(p, m.now()))
		if !strings.Contains(list, `"relay_held":{"since":"`+envelope.FormatTS(since)+`"}`) {
			t.Fatalf("connection.list has no relay_held: %s", list)
		}
	})
	if got := fx.depositedIDs(fx.drain); got[e.ID] {
		t.Fatal("a held entry was deposited again")
	}
	// A second refusal keeps the episode's since.
	e2 := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) { m.peer(c).RelayHold.Since = since.Add(-time.Hour) })
	fx.do(func(m *Manager) {
		e.RelayHeld = false // let the drain reach the second one
		e.Done = true
	})
	fx.drain()
	fx.do(func(m *Manager) {
		if !e2.RelayHeld || !m.peer(c).RelayHold.Since.Equal(since.Add(-time.Hour)) {
			t.Fatal("a later refusal moved the episode's since, or was not held")
		}
	})
}

// A handshake message refused mailbox_unknown is not held: it ends, with
// its handshake (an own reconnect's hs.init is RK10's; here an answer's
// hs.resp).
func TestRK14HandshakeNotHeld(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Handshake: true}
		m.queueDeposit(e, m.now())
		m.st.Awaiting["aw-mu"] = &AwaitingHS{ID: "aw-mu", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: e.ID, Created: m.now()}
		if !m.muRefused(p, e, "", m.now()) || !e.Done || e.RelayHeld {
			t.Fatal("a handshake message was held")
		}
		if _, ok := m.st.Awaiting["aw-mu"]; ok {
			t.Fatal("its handshake was not ended")
		}
		if p.RelayHold != nil || p.State != PeerActive {
			t.Fatal("a handshake message started a hold, or made it stale")
		}
	})
}

// An ephemeral message is not held: it ends silently.
func TestRK14EphemeralNotHeld(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Ephemeral: true}
		m.queueDeposit(e, m.now())
		if !m.muRefused(p, e, "", m.now()) || !e.Done || e.RelayHeld || p.RelayHold != nil || auditedIn(m, "undelivered_mailbox_unknown") {
			t.Fatal("an ephemeral message was held, or told")
		}
	})
}

// follow moves c to a new mailbox, as rule U's follow does, and runs the
// re-addressing of its queued deposits.
func follow(fx *rotFx, c string) (newMB string) {
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := p.Relay
		p.Relay = PeerRelay{URL: old.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		m.readdressQueued(p, old, m.now())
		newMB = p.Relay.Mailbox
	})
	return newMB
}

// At a follow the held message is re-addressed to the new mailbox and
// sealed again: the same inner id, a fresh ts, a new seq; the episode ends
// (relay_held gone, with connection.changed).
func TestRK14FollowReaddresses(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	var id string
	var ts time.Time
	var seq uint64
	fx.do(func(m *Manager) {
		in := openEntry(t, m, c, e)
		id, ts, seq = in.ID, in.TS, in.Seq
	})
	fx.setClk(fx.clk.Add(time.Hour))
	var newMB string
	if syncsDuring(fx, func() { newMB = follow(fx, c) }) != 1 {
		t.Fatal("relay_held's end sent no connection.changed")
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if e.Done || e.RelayHeld || e.Mailbox != newMB || e.Tried {
			t.Fatalf("not re-addressed: done %v held %v mailbox %s", e.Done, e.RelayHeld, e.Mailbox)
		}
		if p.RelayHold != nil || strings.Contains(string(peerJSON(p, m.now())), "relay_held") {
			t.Fatal("the episode did not end at the follow")
		}
		in := openEntry(t, m, c, e)
		if in.ID != id || !in.TS.After(ts) || in.Seq == seq {
			t.Fatalf("not sealed again fresh: id %v ts %v seq %d (was %s %v %d)", in.ID == id, in.TS, in.Seq, id, ts, seq)
		}
	})
	fx.w.mu.Lock()
	fx.w.depositErr = nil
	fx.w.mu.Unlock()
	if got := fx.depositedIDs(fx.drain); !got[e.ID] {
		t.Fatal("the re-addressed message did not go")
	}
}

// openEntry opens c's outbox entry e with the current epoch's send key.
func openEntry(t *testing.T, m *Manager, c string, e *OutboxEntry) *envelope.Inner {
	t.Helper()
	env, err := envelope.Parse(e.Payload)
	if err != nil {
		t.Fatalf("entry not sealed: %v", err)
	}
	in, err := m.sessions[c].Current().OpenSent(env)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// Refused at a mailbox the vault has already followed the peer away from:
// re-addressed at once, sealed fresh; no hold. One on its own token (the
// passed mailbox's) ends instead.
func TestRK14RefusedAfterAFollow(t *testing.T) {
	fx, c, mb := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		if !m.muRefused(p, e, "", m.now()) || e.Done || e.RelayHeld || e.Mailbox != "newer-mailbox" || p.RelayHold != nil {
			t.Fatal("not re-addressed at once")
		}
		own := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Type: "message", Token: "own-token"}
		m.queueDeposit(own, m.now())
		if !m.muRefused(p, own, own.Token, m.now()) || !own.Done || !auditedIn(m, "undelivered_mailbox_unknown") {
			t.Fatal("an entry on its own token from a passed mailbox did not end")
		}
	})
}

// At the hold's limit (since + 60 days, scaled) every held entry ends,
// even one first held on day 59: a member's message is not delivered
// (drop.undelivered_mailbox_unknown, message.not_delivered), upkeep ends;
// the connection becomes stale; relay_held ends. Then a mailbox_unknown
// ends an entry at once, until a follow starts a new episode.
func TestRK14Limit(t *testing.T) {
	fx, c, mb := heldFx(t)
	first := send(t, fx, c, "test.note")
	fx.drain()
	var since time.Time
	var late, upkeep *OutboxEntry
	fx.do(func(m *Manager) {
		p := m.peer(c)
		since = p.RelayHold.Since
		late = &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Type: "message"}
		upkeep = &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("y"), Type: "relay.token.issued", BestEffort: true}
		m.queueDeposit(late, m.now())
		m.queueDeposit(upkeep, m.now())
		m.muRefused(p, late, "", since.Add(59*24*time.Hour))
		m.muRefused(p, upkeep, "", since.Add(59*24*time.Hour))
		m.rk14Ticks(since.Add(HoldLimit - time.Second))
		if !first.RelayHeld || p.State != PeerActive {
			t.Fatal("ended before the limit")
		}
		m.rk14Ticks(since.Add(HoldLimit))
		if !first.Done || !late.Done || !upkeep.Done || first.RelayHeld || late.RelayHeld {
			t.Fatal("a held entry outlived the limit")
		}
		if p.State != PeerStale || relayHeldShown(p) {
			t.Fatal("not stale, or relay_held still shown")
		}
		n := 0
		for _, a := range m.st.Audit {
			if a.Event == "undelivered_mailbox_unknown" {
				n++
			}
		}
		if n != 2 {
			t.Fatalf("%d not-delivered audits, want the two member messages", n)
		}
		after := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("z"), Type: "message"}
		m.queueDeposit(after, m.now())
		if !m.muRefused(p, after, "", m.now()) || !after.Done || after.RelayHeld {
			t.Fatal("past the limit, a mailbox_unknown did not end the entry at once")
		}
	})
	follow(fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if p.RelayHold != nil {
			t.Fatal("a follow did not end the episode")
		}
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("w"), Type: "message"}
		m.queueDeposit(e, m.now())
		if !m.muRefused(p, e, "", m.now()) || e.Done || !e.RelayHeld || p.RelayHold == nil {
			t.Fatal("a refusal after the follow did not start a new episode")
		}
	})
}

// The limit is divided by time_scale.
func TestRK14LimitScaled(t *testing.T) {
	fx, c, _ := heldFx(t)
	send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) {
		m.opt.TimeScale = 24
		defer func() { m.opt.TimeScale = 0 }()
		p := m.peer(c)
		m.rk14Ticks(p.RelayHold.Since.Add(HoldLimit / 24))
		if p.State != PeerStale {
			t.Fatal("the limit is not scaled")
		}
	})
}

// Without rotation, or toward a peer that does not advertise
// relay_follow, mailbox_unknown is as before: the connection stale.
func TestRK14NotApplied(t *testing.T) {
	for _, how := range []string{"off", "no-follow"} {
		fx, c, _ := heldFx(t)
		e := send(t, fx, c, "test.note")
		fx.gateShut = true // followAll would advertise relay_follow again
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if how == "off" {
				m.opt.RelayKeyRotation = false
			} else {
				p.PeerFeatures = nil
			}
			if m.muRefused(p, e, "", m.now()) {
				t.Fatalf("%s: held", how)
			}
		})
	}
}

// Through the deposit, and the hold's records across a restart.
func TestRK14AtTheDepositAndPersisted(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) {
		if !e.RelayHeld || m.peer(c).RelayHold == nil {
			t.Fatal("the deposit's mailbox_unknown did not hold")
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	})
	fx.restart()
	fx.do(func(m *Manager) {
		held := false
		for _, o := range m.st.Outbox {
			held = held || o.ID == e.ID && o.RelayHeld
		}
		if !held || m.peer(c).RelayHold == nil || m.peer(c).RelayHold.Since.IsZero() {
			t.Fatal("lost at the restart")
		}
	})
}

// A held entry on its own token is not re-addressed at a follow (its token
// was minted by the passed mailbox): it ends.
func TestRK14OwnTokenEndsAtAFollow(t *testing.T) {
	fx, c, mb := heldFx(t)
	var own *OutboxEntry
	fx.do(func(m *Manager) {
		p := m.peer(c)
		own = &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Type: "message", Token: "own-token"}
		m.queueDeposit(own, m.now())
		m.muRefused(p, own, own.Token, m.now())
		if !own.RelayHeld {
			t.Fatal("setup: not held")
		}
	})
	follow(fx, c)
	fx.do(func(m *Manager) {
		if !own.Done || own.RelayHeld || !bytes.Equal([]byte(own.Mailbox), []byte(mb)) {
			t.Fatal("a held entry on its own token was re-addressed, or kept")
		}
	})
}
