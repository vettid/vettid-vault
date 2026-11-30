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

// Through the drain: behind a held entry the later deposits to that
// mailbox wait, but handshake messages and an hs.confirm go (they are
// never held).
func TestRK14DrainBlocksOnlyNonHandshake(t *testing.T) {
	fx, c, mb := heldFx(t)
	held := send(t, fx, c, "test.note")
	fx.drain()
	fx.w.mu.Lock()
	fx.w.depositErr = nil // the relay would take them now: only the hold keeps them back
	fx.w.mu.Unlock()
	later := send(t, fx, c, "test.note")
	var hs, conf *OutboxEntry
	fx.do(func(m *Manager) {
		p := m.peer(c)
		hs = &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("h"), Handshake: true}
		conf = &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("k"), Confirm: true}
		m.queueDeposit(hs, m.now())
		m.queueDeposit(conf, m.now())
	})
	got := fx.depositedIDs(fx.drain)
	if got[held.ID] || got[later.ID] {
		t.Fatal("a held entry, or a later message behind it, was deposited")
	}
	if !got[hs.ID] || !got[conf.ID] {
		t.Fatal("a handshake message or hs.confirm waited behind a held entry")
	}
}

// An hs.confirm refused mailbox_unknown is not held and starts no episode.
func TestRK14ConfirmNotHeld(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("k"), Confirm: true}
		m.queueDeposit(e, m.now())
		if !m.muRefused(p, e, "", m.now()) || !e.Done || e.RelayHeld || p.RelayHold != nil {
			t.Fatal("an hs.confirm was held, or started an episode")
		}
	})
}

// Rotation turned off after a hold began: the held entries go as before,
// and the episode ends.
func TestRK14RotationOffReleases(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	fx.w.mu.Lock()
	fx.w.depositErr = nil
	fx.w.mu.Unlock()
	fx.gateShut = true
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		m.rk14Ticks(m.now())
		if m.peer(c).RelayHold != nil {
			t.Fatal("the episode outlived rotation off")
		}
	})
	if got := fx.depositedIDs(fx.drain); !got[e.ID] {
		t.Fatal("a held entry stayed held with rotation off")
	}
}

// A held entry whose peer the vault has followed by a path that did not
// move it is re-addressed by the drain, fresh.
func TestRK14DrainReaddressesAfterAFollow(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))} // followed; nothing moved
	})
	fx.drain()
	fx.do(func(m *Manager) {
		if e.RelayHeld || e.Mailbox != "newer-mailbox" {
			t.Fatal("the drain did not re-address a held entry at a passed mailbox")
		}
	})
}

// Re-addressing an entry sealed under an epoch whose key is gone cannot
// seal it fresh: a member's message is not delivered (unreadable).
func TestRK14ReaddressUnreadable(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Type: "message",
			Payload: []byte("not an envelope")}
		m.queueDeposit(e, m.now())
		m.readdress(p, e, true, m.now())
		_ = e
	})
	// An envelope that parses but does not open: one sealed by another vault's epoch.
	fx.do(func(m *Manager) {
		p := m.peer(c)
		var sealed []byte
		for _, o := range m.st.Outbox {
			if o.PeerID == "dev1" && len(o.Payload) > 0 && !o.Done {
				sealed = o.Payload // sealed for the app: c's epoch cannot open it
				break
			}
		}
		if sealed == nil {
			m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now())
			sealed = m.st.Outbox[len(m.st.Outbox)-1].Payload
		}
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Type: "message", Payload: append([]byte(nil), sealed...)}
		m.queueDeposit(e, m.now())
		m.readdress(p, e, true, m.now())
		if !e.Done || !auditedIn(m, "undelivered_unreadable") {
			t.Fatal("an entry that cannot be sealed again fresh was re-addressed with its old bytes")
		}
	})
}

// Past the limit, a refused update ends its resends (§3.4 (b)).
func TestRK14OverUpdateEndsResends(t *testing.T) {
	fx := newRotFx(t)
	fx.quiet() // before the rotation: no background drain sends the update
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.RelayHold = &RelayHold{Since: m.now().Add(-HoldLimit), Over: true}
		var u *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && e.PeerID == c && e.Type == "relay.address.update" {
				u = e
			}
		}
		if u == nil {
			t.Fatal("setup: no update queued")
		}
		if !m.muRefused(p, u, p.Standing.Token, m.now()) || !u.Done || !m.st.Relay.Recipients[c].Ended {
			t.Fatal("past the limit, the refused update did not end its resends")
		}
	})
}

// A refusal clears Tried (mailbox_unknown proves the relay never stored
// it), so the re-addressed copy takes a fresh ts.
func TestRK14RefusalClearsTried(t *testing.T) {
	fx, c, mb := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) {
		e.Tried = true
		m.muRefused(m.peer(c), e, "", m.now())
		if e.Tried || !e.RelayHeld || e.Mailbox != mb {
			t.Fatal("the refusal did not clear Tried")
		}
	})
}

// A held entry at a mailbox older than the one just passed moves too.
func TestRK14FollowMovesOlderHeld(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) { e.Mailbox = "an-older-mailbox" })
	follow(fx, c)
	fx.do(func(m *Manager) {
		if e.RelayHeld || e.Mailbox != "newer-mailbox" {
			t.Fatal("a held entry at an older mailbox was not moved at the follow")
		}
	})
}

// With the current epoch demoted, a re-addressed entry stays held for
// sealing until the next epoch (not sealed under the demoted one).
func TestRK14ReaddressWhileDemoted(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		id := m.sessions[c].Current().ID()
		if em := p.epochMeta(id[:]); em != nil {
			em.Demoted = true
		} else {
			p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
		}
	})
	follow(fx, c)
	fx.do(func(m *Manager) {
		if e.Held == nil || len(e.Payload) != 0 || e.Mailbox != "newer-mailbox" {
			t.Fatal("re-addressed under a demoted epoch: sealed, or not moved")
		}
	})
}

// A handshake message on its carried token refused mailbox_unknown
// discards that handshake's carried tokens, as a refused carried token
// does.
func TestRK14CarriedHandshakeDiscards(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		tok := fx.peerTok(m, c, curKey(m), 10*24*time.Hour, "carried-st").Token
		p.Carried = append(p.Carried, CarriedTokens{Epoch: []byte("ep-carried"), Standing: HeldToken{Token: tok, Exp: m.now().Add(time.Hour)}})
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("r"), Handshake: true, CarriedTok: true, Token: tok}
		m.queueDeposit(e, m.now())
		if !m.muRefused(p, e, tok, m.now()) || !e.Done {
			t.Fatal("not ended")
		}
		if c := p.carriedFor([]byte("ep-carried")); c == nil || !c.Discarded {
			t.Fatal("its handshake's carried tokens were not discarded")
		}
	})
}

// A deposit refused at a passed mailbox, re-addressed at once, is treated
// as not tried (a fresh ts).
func TestRK14RefusedAfterAFollowNotTried(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		e.Tried = true
		m.readdress(p, e, true, m.now())
		if e.Tried {
			t.Fatal("a re-addressed refused deposit kept Tried")
		}
	})
}

// The limit through housekeeping, once: connection.changed at the end of
// relay_held, and not again at a later tick.
func TestRK14LimitAtHousekeepingOnce(t *testing.T) {
	fx, c, _ := heldFx(t)
	send(t, fx, c, "test.note")
	fx.drain()
	var at time.Time
	fx.do(func(m *Manager) { at = m.peer(c).RelayHold.Since.Add(HoldLimit) })
	if n := syncsDuring(fx, func() { fx.do(func(m *Manager) { m.housekeeping(at) }) }); n != 1 {
		t.Fatalf("%d connection.changed at the limit, want 1", n)
	}
	fx.do(func(m *Manager) {
		if m.peer(c).State != PeerStale {
			t.Fatal("housekeeping did not run the limit")
		}
	})
	if n := syncsDuring(fx, func() { fx.do(func(m *Manager) { m.housekeeping(at.Add(time.Hour)) }) }); n != 0 {
		t.Fatalf("%d connection.changed at a later tick, want 0", n)
	}
}
