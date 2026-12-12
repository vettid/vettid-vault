package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// RK9, RK10, RK11 and S9 (VAULT-MESSAGING §3.4.2, §3.4.1 S9).

// rcInit opens the vault's own reconnect to c on a reconnect token naming
// own (the current key when nil) and returns its hs.init's outbox entry.
func rcInit(t *testing.T, fx *rotFx, c string, own func(m *Manager) ed25519.PublicKey) *OutboxEntry {
	t.Helper()
	var e *OutboxEntry
	// One locked step: the open, the find and the token swap (between
	// separate steps the live collect could deposit the hs.init).
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if own != nil {
			p.Reconnect = fx.peerTok(m, c, own(m), 100*24*time.Hour, "rc-own-"+c)
		} else {
			p.Reconnect = fx.peerTok(m, c, curKey(m), 100*24*time.Hour, "rc-"+c)
		}
		setEpoch(m, c)
		m.startReconnect(p, m.now())
		for _, k := range sortedKeys(m.st.Outgoing) {
			og := m.st.Outgoing[k]
			if og.PeerID != c || og.Purpose != handshake.PurposeReconnect {
				continue
			}
			for _, o := range m.st.Outbox {
				if o.ID == og.InitOutbox && !o.Done {
					e = o
				}
			}
		}
		if e == nil {
			t.Fatal("setup: no open reconnect with its hs.init waiting")
		}
		e.Token = p.Reconnect.Token
	})
	return e
}

func oldKey0(m *Manager) ed25519.PublicKey { return pubOf(m.keys.oldRelay[0]) }
func curKey(m *Manager) ed25519.PublicKey  { return pubOf(m.keys.relay) }

func inS1Fx(t *testing.T) *rotFx {
	t.Helper()
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.quiet()
	fx.do(func(m *Manager) {
		if !m.inS1(fx.connID()) {
			t.Fatal("setup: not in S1")
		}
	})
	return fx
}

// quiet stops the attachment runner, whose background pass drains the
// outbox (attWrites): a test that queues, hooks and drains in separate
// steps then sees only its own drains. These fixtures move no blob.
func (fx *rotFx) quiet() {
	fx.t.Helper()
	fx.do(func(m *Manager) { m.attStop() })
}

func tries(p *Peer) int {
	if p.RC == nil {
		return 0
	}
	return p.RC.Tries
}

func fedKind(fx *rotFx, kind, ref string) (n, fed int) {
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == kind && (ref == "" || a.Ref == ref) {
				n++
				if a.Feed {
					fed++
				}
			}
		}
	})
	return n, fed
}

// RK9: during S1, token_revoked on the reconnect token issued for the
// vault's earlier key ends the try, is no failed try, drops the token (its
// jti recorded) and starts no S9; "no reconnect token" then waits until
// S1's end at RK13's cap (0.100.7: judged by RK13's rule, not at the cap's
// clock time).
func TestRK9RevokedEarlierReconnectToken(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		tok := e.Token
		if !m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now()) {
			t.Fatal("not handled")
		}
		rec := m.st.Relay.Recipients[c]
		if !e.Done || m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("the try did not end")
		}
		if tries(p) != 0 || p.State != PeerActive {
			t.Fatal("counted as a failed try")
		}
		if !rec.RCRevoked || !rec.S9At.IsZero() {
			t.Fatal("RK9 not recorded, or S9 started")
		}
		if p.Reconnect.Token != "" {
			t.Fatal("the revoked token is still held")
		}
		if len(p.RevokedHeld) != 1 || p.RevokedHeld[0].JTI != "rc-own-"+c {
			t.Fatalf("its jti was not recorded: %+v", p.RevokedHeld)
		}
		_ = tok
		m.startReconnect(p, m.now())
		if p.State != PeerActive {
			t.Fatal("\"no reconnect token\" judged during RK9's wait")
		}
		m.tickDemoted(p, m.now())
		capAt := rec.S1Since.Add(S1Cap)
		m.startReconnect(p, capAt)
		if p.State != PeerActive {
			t.Fatal("judged at the cap's clock time, before S1's end")
		}
		endS1(m, capAt)
		if p.State != PeerStale {
			t.Fatal("not stale at S1's end")
		}
	})
}

// endS1 judges S1's end at time at, the unlock's drain complete (0.100.7:
// the waits "until RK13's cap" end with it).
func endS1(m *Manager, at time.Time) {
	m.unlockDrain = true
	m.s1Tick(at)
}

// RK9's wait ends with a reconnect token: none held only because of a
// revocation is all it covers.
func TestRK9WaitEndsWithAToken(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
		if !m.rk9Wait(p, m.now()) {
			t.Fatal("setup: no wait")
		}
		p.Reconnect = fx.peerTok(m, c, curKey(m), 24*time.Hour, "rc-new")
		if m.rk9Wait(p, m.now()) {
			t.Fatal("waits while a reconnect token is held")
		}
		p.Reconnect = HeldToken{}
		m.st.Relay.Recipients[c].Stale = true
		if m.rk9Wait(p, m.now()) {
			t.Fatal("waits after S1's end")
		}
	})
}

// RK9 is only for a token for an earlier key, and only in S1: a revoked
// reconnect token naming the current key in S1 is RK10's failed try; out
// of S1 one for an earlier key is the rules without rotation (0.90.4).
func TestRK9OnlyEarlierKeyInS1(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if !m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now()) {
			t.Fatal("not handled in S1")
		}
		if tries(p) != 1 || m.st.Relay.Recipients[c].RCRevoked || p.Reconnect.Token != "" {
			t.Fatal("a revoked token for the current key is not one failed try")
		}
		if !auditedIn(m, "reconnect_token_revoked") {
			t.Fatal("not audited")
		}
	})

	fx = outOfS1(t)
	c = fx.connID()
	e = rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		if m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now()) {
			t.Fatal("handled out of S1")
		}
	})
}

// S9 at S1's end: S1 ends the connection stale after an RK9 revocation:
// connection.stale is audited with no feed item, and S9's
// connection.fork_suspected (ref relay_revoked) gives the one feed item.
func TestS9AtS1End(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	var at time.Time
	fx.do(func(m *Manager) {
		m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
		m.unlockDrain = true
		at = m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		m.s1Tick(at)
		if m.peer(c).State != PeerStale {
			t.Fatal("S1's end did not make it stale")
		}
	})
	if n, fed := fedKind(fx, "connection.stale", ""); n != 1 || fed != 0 {
		t.Fatalf("connection.stale: %d, %d fed; want audited, no feed item", n, fed)
	}
	if n, fed := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 || fed != 1 {
		t.Fatalf("S9's item: %d, %d fed; want one", n, fed)
	}
}

// Without an RK9 revocation, S1's end is the plain stale with its item.
func TestS1EndWithoutRK9IsPlain(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		m.unlockDrain = true
		m.s1Tick(m.st.Relay.Recipients[c].S1Since.Add(S1Cap))
	})
	if n, fed := fedKind(fx, "connection.stale", ""); n != 1 || fed != 1 {
		t.Fatal("the plain stale has no feed item")
	}
	if n, _ := fedKind(fx, "connection.fork_suspected", ""); n != 0 {
		t.Fatal("S9 without a revocation")
	}
}

// S9 for a standing token: one issued for the vault's key for the peer (an
// earlier key) revoked starts S9's wait; no reconnect is started for it;
// 24 hours after its boundary (s9Boundary), with no token for the current
// key, connection.fork_suspected (ref relay_revoked) with its feed item,
// once.
func TestS9StandingTokenRevoked(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	var t0 time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, oldKey0(m), 10*24*time.Hour, "st-s9")
		e := &OutboxEntry{ID: "s9e", Op: OpDeposit, PeerID: c, Type: "message"}
		if !m.tokenRevoked(p, e, p.Standing.Token, m.now()) {
			t.Fatal("not handled")
		}
		rec := m.st.Relay.Recipients[c]
		if rec.S9At.IsZero() || !rec.S9Short.IsZero() {
			t.Fatal("S9 did not start, or its wait started before a short collect")
		}
		if p.Standing.Token != "" || !e.AwaitToken {
			t.Fatal("the token is held, or the entry does not wait")
		}
		if m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("a reconnect started for S9's revocation")
		}
		m.s9Tick(p, rec, m.now().Add(48*time.Hour))
		if rec.S9Done {
			t.Fatal("S9 judged with no short collect")
		}
		t0 = m.now()
		s9Bound(m, t0)
		if !rec.S9Short.Equal(t0) {
			t.Fatal("the boundary not marked")
		}
		s9Bound(m, t0.Add(time.Hour))
		if !rec.S9Short.Equal(t0) {
			t.Fatal("a later batch moved the wait")
		}
		m.s9Tick(p, rec, t0.Add(S9Wait-time.Second))
		if rec.S9Done {
			t.Fatal("S9 before its 24 hours")
		}
		m.s9Tick(p, rec, t0.Add(S9Wait))
		m.s9Tick(p, rec, t0.Add(2*S9Wait))
	})
	if n, fed := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 || fed != 1 {
		t.Fatalf("S9: %d, %d fed; want one with its item", n, fed)
	}
}

// s9Bound puts m past S9's boundary (the unlock's drain complete, the
// current mailbox short at a long-poll collect started DrainPointAfter
// after each refusal) and judges it at now, as the end of a batch from the
// vault's collector would. With m.mu held.
func s9Bound(m *Manager, now time.Time) {
	m.unlockDrain = true
	m.noteShort(m.st.Relay.Mailbox, now)
	for _, rec := range m.st.Relay.Recipients {
		if rec != nil && !rec.S9At.IsZero() {
			m.noteShort(m.st.Relay.Mailbox, rec.S9At.Add(DrainPointAfter))
		}
	}
	m.s9Boundary(m.collector, m.now())
}

// s9Fx is inS1Fx unlocked 10 minutes ago, its drain not complete, with
// connection c's standing token refused (S9At) r after the unlock.
func s9Fx(t *testing.T, r time.Duration) (*rotFx, string) {
	t.Helper()
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		m.openedAt = m.now().Add(-10 * time.Minute)
		m.unlockDrain, m.drainPoints, m.drainOwed, m.shortAt, m.s9Owed = false, nil, nil, nil, nil
		m.st.Relay.Recipients[c].S9At = m.openedAt.Add(r)
	})
	return fx, c
}

// s9Batch processes a batch from col, the vault's live collector, and
// reports whether S9's 24 hours for conn run.
func (fx *rotFx) s9Batch(conn string, col Collector, msgs ...Message) bool {
	fx.t.Helper()
	fx.do(func(m *Manager) { m.collector, m.collectorMailbox = col, m.st.Relay.Mailbox })
	if err := fx.m.ProcessBatch(context.Background(), col, msgs); err != nil {
		fx.t.Fatal(err)
	}
	var started bool
	fx.do(func(m *Manager) { started = !m.st.Relay.Recipients[conn].S9Short.IsZero() })
	return started
}

// §3.4.1 S9 (0.100.6): the 24 hours start at the end of the first batch
// after which, the unlock's drain complete, every mailbox has returned a
// long-poll collect started 180 s after the refusal r or later with fewer
// than max messages, and every collected message deposited by r + 90 s
// has been processed. A short collect before then (the drain's own, from
// the unlock), at r + 179 s, or a full one does not start it; a message
// deposited by r + 90 s and not yet processed holds it, one deposited
// later does not.
func TestS9WaitStartsAtItsBoundary(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	var u, r time.Time
	fx.do(func(m *Manager) { u, r = m.openedAt, m.st.Relay.Recipients[c].S9At })
	if fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter), short: true}) {
		t.Fatal("started at the drain's short collect, before r + 180 s")
	}
	fx.do(func(m *Manager) {
		if !m.unlockDrain {
			t.Fatal("setup: the drain did not complete")
		}
	})
	if fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter - time.Second), short: true}) {
		t.Fatal("started at a short collect at r + 179 s")
	}
	if fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: false}) {
		t.Fatal("started at a full collect")
	}
	fx.do(func(m *Manager) {
		m.s9Note(Message{MsgID: "by-r90", DepositedAt: r.Add(DrainSkew).Format(time.RFC3339Nano)}, false)
		m.s9Note(Message{MsgID: "after", DepositedAt: r.Add(DrainSkew + time.Second).Format(time.RFC3339Nano)}, false)
	})
	if fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
		t.Fatal("started with a message deposited by r + 90 s not processed")
	}
	fx.do(func(m *Manager) { m.s9Note(Message{MsgID: "by-r90"}, true) })
	if !fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
		t.Fatal("not started at its boundary")
	}
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].S9Short.Equal(m.now().UTC()) {
			t.Fatal("not at the end of the batch")
		}
	})
}

// With several mailboxes, a message deposited by r + 90 s still held by
// the collector (collected, not yet given to a batch) keeps S9's wait from
// starting even once every mailbox is short after r + 180 s; one held
// deposited later does not.
func TestS9WaitForHeldMessages(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	var r, now time.Time
	var cur string
	fx.do(func(m *Manager) {
		r, now, cur = m.st.Relay.Recipients[c].S9At, m.now(), m.st.Relay.Mailbox
		m.unlockDrain = true
	})
	short := r.Add(DrainPointAfter)
	a := &collectPart{mailbox: cur, c: &pollFake{start: short, short: true}, main: true, to: now, shortAt: short}
	b := &collectPart{mailbox: "old", c: &pollFake{start: short, short: true}, to: now, shortAt: short}
	held := func(d time.Duration) []heldMsg {
		return []heldMsg{{msg: Message{MsgID: "h", DepositedAt: r.Add(d).Format(time.RFC3339Nano)}, at: r.Add(d), part: a}}
	}
	mc := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: fx.m.now, held: held(DrainSkew), collected: true}
	if fx.s9Batch(c, mc) {
		t.Fatal("started while a message deposited by r + 90 s was held")
	}
	mc.held = held(DrainSkew + time.Second)
	if !fx.s9Batch(c, mc) {
		t.Fatal("not started with only a later message held")
	}
}

// S9's wait does not start before the unlock's drain completes, even past
// its own boundary; a refusal from before this unlock (the vault locked
// first) starts at the batch that completes the drain; with no mailbox
// left to collect, it does not start (nothing can arrive).
func TestS9WaitAfterTheDrain(t *testing.T) {
	t.Run("drain open", func(t *testing.T) {
		fx, c := s9Fx(t, 5*time.Minute)
		var u, r time.Time
		fx.do(func(m *Manager) {
			u, r = m.openedAt, m.st.Relay.Recipients[c].S9At
			m.drainNote(Message{MsgID: "by-t", DepositedAt: u.Format(time.RFC3339Nano)}, "", false)
		})
		if fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
			t.Fatal("started before the drain completed")
		}
		fx.do(func(m *Manager) { m.drainNote(Message{MsgID: "by-t"}, "", true) })
		if !fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
			t.Fatal("not started at the batch that completes the drain")
		}
	})
	t.Run("refused before the unlock", func(t *testing.T) {
		fx, c := s9Fx(t, -time.Hour)
		var u time.Time
		fx.do(func(m *Manager) { u = m.openedAt })
		if fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter - time.Second), short: true}) {
			t.Fatal("started before the drain")
		}
		if !fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter), short: true}) {
			t.Fatal("not started at the drain")
		}
	})
	t.Run("no mailbox left", func(t *testing.T) {
		fx, c := s9Fx(t, -time.Hour)
		fx.do(func(m *Manager) { m.unlockDrain = true })
		if fx.s9Batch(c, idleCollector{}) {
			t.Fatal("started with no mailbox to collect")
		}
	})
}

// While S9 waits for its boundary the vault collects by long-poll, also
// when it wants a WebSocket, and a refusal while a stream collects makes
// the stream give way; once the wait started, the stream may collect again
// (0.100.6 §12.2 "Collects"). (The old mailbox's collects are taken as
// ended: while one is collected the vault never streams.)
func TestS9WaitCollectsByLongPoll(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	var asked []bool
	fx.do(func(m *Manager) {
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped = m.now()
		}
		m.opt.WebSocket, m.unlockDrain, m.collector = true, true, nil
		m.relay = &wsAskRelay{Relay: m.relay, asked: &asked}
	})
	if _, err := fx.m.getCollector(context.Background()); err != nil {
		t.Fatal(err)
	}
	var r time.Time
	fx.do(func(m *Manager) { r = m.st.Relay.Recipients[c].S9At })
	if !fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
		t.Fatal("setup: not started")
	}
	fx.do(func(m *Manager) {
		if !m.toStream {
			t.Fatal("the long-poll does not give way to the stream once S9's wait started")
		}
		m.collector = nil
	})
	if _, err := fx.m.getCollector(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(asked) < 2 || asked[0] || !asked[len(asked)-1] {
		t.Fatalf("collectors asked for (websocket): %v", asked)
	}
	// A new refusal while the stream collects: it gives way.
	fx.do(func(m *Manager) {
		m.collector, m.collectorStream = &wsCollector{}, true
		rec := m.st.Relay.Recipients[c]
		rec.S9At, rec.S9Short = time.Time{}, time.Time{}
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, oldKey0(m), 10*24*time.Hour, "st-s9b")
		if !m.tokenRevoked(p, &OutboxEntry{ID: "s9b", Op: OpDeposit, PeerID: c, Type: "message"}, p.Standing.Token, m.now()) {
			t.Fatal("not handled")
		}
		if !m.toPoll {
			t.Fatal("a refusal while a stream collects did not make it give way")
		}
		m.collector = nil
	})
}

// The long-poll gives way to the stream however S9's wait ends: at S2 (its
// refusal forgotten) or with the record stale, not only at its boundary.
// A stream's own batch asks for no switch, and a collector opened anew
// drops a switch asked for the one before it.
func TestS9StreamBackWhenTheWaitEnds(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*RelayRecipient)
	}{
		{"S2", func(rec *RelayRecipient) { rec.S9At = time.Time{} }},
		{"stale", func(rec *RelayRecipient) { rec.Stale = true }},
		{"removed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, c := s9Fx(t, 5*time.Minute)
			var asked []bool
			fx.do(func(m *Manager) {
				for i := range m.st.Relay.Old {
					m.st.Relay.Old[i].Collect.Stopped = m.now()
				}
				m.opt.WebSocket, m.unlockDrain, m.collector = true, true, nil
				m.relay = &wsAskRelay{Relay: m.relay, asked: &asked}
			})
			col, err := fx.m.getCollector(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(asked) != 1 || asked[0] {
				t.Fatalf("setup: collectors asked for (websocket): %v", asked)
			}
			fx.do(func(m *Manager) {
				if !m.s9Waiting() {
					t.Fatal("setup: S9 not waiting")
				}
				if tc.end != nil {
					tc.end(m.st.Relay.Recipients[c])
				} else {
					delete(m.st.Connections, c) // its record stays until S1's tick
				}
				if m.s9Waiting() {
					t.Fatal("still waiting")
				}
			})
			if err := fx.m.ProcessBatch(context.Background(), col, nil); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				if !m.toStream {
					t.Fatal("the long-poll did not give way to the stream")
				}
				m.collector = nil
			})
			if _, err := fx.m.getCollector(context.Background()); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				if len(asked) != 2 || !asked[1] || m.toStream || m.toPoll || !m.collectorStream {
					t.Fatalf("asked %v, toStream %v, toPoll %v, stream %v", asked, m.toStream, m.toPoll, m.collectorStream)
				}
			})
			if err := fx.m.ProcessBatch(context.Background(), fx.m.collector, nil); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				if m.toStream || m.toPoll {
					t.Fatal("a stream's batch asked for a switch")
				}
				m.collector = nil
			})
		})
	}
}

// With the current mailbox's collects stopped (RK14) and no old mailbox
// collected, the drained vault keeps its idle collector: no switch to a
// stream it would not open.
func TestStreamNotWhileCollectsStopped(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) {
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped = m.now()
		}
		m.st.Relay.Collect.Stopped = m.now()
		m.opt.WebSocket, m.unlockDrain, m.collector = true, true, nil
	})
	col, err := fx.m.getCollector(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.m.ProcessBatch(context.Background(), col, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if m.toStream {
			t.Fatal("the idle collector is dropped for a stream")
		}
		m.collector = nil
	})
}

// r is the refusal's own time by the vault's clock, not the time the
// outbox drain that met it began.
func TestS9AtIsTheRefusalsTime(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, oldKey0(m), 10*24*time.Hour, "st-r")
		m.collector, m.collectorStream = &pollFake{}, false // a long-poll: nothing to give way
		if !m.tokenRevoked(p, &OutboxEntry{ID: "r", Op: OpDeposit, PeerID: c, Type: "message"}, p.Standing.Token, m.now().Add(-time.Minute)) {
			t.Fatal("not handled")
		}
		if m.toPoll {
			t.Fatal("a long-poll asked to give way to a long-poll")
		}
		m.collector = nil
		if got := m.st.Relay.Recipients[c].S9At; !got.Equal(m.now().UTC()) {
			t.Fatalf("S9At %v, want the refusal's time %v", got, m.now().UTC())
		}
	})
}

// S2 ends S9 and RK9: the peer's token for the current key arrives.
func TestS9EndsAtS2(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.S9At, rec.S9Short, rec.RCRevoked, rec.RCWait, rec.S9Done = m.now(), m.now(), true, true, true
	})
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		if rec.RCRevoked || rec.RCWait || rec.S9Done || !rec.S9At.IsZero() || !rec.S9Short.IsZero() {
			t.Fatal("S2 did not end S9 and RK9")
		}
		m.s9Tick(m.peer(c), rec, m.now().Add(2*S9Wait))
	})
	if n, _ := fedKind(fx, "connection.fork_suspected", ""); n != 0 {
		t.Fatal("S9 after S2")
	}
}

// S9 is not started by a standing token for the current key, nor out of
// S1: those take the "no valid standing token" path.
func TestS9NotForTheCurrentKey(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, curKey(m), 10*24*time.Hour, "st-cur")
		if m.s9Start(p, &OutboxEntry{ID: "x"}, p.Standing.Token, m.now()) {
			t.Fatal("S9 for a token naming the current key")
		}
	})
	fx = outOfS1(t)
	c = fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Standing = fx.peerTok(m, c, oldKey0(m), 10*24*time.Hour, "st-old")
		if m.s9Start(p, &OutboxEntry{ID: "x"}, p.Standing.Token, m.now()) {
			t.Fatal("S9 out of S1")
		}
	})
}

// RK10: mailbox_unknown for the peer's mailbox as the vault knows it ends
// the try and is not counted; the next try waits for a newer mailbox,
// which starts it.
func TestRK10MailboxUnknownWaitsForTheLinks(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if !m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now()) {
			t.Fatal("not handled")
		}
		if tries(p) != 0 || m.hasOutgoing(c, handshake.PurposeReconnect) || p.RelayRefused == nil {
			t.Fatal("counted, not ended, or no wait")
		}
		m.startReconnect(p, m.now())
		if m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("a reconnect started while waiting for the links")
		}
		m.rk10Ticks(m.now().Add(time.Hour))
		if m.hasOutgoing(c, handshake.PurposeReconnect) || p.State != PeerActive {
			t.Fatal("the wait ended with no newer mailbox")
		}
		p.Relay.Mailbox = "newer-mailbox" // followed (rule U or RK8)
		m.rk10Ticks(m.now())
		if p.RelayRefused != nil || !m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("the follow did not start the next try")
		}
	})
}

// RK10's wait for the links ends stale at its limit: 60 days after the
// first refusal out of S1; in S1, S1's end at RK13's cap, not the cap's
// clock time (0.100.7).
func TestRK10WaitLimit(t *testing.T) {
	for _, s1 := range []bool{false, true} {
		var fx *rotFx
		if s1 {
			fx = inS1Fx(t)
		} else {
			fx = outOfS1(t)
		}
		c := fx.connID()
		e := rcInit(t, fx, c, nil)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			t0 := m.now()
			m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), t0)
			end := t0.Add(RelayRestartWait)
			if s1 {
				m.st.Relay.Recipients[c].S1Since = t0.Add(-10 * 24 * time.Hour) // the cap before 60 days from the refusal
				end = m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
			}
			m.rk10Ticks(end.Add(-time.Second))
			if p.State != PeerActive {
				t.Fatalf("s1=%v: stale before the limit", s1)
			}
			m.rk10Ticks(end)
			if s1 {
				if p.State != PeerActive {
					t.Fatal("stale at the cap's clock time, before S1's end")
				}
				endS1(m, end)
				if p.State != PeerStale {
					t.Fatal("not stale at S1's end")
				}
				return
			}
			if p.State != PeerStale || p.RelayRefused != nil {
				t.Fatalf("s1=%v: not stale at the limit", s1)
			}
		})
	}
}

// RK10: mailbox_unknown for a mailbox older than the one the vault now
// knows is a failed try, and the next starts at once.
func TestRK10MailboxUnknownNewerKnown(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e.Mailbox = "older-mailbox"
		m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
		if tries(p) != 1 || p.RelayRefused != nil || !m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("not counted, or the next try did not start at once")
		}
	})
}

// RK10: in S1 any definite refusal ends the try and counts; the next try
// waits for the refused try's expiry or a new reconnect token.
func TestRK10InS1Refusal(t *testing.T) {
	for _, end := range []string{"token", "expiry"} {
		fx := inS1Fx(t)
		c := fx.connID()
		e := rcInit(t, fx, c, curKey)
		og := fx.ownReconnect(c)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if !m.rotationRefused(e, relayErr(403, "forbidden"), m.now()) {
				t.Fatal("not handled")
			}
			if tries(p) != 1 || m.hasOutgoing(c, handshake.PurposeReconnect) || p.RelayRefused == nil {
				t.Fatal("not one failed try at once")
			}
			m.startReconnect(p, m.now())
			if m.hasOutgoing(c, handshake.PurposeReconnect) {
				t.Fatal("the next try did not wait")
			}
			at := m.now()
			switch end {
			case "token":
				p.Reconnect = fx.peerTok(m, c, curKey(m), 50*24*time.Hour, "rc-fresh")
			case "expiry":
				at = og.Created.Add(HandshakeTTL)
				m.rk10Ticks(at.Add(-time.Second))
				if m.hasOutgoing(c, handshake.PurposeReconnect) {
					t.Fatal("started before the expiry")
				}
			}
			m.rk10Ticks(at)
			if p.RelayRefused != nil || !m.hasOutgoing(c, handshake.PurposeReconnect) {
				t.Fatalf("%s: the next try did not start", end)
			}
		})
	}
}

// Not covered by RK10: out of S1 a refusal other than mailbox_unknown, and
// in S1 a 429 or a 5xx, are left to the rules without rotation.
func TestRK10NotCovered(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		if m.rotationRefused(e, relayErr(403, "forbidden"), m.now()) {
			t.Fatal("a refusal out of S1 handled")
		}
	})
	fx = inS1Fx(t)
	c = fx.connID()
	e = rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		for _, err := range []error{relayErr(429, "rate_limited"), relayErr(503, ""), relayErr(500, "")} {
			if m.rotationRefused(e, err, m.now()) {
				t.Fatalf("%v handled", err)
			}
		}
		if m.rotationRefused(&OutboxEntry{ID: "not-an-init"}, relayErr(403, "forbidden"), m.now()) {
			t.Fatal("an entry other than a reconnect's hs.init handled")
		}
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		if m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now()) {
			t.Fatal("handled with rotation off")
		}
	})
}

// RK10 through the deposit: the relay's mailbox_unknown to the hs.init.
func TestRK10AtTheDeposit(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	var mb string
	fx.do(func(m *Manager) {
		mb = m.peer(c).Relay.Mailbox
		for _, e := range m.st.Outbox {
			e.Done = true // only the hs.init meets the refusal (a standing deposit's is RK14's hold, later)
		}
	})
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(404, CodeMailboxUnknown)}
	fx.w.mu.Unlock()
	fx.openReconnect(c)
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if p.RelayRefused == nil || m.hasOutgoing(c, handshake.PurposeReconnect) || tries(p) != 0 || p.State != PeerActive {
			t.Fatal("the deposit's mailbox_unknown is not RK10's")
		}
	})
}

// RK11: having followed the peer, holding its reconnect token (from its
// current mailbox) for the vault's current key while its key for the peer
// is an earlier one, the vault judges no "no valid standing token" until
// the token's exp.
func TestRK11NoStandingTokenWaits(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed", PK: rkPub(rkKey(0x55))}}}
		p.Reconnect = fx.peerTok(m, c, curKey(m), 5*24*time.Hour, "rc-newer")
		exp := p.Reconnect.Exp
		p.Standing = HeldToken{}
		if !m.rk11Wait(p, m.now()) {
			t.Fatal("no wait")
		}
		m.noStandingToken(p, m.now())
		m.refreshHeld(m.now())
		if m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("judged \"no valid standing token\" during RK11's wait")
		}
		if m.rk11Wait(p, exp) {
			t.Fatal("waits past the token's exp")
		}
		p.EarlierRelays = nil
		if m.rk11Wait(p, m.now()) {
			t.Fatal("waits without a follow")
		}
	})
}

// RK11 covers "no reconnect token" too: a standing token for the vault's
// current key held from the peer's current mailbox, no reconnect token.
func TestRK11NoReconnectTokenWaits(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed", PK: rkPub(rkKey(0x55))}}}
		p.Standing = fx.peerTok(m, c, curKey(m), 5*24*time.Hour, "st-newer")
		setKeyFor(m.st.Relay.Recipients[c], encodeRelayKey(oldKey0(m))) // kept under rule T, S2 not run
		p.Reconnect = HeldToken{}
		if len(p.LastEpochID) == 0 {
			id := m.sessions[c].Current().ID()
			p.LastEpochID = id[:]
		}
		m.startReconnect(p, m.now())
		if p.State != PeerActive {
			t.Fatal("judged \"no reconnect token\" during RK11's wait")
		}
		capAt := m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		if m.rk11Wait(p, capAt) {
			t.Fatal("waits past its token's exp") // exp still counts (0.100.7)
		}
		p.Standing = fx.peerTok(m, c, curKey(m), 300*24*time.Hour, "st-long")
		if !m.rk11Wait(p, capAt) {
			t.Fatal("ended at the cap's clock time, before S1's end")
		}
		endS1(m, capAt)
		if m.rk11Wait(p, capAt) {
			t.Fatal("waits after S1's end")
		}
	})
}

// RK11 counts only tokens from the peer's current mailbox, naming a key
// newer than the key for the peer.
func TestRK11OnlyNewerKeysFromTheCurrentMailbox(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed", PK: rkPub(rkKey(0x55))}}}
		exp := m.now().Add(5 * 24 * time.Hour)
		p.Standing = HeldToken{}
		p.Reconnect = fx.peerTok(m, c, oldKey0(m), 5*24*time.Hour, "rc-same")
		if m.rk11Wait(p, m.now()) {
			t.Fatal("waits on a token for the key for the peer")
		}
		p.Reconnect = HeldToken{Token: rkTok(t, rkKey(0x55), curKey(m), exp, "rc-passed"), Exp: exp}
		if m.rk11Wait(p, m.now()) {
			t.Fatal("waits on a token from a passed mailbox")
		}
	})
}

// RK6's wait ends with S1's end at RK13's cap while the vault is in its
// own S1 (0.100.7: not at the cap's clock time), else 60 days after the
// follow.
func TestRK6WaitCap(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		m.st.Relay.Recipients[c].S1Since = t0.Add(-50 * 24 * time.Hour)
		capAt := m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		if got := m.relayWaitCap(p, t0); got.Before(capAt.Add(100 * 365 * 24 * time.Hour)) {
			t.Fatalf("in S1: %v, want no clock end", got)
		}
		p.Reconnect = HeldToken{}
		p.RelayAwaitRC = t0
		if !m.relayAwaitsRC(p, p.LastEpochID, capAt) {
			t.Fatal("ended at the cap's clock time, before S1's end")
		}
	})
	fx = outOfS1(t)
	c = fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if got := m.relayWaitCap(p, m.now()); !got.Equal(m.now().Add(RelayRestartWait)) {
			t.Fatal("out of S1: not 60 days from the follow")
		}
	})
}

// The new records survive a restart.
func TestRK9RK10S9Persist(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.RCRevoked, rec.S9At, rec.S9Short, rec.S9Done = true, m.now(), m.now(), true
		m.peer(c).RelayRefused = &RelayRefusal{Mailbox: "mb", Tok: "tag", Until: m.now(), Since: m.now()}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	})
	fx.restart()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		w := m.peer(c).RelayRefused
		if !rec.RCRevoked || rec.S9At.IsZero() || rec.S9Short.IsZero() || !rec.S9Done || w == nil || w.Mailbox != "mb" || w.Tok != "tag" || w.Until.IsZero() || w.Since.IsZero() {
			t.Fatal("lost at the restart")
		}
	})
}

// setEpoch gives c's record its current epoch (as a handshake records it).
func setEpoch(m *Manager, c string) {
	p := m.peer(c)
	if len(p.LastEpochID) == 0 {
		id := m.sessions[c].Current().ID()
		p.LastEpochID = id[:]
	}
}

// rk11Fx: in S1, the peer followed, a reconnect token from its current
// mailbox for the vault's current key held, no standing token.
func rk11Fx(t *testing.T) (*rotFx, string) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		setEpoch(m, c)
		p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed", PK: rkPub(rkKey(0x55))}}}
		p.Reconnect = fx.peerTok(m, c, curKey(m), 5*24*time.Hour, "rc-newer")
		p.Standing = HeldToken{}
		for _, e := range m.st.Outbox {
			e.Done = true
		}
	})
	return fx, c
}

// Every "no valid standing token" site waits during RK11, and reconnects
// without it (the same state with no follow).
func TestRK11EverySiteWaits(t *testing.T) {
	sites := map[string]func(m *Manager, p *Peer){
		"noStandingToken":  func(m *Manager, p *Peer) { m.noStandingToken(p, m.now()) },
		"refreshHeld":      func(m *Manager, p *Peer) { m.refreshHeld(m.now()) },
		"reconnectExpired": func(m *Manager, p *Peer) { m.reconnectExpired(m.now()) },
	}
	for name, site := range sites {
		for _, follow := range []bool{true, false} {
			fx, c := rk11Fx(t)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				if !follow {
					p.EarlierRelays = nil
				}
				site(m, p)
				opened := m.hasOutgoing(c, handshake.PurposeReconnect)
				if follow && opened {
					t.Fatalf("%s: reconnected during RK11's wait", name)
				}
				if !follow && !opened {
					t.Fatalf("%s: no reconnect without the wait (vacuous)", name)
				}
			})
		}
	}
}

// RK11 keeps a pending rekey that "no valid standing token" would abandon
// (tickPending's no_token).
func TestRK11PendingRekeyKept(t *testing.T) {
	for _, follow := range []bool{true, false} {
		fx, c := rk11Fx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if !follow {
				p.EarlierRelays = nil
			}
			p.Pending = &PendingEpoch{Purpose: handshake.PurposeRekey}
			m.tickPending(p, m.now())
			if follow && p.Pending == nil {
				t.Fatal("a pending rekey abandoned (no_token) during RK11")
			}
			if !follow && p.Pending != nil {
				t.Fatal("not abandoned without the wait (vacuous)")
			}
		})
	}
}

// RK9 and RK10 at a demotion: tickDemoted and reconnectNaming judge no
// "no reconnect token" during RK9's wait, and do at its cap.
func TestRK9AtADemotion(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
		id := m.sessions[c].Current().ID()
		if em := p.epochMeta(id[:]); em != nil {
			em.Demoted = true
		} else {
			p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
		}
		if !m.currentDemoted(p) {
			t.Fatal("setup: not demoted")
		}
		m.tickDemoted(p, m.now())
		m.reconnectNaming(p, p.LastEpochID, "f1", m.now())
		if p.State != PeerActive {
			t.Fatal("judged during RK9's wait at a demotion")
		}
		capAt := m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		m.tickDemoted(p, capAt)
		if p.State != PeerActive {
			t.Fatal("tickDemoted judged at the cap's clock time, before S1's end")
		}
		endS1(m, capAt)
		if p.State != PeerStale {
			t.Fatal("not stale at S1's end")
		}
	})
}

// reconnectNaming waits for RK10 too, and starts once the wait ends.
func TestRK10ReconnectNamingWaits(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, "forbidden"), m.now())
		p.Reconnect = fx.peerTok(m, c, curKey(m), 50*24*time.Hour, "rc-other") // a new token would end it: keep the refused one's tag
		p.RelayRefused.Tok = tokenTag(p.Reconnect.Token)
		pend := &PendingEpoch{Purpose: handshake.PurposeRekey}
		p.Pending = pend
		m.reconnectNaming(p, p.LastEpochID, "f1", m.now())
		if m.hasOutgoing(c, handshake.PurposeReconnect) || p.Pending != pend {
			t.Fatal("reconnectNaming started, or abandoned the own rekey, during RK10's wait")
		}
		p.RelayRefused = nil
		m.reconnectNaming(p, p.LastEpochID, "f1", m.now())
		if !m.hasOutgoing(c, handshake.PurposeReconnect) {
			t.Fatal("no reconnect without the wait (vacuous)")
		}
	})
}

// S9 runs on S1's tick; a reconnect cause at a later S1's end gives its
// own S9 item and suppresses the stale's (0.100.7 RK9: an earlier
// standing-token item and a reconnect cause now).
func TestS9ThroughTheTickThenS1End(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
		rec := m.st.Relay.Recipients[c]
		rec.S9At, rec.S9Short = m.now(), m.now()
		m.unlockDrain = true
		m.s1Tick(m.now().Add(S9Wait))
		if !rec.S9Done {
			t.Fatal("S1's tick did not run S9")
		}
		m.s1Tick(rec.S1Since.Add(S1Cap))
		if m.peer(c).State != PeerStale {
			t.Fatal("setup: S1 did not end")
		}
	})
	n, fed := fedKind(fx, "connection.fork_suspected", "relay_revoked")
	_, staleFed := fedKind(fx, "connection.stale", "")
	if n != 2 || fed != 2 || staleFed != 0 {
		t.Fatalf("fork_suspected %d (%d fed), stale fed %d: want both audited with an item each, no stale item", n, fed, staleFed)
	}
}

// S9's 24 hours, already run out across a lock, are not judged before the
// unlock's drain completes, even once every mailbox has been collected to
// its end (0.100.6 §12.2: Q's token may still be waiting); they are judged
// at the end of the batch that completes it.
func TestS9NotJudgedBeforeTheDrain(t *testing.T) {
	fx, c := s9Fx(t, time.Minute)
	var u time.Time
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.S9Short = rec.S9At.Add(-S9Wait) // set before the lock, its 24 hours run out
		m.s1Tick(m.now())
		if rec.S9Done {
			t.Fatal("S1's tick judged S9 before the unlock's drain")
		}
		u = m.openedAt
	})
	fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter - time.Second), short: true})
	fx.do(func(m *Manager) {
		if m.st.Relay.Recipients[c].S9Done {
			t.Fatal("a batch before the drain's end judged S9")
		}
	})
	fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter), short: true})
	fx.do(func(m *Manager) {
		if !m.unlockDrain || !m.st.Relay.Recipients[c].S9Done {
			t.Fatal("the batch that completes the drain did not judge S9")
		}
	})
	if n, _ := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 {
		t.Fatalf("fork_suspected %d, want 1", n)
	}
}

// S9's 24 hours and S1's cap both ran out while the vault was locked: a
// short batch before the unlock's drain completes (S1's mailboxes
// collected to their end) neither ends S1 nor gives the warning; the batch
// that completes the drain gives connection.fork_suspected, then S1's end
// (0.100.6 §12.2): the warning is not lost to a stale record.
func TestS9DueAcrossALockComesBeforeS1End(t *testing.T) {
	fx, c := s9Fx(t, time.Minute)
	var u time.Time
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.S9Short = m.now().Add(-S9Wait - time.Hour)
		rec.S9At = rec.S9Short.Add(-time.Hour)
		rec.S1Since, rec.RCRevoked = m.now().Add(-S1Cap-time.Hour), false
		u = m.openedAt
	})
	fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter - time.Second), short: true})
	fx.do(func(m *Manager) {
		if m.unlockDrain {
			t.Fatal("setup: the unlock's drain is complete")
		}
		if m.peer(c).State == PeerStale || m.st.Relay.Recipients[c].S9Done {
			t.Fatal("S1's end or S9 judged before the unlock's drain")
		}
	})
	if n, _ := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 0 {
		t.Fatal("warned before the drain")
	}
	fx.s9Batch(c, &pollFake{start: u.Add(DrainPointAfter), short: true})
	fx.do(func(m *Manager) {
		if m.peer(c).State != PeerStale {
			t.Fatal("S1 did not end at the batch that completes the drain")
		}
	})
	if n, fed := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 || fed != 1 {
		t.Fatalf("fork_suspected %d (%d fed), want one with its item", n, fed)
	}
}

// s9Multi is a collector of the current mailbox and an old one, each
// part's collect reported by its pollFake (shortAt from Next), and a third
// mailbox that left the set (mailbox_unknown) with no short collect.
func s9Multi(m *Manager, cur, old *pollNext) *multiCollector {
	return &multiCollector{parts: []*collectPart{
		{mailbox: m.st.Relay.Mailbox, c: cur, main: true},
		{mailbox: "old", c: old},
		{mailbox: "left", c: &pollNext{}, gone: true},
	}, from: map[string]*collectPart{}, now: m.now, drainAfter: m.openedAt.Add(DrainPointAfter),
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
}

// Through a collector of several mailboxes (its Next records each part's
// short collect): S9's wait starts only once every mailbox in the set has
// returned a short collect started r + 180 s or later; a mailbox that left
// the set waits for none.
func TestS9WaitThroughSeveralMailboxes(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	var r time.Time
	fx.do(func(m *Manager) { r, m.unlockDrain = m.st.Relay.Recipients[c].S9At, true })
	at := r.Add(DrainPointAfter)
	cur := &pollNext{pollFake{start: at, short: true}}
	old := &pollNext{pollFake{start: at.Add(-time.Second), short: true}}
	mc := s9Multi(fx.m, cur, old)
	next := func() {
		if _, err := mc.Next(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	next()
	if fx.s9Batch(c, mc) {
		t.Fatal("started with the old mailbox's collect at r + 179 s")
	}
	old.start = at
	next()
	if !fx.s9Batch(c, mc) {
		t.Fatal("not started once every mailbox left in the set was short after r + 180 s")
	}
}

// s9Requester makes a connection request the member approved, before the
// peer's approval (§6.4 "Before activation"), and returns its request ID
// and a maker of its messages: each is left unacked for redelivery until
// activation.
func s9Requester(t *testing.T, fx *rotFx) (string, func(id, dep string) Message) {
	t.Helper()
	d := fx.devFixture
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x51)
	n.hsInit(t, d.m, handshake.PurposeConnection, inv.ID, "c1")
	n.finish(t, d)
	var rid string
	fx.do(func(m *Manager) {
		for id := range m.st.Requests {
			rid = id
		}
	})
	_ = d.send("connection.approve", []byte(`{"pending_id":"`+rid+`"}`))
	_ = n.received(d)
	return rid, func(id, dep string) Message {
		n.n++
		iid, _ := envelope.NewULID(time.Now())
		raw, _ := n.ep.Seal(&envelope.Inner{ID: iid, Type: "message.deliver", TS: time.Now(), Body: []byte(`{}`)})
		return Message{MsgID: id, Sender: relayauth.EncodeKey(n.addr.PK), Payload: raw, DepositedAt: dep}
	}
}

// A message left for redelivery by a rule that still applies (here a
// request's, before activation) is handled for S9's boundary (0.100.7
// §12.2 "Handled"), whenever deposited; once its rule no longer applies
// (the request gone) it holds again until processed or until its
// retention (deposited_at, or its first collect when none was given, plus
// 14 days plus 90 s) has passed.
func TestS9WaitForAMessageLeftForRedelivery(t *testing.T) {
	t.Run("its rule applies", func(t *testing.T) {
		fx, c := s9Fx(t, 5*time.Minute)
		_, msgOf := s9Requester(t, fx)
		var r time.Time
		fx.do(func(m *Manager) { r, m.unlockDrain = m.st.Relay.Recipients[c].S9At, true })
		if !fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}, msgOf("left-1", r.Add(DrainSkew).Format(time.RFC3339Nano))) {
			t.Fatal("a message left for redelivery by a rule that applies held S9's wait")
		}
	})
	for _, dep := range []string{"by r + 90 s", "no deposited_at"} {
		t.Run(dep, func(t *testing.T) {
			fx, c := s9Fx(t, 5*time.Minute)
			rid, msgOf := s9Requester(t, fx)
			var r time.Time
			fx.do(func(m *Manager) { r, m.unlockDrain = m.st.Relay.Recipients[c].S9At, true })
			at := ""
			if dep == "by r + 90 s" {
				at = r.Add(DrainSkew).Format(time.RFC3339Nano)
			}
			msg := msgOf("left-1", at)
			live := &pollFake{start: r.Add(DrainPointAfter), short: true}
			fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter - time.Second), short: true}, msg) // too early to start
			fx.do(func(m *Manager) {
				if _, seen := m.st.SeenMsgIDs["left-1"]; seen {
					t.Fatal("setup: the message was processed, not left for redelivery")
				}
			})
			fx.do(func(m *Manager) {
				if m.s9OwedBy(r.Add(DrainSkew)) {
					t.Fatal("a message left for redelivery by a rule that applies holds S9's boundary")
				}
				delete(m.st.Requests, rid) // its rule no longer applies
				if !m.s9OwedBy(r.Add(DrainSkew)) {
					t.Fatal("no longer left by a rule that applies, yet it does not hold S9's boundary")
				}
			})
			base := r.Add(DrainSkew)
			if dep == "no deposited_at" {
				fx.do(func(m *Manager) { base = m.obls["left-1"].seen })
			}
			if fx.s9Batch(c, live) {
				t.Fatal("started while it held")
			}
			fx.setClk(base.Add(14*24*time.Hour + DrainSkew - time.Second))
			if fx.s9Batch(c, live) {
				t.Fatal("started before its retention passed")
			}
			fx.setClk(base.Add(14*24*time.Hour + DrainSkew))
			if !fx.s9Batch(c, live) {
				t.Fatal("not started once its retention passed")
			}
		})
	}
}

// The handshake answer's rule (§6.3): a message under the new epoch before
// its hs.fin is handled while the answer is open, and holds once it is
// not.
func TestHandledWhileTheAnswerIsOpen(t *testing.T) {
	fx, _ := s9Fx(t, time.Minute)
	fx.do(func(m *Manager) {
		if m.st.Awaiting == nil {
			m.st.Awaiting = map[string]*AwaitingHS{}
		}
		m.st.Awaiting["aw-1"] = &AwaitingHS{}
		m.msgID = "under-new-epoch"
		if !m.leaveForRedelivery(leftRule{answer: "aw-1"}, "p", true, m.now()) {
			t.Fatal("refused under the cap")
		}
		m.msgID = ""
		if !m.handled("under-new-epoch") {
			t.Fatal("not handled while its answer is open")
		}
		delete(m.st.Awaiting, "aw-1")
		if m.handled("under-new-epoch") {
			t.Fatal("handled once its answer is closed")
		}
	})
}

// The cap (0.100.7 §12.2, the owner's decision (b)): at most 32 distinct
// relay IDs left unacked per pending request; a repeat delivery takes no
// new slot; the rest are acked, dropped and audited drop.unacked_cap for
// the request's peer (not the request), filed as a connection though it is
// not active yet, at the first drop and each time the unlock's count
// reaches a power of two.
func TestLeftUnackedCap(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	rid, msgOf := s9Requester(t, fx)
	var r time.Time
	var peer string
	fx.do(func(m *Manager) { r, peer = m.st.Relay.Recipients[c].S9At, m.st.Requests[rid].Peer.ID })
	if peer == "" || peer == rid {
		t.Fatalf("setup: the request's peer %q", peer)
	}
	live := &pollFake{start: r.Add(DrainPointAfter), short: true}
	var batch []Message
	for i := 0; i < LeftUnackedCap; i++ {
		batch = append(batch, msgOf(fmt.Sprintf("m%02d", i), ""))
	}
	fx.s9Batch(c, live, batch...)
	fx.s9Batch(c, live, batch[0], msgOf("over-1", ""), msgOf("over-2", ""))
	fx.do(func(m *Manager) {
		if len(m.leftIDs[leftRule{request: rid}]) != LeftUnackedCap {
			t.Fatalf("left unacked: %d, want %d", len(m.leftIDs[leftRule{request: rid}]), LeftUnackedCap)
		}
		_, again := m.st.SeenMsgIDs["m00"]
		_, o1 := m.st.SeenMsgIDs["over-1"]
		_, o2 := m.st.SeenMsgIDs["over-2"]
		if again || !o1 || !o2 {
			t.Fatalf("acked: repeat %v, past the cap %v %v", again, o1, o2)
		}
		var refs []string
		for _, e := range m.st.Audit {
			if e.Event == "unacked_cap" {
				if e.PeerID != peer {
					t.Fatalf("drop.unacked_cap: peer %q", e.PeerID)
				}
				refs = append(refs, e.Ref)
			}
		}
		if strings.Join(refs, ",") != "1,2" {
			t.Fatalf("drop.unacked_cap counts %v, want 1 then 2", refs)
		}
		for _, a := range fx.sink.got {
			if a.Kind == "drop.unacked_cap" && (a.ConnectionID != peer || a.DeviceID != "") {
				t.Fatalf("drop.unacked_cap filed under connection %q, device %q", a.ConnectionID, a.DeviceID)
			}
		}
	})
	// Two more drops: the count reaches 3 (no entry), then 4.
	fx.s9Batch(c, live, msgOf("over-3", ""), msgOf("over-4", ""))
	fx.do(func(m *Manager) {
		var refs []string
		for _, e := range m.st.Audit {
			if e.Event == "unacked_cap" {
				refs = append(refs, e.Ref)
			}
		}
		if strings.Join(refs, ",") != "1,2,4" {
			t.Fatalf("drop.unacked_cap counts %v, want 1, 2, 4", refs)
		}
	})
}

// A collector of several mailboxes dropped (a failed collect, a new set of
// mailboxes) while the unlock's drain is open or after it, or before any
// refusal: what it held, deposited by r + 90 s, stays owed to S9's
// boundary, and its short collects count; the wait starts once the message
// comes back and is processed.
func TestS9KeepsADroppedCollectorsHeld(t *testing.T) {
	for _, how := range []string{"failed collect", "new set"} {
		for _, when := range []string{"drain open", "drain complete", "before the refusal"} {
			t.Run(how+", "+when, func(t *testing.T) {
				fx, c := s9Fx(t, 5*time.Minute)
				var r time.Time
				fx.do(func(m *Manager) {
					rec := m.st.Relay.Recipients[c]
					r = rec.S9At
					m.unlockDrain = when != "drain open"
					if when == "before the refusal" {
						rec.S9At = time.Time{}
					}
				})
				short := r.Add(DrainPointAfter)
				resp := Message{MsgID: "held-1", DepositedAt: r.Add(DrainSkew).Format(time.RFC3339Nano)}
				var cur string
				fx.do(func(m *Manager) { cur = m.st.Relay.Mailbox })
				a := &collectPart{mailbox: cur, c: &failNext{}, main: true, to: short, drained: true, shortAt: short}
				// the old mailbox not yet collected past it: it waits (one that
				// may go goes before the collect)
				b := &collectPart{mailbox: "old", c: &fakeCollector{}, to: r, shortAt: short}
				mc := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: fx.m.now,
					stopped: func(string) bool { return false }, given: func(string, []string) {},
					held: []heldMsg{{msg: resp, at: r.Add(DrainSkew), part: a}}}
				fx.do(func(m *Manager) {
					m.collector = mc
					if how == "new set" {
						m.resetCollector()
					}
				})
				if how == "failed collect" {
					if _, err := fx.m.Step(context.Background()); err == nil {
						t.Fatal("no error")
					}
				}
				fx.do(func(m *Manager) {
					if _, owed := m.s9Owed["held-1"]; !owed || !m.shortAt[cur].Equal(short) || !m.shortAt["old"].Equal(short) {
						t.Fatalf("dropped: held message owed %v, short collects %v", owed, m.shortAt)
					}
					m.st.Relay.Recipients[c].S9At = r
				})
				live := &pollFake{start: short, short: true}
				if fx.s9Batch(c, live) {
					t.Fatal("started while a dropped collector's message deposited by r + 90 s was unprocessed")
				}
				if !fx.s9Batch(c, live, resp) {
					t.Fatal("not started once it came back and was processed")
				}
			})
		}
	}
}

// A batch from a collector the vault no longer uses starts no S9 wait,
// however short: the set is the live collector's.
func TestS9WaitNotFromADroppedCollector(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	var r time.Time
	fx.do(func(m *Manager) { r, m.unlockDrain = m.st.Relay.Recipients[c].S9At, true })
	col := &pollFake{start: r.Add(DrainPointAfter), short: true}
	fx.do(func(m *Manager) { m.collector, m.collectorMailbox = &pollFake{}, m.st.Relay.Mailbox })
	if err := fx.m.ProcessBatch(context.Background(), col, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].S9Short.IsZero() {
			t.Fatal("a collector no longer the vault's started S9's wait")
		}
		m.collector = nil
	})
	if !fx.s9Batch(c, col) {
		t.Fatal("not started at the live collector's batch")
	}
}

// RK9's counts in one batch at S1's end (0.100.7): per cause one
// connection.fork_suspected audit, one S9 item in all (none for the
// stale), and the plain stale with its item when no cause is new.
func TestS1EndCountsPerCase(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		set                  func(m *Manager, rec *RelayRecipient)
		items, forks, staleF int // S9 items, fork_suspected audits, stale items
	}{
		{"reconnect cause", func(_ *Manager, rec *RelayRecipient) { rec.RCRevoked = true }, 1, 1, 0},
		{"standing wait running", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short = m.now().Add(-2*time.Hour), m.now().Add(-time.Hour)
		}, 1, 1, 0},
		{"standing wait not started (owner a)", func(m *Manager, rec *RelayRecipient) { rec.S9At = m.now().Add(-time.Hour) }, 1, 1, 0},
		{"S9's item in an earlier batch, no new cause", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short, rec.S9Done = m.now().Add(-50*time.Hour), m.now().Add(-49*time.Hour), true
		}, 0, 0, 1},
		{"earlier standing item, reconnect cause now", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short, rec.S9Done, rec.RCRevoked = m.now().Add(-50*time.Hour), m.now().Add(-49*time.Hour), true, true
		}, 1, 1, 0},
		{"both causes at S1's end", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short, rec.RCRevoked = m.now().Add(-2*time.Hour), m.now().Add(-time.Hour), true
		}, 1, 2, 0},
		{"standing 24 hours and reconnect cause in one batch", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short, rec.RCRevoked = m.now().Add(-50*time.Hour), m.now().Add(-S9Wait-time.Hour), true
		}, 1, 2, 0},
		// S9's 24 hours give its item in the batch of S1's end: the one
		// visible warning; the stale is audited without its item.
		{"standing 24 hours alone in S1's end's batch", func(m *Manager, rec *RelayRecipient) {
			rec.S9At, rec.S9Short = m.now().Add(-50*time.Hour), m.now().Add(-S9Wait-time.Hour)
		}, 1, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := inS1Fx(t)
			c := fx.connID()
			fx.do(func(m *Manager) {
				rec := m.st.Relay.Recipients[c]
				rec.S1Since = m.now().Add(-S1Cap - time.Hour)
				tc.set(m, rec)
				m.unlockDrain = true
				m.s1Tick(m.now())
				if m.peer(c).State != PeerStale || !rec.S9Done && tc.forks > 0 {
					t.Fatal("setup: S1 did not end stale with S9 given")
				}
			})
			_, items := fedKind(fx, "connection.fork_suspected", "relay_revoked")
			forks, _ := fedKind(fx, "connection.fork_suspected", "relay_revoked")
			stales, staleF := fedKind(fx, "connection.stale", "")
			if items != tc.items || forks != tc.forks || stales != 1 || staleF != tc.staleF {
				t.Fatalf("S9 items %d, fork_suspected %d, stale %d (%d items); want %d, %d, 1 (%d)",
					items, forks, stales, staleF, tc.items, tc.forks, tc.staleF)
			}
		})
	}
}

// RK6's owed restart is not given up at RK13's cap's clock time in the
// vault's own S1: S1's end ends it, stale with S1's results (0.100.7).
func TestRK6TickEndsWithS1End(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		setEpoch(m, c)
		m.st.Relay.Recipients[c].S1Since = m.now().Add(-50 * 24 * time.Hour)
		p.Reconnect = HeldToken{}
		p.RelayRestart = &RelayRestart{Named: append([]byte(nil), p.LastEpochID...), Since: m.now()}
		capAt := m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		m.rk6Tick(p, capAt)
		if p.RelayRestart == nil || p.State != PeerActive {
			t.Fatal("given up at the cap's clock time, before S1's end")
		}
		endS1(m, capAt)
		if p.State != PeerStale {
			t.Fatal("not stale at S1's end")
		}
	})
}

// A covered refusal that is the third failed try ends stale with no wait.
func TestRK10ThirdTryStale(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	og := fx.ownReconnect(c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.RC = &ReconnectCount{Epoch: append([]byte(nil), og.Named...), Tries: ReconnectTries - 1}
		m.rotationRefused(e, relayErr(403, "forbidden"), m.now())
		if p.State != PeerStale || p.RelayRefused != nil {
			t.Fatal("the third failed try is not stale with its wait cleared")
		}
	})
}

// RK10's limit never makes a suspended connection stale.
func TestRK10NotWhileSuspended(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
		p.Conflict = &RotationConflict{At: m.now()}
		m.rk10Ticks(m.now().Add(RelayRestartWait))
		if p.State != PeerActive || p.RelayRefused == nil {
			t.Fatal("a suspended connection's wait acted")
		}
	})
}

// A stale record's S1 is over: its cap bounds no wait (60 days instead).
func TestRK13CapNotForAStaleRecord(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Recipients[c].Stale = true
		if _, ok := m.rk13Cap(p); ok {
			t.Fatal("a cap for a stale record")
		}
		if !m.relayWaitCap(p, m.now()).Equal(m.now().Add(RelayRestartWait)) {
			t.Fatal("not 60 days")
		}
	})
}

// RK9's wait ends once a reconnect token is held, even if it later goes
// (no longer "only because of" the revocation); S9 at S1's end stays.
func TestRK9WaitClearedByAToken(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
		p.Reconnect = fx.peerTok(m, c, curKey(m), time.Hour, "rc-brief")
		m.rk9Wait(p, m.now())
		later := m.now().Add(2 * time.Hour)
		rec := m.st.Relay.Recipients[c]
		if m.rk9Wait(p, later) || rec.RCWait || !rec.RCRevoked {
			t.Fatal("RK9's wait outlived a held token, or S9's mark went")
		}
	})
}

// The issued reconnect token ends RK9's wait at its adoption.
func TestRK9HeldAtAdoption(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.RCRevoked, rec.RCWait = true, true
		m.rk9Held(m.peer(c))
		if rec.RCWait || !rec.RCRevoked {
			t.Fatal("rk9Held")
		}
	})
}

// earlierOwnTok: only a token bound to a key of the vault's other than the
// current one; never an open token.
func TestEarlierOwnTok(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		open, err := relayauth.MintToken(rkKey(0x71), relayauth.Claims{Iss: p.Relay.Mailbox, Sub: relayauth.OpenSub, Aud: p.Relay.URL,
			Iat: now.Add(-time.Minute), Exp: now.Add(time.Hour), Jti: "open-rc", Scope: relayauth.ScopeDepositOpen})
		if err != nil {
			t.Fatal(err)
		}
		if m.earlierOwnTok(open) || m.earlierOwnTok("not-a-token") || m.earlierOwnTok(fx.peerTok(m, c, curKey(m), time.Hour, "cur").Token) {
			t.Fatal("an open, unreadable or current-key token read as an earlier key's")
		}
		if !m.earlierOwnTok(fx.peerTok(m, c, oldKey0(m), time.Hour, "old").Token) {
			t.Fatal("an earlier key's token not recognised")
		}
	})
}

// RK11 ends with S1's end at RK13's cap even while the token lives, not at
// the cap's clock time (0.100.7).
func TestRK11EndsAtTheCap(t *testing.T) {
	fx, c := rk11Fx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, curKey(m), 300*24*time.Hour, "rc-long")
		capAt := m.st.Relay.Recipients[c].S1Since.Add(S1Cap)
		if !m.rk11Wait(p, capAt) {
			t.Fatal("RK11 ended at the cap's clock time, before S1's end")
		}
		endS1(m, capAt)
		if m.rk11Wait(p, capAt) {
			t.Fatal("RK11 waits after S1's end")
		}
	})
}

// RK11 at a deposit's token_expired: no reconnect during the wait, one
// without it.
func TestRK11AtTokenExpired(t *testing.T) {
	for _, follow := range []bool{true, false} {
		fx, c := rk11Fx(t)
		var mb string
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if !follow {
				p.EarlierRelays = nil
			}
			p.Standing = fx.peerTok(m, c, oldKey0(m), 24*time.Hour, "st-for")
			mb = p.Relay.Mailbox
		})
		fx.w.mu.Lock()
		fx.w.depositErr = map[string]error{mb: relayErr(401, CodeTokenExpired)}
		fx.w.mu.Unlock()
		fx.do(func(m *Manager) {
			p := m.peer(c) // a token message: S1 does not hold it
			m.queueDeposit(&OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: []byte("x"), Type: peerwire.TypeTokenIssued}, m.now())
		})
		fx.drain()
		fx.do(func(m *Manager) {
			opened := m.hasOutgoing(c, handshake.PurposeReconnect)
			if follow && opened {
				t.Fatal("token_expired reconnected during RK11's wait")
			}
			if !follow && !opened {
				t.Fatal("no reconnect without the wait (vacuous)")
			}
		})
	}
}

// rk10Waits ends with the connection no longer active, or rotation off.
func TestRK10WaitEndsOffOrInactive(t *testing.T) {
	for _, how := range []string{"stale", "off"} {
		fx := outOfS1(t)
		c := fx.connID()
		e := rcInit(t, fx, c, nil)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
			if how == "stale" {
				p.State = PeerStale
			} else {
				m.opt.RelayKeyRotation = false
				defer func() { m.opt.RelayKeyRotation = true }()
			}
			if m.rk10Waits(p, m.now()) || p.RelayRefused != nil {
				t.Fatalf("%s: still waits", how)
			}
		})
	}
}

// Only the wait for the links has a limit: after another refusal in S1,
// RK13's cap passing before the try's expiry makes nothing stale.
func TestRK10LimitOnlyForTheLinks(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Recipients[c].S1Since = m.now().Add(-S1Cap + time.Hour)
		m.rotationRefused(e, relayErr(403, "forbidden"), m.now())
		p.RelayRefused.Until = m.now().Add(10 * 24 * time.Hour)
		m.rk10Ticks(m.now().Add(2 * time.Hour))
		if p.State != PeerActive || p.RelayRefused == nil {
			t.Fatal("a refusal's wait for its expiry ended stale at the cap")
		}
	})
}

// A short collect marks only the recipients whose S9 started, so no S9
// fires for the others.
func TestS9ShortOnlyAfterARevocation(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		s9Bound(m, m.now())
		rec := m.st.Relay.Recipients[c]
		if !rec.S9Short.IsZero() {
			t.Fatal("a short collect started S9 with no revocation")
		}
		m.s9Tick(m.peer(c), rec, m.now().Add(2*S9Wait))
	})
	if n, _ := fedKind(fx, "connection.fork_suspected", ""); n != 0 {
		t.Fatal("S9 with no revocation")
	}
}

// S9 is for the token issued for the vault's key for the peer: one naming
// another earlier key is not.
func TestS9OnlyForTheKeyForThePeer(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		setKeyFor(m.st.Relay.Recipients[c], "some-other-earlier-key")
		tok := fx.peerTok(m, c, oldKey0(m), time.Hour, "st-other")
		if m.s9Start(p, &OutboxEntry{ID: "x"}, tok.Token, m.now()) {
			t.Fatal("S9 for a token naming another key than the key for the peer")
		}
	})
}

// Housekeeping runs RK10's tick.
func TestRK10AtHousekeeping(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
		m.housekeeping(m.now().Add(RelayRestartWait))
		if p.State != PeerStale {
			t.Fatal("housekeeping did not run RK10's limit")
		}
	})
}

// RK10's next try is owed only while the refused try's epoch is still
// the one to reconnect from (RK6's guard): another epoch established since
// owes nothing; the same epoch, or a demoted current one, restarts.
func TestRK10NextTryOnlyForTheRefusedEpoch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		other   bool // another epoch current since the refusal
		demoted bool
		want    bool
	}{{"same", false, false, true}, {"superseded", true, false, false}, {"demoted", true, true, true}} {
		fx := outOfS1(t)
		c := fx.connID()
		e := rcInit(t, fx, c, nil)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
			if !bytes.Equal(p.RelayRefused.Named, p.LastEpochID) {
				t.Fatal("the refused try's epoch is not kept")
			}
			if tc.other {
				p.RelayRefused.Named = []byte("an-older-epoch-id-32-bytes-long!")
				p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), p.RelayRefused.Named...)})
			}
			if tc.demoted {
				id := m.sessions[c].Current().ID()
				if em := p.epochMeta(id[:]); em != nil {
					em.Demoted = true
				} else {
					p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
				}
			}
			p.Relay.Mailbox = "newer-mailbox"
			m.rk10Ticks(m.now())
			if got := m.hasOutgoing(c, handshake.PurposeReconnect); got != tc.want {
				t.Fatalf("%s: restarted %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// RK9's wait ends at a reconnect token's adoption by every production
// path (relay.token.issued, a handshake's carried token): once it expires,
// "no reconnect token" is judged again.
func TestRK9WaitEndsAtAdoption(t *testing.T) {
	for _, path := range []string{"issued", "carried"} {
		fx := inS1Fx(t)
		c := fx.connID()
		e := rcInit(t, fx, c, oldKey0)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.rotationRefused(e, relayErr(403, CodeTokenRevoked), m.now())
			ht := fx.peerTok(m, c, curKey(m), time.Hour, "rc-brief-"+path)
			switch path {
			case "issued":
				m.storeIssuedTo(p, peerwire.TokenIssuedBody(TokReconnect, ht.Token), m.now())
			case "carried":
				m.adoptHeld(p, TokReconnect, &p.Reconnect, ht)
			}
			if p.Reconnect.Token != ht.Token || m.st.Relay.Recipients[c].RCWait {
				t.Fatalf("%s: not adopted, or RK9's wait not ended", path)
			}
			m.startReconnect(p, m.now().Add(2*time.Hour))
			if p.State != PeerStale {
				t.Fatalf("%s: \"no reconnect token\" not judged after the adopted token went", path)
			}
		})
	}
}

// timestamp_stale and replay_detected are about the attempt: never RK10's
// (retried, never ended; the lead, #20889).
func TestAttemptRefusalsNotDefinite(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		for _, code := range []string{CodeTimestampStale, CodeReplayDetected} {
			if m.rotationRefused(e, relayErr(401, code), m.now()) || e.Done {
				t.Fatalf("%s handled as RK10's", code)
			}
		}
	})
}

// RK10's wait holds whether or not the refusal left a reconnect token:
// another trigger does not make the connection stale during it.
func TestRK10WaitsWithNoToken(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	og := fx.ownReconnect(c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, CodeTokenInvalid), m.now())
		if p.Reconnect.Token != "" || p.RelayRefused == nil {
			t.Fatal("setup: the token is held, or no wait")
		}
		m.startReconnect(p, m.now())
		m.reconnectNaming(p, p.LastEpochID, "f1", m.now())
		id := m.sessions[c].Current().ID()
		if em := p.epochMeta(id[:]); em != nil {
			em.Demoted = true
		} else {
			p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
		}
		m.tickDemoted(p, m.now())
		if p.State != PeerActive {
			t.Fatal("judged \"no reconnect token\" during RK10's wait")
		}
		m.tickDemoted(p, og.Created.Add(HandshakeTTL))
		if p.State != PeerStale {
			t.Fatal("not judged once the wait ended at the try's expiry")
		}
	})
}

// token_invalid on an earlier key's reconnect token in S1 is RK10's
// failed try, not RK9's.
func TestRK9OnlyRevoked(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, oldKey0)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, CodeTokenInvalid), m.now())
		if tries(p) != 1 || m.st.Relay.Recipients[c].RCRevoked || p.RelayRefused == nil {
			t.Fatal("token_invalid taken as RK9's")
		}
	})
}

// RK10's wait: Since is the first refusal, Until the refused try's
// expiry, Named its epoch.
func TestRK10WaitRecord(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	og := fx.ownReconnect(c)
	var first time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		first = m.now()
		m.rotationRefused(e, relayErr(403, "forbidden"), first.Add(time.Hour))
		w := p.RelayRefused
		if !w.Until.Equal(og.Created.Add(HandshakeTTL)) || !bytes.Equal(w.Named, og.Named) || !w.Since.Equal(first.Add(time.Hour)) {
			t.Fatalf("the wait's record: %+v", w)
		}
		p.RelayRefused = nil
		p.RelayRefused = &RelayRefusal{Mailbox: p.Relay.Mailbox, Since: first}
	})
	e2 := rcInitAgain(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e2, relayErr(403, "forbidden"), m.now().Add(5*time.Hour))
		if !p.RelayRefused.Since.Equal(first) {
			t.Fatal("a later refusal moved the wait's start")
		}
	})
}

// rcInitAgain opens a new reconnect (any wait cleared first) and returns
// its hs.init, keeping the record of the wait.
func rcInitAgain(t *testing.T, fx *rotFx, c string) *OutboxEntry {
	t.Helper()
	var keep *RelayRefusal
	fx.do(func(m *Manager) { keep, m.peer(c).RelayRefused = m.peer(c).RelayRefused, nil })
	e := rcInit(t, fx, c, curKey)
	fx.do(func(m *Manager) { m.peer(c).RelayRefused = keep })
	return e
}

// A different reconnect token that has expired does not end RK10's wait.
func TestRK10ExpiredNewTokenKeepsTheWait(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	e := rcInit(t, fx, c, curKey)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(403, "forbidden"), m.now())
		p.Reconnect = fx.peerTok(m, c, curKey(m), time.Hour, "rc-short")
		if !m.rk10Waits(p, m.now().Add(2*time.Hour)) {
			t.Fatal("an expired token ended the wait")
		}
	})
}

// S9 does not start for a stale record.
func TestS9NotForAStaleRecord(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Recipients[c].Stale = true
		tok := fx.peerTok(m, c, oldKey0(m), time.Hour, "st-stale")
		if m.s9Start(p, &OutboxEntry{ID: "x"}, tok.Token, m.now()) {
			t.Fatal("S9 for a stale record")
		}
	})
}

// S1's end after RK9 marks S9 given; a connection already stale (with its
// item) gets no S9 item.
func TestS1EndS9Once(t *testing.T) {
	for _, already := range []bool{false, true} {
		fx := inS1Fx(t)
		c := fx.connID()
		fx.do(func(m *Manager) {
			p := m.peer(c)
			rec := m.st.Relay.Recipients[c]
			rec.RCRevoked = true
			if already {
				m.markStale(p, m.now())
			}
			m.unlockDrain = true
			m.s1Tick(rec.S1Since.Add(S1Cap))
			if !rec.S9Done {
				t.Fatal("S9 not marked given at S1's end")
			}
		})
		n, fed := fedKind(fx, "connection.fork_suspected", "relay_revoked")
		want := 1
		if already {
			want = 0
		}
		if n != 1 || fed != want {
			t.Fatalf("already=%v: %d audited, %d fed; want 1, %d", already, n, fed, want)
		}
	}
}

// RK11 at quota_exceeded's reconnect.
func TestRK11AtQuotaReconnect(t *testing.T) {
	for _, follow := range []bool{true, false} {
		fx, c := rk11Fx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if !follow {
				p.EarlierRelays = nil
			}
			m.quotaReconnect(p, m.now())
			if opened := m.hasOutgoing(c, handshake.PurposeReconnect); opened == follow {
				t.Fatalf("follow=%v: reconnected %v", follow, opened)
			}
		})
	}
}

// RK10's tick waits while B waits for the batch's messages.
func TestRK10NotWhileBWaits(t *testing.T) {
	fx := outOfS1(t)
	c := fx.connID()
	e := rcInit(t, fx, c, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.rotationRefused(e, relayErr(404, CodeMailboxUnknown), m.now())
		at := m.now().Add(RelayRestartWait)
		p.Pending = &PendingEpoch{Purpose: handshake.PurposeRekey, FinAt: at.Add(-2 * PendingLife)}
		m.drainedOnce, m.unlockDrain = true, true
		m.bWaits = map[string]bool{c: true}
		m.rk10Ticks(at)
		if p.State != PeerActive {
			t.Fatal("RK10's tick ran while B waits")
		}
	})
}

// Rule U's update brings a reconnect token for the peer's new mailbox:
// RK9's wait ends at it too. The update's standing token names the
// vault's key for the peer (an earlier key, rule T), so S2 does not run
// and clear the wait first.
func TestRK9WaitEndsAtAnUpdatesToken(t *testing.T) {
	d, td, p, k := rkConnU(t)
	k1 := rkKey(0x61)
	old := rkKey(0x6a) // an earlier relay key of the vault's, its key for the peer
	addOldKeys(d.m, old)
	if d.m.st.Relay.Recipients == nil {
		d.m.st.Relay.Recipients = map[string]*RelayRecipient{}
	}
	d.m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: relayauth.EncodeKey(rkPub(old)), S1Since: time.Now(), RCRevoked: true, RCWait: true}
	u := rkBody(t, d, k1, rkLink(t, k, k1))
	exp := testNow().Add(20 * 24 * time.Hour)
	u.Token = rkTok(t, k1, rkPub(old), exp, "st-for")
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, u))
	if refs := peerKeyRefs(d); len(refs) != 0 {
		t.Fatalf("setup: the update was refused: %v", refs)
	}
	rec := d.m.st.Relay.Recipients[p.ID]
	if p.Reconnect.Token != u.ReconnectToken || rec.KeyFor != relayauth.EncodeKey(rkPub(old)) {
		t.Fatal("setup: the update's reconnect token not kept, or S2 ran")
	}
	if rec.RCWait || !rec.RCRevoked {
		t.Fatal("RK9's wait outlived the update's reconnect token, or S9's mark went")
	}
}

// RK11 at an upload's token_expired: the attachment runner's reconnect for
// want of a valid standing token waits too (noStandingReconnect).
func TestRK11AtAnUploadsTokenExpired(t *testing.T) {
	for _, follow := range []bool{true, false} {
		fx, c := rk11Fx(t)
		const id = "01JB2Z6V9K3M4N5P6Q7R8S9T90"
		var r *attRunner
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if !follow {
				p.EarlierRelays = nil
			}
			p.Standing = fx.peerTok(m, c, oldKey0(m), 24*time.Hour, "st-up") // the key for the peer: rk11Wait still holds
			m.st.attach().Entries[id] = &AttEntry{ID: id, Conn: c, Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T91", Dir: DirOut, State: AttSending, SentAt: m.now()}
			// a runner without its loop: the test runs the one delivery
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			r = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
			m.att = r
		})
		fx.w.mu.Lock()
		fx.w.blobErr = relayErr(401, CodeTokenExpired)
		fx.w.mu.Unlock()
		fx.m.deliver(context.Background(), r, id, []byte("content"), false, false)
		fx.do(func(m *Manager) {
			m.att = nil
			opened := m.hasOutgoing(c, handshake.PurposeReconnect)
			if follow && opened {
				t.Fatal("an upload's token_expired reconnected during RK11's wait")
			}
			if !follow && !opened {
				t.Fatal("no reconnect without the wait (vacuous)")
			}
		})
	}
}

// RK11 at an undepositable rekey (rule J): the reconnect it would start
// for want of a valid standing token waits too (noStandingReconnect).
func TestRK11AtAnUndepositableRekey(t *testing.T) {
	for _, follow := range []bool{true, false} {
		f := newR29Fx(t)
		f.do(1, func(m *Manager, p *Peer) {
			p.Standing.Exp = f.clk.Add(-time.Minute)
			if !follow {
				return
			}
			m.opt.RelayKeyRotation = true
			m.st.Relay.Recipients = map[string]*RelayRecipient{p.ID: {KeyFor: "an-earlier-key", S1Since: f.clk}}
			p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed", PK: rkPub(rkKey(0x55))}}}
			// a token issued to the passed key that can still deposit keeps it earlier (pruneEarlierRelays)
			m.st.Issued = append(m.st.Issued, IssuedToken{JTI: "to-passed", Kind: TokStanding, Sub: relayauth.EncodeKey(rkPub(rkKey(0x55))), PeerID: p.ID, Exp: f.clk.Add(30 * 24 * time.Hour)})
			if !m.rk11Wait(p, f.clk) {
				t.Fatal("setup: no RK11 wait")
			}
		})
		f.rekey(0)
		f.deliver(0, 1, kHSInit)
		if !f.audited(1, "rekey_undepositable") {
			t.Fatal("setup: the rekey was not undepositable")
		}
		if opened := f.m(1).hasOutgoing(f.id[1], handshake.PurposeReconnect); opened == follow {
			t.Fatalf("follow=%v: reconnected %v", follow, opened)
		}
	}
}

// The batch during which the final mailbox leaves the set judges S9 and
// S1's end as usual (0.100.7 §12.2 "The last real batch"), even a full
// one, after which no batch tells that every mailbox was collected to its
// end.
func TestS1EndInTheLastRealBatch(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	full := make([]Message, MaxBatch)
	for i := range full {
		full[i] = Message{MsgID: fmt.Sprintf("junk-%02d", i), Payload: []byte("x")}
	}
	col := &pollFake{}
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients[c].S1Since = m.now().Add(-S1Cap - time.Hour)
		m.unlockDrain = true
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped = m.now()
		}
		m.st.Relay.Collect.Stopped = m.now() // the final mailbox left during the batch
		m.collector = nil
		if !m.lastRealBatch(col) {
			t.Fatal("setup: not the last real batch")
		}
	})
	if err := fx.m.ProcessBatch(context.Background(), col, full); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients[c]; rec != nil && !rec.Stale {
			t.Fatal("S1's end not judged in the last real batch")
		}
	})
}
