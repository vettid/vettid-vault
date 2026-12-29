package vault

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// clockCollector is a live poll collector whose per-message mailbox lookup
// moves the vault's clock on by step: time passes while a batch's messages
// are handled.
type clockCollector struct {
	pollFake
	fx   *rotFx
	step time.Duration
}

func (c *clockCollector) mailboxOf(string) string {
	c.fx.cmu.Lock()
	c.fx.vclk = c.fx.vclk.Add(c.step)
	c.fx.cmu.Unlock()
	return ""
}

// noCollect is a collector of several mailboxes, each at its drain point
// and short after start, in a round in which no collect returned.
func noCollect(cur string, start time.Time) *multiCollector {
	return &multiCollector{parts: []*collectPart{
		{mailbox: cur, c: &fakeCollector{}, main: true, to: start, drained: true, shortAt: start},
	}, from: map[string]*collectPart{}, now: time.Now}
}

// S1's end is judged at a real batch once the unlock's drain is complete
// (0.100.7 §12.2), also while a message is held back (steady recent
// traffic): nothing more waits for every mailbox to be collected to its
// end with nothing held.
func TestS1EndJudgedWithAMessageHeld(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	var cur string
	var now time.Time
	fx.do(func(m *Manager) {
		cur, now = m.st.Relay.Mailbox, m.now()
		m.st.Relay.Recipients[c].S1Since = now.Add(-S1Cap - time.Hour)
		m.unlockDrain = true
	})
	part := &collectPart{mailbox: cur, c: &fakeCollector{}, main: true, to: now, drained: true}
	mc := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{}, now: fx.m.now, collected: true,
		held: []heldMsg{{msg: Message{MsgID: "fresh", DepositedAt: now.Format(time.RFC3339Nano)}, at: now, part: part}}}
	fx.s9Batch(c, mc)
	fx.do(func(m *Manager) {
		if m.peer(c).State != PeerStale {
			t.Fatal("S1's end not judged at a real batch while a message was held")
		}
	})
}

// A round that is not a batch judges nothing (0.100.7 §12.2 "The last real
// batch"): the idle collector's, or one of several mailboxes in which no
// collect returned (each failed, was waited out, or its mailbox left or
// stopped). Neither S1's end, S9's 24 hours, S9's start, the drain's
// completion, the first drain (drainedOnce) nor B; the next real batch
// judges them.
func TestNotABatchJudgesNothing(t *testing.T) {
	rounds := map[string]func(cur string, start time.Time) Collector{
		"idle":       func(string, time.Time) Collector { return idleCollector{} },
		"no collect": func(cur string, start time.Time) Collector { return noCollect(cur, start) },
	}
	for name, round := range rounds {
		t.Run(name+": S1's end", func(t *testing.T) {
			fx := inS1Fx(t)
			c := fx.connID()
			var cur string
			fx.do(func(m *Manager) {
				cur = m.st.Relay.Mailbox
				m.st.Relay.Recipients[c].S1Since = m.now().Add(-S1Cap - time.Hour)
				m.unlockDrain = true
			})
			fx.s9Batch(c, round(cur, fx.m.now()))
			fx.do(func(m *Manager) {
				if m.peer(c).State == PeerStale {
					t.Fatal("S1's end judged at a round that is not a batch")
				}
			})
			fx.s9Batch(c, &pollFake{start: fx.m.now(), short: true})
			fx.do(func(m *Manager) {
				if m.peer(c).State != PeerStale {
					t.Fatal("S1's end not judged at the next real batch")
				}
			})
		})
		t.Run(name+": S9's 24 hours", func(t *testing.T) {
			fx, c := s9Fx(t, 5*time.Minute)
			var cur string
			fx.do(func(m *Manager) {
				cur = m.st.Relay.Mailbox
				rec := m.st.Relay.Recipients[c]
				rec.S9Short = m.now().Add(-S9Wait - time.Hour)
				m.unlockDrain = true
			})
			fx.s9Batch(c, round(cur, fx.m.now()))
			if n, _ := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 0 {
				t.Fatal("S9's 24 hours judged at a round that is not a batch")
			}
			fx.s9Batch(c, &pollFake{start: fx.m.now(), short: true})
			if n, _ := fedKind(fx, "connection.fork_suspected", "relay_revoked"); n != 1 {
				t.Fatal("S9's 24 hours not judged at the next real batch")
			}
		})
		t.Run(name+": S9's start", func(t *testing.T) {
			fx, c := s9Fx(t, 5*time.Minute)
			var cur string
			var short time.Time
			fx.do(func(m *Manager) {
				cur, short = m.st.Relay.Mailbox, m.st.Relay.Recipients[c].S9At.Add(DrainPointAfter)
				m.unlockDrain = true
				m.noteShort(cur, short)
			})
			if fx.s9Batch(c, round(cur, short)) {
				t.Fatal("S9's wait started at a round that is not a batch")
			}
			if !fx.s9Batch(c, &pollFake{start: short, short: true}) {
				t.Fatal("S9's wait not started at the next real batch")
			}
		})
	}
	t.Run("no collect: the drain and drainedOnce", func(t *testing.T) {
		fx, c := s9Fx(t, 5*time.Minute)
		var cur string
		var u time.Time
		fx.do(func(m *Manager) { cur, u, m.drainedOnce = m.st.Relay.Mailbox, m.openedAt, false })
		mc := noCollect(cur, u.Add(DrainPointAfter))
		fx.s9Batch(c, mc)
		fx.do(func(m *Manager) {
			if m.unlockDrain || m.drainedOnce {
				t.Fatalf("a round with no collect: drain complete %v, drained once %v", m.unlockDrain, m.drainedOnce)
			}
		})
		mc.collected, mc.drainedRound = true, true // an empty poll returned, short: a real batch, the first drain
		fx.s9Batch(c, mc)
		fx.do(func(m *Manager) {
			if !m.unlockDrain || !m.drainedOnce {
				t.Fatalf("a real empty batch: drain complete %v, drained once %v", m.unlockDrain, m.drainedOnce)
			}
		})
	})
	for name, round := range rounds {
		t.Run(name+": B", func(t *testing.T) {
			f := newR29Fx(t)
			f.longTokens()
			_, e1 := f.lostConfirm()
			f.advance(PendingLife + time.Hour)
			m := f.m(0)
			batch := func(c Collector) {
				m.mu.Lock()
				m.collector, m.collectorMailbox, m.unlockDrain = c, m.st.Relay.Mailbox, true
				m.mu.Unlock()
				if err := m.ProcessBatch(context.Background(), c, nil); err != nil {
					t.Fatal(err)
				}
			}
			m.mu.Lock()
			cur := m.st.Relay.Mailbox
			m.mu.Unlock()
			batch(round(cur, f.clk))
			if f.p(0).Pending == nil || !bytes.Equal(f.p(0).Pending.ID, e1) {
				f.dump()
				t.Fatal("B judged at a round that is not a batch")
			}
			batch(&pollFake{start: f.clk, short: true})
			if f.p(0).Pending != nil {
				f.dump()
				t.Fatal("B not judged at the next real batch")
			}
		})
	}
}

// A slot under the cap is freed when its message is processed, and when
// its retention runs out: the overflow is decided after that (0.100.7
// §12.2), so a new ID is left unacked, not dropped.
func TestCapSlotFreed(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) {
		now := m.now()
		fill := func(r leftRule, tag string, dep time.Time) {
			for i := range LeftUnackedCap {
				id := tag + string(rune('A'+i/26)) + string(rune('a'+i%26))
				m.msgID = id
				if !m.leaveForRedelivery(r, "p", true, now) {
					t.Fatalf("setup: %s not left", id)
				}
				m.noteObl(Message{MsgID: id, DepositedAt: dep.Format(time.RFC3339Nano)}, "mb", true)
			}
		}
		over := func(r leftRule, id string) bool {
			m.msgID = id
			return m.leaveForRedelivery(r, "p", true, now)
		}
		byProc := leftRule{answer: "aw-proc"}
		fill(byProc, "p", now)
		if over(byProc, "p-over-1") {
			t.Fatal("setup: past the cap, left")
		}
		m.drainNote(Message{MsgID: "pAa"}, "mb", true) // processed
		if !over(byProc, "p-over-2") {
			t.Fatal("a slot freed by processing was not taken")
		}
		byExp := leftRule{answer: "aw-exp"}
		fill(byExp, "e", now.Add(-m.retention()-DrainSkew)) // every one's retention ran out
		if !over(byExp, "e-over") {
			t.Fatal("a slot whose retention ran out was not freed before the overflow")
		}
		if _, ok := m.obls["eAa"]; ok {
			t.Fatal("the expired IDs' obligations were kept")
		}
		m.msgID = ""
	})
}

// A collected message's obligation is filed under the mailbox it was
// collected from: for a lone collector the one it polls, not the current
// one (collectedFrom), and the set a lone collector's batch takes is that
// mailbox too.
func TestObligationUnderThePolledMailbox(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	_, msgOf := s9Requester(t, fx)
	live := &pollFake{start: fx.m.now(), short: true}
	fx.do(func(m *Manager) { m.collector, m.collectorMailbox = live, "polled-a" })
	if err := fx.m.ProcessBatch(context.Background(), live, []Message{msgOf("left-polled", "")}); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		o, ok := m.obls["left-polled"]
		if !ok || o.mailbox != "polled-a" {
			t.Fatalf("obligation %v under %q, want under the polled mailbox", ok, o.mailbox)
		}
		if set, _ := m.collectSet(live); !set["polled-a"] || len(set) != 1 {
			t.Fatalf("a lone collector's set %v, want the mailbox it polls", set)
		}
	})
	_ = c
}

// The decisions at a batch's end take the time after its messages, not
// the time the batch started: S1's end that falls due while the batch is
// handled is judged in it, and S9's 24 hours start at that time.
func TestBatchEndDecisionsAfterTheMessages(t *testing.T) {
	t.Run("S1's end", func(t *testing.T) {
		fx := inS1Fx(t)
		c := fx.connID()
		fx.do(func(m *Manager) {
			m.st.Relay.Recipients[c].S1Since = m.now().Add(-S1Cap + 30*time.Second)
			m.unlockDrain = true
		})
		col := &clockCollector{pollFake: pollFake{start: fx.m.now(), short: true}, fx: fx, step: 30 * time.Second}
		fx.s9Batch(c, col, Message{MsgID: "junk"})
		fx.do(func(m *Manager) {
			if m.peer(c).State != PeerStale {
				t.Fatal("S1's end, due during the batch, not judged at its end")
			}
		})
	})
	t.Run("S9's start", func(t *testing.T) {
		fx, c := s9Fx(t, 5*time.Minute)
		var short, start time.Time
		fx.do(func(m *Manager) {
			short, start = m.st.Relay.Recipients[c].S9At.Add(DrainPointAfter), m.now()
			m.unlockDrain = true
		})
		col := &clockCollector{pollFake: pollFake{start: short, short: true}, fx: fx, step: 30 * time.Second}
		if !fx.s9Batch(c, col, Message{MsgID: "junk"}) {
			t.Fatal("setup: S9's wait not started")
		}
		fx.do(func(m *Manager) {
			end := m.now() // the clock moved only while the messages were handled
			if got := m.st.Relay.Recipients[c].S9Short; !end.After(start) || !got.Equal(end.UTC()) {
				t.Fatalf("S9's 24 hours from %v, want the batch's end %v (it started %v)", got, end, start)
			}
		})
	})
}

// The last real batch (0.100.7 §12.2): a dropped collector whose final
// mailbox left the set is not the last real batch while it still holds
// messages; the batch that gives the last of them is.
func TestLastRealBatchAfterWhatItHolds(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) {
		now := m.now()
		m.st.Relay.Collect.Stopped = now
		for i := range m.st.Relay.Old {
			m.st.Relay.Old[i].Collect.Stopped = now
		}
		part := &collectPart{mailbox: "gone", c: &fakeCollector{}}
		mc := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{},
			held: []heldMsg{{msg: Message{MsgID: "h1"}, part: part}}}
		m.collector = nil
		if m.lastRealBatch(mc) {
			t.Fatal("the last real batch while the dropped collector still holds a message")
		}
		if got := mc.releaseAll(); len(got) != 1 {
			t.Fatalf("released %d", len(got))
		}
		if !m.lastRealBatch(mc) {
			t.Fatal("not the last real batch once it holds nothing")
		}
	})
}

// Each round starts not collected (0.100.7 §12.2 "a real batch"): a round
// of a collector with no main part in which every collect failed is not a
// batch, though the round before it collected.
func TestRoundStartsNotCollected(t *testing.T) {
	part := &collectPart{mailbox: "old-a", c: &fakeCollector{}}
	mc := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{}, now: time.Now,
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := mc.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !realBatch(mc, nil) {
		t.Fatal("setup: a round whose collect returned is not a batch")
	}
	part.c = &failNext{}
	if _, err := mc.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if realBatch(mc, nil) {
		t.Fatal("a round in which every collect failed is a batch, as the round before")
	}
}

// The peer an answer awaits hs.fin from is a connection when it is a new
// one of that kind or a known connection; a device (new or known) and a
// peer no longer known are not: drop.unacked_cap is filed accordingly.
func TestAwaitingConn(t *testing.T) {
	fx := inS1Fx(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		var dev string
		for id := range m.st.Devices {
			dev = id
			break
		}
		cases := []struct {
			name string
			aw   AwaitingHS
			want bool
		}{
			{"new connection", AwaitingHS{PeerID: "n1", New: &Peer{Kind: KindConnection}}, true},
			{"new app", AwaitingHS{PeerID: "n2", New: &Peer{Kind: KindApp}}, false},
			{"known connection", AwaitingHS{PeerID: c}, true},
			{"known device", AwaitingHS{PeerID: dev}, false},
			{"unknown", AwaitingHS{PeerID: "gone"}, false},
		}
		if dev == "" {
			t.Fatal("setup: no device")
		}
		for _, tc := range cases {
			if got := awaitingConn(m, &tc.aw); got != tc.want {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
	})
}
