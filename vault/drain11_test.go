package vault

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// With the current mailbox the only one left, an adopted message of it
// goes before the collect: it waits for no poll, not even one that fails.
func TestCurrentSurvivorsAdoptedMessageGoesBeforeAFailingPoll(t *testing.T) {
	fx, _, cur := rotated(t)
	fx.do(func(m *Manager) {
		mainP := &collectPart{mailbox: cur, c: &failNext{}, main: true}
		live := &multiCollector{parts: []*collectPart{mainP}, from: map[string]*collectPart{}, now: m.now,
			stopped: func(string) bool { return false }, given: func(string, []string) {}}
		p := &collectPart{mailbox: cur, c: &fakeCollector{}, main: true}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{"01S": p}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01S"}, part: p, at: m.now().Add(-30 * time.Second)}}}
		m.collector, m.handoffs = live, []*multiCollector{mc}
	})
	n, err := fx.m.Step(context.Background())
	if err != nil || n != 1 || !seen(fx, "01S") {
		t.Fatalf("the adopted message waited for the failing poll: %d, %v, processed %v", n, err, seen(fx, "01S"))
	}
	if _, err := fx.m.Step(context.Background()); err == nil {
		t.Fatal("setup: the next step did not poll")
	}
}

// Held messages given with no collect returning (the only mailbox left
// is an old one whose collect fails) are processed, but are not the
// first drain: that is the next collect that returns fewer than max.
func TestAdoptedMessageWithNoCollectIsNoFirstDrain(t *testing.T) {
	fx, old, _ := rotated(t)
	op := &collectPart{mailbox: old, c: &failNext{}}
	fx.do(func(m *Manager) {
		m.drainedOnce = false
		live := &multiCollector{parts: []*collectPart{op}, from: map[string]*collectPart{}, now: m.now,
			stopped: func(string) bool { return false }, given: func(string, []string) {}}
		p := &collectPart{mailbox: old, c: &fakeCollector{}}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{"01D": p}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01D"}, part: p, at: m.now().Add(-30 * time.Second)}}}
		m.collector, m.handoffs = live, []*multiCollector{mc}
	})
	if n, err := fx.m.Step(context.Background()); err != nil || n != 1 || !seen(fx, "01D") {
		t.Fatalf("setup: the adopted message was not processed: %d, %v", n, err)
	}
	fx.do(func(m *Manager) {
		if m.drainedOnce {
			t.Fatal("a batch with no collect returning counted as the first drain")
		}
		op.c = &fakeCollector{} // its collect returns, empty
	})
	if _, err := fx.m.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !m.drainedOnce {
			t.Fatal("setup: the collect that returned was not the first drain")
		}
	})
}

// A dropped collector's held message is judged by the rule whatever the
// next collector is, one that cannot adopt included: a stopped old
// mailbox's message waits behind the current mailbox until the dropped
// collector had collected it past the message.
func TestHandOffJudgesByTheRuleWhateverTheCollector(t *testing.T) {
	fx, old, cur := rotated(t)
	var curPart *collectPart
	var at time.Time
	fx.do(func(m *Manager) {
		at = m.now().Add(-30 * time.Second)
		m.st.Relay.Old[0].Collect.Stopped = m.now()
		op := &collectPart{mailbox: old, c: &fakeCollector{}, gone: true}
		curPart = &collectPart{mailbox: cur, c: &fakeCollector{}, main: true}
		mc := &multiCollector{parts: []*collectPart{op, curPart}, from: map[string]*collectPart{"01L": op}, now: m.now,
			held: []heldMsg{{msg: Message{MsgID: "01L"}, part: op, at: at}}}
		m.collector, m.handoffs = &fakeCollector{}, []*multiCollector{mc}
	})
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if seen(fx, "01L") {
		t.Fatal("processed before the current mailbox was collected past it")
	}
	fx.do(func(m *Manager) { curPart.to = at })
	if err := fx.m.handOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !seen(fx, "01L") {
		t.Fatal("still waiting once the current mailbox was collected past it")
	}
}

// lockOnClose locks the vault when it is closed.
type lockOnClose struct {
	fakeCollector
	m *Manager
}

func (c *lockOnClose) Close() error { return c.m.Lock(context.Background()) }

// A lock while the step processes what dropped collectors hold ends the
// step with ErrLocked.
func TestLockDuringAHandOffEndsTheStep(t *testing.T) {
	fx, _, cur := rotated(t)
	fx.do(func(m *Manager) {
		p := &collectPart{mailbox: cur, c: &lockOnClose{m: m}, main: true}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now}
		m.collector, m.handoffs = &fakeCollector{}, []*multiCollector{mc}
	})
	if _, err := fx.m.Step(context.Background()); !errors.Is(err, ErrLocked) {
		t.Fatalf("Step after a lock in its hand-off: %v", err)
	}
}

// A message left unacked before any refusal holds a later refusal's S9
// wait once its rule no longer applies (0.100.7 §12.2): it was collected
// and is not handled, whether or not a wait was pending when it came.
func TestS9WaitHeldByAMessageLeftBeforeTheRefusal(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	rid, msgOf := s9Requester(t, fx)
	var r time.Time
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		r, m.unlockDrain = rec.S9At, true
		rec.S9At = time.Time{} // no refusal yet
	})
	msg := msgOf("left-0", r.Add(-time.Minute).Format(time.RFC3339Nano))
	fx.s9Batch(c, &pollFake{start: r.Add(-30 * time.Second), short: true}, msg)
	fx.do(func(m *Manager) {
		if _, seen := m.st.SeenMsgIDs["left-0"]; seen {
			t.Fatal("setup: the message was processed, not left for redelivery")
		}
		delete(m.st.Requests, rid)        // its rule no longer applies
		m.st.Relay.Recipients[c].S9At = r // the refusal
	})
	live := &pollFake{start: r.Add(DrainPointAfter), short: true}
	if fx.s9Batch(c, live) {
		t.Fatal("started while a message left before the refusal, deposited by r + 90 s, was not handled")
	}
	fx.do(func(m *Manager) { m.s9Note(Message{MsgID: "left-0"}, true) })
	if !fx.s9Batch(c, live) {
		t.Fatal("setup: not started once it was processed")
	}
}

// A batch of a collector that is no longer the vault's retires no
// obligation by mailbox: its set says nothing of the mailboxes collected
// now.
func TestDroppedCollectorsBatchRetiresNoObligationByMailbox(t *testing.T) {
	fx, old, cur := rotated(t)
	fx.do(func(m *Manager) {
		now := m.now()
		m.noteObl(Message{MsgID: "01O", DepositedAt: now.Format(time.RFC3339Nano)}, old, true)
		m.collector = &fakeCollector{}
	})
	dropped := &multiCollector{parts: []*collectPart{{mailbox: cur, c: &fakeCollector{}, main: true, shortAt: fx.m.now()}},
		from: map[string]*collectPart{}, now: fx.m.now, collected: true}
	if err := fx.m.ProcessBatch(context.Background(), dropped, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if _, ok := m.obls["01O"]; !ok {
			t.Fatal("a dropped collector's batch retired an obligation of a mailbox outside its own set")
		}
	})
}

// A redelivery keeps a message's first collect: the retention of one with
// no deposited_at runs from when this unlock first collected it.
func TestRedeliveryKeepsTheFirstSeenTime(t *testing.T) {
	fx, c := s9Fx(t, 5*time.Minute)
	_, msgOf := s9Requester(t, fx)
	first := fx.m.now()
	msg := msgOf("left-1", "")
	fx.s9Batch(c, &pollFake{start: first, short: true}, msg)
	fx.setClk(first.Add(time.Hour))
	fx.s9Batch(c, &pollFake{start: first.Add(time.Hour), short: true}, msg)
	fx.do(func(m *Manager) {
		o, ok := m.obls["left-1"]
		if !ok {
			t.Fatal("setup: no obligation")
		}
		if !o.seen.Equal(first) {
			t.Fatalf("first collect %v, recorded %v", first, o.seen)
		}
	})
}

// backlogMailbox gives its messages oldest first, at most a batch per
// collect, each once (their leases do not end in the test).
type backlogMailbox struct {
	fakeCollector
	msgs  []Message
	next  int
	polls int
}

func (b *backlogMailbox) Next(context.Context) ([]Message, error) {
	b.polls++
	end := min(b.next+MaxBatch, len(b.msgs))
	out := b.msgs[b.next:end]
	b.next = end
	return out, nil
}

// A message adopted from a mailbox that left holds back the current
// mailbox's later messages until its first short collect, a backlog of
// more than a batch included: they are kept meanwhile, then go in order,
// the adopted message first.
func TestBacklogBehindAnAdoptedMessage(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	var backlog []Message
	for i := range 40 {
		backlog = append(backlog, Message{MsgID: fmt.Sprintf("b%02d", i),
			DepositedAt: now.Add(-9*time.Minute + time.Duration(i)*time.Second).Format(time.RFC3339Nano)})
	}
	mb := &backlogMailbox{msgs: backlog}
	lent := &collectPart{mailbox: "left-mb", c: &fakeCollector{}, gone: true}
	main := &collectPart{mailbox: "cur", c: mb, main: true}
	c := &multiCollector{parts: []*collectPart{lent, main}, from: map[string]*collectPart{"x": lent}, now: clock,
		stopped: func(string) bool { return false }, given: func(string, []string) {},
		held: []heldMsg{{msg: Message{MsgID: "x"}, part: lent, at: now.Add(-10 * time.Minute), handed: true}}}
	var got []string
	for i := range 3 {
		out, err := c.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && len(out) != 0 {
			t.Fatalf("went before the current mailbox's short collect: %d", len(out))
		}
		if len(got) == 0 && len(out) == 0 && len(c.held) != 1+MaxBatch {
			t.Fatalf("a full collect behind the adopted message: %d held", len(c.held))
		}
		for _, m := range out {
			got = append(got, m.MsgID)
		}
	}
	want := []string{"x"}
	for _, m := range backlog {
		want = append(want, m.MsgID)
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("processed %v", got)
	}
	if mb.polls != 2 {
		t.Fatalf("%d collects: the rest of the backlog waited for one more", mb.polls)
	}
}

// Of several mailboxes, the first drain is a round in which every one in
// the set was collected with fewer than max and nothing of the unlock's
// backlog is still held: not a short collect of one while another's full
// batch waits held.
func TestFirstDrainOfSeveralNeedsEveryMailboxDrained(t *testing.T) {
	fx, old, cur := rotated(t)
	now := fx.m.now()
	var backlog []Message
	for i := range MaxBatch {
		backlog = append(backlog, Message{MsgID: fmt.Sprintf("f%02d", i),
			DepositedAt: now.Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano)})
	}
	mb := &backlogMailbox{msgs: backlog}
	op := &collectPart{mailbox: old, c: &fakeCollector{}}
	live := &multiCollector{parts: []*collectPart{op, {mailbox: cur, c: mb, main: true}}, from: map[string]*collectPart{},
		now: fx.m.now, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	fx.do(func(m *Manager) { m.drainedOnce, m.collector, m.handoffs, m.openedAt = false, live, nil, now })
	if n, err := fx.m.Step(context.Background()); err != nil || n != 0 {
		t.Fatalf("setup: the full batch was not held: %d, %v", n, err)
	}
	fx.do(func(m *Manager) {
		if m.drainedOnce {
			t.Fatal("the first drain while the current mailbox's full batch waits held")
		}
	})
	fx.setClk(now.Add(2 * collectedToWindow)) // its short collect: collected past them
	if n, err := fx.m.Step(context.Background()); err != nil || n != MaxBatch {
		t.Fatalf("setup: the held batch did not go: %d, %v", n, err)
	}
	fx.do(func(m *Manager) {
		if !m.drainedOnce {
			t.Fatal("not the first drain once every mailbox was drained and all given")
		}
	})
}

// A stopped old mailbox leaves the set before what is held is released
// ahead of the collect: a message it held back goes without a poll.
func TestStoppedMailboxLeavesBeforeTheEarlyRelease(t *testing.T) {
	fx, old, cur := rotated(t)
	fx.do(func(m *Manager) {
		at := m.now().Add(-30 * time.Second)
		m.st.Relay.Old[0].Collect.Stopped = m.now()
		op := &collectPart{mailbox: old, c: &fakeCollector{}, to: at.Add(-time.Minute)}
		mainP := &collectPart{mailbox: cur, c: &failNext{}, main: true, to: at}
		live := &multiCollector{parts: []*collectPart{op, mainP}, now: m.now,
			from:    map[string]*collectPart{"01T": mainP},
			stopped: func(mb string) bool { return mb == old }, given: func(string, []string) {},
			held: []heldMsg{{msg: Message{MsgID: "01T"}, part: mainP, at: at}}}
		m.collector, m.handoffs = live, nil
	})
	if n, err := fx.m.Step(context.Background()); err != nil || n != 1 || !seen(fx, "01T") {
		t.Fatalf("waited for the poll: %d, %v", n, err)
	}
}

// Each condition of a drained round of several mailboxes on its own: a
// full collect (all of it given), a mailbox whose collect failed or whose
// relay asked to wait (nothing held), and more of the unlock's backlog
// held than one batch gives (every collect short) are no first drain;
// every collect short with all given is, and so is one with only later
// traffic held for its order.
func TestFirstDrainOfSeveralEachCondition(t *testing.T) {
	for _, tc := range []struct {
		name    string
		build   func(old, cur string, now time.Time) []*collectPart
		held    int
		drained bool
	}{
		{"a full collect, all given", func(_, cur string, now time.Time) []*collectPart {
			var full []Message
			for i := range MaxBatch {
				full = append(full, Message{MsgID: fmt.Sprintf("g%02d", i), DepositedAt: now.Format(time.RFC3339Nano)})
			}
			return []*collectPart{{mailbox: cur, c: &backlogMailbox{msgs: full}, main: true}}
		}, 0, false},
		{"a mailbox's collect failed", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &failNext{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, 0, false},
		{"a mailbox's relay asked to wait", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &fakeCollector{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, -1, false},
		{"more held than a batch", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &fakeCollector{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, MaxBatch + 8, false},
		{"every collect short, all given", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &fakeCollector{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, 0, true},
		{"every collect short, a dated backlog message held", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &fakeCollector{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, -3, false},
		{"every collect short, later traffic held for its order", func(old, cur string, _ time.Time) []*collectPart {
			return []*collectPart{{mailbox: old, c: &fakeCollector{}}, {mailbox: cur, c: &fakeCollector{}, main: true}}
		}, -2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx, old, cur := rotated(t)
			fx.do(func(m *Manager) {
				parts := tc.build(old, cur, m.now())
				live := &multiCollector{parts: parts, from: map[string]*collectPart{}, now: m.now,
					stopped: func(string) bool { return false }, given: func(string, []string) {}}
				main := parts[len(parts)-1]
				m.openedAt = m.now() // the unlock: the held backlog below was deposited before it
				switch tc.held {
				case -1: // the old mailbox's relay asked to wait
					until := m.now().Add(time.Hour)
					live.waitUntil = func(mb string) time.Time {
						if mb == old {
							return until
						}
						return time.Time{}
					}
				case -2, -3: // after t (later traffic), or by t but after the unlock (its backlog)
					late := m.now().Add(DrainSkew + time.Minute)
					if tc.held == -3 {
						late = m.now().Add(DrainSkew - time.Second)
					}
					live.from["late"] = main
					live.held = append(live.held, heldMsg{part: main, at: late,
						msg: Message{MsgID: "late", DepositedAt: late.Format(time.RFC3339Nano)}})
				}
				for i := range max(tc.held, 0) {
					id := fmt.Sprintf("h%02d", i)
					live.from[id] = main
					live.held = append(live.held, heldMsg{msg: Message{MsgID: id}, part: main,
						at: m.now().Add(-10*time.Minute + time.Duration(i)*time.Millisecond)})
				}
				m.drainedOnce, m.collector, m.handoffs = false, live, nil
			})
			if _, err := fx.m.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				if m.drainedOnce != tc.drained {
					t.Fatalf("first drain %v, want %v", m.drainedOnce, tc.drained)
				}
			})
		})
	}
}
