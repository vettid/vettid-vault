package vault

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// A stop recorded before the round ends the stopped mailbox's collects at
// the start of Next: what it held back goes at once, with no poll of any
// mailbox, and the latest collecting round's drained state is kept.
func TestStopAtTheRoundStartReleasesWithNoPoll(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	t.Run("old mailboxes only", func(t *testing.T) {
		first, second := &hookNext{}, &hookNext{}
		stoppedP := &collectPart{mailbox: "first", c: first, to: at.Add(-time.Minute)}
		liveP := &collectPart{mailbox: "second", c: second, to: now.Add(-collectedToWindow)}
		c := &multiCollector{parts: []*collectPart{stoppedP, liveP}, from: map[string]*collectPart{"x": liveP},
			now: func() time.Time { return now }, given: func(string, []string) {},
			stopped: func(mb string) bool { return mb == "first" },
			held:    []heldMsg{{msg: Message{MsgID: "x"}, part: liveP, at: at}}}
		out, err := c.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 1 || out[0].MsgID != "x" {
			t.Fatalf("released %v", out)
		}
		if first.polls != 0 || second.polls != 0 || !stoppedP.gone {
			t.Fatalf("collects %d, %d, stopped gone %v", first.polls, second.polls, stoppedP.gone)
		}
	})
	t.Run("with the current mailbox", func(t *testing.T) {
		old, cur := &hookNext{}, &hookNext{}
		stoppedP := &collectPart{mailbox: "old", c: old, to: at.Add(-time.Minute)}
		mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
		c := &multiCollector{parts: []*collectPart{stoppedP, mainP}, from: map[string]*collectPart{"x": mainP},
			now: func() time.Time { return now }, given: func(string, []string) {},
			stopped:      func(mb string) bool { return mb == "old" },
			held:         []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}},
			drainedRound: true} // the latest collecting round's
		out, err := c.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 1 || out[0].MsgID != "x" || old.polls != 0 || cur.polls != 0 {
			t.Fatalf("released %v, collects %d, %d", out, old.polls, cur.polls)
		}
		if !c.drainedAll() {
			t.Fatal("a batch released with no collect lost the latest collecting round's drained state")
		}
	})
}

// An old mailbox whose every poll lets a batch go (its relay gives again,
// a full batch at a time, messages both mailboxes are collected past)
// does not put off the current mailbox's long poll round after round:
// after a round that let messages go before it, the next round reaches it.
// Nothing is lost or reordered.
func TestCurrentPollIsNotPutOffByAnOldBacklog(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var msgs []Message
	for i := range 3 * MaxBatch {
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("o%02d", i),
			DepositedAt: now.Add(-time.Hour + time.Duration(i)*time.Second).Format(time.RFC3339Nano)})
	}
	ob, cur := &backlogMailbox{msgs: msgs}, &hookNext{}
	op := &collectPart{mailbox: "old", c: ob, to: now.Add(-10 * time.Minute)}
	mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{},
		now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	var got []string
	for round, wantCur := range []int{0, 1, 1} {
		out, err := c.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != MaxBatch {
			t.Fatalf("round %d: %d released", round+1, len(out))
		}
		for _, m := range out {
			got = append(got, m.MsgID)
		}
		if cur.polls != wantCur || ob.polls != round+1 {
			t.Fatalf("round %d: current collected %d times, old %d", round+1, cur.polls, ob.polls)
		}
	}
	for i, id := range got {
		if id != msgs[i].MsgID {
			t.Fatalf("position %d: %s, want %s", i, id, msgs[i].MsgID)
		}
	}
}

// A round that lets messages go before the current mailbox's long poll is
// a drained round when every old mailbox was collected with fewer than max
// in it and so was the current one at its latest collect; a round in
// which no collect returned, an old full batch, or a current mailbox whose
// latest collect was not short is not.
func TestEarlyReleaseRoundDrained(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	full := make([]Message, MaxBatch)
	for i := range full {
		full[i] = Message{MsgID: fmt.Sprintf("f%02d", i), DepositedAt: now.Format(time.RFC3339Nano)}
	}
	behind, past := at.Add(-time.Minute), at.Add(time.Minute) // an old mailbox's collected-to, against x
	for _, tc := range []struct {
		name      string
		second    Collector // a second old mailbox, already collected past x (nil: none)
		first     Collector // collected-to behind x: its poll lets x go
		mainShort bool
		mainProof bool // (RELAY-PROTOCOL 0.14.3 §6.3) its latest short collect proved the mailbox drained
		want      bool
	}{
		{"old short, current short", nil, &hookNext{}, true, true, true},
		{"current not short", nil, &hookNext{}, false, false, false},
		{"current short, no proof", nil, &hookNext{}, true, false, false},
		{"an old full batch", &backlogMailbox{msgs: full}, &hookNext{}, true, true, false},
		{"no collect returned", nil, &unknownNext{}, true, true, false}, // gone at its poll: x waits for no one
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := &hookNext{}
			parts := []*collectPart{{mailbox: "first", c: tc.first, to: behind}}
			if tc.second != nil {
				parts = append(parts, &collectPart{mailbox: "second", c: tc.second, to: past})
			}
			mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow), short: tc.mainShort, proof: tc.mainProof}
			c := &multiCollector{parts: append(parts, mainP), from: map[string]*collectPart{"x": mainP},
				now: func() time.Time { return now }, stopped: func(string) bool { return false },
				given: func(string, []string) {}, gone: func(string) {},
				held: []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
			out, err := c.Next(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(out) == 0 || out[0].MsgID != "x" || cur.polls != 0 {
				t.Fatalf("setup: released %v, current collected %d times", out, cur.polls)
			}
			if h, ok := tc.first.(*hookNext); ok && h.polls != 1 {
				t.Fatalf("setup: the first old mailbox collected %d times", h.polls)
			}
			if b, ok := tc.second.(*backlogMailbox); ok && b.polls != 1 {
				t.Fatalf("setup: the second old mailbox collected %d times", b.polls)
			}
			if c.drainedAll() != tc.want {
				t.Fatalf("drained %v, want %v", c.drainedAll(), tc.want)
			}
		})
	}
}

// The first drain is the batch an old mailbox's short poll lets go before
// the current mailbox's long poll, when the current one's latest collect
// was short: it does not wait for one more long poll.
func TestFirstDrainBeforeTheLongPoll(t *testing.T) {
	fx, old, cur := rotated(t)
	now := fx.m.now()
	var msgs []Message
	for i := range 10 {
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("o%02d", i),
			DepositedAt: now.Add(-10*time.Minute + time.Duration(i)*time.Second).Format(time.RFC3339Nano)})
	}
	ob, cb := &backlogMailbox{msgs: msgs}, &hookNext{}
	live := &multiCollector{parts: []*collectPart{{mailbox: old, c: ob},
		{mailbox: cur, c: cb, main: true, to: now.Add(-collectedToWindow), short: true, proof: true}}, // its latest collect
		from: map[string]*collectPart{}, now: fx.m.now, stopped: func(string) bool { return false },
		given: func(string, []string) {}}
	fx.do(func(m *Manager) { m.drainedOnce, m.collector, m.handoffs, m.openedAt = false, live, nil, now })
	if n := fx.step(); n != len(msgs) {
		t.Fatalf("%d processed, want %d", n, len(msgs))
	}
	if cb.polls != 0 {
		t.Fatal("setup: the current mailbox was collected")
	}
	fx.do(func(m *Manager) {
		if !m.drainedOnce {
			t.Fatal("the first drain waited for one more long poll")
		}
	})
}

// §3.4.2 RK14 step 1: an attempt with no 200 counts until the next collect
// of the current mailbox. A collect of it (or one that failed) ends it; a
// step that did not reach it (messages let go before its long poll, or
// only released what was held) does not, nor does the idle collector's.
func TestNoOKUntilACollectOfTheCurrentMailbox(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	early := func() Collector { // lets x go before the current mailbox's long poll
		op := &collectPart{mailbox: "old", c: &fakeCollector{}, to: at.Add(-time.Minute)}
		mainP := &collectPart{mailbox: "cur", c: &hookNext{}, main: true, to: now.Add(-collectedToWindow)}
		return &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
			now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
			held: []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
	}
	released := func() Collector { // gives what it holds, with no poll
		mainP := &collectPart{mailbox: "cur", c: &hookNext{}, main: true, to: now.Add(-collectedToWindow)}
		op := &collectPart{mailbox: "old", c: &hookNext{}, to: now.Add(-collectedToWindow)}
		return &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
			now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
			held: []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
	}
	polled := func(main Collector) func() Collector {
		return func() Collector {
			return &multiCollector{parts: []*collectPart{{mailbox: "old", c: &fakeCollector{}}, {mailbox: "cur", c: main, main: true}},
				from: map[string]*collectPart{}, now: func() time.Time { return now }, stopped: func(string) bool { return false },
				given: func(string, []string) {}}
		}
	}
	for _, tc := range []struct {
		name  string
		c     func() Collector
		clear bool
	}{
		{"let go before the long poll", early, false},
		{"released with no poll", released, false},
		{"idle", func() Collector { return idleCollector{wait: time.Millisecond} }, false},
		{"several, current collected", polled(&hookNext{}), true},
		{"several, current failed", polled(&failNext{}), true},
		{"the current mailbox alone", func() Collector { return &fakeCollector{} }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := inS1Fx(t)
			fx.do(func(m *Manager) { m.collector, m.handoffs, m.rk.noOK = tc.c(), nil, true })
			_, _ = fx.m.Step(context.Background()) // a failed collect's error included
			fx.do(func(m *Manager) {
				if m.rk.noOK == tc.clear {
					t.Fatalf("noOK %v after the step, want %v", m.rk.noOK, !tc.clear)
				}
			})
		})
	}
}

// The current mailbox's latest collect is the one that counts: a failed
// one after a short one is not short, so a later round that lets messages
// go before its long poll is no drained round.
func TestEarlyReleaseAfterAFailedCurrentCollect(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	op := &collectPart{mailbox: "old", c: &fakeCollector{}, to: at.Add(-time.Minute)}
	mainP := &collectPart{mailbox: "cur", c: &failNext{}, main: true, to: now.Add(-collectedToWindow), short: true}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
		now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := c.Next(context.Background()); err == nil {
		t.Fatal("setup: the current mailbox's collect did not fail")
	}
	cur := &hookNext{}
	mainP.c, op.to = cur, at.Add(-time.Minute)
	c.held = []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}
	out, err := c.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || cur.polls != 0 {
		t.Fatalf("setup: released %v, current collected %d times", out, cur.polls)
	}
	if c.drainedAll() {
		t.Fatal("a failed latest collect of the current mailbox counted as short")
	}
}

// A step that only releases what is held, after one that collected the
// current mailbox, is no collect of it: an attempt with no 200 still
// counts.
func TestNoOKKeptByAReleaseAfterACollect(t *testing.T) {
	fx := inS1Fx(t)
	mainP := &collectPart{mailbox: "cur", c: &hookNext{}, main: true}
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: &fakeCollector{}}, mainP},
		from: map[string]*collectPart{}, now: fx.m.now, stopped: func(string) bool { return false },
		given: func(string, []string) {}}
	fx.do(func(m *Manager) { m.collector, m.handoffs, m.rk.noOK = c, nil, true })
	_, _ = fx.m.Step(context.Background())
	fx.do(func(m *Manager) {
		if m.rk.noOK {
			t.Fatal("setup: a collect of the current mailbox kept noOK")
		}
		at := m.now().Add(-time.Hour)
		c.mu.Lock()
		c.from["x"] = mainP
		c.held = []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}
		c.mu.Unlock()
		m.rk.noOK = true
	})
	_, _ = fx.m.Step(context.Background())
	fx.do(func(m *Manager) {
		if !m.rk.noOK {
			t.Fatal("a step that only released what was held counted as a collect of the current mailbox")
		}
	})
}

// So is a full batch: the current mailbox's latest collect was not short.
func TestEarlyReleaseAfterAFullCurrentCollect(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	var full []Message
	for i := range MaxBatch {
		full = append(full, Message{MsgID: fmt.Sprintf("c%02d", i), DepositedAt: now.Format(time.RFC3339Nano)})
	}
	op := &collectPart{mailbox: "old", c: &hookNext{}, to: at.Add(-time.Minute)}
	mainP := &collectPart{mailbox: "cur", c: &backlogMailbox{msgs: full}, main: true, to: now.Add(-collectedToWindow), short: true}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{},
		now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	op.to = at.Add(-time.Minute)
	c.mu.Lock()
	c.from["x"] = mainP
	c.held = append([]heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}, c.held...)
	c.mu.Unlock()
	cur := &hookNext{}
	mainP.c = cur
	out, err := c.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].MsgID != "x" || cur.polls != 0 {
		t.Fatalf("setup: released %v, current collected %d times", out, cur.polls)
	}
	if c.drainedAll() {
		t.Fatal("a full latest collect of the current mailbox counted as short")
	}
}
