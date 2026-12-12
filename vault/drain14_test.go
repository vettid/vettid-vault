package vault

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// orderNext logs each collect under its name, then calls hook (nil: none)
// and gives msgs once, or fails while fail is set.
type orderNext struct {
	fakeCollector
	name string
	log  *[]string
	hook func()
	msgs []Message
	fail bool
}

func (o *orderNext) Next(context.Context) ([]Message, error) {
	*o.log = append(*o.log, o.name)
	if o.hook != nil {
		o.hook()
	}
	if o.fail {
		return nil, errors.New("collect failed")
	}
	out := o.msgs
	o.msgs = nil
	return out, nil
}

// After a round that let messages go before the current mailbox's long
// poll, the next round polls the current mailbox first, then the old ones;
// the round after that is in the base order again. When that first poll
// fails, the round ends there: no old mailbox is collected behind it.
func TestTheOwedCurrentPollComesFirst(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	for _, fail := range []bool{false, true} {
		name := "current collected"
		if fail {
			name = "current failed"
		}
		t.Run(name, func(t *testing.T) {
			var log []string
			old, cur := &orderNext{name: "old", log: &log}, &orderNext{name: "cur", log: &log}
			op := &collectPart{mailbox: "old", c: old, to: at.Add(-time.Minute)}
			mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
			c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
				now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
				held: []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
			if out, err := c.Next(context.Background()); err != nil || len(out) != 1 || !slices.Equal(log, []string{"old"}) {
				t.Fatalf("setup: released %v (%v), collects %v", out, err, log)
			}
			cur.fail = fail
			_, err := c.Next(context.Background())
			if fail {
				if err == nil || !slices.Equal(log, []string{"old", "cur"}) {
					t.Fatalf("err %v, collects %v: the old mailbox collected behind a failed current poll", err, log)
				}
				return
			}
			if err != nil || !slices.Equal(log, []string{"old", "cur", "old"}) {
				t.Fatalf("err %v, collects %v: the current mailbox not polled first", err, log)
			}
			if _, err := c.Next(context.Background()); err != nil || !slices.Equal(log, []string{"old", "cur", "old", "old", "cur"}) {
				t.Fatalf("err %v, collects %v: the next round not in the base order", err, log)
			}
		})
	}
}

// RK14 step 1: a stop of the current mailbox recorded while an old one is
// polled (mailboxGone, which drops the collector too), or the vault
// dropping the collector meanwhile, leaves the current mailbox uncollected
// in that round, and what the old poll collected is kept: let go once the
// stopped mailbox is out of the set, held while the dropped collector's
// current mailbox is still in it (the next collector adopts it). The
// dropped collector returns at once, with no idle wait.
func TestNoCollectOfTheCurrentMailboxAfterItsStop(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, how := range []string{"stopped", "dropped"} {
		t.Run(how, func(t *testing.T) {
			var log []string
			stopped, dropped := false, false
			y := Message{MsgID: "y", DepositedAt: now.Add(-time.Second).Format(time.RFC3339Nano)}
			old := &orderNext{name: "old", log: &log, msgs: []Message{y}, hook: func() {
				stopped, dropped = how == "stopped", true // a stop drops the collector too
			}}
			cur := &orderNext{name: "cur", log: &log}
			op := &collectPart{mailbox: "old", c: old, to: now.Add(-time.Hour)}
			mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-time.Hour)}
			c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{},
				now: func() time.Time { return now }, given: func(string, []string) {}, idle: time.Hour,
				stopped: func(mb string) bool { return mb == "cur" && stopped },
				dropped: func() bool { return dropped }}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			out, err := c.Next(ctx) // no idle wait for a dropped collector
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(log, []string{"old"}) || c.polledCurrentRound() {
				t.Fatalf("collects %v: the current mailbox collected after its %s", log, how)
			}
			if how == "stopped" {
				if !mainP.gone || len(out) != 1 || out[0].MsgID != "y" {
					t.Fatalf("gone %v, released %v: the old batch not let go", mainP.gone, out)
				}
				return
			}
			if mainP.gone || len(out) != 0 || !c.holdsID("y") {
				t.Fatalf("gone %v, released %v: the old batch not held for the next collector", mainP.gone, out)
			}
		})
	}
}

// A stream batch under max is not a short collect (a stream never shows an
// empty backlog), though a poll's is.
func TestAStreamBatchIsNotShort(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, stream := range []bool{false, true} {
		var log []string
		cur := &orderNext{name: "cur", log: &log, msgs: []Message{{MsgID: "z", DepositedAt: now.Format(time.RFC3339Nano)}}}
		mainP := &collectPart{mailbox: "cur", c: cur, main: true, stream: stream}
		c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: &fakeCollector{}}, mainP}, from: map[string]*collectPart{},
			now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
		if _, err := c.Next(context.Background()); err != nil {
			t.Fatal(err)
		}
		if mainP.short == stream {
			t.Fatalf("stream %v: short %v", stream, mainP.short)
		}
	}
}

// RK14 step 1 at the step level: with a key pending and the anchor old, a
// rotate attempt that got no 200 is not followed by another before the
// current mailbox is collected again. A step that lets messages go before
// the current mailbox's long poll makes no collect of it, so the next step
// makes no attempt before its collect of the current mailbox (one may
// follow that collect).
func TestNoAttemptAfterAnEarlyReleaseUntilACollect(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(503, ""), relayErr(503, ""), relayErr(503, ""), relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Add(OldMailboxStop + time.Minute))
	now := fx.clk
	at := now.Add(-5 * time.Minute)
	rotates := func() int { r, _ := fx.w.log(); return len(r) }
	base, atPoll := rotates(), -1
	op := &collectPart{mailbox: "old", c: &fakeCollector{}, to: at.Add(-time.Minute)}
	cur := &hookNext{hook: func() { atPoll = rotates() - base }}
	mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
		now: fx.m.now, stopped: func(string) bool { return false }, given: func(string, []string) {},
		held: []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
	fx.do(func(m *Manager) { m.collector, m.handoffs, m.rk.noOK, m.rk.next = c, nil, false, time.Time{} })
	_, _ = fx.m.Step(context.Background())
	if got := rotates() - base; got != 1 || cur.polls != 0 {
		t.Fatalf("setup: %d attempts, current collected %d times; want an attempt, then x let go before the long poll", got, cur.polls)
	}
	fx.do(func(m *Manager) { m.collector, m.rk.next = c, time.Time{} }) // the retry wait run out
	_, _ = fx.m.Step(context.Background())
	if cur.polls != 1 || atPoll != 1 {
		t.Fatalf("current collected %d times, after %d attempts; want once, after the first attempt alone", cur.polls, atPoll)
	}
}

// The vault's collector of several mailboxes reports itself dropped once
// the vault no longer holds it as its collector (dropCollector).
func TestTheCollectorKnowsItWasDropped(t *testing.T) {
	fx, _, _ := rotated(t)
	fx.step()
	var mc *multiCollector
	fx.do(func(m *Manager) { mc, _ = m.collector.(*multiCollector) })
	if mc == nil || mc.dropped == nil {
		t.Fatal("setup: no collector of several mailboxes")
	}
	if mc.dropped() {
		t.Fatal("the vault's own collector reported dropped")
	}
	fx.do(func(m *Manager) { m.dropCollector() })
	if !mc.dropped() {
		t.Fatal("a dropped collector did not report it")
	}
}

// In a round that polls the current mailbox first, a collector the vault
// dropped before the round collects nothing: neither the current mailbox
// nor the old ones behind it.
func TestADroppedCollectorPollsNothingMore(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	var log []string
	dropped := false
	old, cur := &orderNext{name: "old", log: &log}, &orderNext{name: "cur", log: &log}
	op := &collectPart{mailbox: "old", c: old, to: at.Add(-time.Minute)}
	mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
		now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
		dropped: func() bool { return dropped },
		held:    []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}}}
	if out, err := c.Next(context.Background()); err != nil || len(out) != 1 {
		t.Fatalf("setup: released %v (%v)", out, err)
	}
	dropped = true
	if _, err := c.Next(context.Background()); err != nil || !slices.Equal(log, []string{"old"}) {
		t.Fatalf("err %v, collects %v: a dropped collector polled on", err, log)
	}
}

// A collector dropped with the current mailbox's stop, whose round lets
// nothing go, returns at once: no idle wait before the next collector.
func TestADroppedCollectorDoesNotWait(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var log []string
	stopped := false
	old := &orderNext{name: "old", log: &log, hook: func() { stopped = true }}
	mainP := &collectPart{mailbox: "cur", c: &orderNext{name: "cur", log: &log}, main: true, to: now.Add(-time.Hour)}
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: old, to: now.Add(-time.Hour)}, mainP},
		from: map[string]*collectPart{}, now: func() time.Time { return now }, given: func(string, []string) {}, idle: time.Hour,
		stopped: func(mb string) bool { return mb == "cur" && stopped },
		dropped: func() bool { return stopped }}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := c.Next(ctx); err != nil || len(out) != 0 || !mainP.gone || !slices.Equal(log, []string{"old"}) {
		t.Fatalf("released %v (%v), gone %v, collects %v: waited, or collected after the stop", out, err, mainP.gone, log)
	}
}

// A collector the vault drops during a round's first poll polls nothing
// more in that round: in the base order (dropped inside an old mailbox's
// poll), not the next old one nor the current mailbox; in a round that
// polls the current mailbox first (dropped inside its long poll), none of
// the old ones. What the first poll collected is kept.
func TestADropDuringTheFirstPollEndsTheRound(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	for _, currentFirst := range []bool{false, true} {
		var log []string
		dropped := false
		drop := func() { dropped = true }
		o1 := &orderNext{name: "o1", log: &log}
		o2 := &orderNext{name: "o2", log: &log}
		cur := &orderNext{name: "cur", log: &log}
		p1 := &collectPart{mailbox: "o1", c: o1, to: at.Add(-time.Minute)}
		p2 := &collectPart{mailbox: "o2", c: o2, to: at.Add(-time.Minute)}
		mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
		c := &multiCollector{parts: []*collectPart{p1, p2, mainP}, from: map[string]*collectPart{},
			now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
			dropped: func() bool { return dropped }}
		first, want := o1, []string{"o1"}
		if currentFirst {
			c.currentFirst = true
			first, want = cur, []string{"cur"}
		}
		first.hook = drop
		first.msgs = []Message{{MsgID: "m1", Sender: "!"}}
		if _, err := c.Next(context.Background()); err != nil || !slices.Equal(log, want) {
			t.Fatalf("current first %v: err %v, collects %v, want %v", currentFirst, err, log, want)
		}
		if !c.holdsID("m1") {
			t.Fatalf("current first %v: what the first poll collected was not kept", currentFirst)
		}
		if c.drainedAll() {
			t.Fatalf("current first %v: a round cut short by the drop is drained", currentFirst)
		}
	}
}

// A round the vault's drop ends before the current mailbox's poll is no
// drained round, though every old mailbox it polled was short: the
// current mailbox's latest collect was full. (The break before the current
// mailbox's poll; TestADropDuringTheFirstPollEndsTheRound covers the one
// before an old mailbox's.)
func TestADroppedRoundIsNotDrained(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	var log []string
	dropped := false
	old := &orderNext{name: "old", log: &log, hook: func() { dropped = true }}
	mainP := &collectPart{mailbox: "cur", c: &orderNext{name: "cur", log: &log}, main: true, to: now.Add(-time.Hour), short: false}
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: old, to: now.Add(-time.Hour)}, mainP},
		from: map[string]*collectPart{}, now: func() time.Time { return now }, given: func(string, []string) {},
		stopped: func(string) bool { return false }, dropped: func() bool { return dropped }}
	if _, err := c.Next(context.Background()); err != nil || !slices.Equal(log, []string{"old"}) {
		t.Fatalf("err %v, collects %v", err, log)
	}
	if c.drainedAll() {
		t.Fatal("a dropped round with the current mailbox's last collect full is drained")
	}
}
