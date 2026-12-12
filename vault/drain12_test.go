package vault

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// hookNext counts its collects and runs hook at each (before it answers).
type hookNext struct {
	fakeCollector
	polls int
	hook  func()
}

func (h *hookNext) Next(context.Context) ([]Message, error) {
	h.polls++
	if h.hook != nil {
		h.hook()
	}
	return nil, nil
}

// A stop recorded while an earlier mailbox of the round is polled ends
// the stopped mailbox's collects at once: no collect after it (RK14
// step 1), not one more in the same round.
func TestStopRecordedDuringTheRoundEndsTheNextPoll(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	stopped := map[string]bool{}
	first := &hookNext{hook: func() { stopped["second"] = true }}
	second, cur := &hookNext{}, &hookNext{}
	c := &multiCollector{
		parts: []*collectPart{{mailbox: "first", c: first}, {mailbox: "second", c: second}, {mailbox: "cur", c: cur, main: true}},
		from:  map[string]*collectPart{}, now: func() time.Time { return now },
		stopped: func(mb string) bool { return stopped[mb] }, given: func(string, []string) {}}
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if first.polls != 1 || cur.polls != 1 {
		t.Fatalf("setup: collects %d, %d", first.polls, cur.polls)
	}
	if second.polls != 0 || !c.parts[1].gone {
		t.Fatalf("collected after its stop: %d collects, gone %v", second.polls, c.parts[1].gone)
	}
}

// What an old mailbox's short poll lets go goes before the current
// mailbox's long poll: it does not wait for it.
func TestReleasedByAnOldPollGoesBeforeTheLongPoll(t *testing.T) {
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	at := now.Add(-5 * time.Minute)
	op := &collectPart{mailbox: "old", c: &fakeCollector{}, to: at.Add(-time.Minute)}
	cur := &hookNext{}
	mainP := &collectPart{mailbox: "cur", c: cur, main: true, to: now.Add(-collectedToWindow)}
	c := &multiCollector{parts: []*collectPart{op, mainP}, from: map[string]*collectPart{"x": mainP},
		now: func() time.Time { return now }, stopped: func(string) bool { return false }, given: func(string, []string) {},
		held:         []heldMsg{{msg: Message{MsgID: "x"}, part: mainP, at: at}},
		drainedRound: true} // an earlier round's
	out, err := c.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].MsgID != "x" {
		t.Fatalf("released %v", out)
	}
	if cur.polls != 0 {
		t.Fatal("the long poll came first")
	}
	if c.drainedAll() {
		t.Fatal("a round counted as drained though the current mailbox has no short collect")
	}
}

// The first drain of several mailboxes is the batch that gives the last of
// the unlock's backlog its drained round collected, a batch released with
// no collect included: it does not wait for one more round of polls.
func TestFirstDrainAtTheBatchThatGivesTheRoundsBacklog(t *testing.T) {
	fx, old, cur := rotated(t)
	now := fx.m.now()
	backlog := func(prefix string, from time.Duration) *backlogMailbox {
		var msgs []Message
		for i := range 20 {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("%s%02d", prefix, i),
				DepositedAt: now.Add(from + time.Duration(i)*time.Second).Format(time.RFC3339Nano)})
		}
		return &backlogMailbox{msgs: msgs}
	}
	ob, cb := backlog("o", -10*time.Minute), backlog("c", -9*time.Minute)
	live := &multiCollector{parts: []*collectPart{{mailbox: old, c: ob}, {mailbox: cur, c: cb, main: true}},
		from: map[string]*collectPart{}, now: fx.m.now, stopped: func(string) bool { return false },
		given: func(string, []string) {}}
	fx.do(func(m *Manager) { m.drainedOnce, m.collector, m.handoffs, m.openedAt = false, live, nil, now })
	for i, want := range []struct {
		n       int
		drained bool
	}{{MaxBatch, false}, {40 - MaxBatch, true}} {
		if n := fx.step(); n != want.n {
			t.Fatalf("step %d: %d processed, want %d", i+1, n, want.n)
		}
		fx.do(func(m *Manager) {
			if m.drainedOnce != want.drained {
				t.Fatalf("step %d: first drain %v, want %v", i+1, m.drainedOnce, want.drained)
			}
		})
	}
	if ob.polls != 1 || cb.polls != 1 {
		t.Fatalf("collects %d, %d: the drain waited for another round", ob.polls, cb.polls)
	}
}

// The idle collector's round is never the first drain, whatever it gives.
func TestIdleRoundIsNoFirstDrain(t *testing.T) {
	fx := inS1Fx(t)
	fx.do(func(m *Manager) { m.drainedOnce = false })
	if err := fx.m.ProcessBatch(context.Background(), idleCollector{}, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if m.drainedOnce {
			t.Fatal("the idle collector's round counted as the first drain")
		}
	})
}

// A round in which every mailbox left the set (mailbox_unknown) collected
// nothing: it is no drained round.
func TestEveryMailboxUnknownIsNoFirstDrain(t *testing.T) {
	fx := inS1Fx(t)
	var live *multiCollector
	fx.do(func(m *Manager) {
		live = &multiCollector{
			parts: []*collectPart{{mailbox: "a", c: &unknownNext{}}, {mailbox: "b", c: &unknownNext{}}},
			from:  map[string]*collectPart{}, now: m.now, stopped: func(string) bool { return false },
			given: func(string, []string) {}, gone: func(string) {}}
		m.drainedOnce, m.collector, m.handoffs = false, live, nil
	})
	if _, err := fx.m.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !live.parts[0].gone || !live.parts[1].gone {
			t.Fatal("setup: the mailboxes did not leave")
		}
		if m.drainedOnce {
			t.Fatal("a round with every mailbox unknown counted as the first drain")
		}
	})
}

type unknownNext struct{ fakeCollector }

func (*unknownNext) Next(context.Context) ([]Message, error) { return nil, errRRUnknown }
