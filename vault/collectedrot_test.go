package vault

import (
	"context"
	"testing"
	"time"
)

// A poll that returns after a rotation's second write made its mailbox old
// is no poll of the current mailbox: the batch it brings is processed, but
// Tick and BatchEnd see Collected false, for a collector of the mailbox
// alone and for one of several whose main part polled it. The successor's
// own poll, at the next step, counts.
func TestAPollOfAMailboxMadeOldWhileItRanIsNotCollected(t *testing.T) {
	for _, form := range []string{"alone", "several"} {
		t.Run(form, func(t *testing.T) {
			fx := newRotFx(t)
			cs := &collectedSeen{}
			var before, after string
			poll := &hookNext{}
			poll.hook = func() {
				if err := fx.credRotate(); err != nil {
					t.Error(err)
				}
				fx.do(func(m *Manager) { after = m.st.Relay.Mailbox })
			}
			fx.do(func(m *Manager) {
				m.addFeature(cs)
				before = m.st.Relay.Mailbox
				var c Collector = poll
				if form == "several" {
					c = &multiCollector{parts: []*collectPart{{mailbox: before, c: poll, main: true}},
						from: map[string]*collectPart{}, now: m.now, stopped: func(string) bool { return false },
						given: func(string, []string) {}}
				}
				m.collector, m.collectorMailbox, m.handoffs = c, before, nil
			})
			if _, err := fx.m.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			if poll.polls != 1 || after == "" || after == before {
				t.Fatalf("setup: %d polls, mailbox %q before and %q after the rotation", poll.polls, before, after)
			}
			got := cs.seen()
			if len(got) != 2 || got[0] || got[1] {
				t.Fatalf("the old mailbox's in-flight poll: Tick and BatchEnd saw %v, want [false false]", got)
			}
			// The successor's own collector, at the next step: its poll of
			// the current mailbox counts.
			if _, err := fx.m.Step(context.Background()); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				if m.collectorMailbox != after {
					t.Fatalf("setup: the next collector polls %q, want the successor %q", m.collectorMailbox, after)
				}
			})
			got = cs.seen()[2:]
			if len(got) != 2 || !got[0] || !got[1] {
				t.Fatalf("the successor's own poll: Tick and BatchEnd saw %v, want [true true]", got)
			}
		})
	}
}

// Through Step, during a rotation: a round that lets an old mailbox's
// message go before the current mailbox's long poll is no poll of the
// current mailbox (Collected false, though the same collector's earlier
// round polled it), and the next round, which polls the current mailbox
// first, is (Collected true).
func TestAnOldMailboxsReleaseBeforeTheLongPollIsNotCollected(t *testing.T) {
	fx, old, cur := rotated(t)
	cs := &collectedSeen{}
	fx.do(func(m *Manager) { m.addFeature(cs) })
	fx.step() // the rotation collector's first round, which reaches the long poll
	fx.step() // and one in the base order, with both mailboxes collected past now
	var c Collector
	fx.do(func(m *Manager) { c = m.collector })
	if got := cs.seen(); len(got) != 4 || !got[2] || !got[3] {
		t.Fatalf("setup: a round that polled the current mailbox saw %v, want [.. .. true true]", got)
	}
	fx.w.mu.Lock()
	fx.w.collects = nil
	fx.w.mu.Unlock()
	fx.w.put(old, "01A", fx.clk.Add(-time.Hour), []byte("x"))
	if n := fx.step(); n != 1 {
		t.Fatalf("the old mailbox's message: %d processed, want 1", n)
	}
	if collects, _ := fx.worldLog(); len(collects) != 1 || collects[0] != old {
		t.Fatalf("setup: the round collected %v, want the old mailbox only (%s), before the long poll of %s", collects, old, cur)
	}
	got := cs.seen()[4:]
	if len(got) != 2 || got[0] || got[1] {
		t.Fatalf("a round let go before the long poll: Tick and BatchEnd saw %v, want [false false]", got)
	}
	fx.w.mu.Lock()
	fx.w.collects = nil
	fx.w.mu.Unlock()
	fx.step()
	if collects, _ := fx.worldLog(); len(collects) == 0 || collects[0] != cur {
		t.Fatalf("setup: the next round collected %v, want the current mailbox (%s) first", collects, cur)
	}
	fx.do(func(m *Manager) {
		if m.collector != c {
			t.Fatal("setup: the collector changed between the rounds")
		}
	})
	got = cs.seen()[6:]
	if len(got) != 2 || !got[0] || !got[1] {
		t.Fatalf("the round after it, which polled the current mailbox: Tick and BatchEnd saw %v, want [true true]", got)
	}
}
