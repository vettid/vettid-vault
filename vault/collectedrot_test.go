package vault

import (
	"context"
	"testing"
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
