package vault

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// blobRunner is a fixture whose blob deletions go to a deleteCounter, with
// an attachment runner and clock of its own.
func blobRunner(t *testing.T, err error) (*devFixture, *attRunner, *deleteCounter, *time.Time) {
	t.Helper()
	d := newDevFixture(t)
	r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
	rel := &deleteCounter{err: err}
	now := time.Now()
	d.withLock(func(m *Manager) {
		m.opt.AttachClock = func() time.Time { return now }
		rel.Relay = m.relay
		m.relay = rel
		m.att = r
	})
	return d, r, rel, &now
}

// A full queue of drops owed again loses the oldest, never this pass's
// fresh ones.
func TestBlobRequeueFullKeepsTheNewestDrops(t *testing.T) {
	d, r, _, _ := blobRunner(t, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60})
	mb := d.m.st.Relay.Mailbox
	var owed []attOwedDrop
	for i := range attRequeueMax {
		owed = append(owed, attOwedDrop{id: fmt.Sprintf("old%d", i), mbs: []string{mb}})
	}
	fresh := []string{"new0", "new1", "new2"}
	d.m.attMaintain(r, &attWork{drops: fresh, owed: owed})
	if len(r.owed) != attRequeueMax {
		t.Fatalf("queued again: %d, want %d", len(r.owed), attRequeueMax)
	}
	tail := r.owed[len(r.owed)-len(fresh):]
	for i, id := range fresh {
		if tail[i].id != id {
			t.Fatalf("the queue ends %v, want this pass's drops %v", tail, fresh)
		}
	}
	if r.owed[0].id != "old3" {
		t.Fatalf("the queue starts %s, want old3 (the three oldest dropped)", r.owed[0].id)
	}
}

// Through attPass: drops a waiting relay kept are queued again, made once
// its wait has run out, and then gone from the queue.
func TestBlobRequeueThroughAttPass(t *testing.T) {
	d, r, rel, now := blobRunner(t, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 60})
	ids := []string{"01JB2Z6V9K3M4N5P6Q7R8S9T71", "01JB2Z6V9K3M4N5P6Q7R8S9T72", "01JB2Z6V9K3M4N5P6Q7R8S9T73"}
	d.withLock(func(*Manager) { r.drops = append(r.drops, ids...) })
	pass := func() int {
		rel.n = 0
		if !d.m.attPass(r) {
			t.Fatal("the pass found the vault locked")
		}
		return rel.n
	}
	if n := pass(); n != 1 {
		t.Fatalf("first pass: %d deletes, want 1 (then the wait)", n)
	}
	*now = now.Add(2 * time.Hour)
	rel.err = nil
	if n := pass(); n != 3 {
		t.Fatalf("after the wait: %d deletes, want the 3 queued again", n)
	}
	if n := pass(); n != 0 {
		t.Fatalf("the pass after: %d deletes, want none (the queue taken)", n)
	}
	if rel.once != 0 {
		t.Fatalf("%d blob calls without relayclient's retries (made without the lock)", rel.once)
	}
}

// A drop owed only to a mailbox no longer the vault's is forgotten: no
// delete, nothing queued again.
func TestBlobDropOwedToAGoneMailboxIsForgotten(t *testing.T) {
	d, r, rel, _ := blobRunner(t, nil)
	d.m.attMaintain(r, &attWork{owed: []attOwedDrop{{id: "01JB2Z6V9K3M4N5P6Q7R8S9T71", mbs: []string{"gone-mailbox"}}}})
	if rel.n != 0 || len(r.owed) != 0 {
		t.Fatalf("%d deletes, %d queued again; want none", rel.n, len(r.owed))
	}
}

// Two old mailboxes' collect waits: recording one leaves the other, and a
// wait is dropped only once it has run out.
func TestOldMailboxWaitsKeptApart(t *testing.T) {
	fx, _, _ := rotated(t)
	var mc *multiCollector
	fx.do(func(m *Manager) {
		c, ok := m.rotationCollector(context.Background(), &countCollector{}).(*multiCollector)
		if !ok {
			t.Fatal("no collector of several mailboxes")
		}
		mc = c
	})
	t0 := fx.clk
	mc.wait("a", t0.Add(60*time.Second))
	mc.wait("b", t0.Add(120*time.Second))
	if !mc.waitUntil("a").Equal(t0.Add(60*time.Second)) || !mc.waitUntil("b").Equal(t0.Add(120*time.Second)) {
		t.Fatalf("waits: a %v, b %v", mc.waitUntil("a"), mc.waitUntil("b"))
	}
	fx.setClk(t0.Add(90 * time.Second))
	mc.wait("c", t0.Add(200*time.Second))
	if !mc.waitUntil("a").IsZero() {
		t.Fatalf("a's wait, run out, still %v", mc.waitUntil("a"))
	}
	if !mc.waitUntil("b").Equal(t0.Add(120*time.Second)) || !mc.waitUntil("c").Equal(t0.Add(200*time.Second)) {
		t.Fatalf("after c: b %v, c %v", mc.waitUntil("b"), mc.waitUntil("c"))
	}
}
