package vault

import (
	"context"
	"testing"
)

// §7.5, §12.5: a deletion whose notices do not all fit within C + M owes
// the rest, and its delivery step sends every one of them, from memory.
func TestStateDeletionNoticesOwed(t *testing.T) {
	d := newDevFixture(t)
	var ps []*Peer
	for i := range 20 {
		ps = append(ps, d.addSessionConn(t, i))
	}
	d.m.mu.Lock()
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.opt.StateCeiling = d.m.stateTotal()        // above C from the start
	d.m.opt.StateMargin = 5 * d.m.outboxCost(1024) // room in the margin for about 5 notices
	d.m.mu.Unlock()
	if err := d.m.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.relay.mu.Lock()
	defer d.relay.mu.Unlock()
	got := map[string]bool{}
	for _, dep := range d.relay.deposits {
		got[dep.mailbox] = true
	}
	told := 0
	for _, p := range ps {
		if got[p.Relay.Mailbox] {
			told++
		}
	}
	for _, p := range ps {
		if !got[p.Relay.Mailbox] {
			t.Fatalf("%s was not told of the deletion (%d of %d were; owed %d %v)", p.ID, told, len(ps), p.Owed, len(p.OwedWithdrawals))
		}
	}
}
