package vault

import (
	"strings"
	"testing"
	"time"
)

// pendingStalls is a deletion after a rotation whose second write never landed (a key pending), its pending mailbox's
// deletion never answering, within the given bounds; it returns the old mailbox, the pending one and how long the
// deletion took.
func pendingStalls(t *testing.T, others, pending time.Duration) (*rotFx, string, string, time.Duration) {
	t.Helper()
	fx, old, _, _, _ := deletionAfterRotation(t)
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	pmb := fx.pendingMailbox()
	if pmb == "" {
		t.Fatal("setup: no key pending")
	}
	fx.do(func(m *Manager) { m.opt.DeleteRetry = &DeleteRetry{Others: others, Pending: pending} })
	fx.w.mu.Lock()
	fx.w.deleteStall = map[string]bool{pmb: true}
	fx.w.mu.Unlock()
	start := time.Now()
	fx.deleteVault()
	return fx, old, pmb, time.Since(start)
}

// §12.5 step 2: the pending key's mailbox gets the client's retries for at most its own share of the bound, so a
// relay that never answers there still leaves the old mailbox its one attempt within the bound.
func TestAPendingMailboxThatStallsLeavesTheOldOnesTheirAttempt(t *testing.T) {
	fx, old, _, el := pendingStalls(t, 3*time.Second, 300*time.Millisecond)
	if got := fx.deletedMailboxes(); !strings.Contains(got, old) {
		t.Fatalf("the old mailbox was not asked after the pending one's cap: %q", got)
	}
	if el > 3*time.Second {
		t.Fatalf("the deletion took %v", el)
	}
}

// With the default bounds (othersDeleteFor 10 s, pendingDeleteFor 5 s): the stalled pending deletion is given at most
// 5 s (its context's deadline, as the relay saw it), and the old mailbox is still asked within the 10 s.
func TestAPendingMailboxDeletionEndsWithin5s(t *testing.T) {
	if pendingDeleteFor != 5*time.Second || othersDeleteFor != 10*time.Second {
		t.Fatalf("bounds %v and %v, want 5 s within 10 s (§12.5 step 2)", pendingDeleteFor, othersDeleteFor)
	}
	fx, old, pmb, el := pendingStalls(t, 0, 0) // 0: the defaults
	fx.w.mu.Lock()
	budget, asked := fx.w.stallBudget[pmb]
	fx.w.mu.Unlock()
	if !asked || budget > pendingDeleteFor || budget < pendingDeleteFor-time.Second {
		t.Fatalf("the pending deletion was given %v (asked %v), want at most %v", budget, asked, pendingDeleteFor)
	}
	if el > 15*time.Second {
		t.Fatalf("the deletion took %v", el)
	}
	if got := fx.deletedMailboxes(); !strings.Contains(got, old) {
		t.Fatalf("the old mailbox was not asked after 5 s: %q", got)
	}
}

// The pending mailbox's cap is derived from step 2's Others context, not from Background or the deletion's own: with
// Others shorter than Pending, the stalled pending deletion is given at most Others (its context's deadline, as the
// relay saw it), and the deletion ends within a small multiple of it.
func TestAPendingMailboxsCapIsWithinOthers(t *testing.T) {
	const others = 300 * time.Millisecond
	fx, _, pmb, el := pendingStalls(t, others, 5*time.Second)
	fx.w.mu.Lock()
	budget, asked := fx.w.stallBudget[pmb]
	fx.w.mu.Unlock()
	if !asked || budget > others {
		t.Fatalf("the pending deletion was given %v (asked %v), want at most Others %v", budget, asked, others)
	}
	if el > 2*time.Second {
		t.Fatalf("the deletion took %v with Others %v", el, others)
	}
}
