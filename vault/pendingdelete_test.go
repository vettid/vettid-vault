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

// With the defaults' share (pendingDeleteFor, 5 s) inside a longer bound: the pending deletion ends at about 5 s, and
// the old mailbox is still asked.
func TestAPendingMailboxDeletionEndsWithin5s(t *testing.T) {
	if pendingDeleteFor != 5*time.Second {
		t.Fatalf("pendingDeleteFor is %v, want 5 s (§12.5 step 2)", pendingDeleteFor)
	}
	fx, old, _, el := pendingStalls(t, 8*time.Second, 0) // 0: the default share
	if el < 4500*time.Millisecond || el > 7*time.Second {
		t.Fatalf("the deletion took %v, want about the pending mailbox's 5 s", el)
	}
	if got := fx.deletedMailboxes(); !strings.Contains(got, old) {
		t.Fatalf("the old mailbox was not asked after 5 s: %q", got)
	}
}
