package vault

import (
	"context"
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

// Others is derived from step 2's context, not from Background: a deadline or a cancel of step 2's shorter than Others
// ends the pending and old mailboxes' deletions with it (they run with the vault's lock held). deleteMailbox is called
// directly because a deletion skips step 2 when its caller leaves it less than step2Least (10 s).
func TestTheOtherMailboxesDeletionsKeepStep2sContext(t *testing.T) {
	const others, short = 5 * time.Second, 300 * time.Millisecond
	// setup: a deletion's relays after a rotation, with Others long and the named mailbox's deletion never answering;
	// pending keeps a key pending (its second write refused).
	setup := func(t *testing.T, pending bool) (*rotFx, string) {
		fx, old, _, _, _ := deletionAfterRotation(t)
		stalled := old
		if pending {
			fx.w.rotate = []error{relayErr(503, "")}
			if err := fx.credRotate(); err != nil {
				t.Fatal(err)
			}
			if stalled = fx.pendingMailbox(); stalled == "" {
				t.Fatal("setup: no key pending")
			}
		}
		fx.do(func(m *Manager) { m.opt.DeleteRetry = &DeleteRetry{Others: others, Pending: others} })
		fx.w.mu.Lock()
		fx.w.deleteStall = map[string]bool{stalled: true}
		fx.w.mu.Unlock()
		return fx, stalled
	}
	run := func(fx *rotFx, ctx context.Context) time.Duration {
		start := time.Now()
		fx.do(func(m *Manager) { m.deleteMailbox(ctx) })
		return time.Since(start)
	}
	for _, pending := range []bool{true, false} {
		name := map[bool]string{true: "pending mailbox", false: "old mailbox"}[pending]
		t.Run(name+", a deadline", func(t *testing.T) {
			fx, stalled := setup(t, pending)
			ctx, cancel := context.WithTimeout(t.Context(), short)
			defer cancel()
			el := run(fx, ctx)
			fx.w.mu.Lock()
			budget, asked := fx.w.stallBudget[stalled]
			fx.w.mu.Unlock()
			if !asked || budget > short {
				t.Fatalf("the stalled deletion was given %v (asked %v), want at most step 2's %v", budget, asked, short)
			}
			if el > 2*time.Second {
				t.Fatalf("the deletions took %v with step 2's deadline %v and Others %v", el, short, others)
			}
		})
		t.Run(name+", a cancel", func(t *testing.T) {
			fx, stalled := setup(t, pending)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() {
				for {
					fx.w.mu.Lock()
					_, asked := fx.w.stallBudget[stalled]
					fx.w.mu.Unlock()
					if asked {
						cancel() // step 2 cancelled while the stalled deletion waits
						return
					}
					select {
					case <-ctx.Done():
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}()
			el := run(fx, ctx)
			fx.w.mu.Lock()
			_, asked := fx.w.stallBudget[stalled]
			fx.w.mu.Unlock()
			if !asked {
				t.Fatal("setup: the stalled deletion was never asked")
			}
			if el > 2*time.Second {
				t.Fatalf("the deletions took %v after step 2's cancel, with Others %v", el, others)
			}
		})
	}
}
