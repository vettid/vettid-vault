package grants

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
)

// VAULT-MESSAGING §8.4 (0.101.10): a grant whose data.revoked came first
// (its mark left) is not stored when its data.shared comes, nor at a
// later copy; a grant of another id is. A data.revoked for an id the vault
// knows (one it gave, revoked or not; one it received) leaves no mark; an
// unknown one names its id.
func TestTakeBackGrantBeforeItsShare(t *testing.T) {
	a, b := pair()
	s := vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, t0, nil)
	m, _ := a.it.Readable(s1, nil)
	rule := "01JB2Z6V9K3M4N5P6Q7R8S9T09"
	ids, err := a.f.IssueRuleGrants(s, "cB", rule, []itemspec.Meta{m}, 0, itemspec.RateLimits{}, time.Time{})
	if err != nil || len(ids) != 1 {
		t.Fatal(err)
	}
	b.h.MarkTakenBack("cA", "data.revoked", ids[0], t0)
	relay(t, a, b, t0, "data.shared")
	relay(t, a, b, t0, "data.shared") // a later copy
	if b.f.d.Received["cA|"+ids[0]] != nil || len(b.h.SentOfType("grant.event")) != 0 {
		t.Fatal("a grant revoked before it arrived was stored or announced")
	}
	if n := countActivity(b, "drop.taken_back"); n != 1 {
		t.Fatalf("drop.taken_back %d times, want once", n)
	}

	// Known ids leave no mark: the giver's own grant, live (a match) and
	// revoked; the receiver's received grant, revoked.
	ref, is, match := a.f.Withdraws(wdSession("cB"), "data.revoked", []byte(`{"grant_id":"`+ids[0]+`"}`))
	if !is || !match || ref != "" {
		t.Fatalf("a live given grant: %q %v %v", ref, is, match)
	}
	ok(t, call(t, a, t0, "app", "grant.revoke", `{"grant_id":"`+ids[0]+`"}`))
	if ref, _, match := a.f.Withdraws(wdSession("cB"), "data.revoked", []byte(`{"grant_id":"`+ids[0]+`"}`)); match || ref != "" {
		t.Fatalf("a revoked given grant (both sides revoking): %q %v", ref, match)
	}
	// One the vault gave is its own, whoever names it.
	if ref, _, match := a.f.Withdraws(wdSession("cC"), "data.revoked", []byte(`{"grant_id":"`+ids[0]+`"}`)); match || ref != "" {
		t.Fatalf("a given grant named by another contact: %q %v", ref, match)
	}
	unknown := "01JB2Z6V9K3M4N5P6Q7R8S9TZZ"
	if ref, is, match := a.f.Withdraws(wdSession("cB"), "data.revoked", []byte(`{"grant_id":"`+unknown+`"}`)); !is || match || ref != unknown {
		t.Fatalf("an unknown grant: %q %v %v", ref, is, match)
	}
}

func countActivity(x *side, kind string) int {
	n := 0
	for _, a := range x.h.Activities {
		if a.Kind == kind {
			n++
		}
	}
	return n
}
