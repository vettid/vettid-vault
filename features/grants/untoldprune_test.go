package grants

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
)

// §7.5 (card GC #34225): a revoked grant whose data.revoked the queue did
// not take (RevokeUntold) is not pruned past EndedRetention: its record
// is the "not told" mark. Once told, it is pruned.
func TestStateProducerRevokeUntoldNotPruned(t *testing.T) {
	a, _ := pair()
	s := vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, t0, nil)
	m, _ := a.it.Readable(s1, nil)
	ids, err := a.f.IssueRuleGrants(s, "cB", "01JB2Z6V9K3M4N5P6Q7R8S9T09", []itemspec.Meta{m}, 0, itemspec.RateLimits{}, time.Time{})
	if err != nil || len(ids) != 1 {
		t.Fatal(err)
	}
	a.h.DownConns = map[string]bool{"cB": true} // the queue does not take it
	ok(t, call(t, a, t0, "app", "grant.revoke", `{"grant_id":"`+ids[0]+`"}`))
	if g := a.f.d.Given[ids[0]]; g == nil || !g.RevokeUntold {
		t.Fatal("setup: no mark on the grant")
	}
	late := t0.Add(EndedRetention + time.Hour)
	ok(t, call(t, a, late, "app", "grant.list", `{}`)) // its prune runs
	if g := a.f.d.Given[ids[0]]; g == nil || !g.RevokeUntold {
		t.Fatal("an untold revoked grant was pruned")
	}
	a.h.Reset()
	a.h.DownConns = nil
	a.f.RetryWithdrawals(vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, late, nil))
	if len(a.h.SentOfType("data.revoked")) != 1 || a.f.d.Given[ids[0]] == nil || a.f.d.Given[ids[0]].RevokeUntold {
		t.Fatal("not told, or pruned before the next prune")
	}
	ok(t, call(t, a, late.Add(time.Minute), "app", "grant.list", `{}`))
	if a.f.d.Given[ids[0]] != nil {
		t.Fatal("a told revoked grant past its retention was not pruned")
	}
}
