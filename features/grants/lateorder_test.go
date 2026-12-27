package grants

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
)

// §7.5 (card GC #34225): a withdrawal owed while the vault had no room
// reaches the contact after the member shared the same item again. It
// names the old grant by its own id, so it ends that grant only: the new
// one, with an id of its own, stays.
func TestLateRevokeAfterReshare(t *testing.T) {
	a, b := pair()
	s := vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, t0, nil)
	m, _ := a.it.Readable(s1, nil)
	old, err := a.f.IssueRuleGrants(s, "cB", "01JB2Z6V9K3M4N5P6Q7R8S9T09", []itemspec.Meta{m}, 0, itemspec.RateLimits{}, time.Time{})
	if err != nil || len(old) != 1 {
		t.Fatal(err)
	}
	relay(t, a, b, t0, "data.shared")
	ok(t, call(t, a, t0, "app", "grant.revoke", `{"grant_id":"`+old[0]+`"}`))
	late := last(t, a.h, "data.revoked") // owed: it reaches b only later
	fresh, err := a.f.IssueRuleGrants(s, "cB", "01JB2Z6V9K3M4N5P6Q7R8S9T0A", []itemspec.Meta{m}, 0, itemspec.RateLimits{}, time.Time{})
	if err != nil || len(fresh) != 1 || fresh[0] == old[0] {
		t.Fatalf("a share again: %v %v", fresh, err)
	}
	relay(t, a, b, t0, "data.shared") // the new share first
	if r := call(t, b, t0, "connection:cA", "data.revoked", string(late.Body)); !r.OK() {
		t.Fatalf("the late revocation: %s", r.Code)
	}
	if v, e := fetch(t, a, b, t0, fresh[0]); e != "" || v == "" {
		t.Fatalf("the new grant after the late revocation: %q %q", v, e)
	}
}

// A revocation the queue did not take (no room) keeps its "not told" mark
// on the grant, and is sent again once it can be (§7.5).
func TestRevokeUntoldRetried(t *testing.T) {
	a, _ := pair()
	s := vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, t0, nil)
	m, _ := a.it.Readable(s1, nil)
	ids, err := a.f.IssueRuleGrants(s, "cB", "01JB2Z6V9K3M4N5P6Q7R8S9T09", []itemspec.Meta{m}, 0, itemspec.RateLimits{}, time.Time{})
	if err != nil || len(ids) != 1 {
		t.Fatal(err)
	}
	a.h.DownConns = map[string]bool{"cB": true}
	ok(t, call(t, a, t0, "app", "grant.revoke", `{"grant_id":"`+ids[0]+`"}`))
	if g := a.f.d.Given[ids[0]]; g == nil || !g.RevokeUntold {
		t.Fatal("no mark on the grant")
	}
	a.h.Reset()
	a.h.DownConns = nil
	a.f.RetryWithdrawals(vault.NewSession(context.TODO(), a.h, vault.PeerInfo{}, t0, nil))
	if len(a.h.SentOfType("data.revoked")) != 1 || a.f.d.Given[ids[0]].RevokeUntold {
		t.Fatal("not sent again, or the mark stayed")
	}
}
