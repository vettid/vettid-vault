package leash

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §7.5: a referral the vault did not hold gives back what
// it counted: the agent's referral, and the windows of the grants it
// counted on; not those of another request.
func TestReferralNotHeldGivesBackTheWindows(t *testing.T) {
	f := &Feature{d: data{Agents: map[string]*AgentState{"ag1": {Referred: 3}}}}
	g := &Grant{ID: "g1", HourN: 2, DayN: 5}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9RF1"}
	f.referCounted = map[string]referCount{"ag1": {inner: in.ID, grants: []*Grant{g}}}
	other := vault.NewSession(context.Background(), nil, vault.PeerInfo{ID: "ag1", Kind: vault.KindAgent}, time.Now(), &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9RF2"})
	f.ReferralNotHeld(other)
	if g.HourN != 2 || g.DayN != 5 {
		t.Fatal("another request's give-back returned the windows")
	}
	s := vault.NewSession(context.Background(), nil, vault.PeerInfo{ID: "ag1", Kind: vault.KindAgent}, time.Now(), in)
	f.ReferralNotHeld(s)
	if g.HourN != 1 || g.DayN != 4 || f.d.Agents["ag1"].Referred != 1 {
		t.Fatalf("windows %d/%d, referred %d", g.HourN, g.DayN, f.d.Agents["ag1"].Referred)
	}
}
