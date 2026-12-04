package leash

import (
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

// useBody is an item.use (HMAC) of the item's field f1.
func useBody(item string) string {
	return `{"op":"item.use","item_id":"` + item + `","field_id":"f1","action":"hmac-sha256","data":"aGk="}`
}

// 0.100.0 (owner decision of 2026-12-04): every use of an item an ask
// rule includes is referred, within the rule's windows and past them; an
// auto rule alone allows it within its windows.
func TestAskRuleRefersEveryUse(t *testing.T) {
	r := newRig(t)
	r.rule(t, Ask, 0, 60, r.wifi)
	r.rule(t, Auto, 0, 60, r.bank)
	for i := 0; i < 3; i++ {
		at := t0.Add(time.Duration(i) * time.Minute)
		if d := r.decide(at, "agent.request", useBody(r.wifi)); d != vault.AgentAsk {
			t.Fatalf("ask rule, use %d: %v", i, d)
		}
		if d := r.decide(at.Add(time.Second), "agent.request", useBody(r.bank)); d != vault.AgentAllow {
			t.Fatalf("auto rule, use %d: %v", i, d)
		}
	}
}

// An ask and an auto rule that both include the item: ask wins, the use
// is referred (§10.12 Overlapping rules).
func TestAskRuleOverlapRefers(t *testing.T) {
	r := newRig(t)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.rule(t, Ask, 0, 60, r.wifi)
	if d := r.decide(t0, "agent.request", useBody(r.wifi)); d != vault.AgentAsk {
		t.Fatalf("overlap: %v", d)
	}
}

// Decision (a): an ask rule that matches the item while its inclusion
// there is pending or declined still refers every use, though an auto
// rule includes the item.
func TestAskRuleCoveringPendingRefers(t *testing.T) {
	r := newRig(t)
	r.rule(t, Auto, 0, 60, r.wifi)
	if d := r.decide(t0, "agent.request", useBody(r.wifi)); d != vault.AgentAllow {
		t.Fatalf("auto alone: %v", d)
	}
	ask := r.rule(t, Ask, 0, 60) // includes nothing
	r.it.covers = map[string]map[string]bool{ask: {r.wifi: true}}
	if d := r.decide(t0.Add(time.Minute), "agent.request", useBody(r.wifi)); d != vault.AgentAsk {
		t.Fatalf("ask rule covering, item pending there: %v", d)
	}
	// It refers only the item it covers.
	r.rule(t, Auto, 0, 60, r.bank)
	if d := r.decide(t0.Add(2*time.Minute), "agent.request", useBody(r.bank)); d != vault.AgentAllow {
		t.Fatalf("an item the ask rule does not cover: %v", d)
	}
}

// A run the item's settings would not refer (each false, pin matched) is
// referred under an ask rule.
func TestAskRuleRefersRun(t *testing.T) {
	r := newRig(t)
	r.rule(t, Ask, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, itemspec.Program{Program: "/usr/bin/git", SHA256: shaA, Path: "/usr/bin/git"})
	if d := r.decide(t0, "agent.request", runBody(r.wifi, "/usr/bin/git", shaA, "")); d != vault.AgentAsk {
		t.Fatalf("run under ask: %v", d)
	}
}

// The handler checks again (fail secure): an item.use under an ask rule
// sent straight to it, with no approval, is forbidden and uses nothing;
// approved, it answers; under an auto rule alone it answers unapproved.
func TestAskRuleHandlerBackstop(t *testing.T) {
	r := newRig(t)
	r.rule(t, Ask, 0, 60, r.wifi)
	r.rule(t, Auto, 0, 60, r.bank)
	if res := featuretest.Call(r.f, r.h, t0, vault.KindAgent, "agent.request", useBody(r.wifi)); res.Code != "forbidden" || r.it.used[r.wifi] != 0 {
		t.Fatalf("unapproved under ask: %q, used %d", res.Code, r.it.used[r.wifi])
	}
	out, err := r.approved(t0, useBody(r.wifi), nil)
	if err != nil || !strings.Contains(string(out), `"result"`) {
		t.Fatalf("approved under ask: %s %v", out, err)
	}
	if res := featuretest.Call(r.f, r.h, t0, vault.KindAgent, "agent.request", useBody(r.bank)); !res.OK() {
		t.Fatalf("unapproved under auto: %q %s", res.Code, res.Body)
	}
	// The catalog is not a use: listed without approval.
	if res := featuretest.Call(r.f, r.h, t0, vault.KindAgent, "agent.request", `{"op":"catalog"}`); !res.OK() {
		t.Fatalf("catalog: %q", res.Code)
	}
}

// Every use under an ask rule spends one of the agent's referrals: past
// MaxReferralsPerHour it is throttled, and nothing is counted in the
// rule's windows (§10.11 Referral cap).
func TestAskRuleReferralCap(t *testing.T) {
	r := newRig(t)
	r.rule(t, Ask, 0, 3600, r.wifi)
	for i := 0; i < MaxReferralsPerHour; i++ {
		if d := r.decide(t0.Add(time.Duration(i)*time.Second), "agent.request", useBody(r.wifi)); d != vault.AgentAsk {
			t.Fatalf("use %d: %v", i, d)
		}
	}
	if d := r.decide(t0.Add(time.Minute), "agent.request", useBody(r.wifi)); d != vault.AgentDeny {
		t.Fatalf("past the referral cap: %v", d)
	}
}
