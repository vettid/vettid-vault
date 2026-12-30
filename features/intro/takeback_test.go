package intro

import (
	"testing"

	"github.com/vettid/vettid-vault/vault"
)

// VAULT-MESSAGING §8.4 (0.101.10): an introduction whose intro.closed came
// first (its mark left) opens no ask at the party and is not answered;
// the other party's, with no mark, opens as usual. The introducer's own
// introduction and a closed one are known: an intro.closed naming them
// leaves no mark; an unknown id names itself.
func TestTakeBackIntroductionBeforeItsOffer(t *testing.T) {
	a, b, c := world()
	o := b.ok(t, vault.KindApp, "intro.create", createBody)
	id, _ := o.String("intro_id")
	a.h.MarkTakenBack(aB, "intro.closed", id, t0)
	deliver(t, b, bA, a, aB)
	deliver(t, b, bC, c, cB)
	if len(a.f.ReceivedList()) != 0 || len(a.h.SentOfType("intro.pending")) != 0 || len(a.h.SentOfType("intro.answer")) != 0 ||
		!a.h.HasActivity("drop.taken_back") {
		t.Fatal("an introduction closed before it arrived opened an ask or was answered")
	}
	if len(c.f.ReceivedList()) != 1 {
		t.Fatal("the other party's offer, with no mark, did not open")
	}
	if ref, _, match := b.f.Withdraws(wdSession(bA), "intro.closed", []byte(`{"intro_id":"`+id+`"}`)); match || ref != "" {
		t.Fatalf("the introducer's own introduction: %q %v", ref, match)
	}
	if r := c.call(vault.KindApp, "intro.decline", `{"intro_id":"`+id+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if ref, _, match := c.f.Withdraws(wdSession(cB), "intro.closed", []byte(`{"intro_id":"`+id+`"}`)); match || ref != "" {
		t.Fatalf("a closed introduction: %q %v", ref, match)
	}
	unknown := "01JB2Z6V9K3M4N5P6Q7R8S9NTZ"
	if ref, _, _ := c.f.Withdraws(wdSession(cB), "intro.closed", []byte(`{"intro_id":"`+unknown+`"}`)); ref != unknown {
		t.Fatalf("unknown: %q", ref)
	}
}
