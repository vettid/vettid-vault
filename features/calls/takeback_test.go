package calls

import (
	"fmt"
	"testing"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// placeCall has a's app call b and returns the call id and a's offer.
func placeCall(t *testing.T, a *side) (string, featuretest.Sent) {
	t.Helper()
	sk, _ := callwire.NewOfferKey()
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody("cB", sk.Public().Bytes()))
	if !r.OK() {
		t.Fatalf("start: %s", r.Code)
	}
	return str(t, r.Body, "call_id"), a.sent(t, "cB", "call.offer")
}

// VAULT-MESSAGING §8.4 (0.101.10): the caller's call.end, collected before
// its call.offer, leaves a mark; the offer then rings no device, is not
// answered, and is one missed call (ended hangup). A later copy of the
// offer changes nothing.
func TestTakeBackEndBeforeItsOffer(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	id, off := placeCall(t, a)
	featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	if _, ok := b.h.Marks["cA|call.end|"+id]; !ok {
		t.Fatalf("no mark for the caller's end of a call not yet offered: %v", b.h.Marks)
	}
	for i := 0; i < 2; i++ {
		if r := featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body)); !r.OK() {
			t.Fatal(r.Code)
		}
	}
	b.none(t, "call.offer")
	b.none(t, "call.end")
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "hangup" {
		t.Fatalf("record %+v", c)
	}
	n := 0
	for _, x := range b.h.Activities {
		if x.Kind == "call.missed" {
			n++
		}
	}
	if n != 1 || !b.h.HasActivity("drop.taken_back") {
		t.Fatalf("missed calls %d (want 1), taken back audited %v", n, b.h.HasActivity("drop.taken_back"))
	}
}

// §8.4: a contact's call.end for a call the vault knows leaves no mark:
// one ringing (it ends it), one ended (both hanging up at once), one whose
// offer it dropped (calls off). Nor does not_encrypted, which only a
// callee sends.
func TestTakeBackEndOfAKnownCallLeavesNoMark(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	id, off := placeCall(t, a)
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"01JB2Z6V9K3M4N5P6Q7R8S9TNE","reason":"not_encrypted"}`)
	if len(b.h.Marks) != 0 {
		t.Fatalf("marks for known calls: %v", b.h.Marks)
	}
	// Calls off: the offer is dropped before a record; its end is known.
	b.f.off["cA"] = true
	a.f.calls = map[string]*Call{} // a's own busy is not what this tests
	a.h.Reset()
	id2, off2 := placeCall(t, a)
	featuretest.CallExp(b.f, b.h, t0, off2.Opt.Exp, "connection:cA", "call.offer", string(off2.Body))
	featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+id2+`","reason":"timeout"}`)
	if len(b.h.Marks) != 0 {
		t.Fatalf("a mark for the end of an offer this vault dropped: %v", b.h.Marks)
	}
	if !b.h.HasActivity("drop.call_off") {
		t.Fatal("setup: the offer was not dropped for calls off")
	}
}

// §8.4: the dropped offers kept are the latest droppedMax.
func TestTakeBackDroppedOffersBounded(t *testing.T) {
	f := newSide("cA").f
	for i := 0; i < droppedMax+8; i++ {
		f.dropOffer("cA", fmt.Sprint(i))
	}
	if len(f.dropped) != droppedMax || f.dropped[0] != "cA|8" || f.dropped[droppedMax-1] != fmt.Sprintf("cA|%d", droppedMax+7) {
		t.Fatalf("dropped %d: %v", len(f.dropped), f.dropped)
	}
}
