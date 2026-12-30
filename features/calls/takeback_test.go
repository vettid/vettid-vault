package calls

import (
	"fmt"
	"strings"
	"testing"
	"time"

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
	if len(b.f.unanswered["cA"]) != 1 {
		t.Fatalf("the missed call counted %d times toward the unanswered limit, want once", len(b.f.unanswered["cA"]))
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

// §8.4 and §10.10 "Glare": an offer whose caller's end came first is dead
// and wins against no call of the member's, in both call forms. Where in
// order it would win (the lower id), it is the one missed call, ended
// hangup, and the member's call keeps ringing. Where the member's call
// wins anyway, glare drops it as in order: no record, no missed call.
func TestTakeBackDeadOfferInGlare(t *testing.T) {
	for _, form2 := range []bool{false, true} {
		for _, deadLower := range []bool{true, false} {
			a, b := newSide("cB"), newSide("cA")
			link(a, b)
			lo, hi := newCallID("tbglare"), newCallID("tbglare")
			dead, own := hi, lo
			if deadLower {
				dead, own = lo, hi
			}
			ska, _ := callwire.NewOfferKey()
			body := startBodyID("cB", dead, ska.Public().Bytes())
			if form2 {
				body = startBody2P("cB", dead, ska.Public().Bytes(), []int{1}, callwire.Parties{Caller: a.h.IK, Callee: b.h.IK})
			}
			if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", body); !r.OK() {
				t.Fatal(r.Code)
			}
			off := a.sent(t, "cB", "call.offer")
			featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+dead+`","reason":"hangup"}`)
			skb, _ := callwire.NewOfferKey()
			if r := featuretest.Call(b.f, b.h, t0, "app", "call.start", startBodyID("cA", own, skb.Public().Bytes())); !r.OK() {
				t.Fatal(r.Code)
			}
			b.h.Reset()
			featuretest.CallExp(b.f, b.h, t0.Add(time.Second), off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
			name := fmt.Sprintf("form2 %v, dead lower %v", form2, deadLower)
			if c, _ := b.f.Get(own); c.State != StateRinging {
				t.Fatalf("%s: the member's own call: %+v", name, c)
			}
			if len(b.h.SentOfType("call.end")) != 0 || len(b.h.SentOfType("call.offer")) != 0 {
				t.Fatalf("%s: something sent: %+v", name, b.h.Sent)
			}
			n := 0
			for _, x := range b.h.Activities {
				if x.Kind == "call.missed" {
					n++
				}
			}
			if deadLower {
				// In order it would win glare: now a missed call, and the
				// member's own call is left ringing.
				if c, _ := b.f.Get(dead); c.State != StateEnded || c.Reason != "hangup" {
					t.Fatalf("%s: the dead offer: %+v", name, c)
				}
				if b.h.HasActivity("drop.call_glare") || n != 1 {
					t.Fatalf("%s: glare judged, or missed calls %d, want 1", name, n)
				}
				continue
			}
			// The member's own call wins as it would in order: the offer is
			// dropped by glare, with no record and no missed call.
			if c, ok := b.f.Get(dead); ok {
				t.Fatalf("%s: the dead offer was recorded: %+v", name, c)
			}
			if !b.h.HasActivity("drop.call_glare") || n != 0 {
				t.Fatalf("%s: no glare drop, or missed calls %d, want 0", name, n)
			}
		}
	}
}

// §8.4: a contact's call.end for an id the vault knows from its own side
// leaves no mark: a call of the member's waiting for its call.start, one
// its device ended during the wait. And every offer dropped before a
// record is made is known: held past its exp, a share that fails, a bad
// form 2, glare lost (calls off is above).
func TestTakeBackEndOfAnIDKnownOtherwise(t *testing.T) {
	_, b := newSide("cB"), newSide("cA")
	w, wd := newCallID("tbk"), newCallID("tbk")
	b.f.waiting[w] = "dev-app"
	b.f.withdrawn = append(b.f.withdrawn, wd)
	for _, id := range []string{w, wd} {
		featuretest.Call(b.f, b.h, t0, "connection:cA", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
	}
	if len(b.h.Marks) != 0 {
		t.Fatalf("marks for the member's own waiting or withdrawn calls: %v", b.h.Marks)
	}

	for _, c := range []string{"held past exp", "bad share", "bad form 2", "glare lost"} {
		a, b := newSide("cB"), newSide("cA")
		link(a, b)
		lo, hi := newCallID("tbd"), newCallID("tbd")
		dead := hi
		sk, _ := callwire.NewOfferKey()
		if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBodyID("cB", dead, sk.Public().Bytes())); !r.OK() {
			t.Fatal(r.Code)
		}
		off := a.sent(t, "cB", "call.offer")
		body, at := string(off.Body), t0
		switch c {
		case "held past exp":
			b.h.HeldFrom, at = t0, off.Opt.Exp.Add(time.Second)
		case "bad share":
			body = strings.Replace(body, `"media":"video"`, `"media":"audio"`, 1)
		case "bad form 2":
			body = strings.Replace(body, `"media":"video"`, `"media":"video","suites":[1]`, 1)
		case "glare lost":
			skb, _ := callwire.NewOfferKey()
			if r := featuretest.Call(b.f, b.h, t0, "app", "call.start", startBodyID("cA", lo, skb.Public().Bytes())); !r.OK() {
				t.Fatal(r.Code)
			}
		}
		featuretest.CallExp(b.f, b.h, at, off.Opt.Exp, "connection:cA", "call.offer", body)
		if _, ok := b.f.Get(dead); ok {
			t.Fatalf("%s: setup: the offer got a record", c)
		}
		b.h.HeldFrom = time.Time{}
		featuretest.Call(b.f, b.h, at, "connection:cA", "call.end", `{"call_id":"`+dead+`","reason":"hangup"}`)
		if len(b.h.Marks) != 0 {
			t.Fatalf("%s: a mark for the end of an offer this vault dropped: %v", c, b.h.Marks)
		}
	}
}
