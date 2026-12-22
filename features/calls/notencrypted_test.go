package calls

import (
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// (VAULT-MESSAGING 0.100.26) A device's call.end{not_encrypted} is accepted, recorded and forwarded as sent: the
// caller's vault records it and passes it to the peer, and the callee's vault records it and tells its devices,
// so the callee shows "couldn't be encrypted" only for this reason.
func TestEndNotEncrypted(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	sk, _ := callwire.NewOfferKey()
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody("cB", sk.Public().Bytes()))
	if !r.OK() {
		t.Fatalf("start: %s", r.Code)
	}
	callID := str(t, r.Body, "call_id")
	off := a.sent(t, "cB", "call.offer")
	if r := featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body)); !r.OK() {
		t.Fatal(r.Code)
	}
	ring := b.sent(t, "devices", "call.offer")
	ek, _ := obj(t, ring.Body).Base64("ek", callwire.EKSize)
	enc, _, err := callwire.Answer(ek, callID)
	if err != nil {
		t.Fatal(err)
	}
	featuretest.Call(b.f, b.h, t0.Add(5*time.Second), "app", "call.answer", answerBody("dev-app", callID, enc))
	fwd := b.sent(t, "cA", "call.answer")
	featuretest.Call(a.f, a.h, t0.Add(5*time.Second), "connection:cB", "call.answer", string(fwd.Body))

	// The caller's device refuses the answer (its confirm does not verify).
	b.h.Reset()
	featuretest.Call(a.f, a.h, t0.Add(6*time.Second), "app", "call.end", `{"call_id":"`+callID+`","reason":"not_encrypted"}`)
	if c, _ := a.f.Get(callID); c.State != StateEnded || c.Reason != "not_encrypted" {
		t.Fatalf("caller record %+v", c)
	}
	if !a.h.HasActivity("call.ended") {
		t.Error("the caller's call.ended not audited")
	}
	end := a.sent(t, "cB", "call.end")
	if got := str(t, end.Body, "reason"); got != "not_encrypted" {
		t.Fatalf("forwarded reason %q", got)
	}
	featuretest.Call(b.f, b.h, t0.Add(6*time.Second), "connection:cA", "call.end", string(end.Body))
	if e := b.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "not_encrypted" {
		t.Fatalf("the callee's device was told %s", e.Body)
	}
	if c, _ := b.f.Get(callID); c.State != StateEnded || c.Reason != "not_encrypted" {
		t.Fatalf("callee record %+v", c)
	}
	if r := featuretest.Call(b.f, b.h, t0.Add(7*time.Second), "app", "call.list", `{}`); !strings.Contains(string(r.Body), `"reason":"not_encrypted"`) {
		t.Fatalf("call.list: %s", r.Body)
	}
	if !b.h.HasActivity("call.ended") {
		t.Error("the callee's call.ended not audited")
	}
	// An unknown reason is still refused.
	if _, err := ParseEnd([]byte(`{"call_id":"` + callID + `","reason":"unencrypted"}`)); err == nil {
		t.Fatal("an unknown reason was accepted")
	}
}

// The other direction: the callee's device ends an answered call not_encrypted (its 20 s rule); the caller's vault
// records it and tells the calling device the same.
func TestEndNotEncryptedFromTheCallee(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	sk, _ := callwire.NewOfferKey()
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody("cB", sk.Public().Bytes()))
	callID := str(t, r.Body, "call_id")
	off := a.sent(t, "cB", "call.offer")
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	ring := b.sent(t, "devices", "call.offer")
	ek, _ := obj(t, ring.Body).Base64("ek", callwire.EKSize)
	enc, _, err := callwire.Answer(ek, callID)
	if err != nil {
		t.Fatal(err)
	}
	featuretest.Call(b.f, b.h, t0.Add(5*time.Second), "app", "call.answer", answerBody("dev-app", callID, enc))
	fwd := b.sent(t, "cA", "call.answer")
	featuretest.Call(a.f, a.h, t0.Add(5*time.Second), "connection:cB", "call.answer", string(fwd.Body))

	a.h.Reset()
	featuretest.Call(b.f, b.h, t0.Add(30*time.Second), "app", "call.end", `{"call_id":"`+callID+`","reason":"not_encrypted"}`)
	end := b.sent(t, "cA", "call.end")
	if got := str(t, end.Body, "reason"); got != "not_encrypted" {
		t.Fatalf("forwarded reason %q", got)
	}
	featuretest.Call(a.f, a.h, t0.Add(30*time.Second), "connection:cB", "call.end", string(end.Body))
	if e := a.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "not_encrypted" {
		t.Fatalf("the calling device was told %s", e.Body)
	}
	if c, _ := a.f.Get(callID); c.State != StateEnded || c.Reason != "not_encrypted" {
		t.Fatalf("caller record %+v", c)
	}
}
