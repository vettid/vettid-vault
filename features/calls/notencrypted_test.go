package calls

import (
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// dropAudited reports whether this side audited drop.call_end for callID, with the caller's connection.
func (s *side) dropAudited(callID string) bool {
	for _, a := range s.h.Activities {
		if a.Kind == "drop.call_end" && a.Ref == callID && a.ConnectionID == "cA" {
			return true
		}
	}
	return false
}

// endedAudited reports whether this side audited call.ended for callID.
func (s *side) endedAudited(callID string) bool {
	for _, a := range s.h.Activities {
		if a.Kind == "call.ended" && a.Ref == callID {
			return true
		}
	}
	return false
}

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
	if !a.endedAudited(callID) {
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
	if !b.endedAudited(callID) {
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

// The ringing callee: the member taps Answer but the device can't start encryption, so it ends the call
// not_encrypted before any call.answer. Both vaults record it and audit it, neither feed shows a missed call, and
// the caller's device is told the same. It neither counts toward nor clears the caller's unanswered limit: the
// member tried to answer (0.100.27).
func TestEndNotEncryptedWhileRinging(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	sk, _ := callwire.NewOfferKey()
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody("cB", sk.Public().Bytes()))
	callID := str(t, r.Body, "call_id")
	off := a.sent(t, "cB", "call.offer")
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	b.sent(t, "devices", "call.offer")

	b.f.unanswered["cA"] = []time.Time{t0.Add(-time.Minute)} // an earlier unanswered call
	a.h.Reset()
	b.h.Reset()
	if r := featuretest.Call(b.f, b.h, t0.Add(4*time.Second), "app", "call.end", `{"call_id":"`+callID+`","reason":"not_encrypted"}`); !r.OK() {
		t.Fatalf("the callee's end: %s", r.Code)
	}
	if c, _ := b.f.Get(callID); c.State != StateEnded || c.Reason != "not_encrypted" {
		t.Fatalf("callee record %+v", c)
	}
	if b.countActivity("call.missed") != 0 || !b.endedAudited(callID) {
		t.Fatalf("callee feed: missed %d, ended audited %v", b.countActivity("call.missed"), b.endedAudited(callID))
	}
	// The callee's other devices are told, which stops them ringing.
	if e := b.sent(t, "devices-except:dev-app", "call.end"); str(t, e.Body, "reason") != "not_encrypted" {
		t.Fatalf("the other devices were told %s", e.Body)
	}
	if n := len(b.f.unanswered["cA"]); n != 1 {
		t.Fatalf("the caller's unanswered counts are %d, want the earlier 1: neither counted nor cleared", n)
	}
	end := b.sent(t, "cA", "call.end")
	if got := str(t, end.Body, "reason"); got != "not_encrypted" {
		t.Fatalf("forwarded reason %q", got)
	}
	featuretest.Call(a.f, a.h, t0.Add(4*time.Second), "connection:cB", "call.end", string(end.Body))
	if e := a.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "not_encrypted" {
		t.Fatalf("the calling device was told %s", e.Body)
	}
	if c, _ := a.f.Get(callID); c.State != StateEnded || c.Reason != "not_encrypted" {
		t.Fatalf("caller record %+v", c)
	}
	if a.countActivity("call.missed") != 0 || !a.endedAudited(callID) {
		t.Fatalf("caller feed: missed %d, ended audited %v", a.countActivity("call.missed"), a.endedAudited(callID))
	}
	for _, s := range []*side{a, b} {
		if r := featuretest.Call(s.f, s.h, t0.Add(5*time.Second), "app", "call.list", `{}`); !strings.Contains(string(r.Body), `"reason":"not_encrypted"`) {
			t.Fatalf("call.list: %s", r.Body)
		}
	}
}

// From the caller's side, not_encrypted before an answer changes nothing (0.100.27): the caller's vault refuses it
// from its device (bad_request), and the callee's vault drops it from the peer, audited drop.call_end. Either way the
// call is still ringing and nothing is sent, recorded or counted.
func TestEndNotEncryptedFromTheCallerBeforeAnswer(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	sk, _ := callwire.NewOfferKey()
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBody("cB", sk.Public().Bytes()))
	callID := str(t, r.Body, "call_id")
	off := a.sent(t, "cB", "call.offer")
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	b.sent(t, "devices", "call.offer")
	body := `{"call_id":"` + callID + `","reason":"not_encrypted"}`

	a.h.Reset()
	b.h.Reset()
	if r := featuretest.Call(a.f, a.h, t0.Add(2*time.Second), "app", "call.end", body); r.Code != "bad_request" {
		t.Fatalf("the caller's vault: %s", r.Code)
	}
	if c, _ := a.f.Get(callID); c.State != StateRinging || len(a.h.Sent) != 0 || a.endedAudited(callID) {
		t.Fatalf("the caller's vault acted on it: %+v, sent %d", c, len(a.h.Sent))
	}
	// Another connection's not_encrypted for the call is ignored before anything else: no drop audited.
	b.addConn("cX")
	if r := featuretest.Call(b.f, b.h, t0.Add(2*time.Second), "connection:cX", "call.end", body); !r.OK() {
		t.Fatalf("another connection: %s", r.Code)
	}
	if c, _ := b.f.Get(callID); c.State != StateRinging || len(b.h.Sent) != 0 || b.countActivity("drop.call_end") != 0 {
		t.Fatalf("another connection's end acted on: %+v, sent %d, activities %+v", c, len(b.h.Sent), b.h.Activities)
	}
	if r := featuretest.Call(b.f, b.h, t0.Add(2*time.Second), "connection:cA", "call.end", body); !r.OK() {
		t.Fatalf("the callee's vault: %s", r.Code)
	}
	if c, _ := b.f.Get(callID); c.State != StateRinging || len(b.h.Sent) != 0 || b.endedAudited(callID) {
		t.Fatalf("the callee's vault acted on it: %+v, sent %d", c, len(b.h.Sent))
	}
	if !b.dropAudited(callID) || b.countActivity("drop.call_end") != 1 {
		t.Fatalf("the callee's vault did not audit drop.call_end for the call: %+v", b.h.Activities)
	}
	if b.countActivity("call.missed") != 0 || len(b.f.unanswered["cA"]) != 0 {
		t.Fatalf("missed %d, counts %v", b.countActivity("call.missed"), b.f.unanswered["cA"])
	}
	// A hang-up before the answer still ends it as before: a missed call, counted.
	if r := featuretest.Call(a.f, a.h, t0.Add(3*time.Second), "app", "call.end", `{"call_id":"`+callID+`","reason":"hangup"}`); !r.OK() {
		t.Fatalf("hang-up: %s", r.Code)
	}
	end := a.sent(t, "cB", "call.end")
	featuretest.Call(b.f, b.h, t0.Add(3*time.Second), "connection:cA", "call.end", string(end.Body))
	if c, _ := b.f.Get(callID); c.State != StateEnded || c.Reason != "hangup" || b.countActivity("call.missed") != 1 || len(b.f.unanswered["cA"]) != 1 {
		t.Fatalf("hang-up: %+v, missed %d, counts %v", c, b.countActivity("call.missed"), b.f.unanswered["cA"])
	}
}
