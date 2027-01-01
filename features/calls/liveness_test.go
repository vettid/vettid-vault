package calls

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// tickAt runs one empty batch at now: the housekeeping (Tick) and the end
// of the batch (BatchEnd).
func tickAt(s *side, now time.Time) {
	sess := vault.NewSession(context.Background(), s.h, vault.PeerInfo{}, now, nil)
	s.f.Tick(sess)
	s.f.BatchEnd(sess)
}

// collect runs empty batches every 20 s from after `from` up to and
// including `to` (a vault collecting without a gap).
func collect(s *side, from, to time.Time) {
	for t := from.Add(20 * time.Second); t.Before(to); t = t.Add(20 * time.Second) {
		tickAt(s, t)
	}
	tickAt(s, to)
}

func missedCount(s *side) int {
	n := 0
	for _, a := range s.h.Activities {
		if a.Kind == "call.missed" {
			n++
		}
	}
	return n
}

// An incoming ringing call (§10.10 "Ring timer", C2): ended at its exp by
// housekeeping with reason timeout, call.end{timeout} to every owner
// device, a missed call; the caller's vault is told nothing. Not before exp.
// A later call.end from the caller records no second missed call.
func TestRingTimerIncoming(t *testing.T) {
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	b.h.Reset()
	tickAt(b, t0.Add(OfferTTL-time.Millisecond))
	if c, _ := b.f.Get(id); c.State != StateRinging || len(b.h.Sent) != 0 {
		t.Fatal("ended before its exp")
	}
	tickAt(b, t0.Add(OfferTTL))
	c, _ := b.f.Get(id)
	if c.State != StateEnded || c.Reason != "timeout" {
		t.Fatalf("not ended timeout at exp: %+v", c)
	}
	if e := b.sent(t, "devices", "call.end"); str(t, e.Body, "reason") != "timeout" {
		t.Fatal("the devices were not told timeout")
	}
	for _, m := range b.h.Sent {
		if m.To == "cA" {
			t.Fatalf("the caller's vault was told: %+v", m)
		}
	}
	if missedCount(b) != 1 {
		t.Fatal("no missed call")
	}
	featuretest.Call(b.f, b.h, t0.Add(OfferTTL+time.Second), "connection:cA", "call.end", `{"call_id":"`+id+`","reason":"timeout"}`)
	tickAt(b, t0.Add(2*OfferTTL))
	if missedCount(b) != 1 {
		t.Fatal("a second missed call for one call")
	}
}

// An outgoing ringing call: ended timeout at its exp, call.end{timeout} to
// the owner devices and to the peer vault; no missed call.
func TestRingTimerOutgoing(t *testing.T) {
	a := newSide("cB")
	sk, _ := callwire.NewOfferKey()
	id := newCallID("cB")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBodyID("cB", id, sk.Public().Bytes())); !r.OK() {
		t.Fatalf("start: %s", r.Code)
	}
	a.h.Reset()
	tickAt(a, t0.Add(OfferTTL))
	if c, _ := a.f.Get(id); c.State != StateEnded || c.Reason != "timeout" {
		t.Fatalf("not ended at exp: %+v", c)
	}
	if e := a.sent(t, "cB", "call.end"); str(t, e.Body, "reason") != "timeout" {
		t.Fatal("the peer vault was not told timeout")
	}
	a.sent(t, "dev-app", "call.end") // the caller's device directly (a desktop without a session too, §6.8)
	a.sent(t, "devices-except:dev-app", "call.end")
	if missedCount(a) != 0 {
		t.Fatal("an outgoing call recorded as missed")
	}
}

// answerKA is a device's call.answer with keepalive: true.
func answerKA(dev, id string, enc []byte) string {
	b := answerBody(dev, id, enc)
	return strings.TrimSuffix(b, "}") + `,"keepalive":true}`
}

// watchedCall rings b with an incoming call and has dev-app answer it,
// saying it sends keep-alives when ka is set.
func watchedCall(t *testing.T, ka bool) (*side, string) {
	t.Helper()
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	enc := make([]byte, callwire.EncSize)
	body := answerBody("dev-app", id, enc)
	if ka {
		body = answerKA("dev-app", id, enc)
	}
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", body); r.Code != "" {
		t.Fatalf("answer: %s", r.Code)
	}
	if c, _ := b.f.Get(id); c.State != StateActive || c.Watched != ka {
		t.Fatalf("setup: %+v", c)
	}
	return b, id
}

// (§10.10 "Liveness", C2) A watched active call ends when its device has
// been silent more than 90 s (from the answer until the first keep-alive):
// reason failed, call.end{failed} to the peer vault and the owner devices,
// audited call.ended. A keep-alive restarts the count.
func TestKeepaliveSilenceEndsAWatchedCall(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	collect(b, answered, answered.Add(80*time.Second))
	featuretest.Call(b.f, b.h, answered.Add(80*time.Second), "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	collect(b, answered.Add(80*time.Second), answered.Add(170*time.Second))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of a keep-alive")
	}
	b.h.Reset()
	tickAt(b, answered.Add(171*time.Second))
	c, _ := b.f.Get(id)
	if c.State != StateEnded || c.Reason != "failed" {
		t.Fatalf("not ended failed after 90 s of silence: %+v", c)
	}
	if e := b.sent(t, "cA", "call.end"); str(t, e.Body, "reason") != "failed" {
		t.Fatal("the peer vault was not told")
	}
	b.sent(t, "dev-app", "call.end")
	b.sent(t, "devices-except:dev-app", "call.end")
	if !b.h.HasActivity("call.ended") {
		t.Fatal("not audited")
	}
}

// A call whose device did not say it sends keep-alives keeps S10's rule.
func TestUnwatchedCallKeepsLiving(t *testing.T) {
	b, id := watchedCall(t, false)
	tickAt(b, t0.Add(10*time.Minute))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("an unwatched call was ended by the 90 s rule")
	}
}

// A keep-alive from another device is dropped (no effect, no answer); one
// for a call that is not active is answered call.end{unavailable}.
func TestKeepaliveFromOthersAndForEndedCalls(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	b.h.Reset()
	collect(b, answered, answered.Add(80*time.Second))
	b.h.Reset()
	featuretest.Call(b.f, b.h, answered.Add(80*time.Second), "desktop", "call.keepalive", `{"call_id":"`+id+`"}`)
	if len(b.h.Sent) != 0 {
		t.Fatalf("answered another device's keep-alive: %+v", b.h.Sent)
	}
	collect(b, answered.Add(80*time.Second), answered.Add(91*time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded {
		t.Fatal("another device's keep-alive kept the call alive")
	}
	b.h.Reset()
	featuretest.Call(b.f, b.h, answered.Add(100*time.Second), "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	if e := b.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "unavailable" || !e.Opt.MemoryOnly || e.Opt.Exp.IsZero() {
		t.Fatalf("a keep-alive for an ended call not answered with an ephemeral unavailable: %+v", e.Opt)
	}
}

// The keep-alive times are memory only: after the state is loaded again
// (an unlock) the 90 s count from the first look.
func TestKeepaliveCountsFromTheUnlock(t *testing.T) {
	b, id := watchedCall(t, true)
	state, err := b.f.Save()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(state), "alive") {
		t.Fatal("keep-alive times in the state")
	}
	f2 := New(Options{})
	if err := f2.Load(state); err != nil {
		t.Fatal(err)
	}
	b.f = f2
	unlock := t0.Add(time.Hour)
	tickAt(b, unlock)
	collect(b, unlock, unlock.Add(90*time.Second))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of the unlock")
	}
	tickAt(b, unlock.Add(91*time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatal("not ended 90 s after the unlock")
	}
}

// keepalive in call.start makes an outgoing call watched; any value but
// true is refused.
func TestStartKeepaliveFlag(t *testing.T) {
	a := newSide("cB")
	sk, _ := callwire.NewOfferKey()
	id := newCallID("cB")
	body := strings.TrimSuffix(startBodyID("cB", id, sk.Public().Bytes()), "}")
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", body+`,"keepalive":false}`); r.Code != "bad_request" {
		t.Fatalf("keepalive false: %q", r.Code)
	}
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", body+`,"keepalive":true}`); !r.OK() {
		t.Fatalf("start: %s", r.Code)
	}
	if c, _ := a.f.Get(id); !c.Watched {
		t.Fatal("not watched")
	}
}

// An outgoing watched call answered by the peer: keep-alives come from the
// caller's device and count from the peer's answer; silence ends it failed
// and the peer vault is told. A second housekeeping sends nothing more.
func TestOutgoingWatchedCall(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	sk, _ := callwire.NewOfferKey()
	start := strings.TrimSuffix(startBody("cB", sk.Public().Bytes()), "}") + `,"keepalive":true}`
	r := featuretest.Call(a.f, a.h, t0, "app", "call.start", start)
	if !r.OK() {
		t.Fatalf("start: %s", r.Code)
	}
	id := str(t, r.Body, "call_id")
	off := a.sent(t, "cB", "call.offer")
	featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
	ring := b.sent(t, "devices", "call.offer")
	ek, _ := obj(t, ring.Body).Base64("ek", callwire.EKSize)
	enc, _, err := callwire.Answer(ek, id)
	if err != nil {
		t.Fatal(err)
	}
	featuretest.Call(b.f, b.h, t0.Add(5*time.Second), "app", "call.answer", answerBody("dev-app", id, enc))
	fwd := b.sent(t, "cA", "call.answer")
	answered := t0.Add(5 * time.Second)
	featuretest.Call(a.f, a.h, answered, "connection:cB", "call.answer", string(fwd.Body))
	if c, _ := a.f.Get(id); c.State != StateActive || !c.Watched || c.Device != "dev-app" {
		t.Fatalf("caller's record: %+v", c)
	}
	collect(a, answered, answered.Add(60*time.Second))
	featuretest.Call(a.f, a.h, answered.Add(60*time.Second), "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	collect(a, answered.Add(60*time.Second), answered.Add(150*time.Second))
	if c, _ := a.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of the caller's keep-alive")
	}
	a.h.Reset()
	tickAt(a, answered.Add(151*time.Second))
	if c, _ := a.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatalf("not ended failed: %+v", c)
	}
	if e := a.sent(t, "cB", "call.end"); str(t, e.Body, "reason") != "failed" {
		t.Fatal("the peer vault was not told")
	}
	a.h.Reset()
	tickAt(a, answered.Add(300*time.Second))
	if len(a.h.Sent) != 0 {
		t.Fatalf("a second housekeeping sent: %+v", a.h.Sent)
	}
}

// A keep-alive for a ringing call or an unknown call_id is answered
// call.end{unavailable}; a ring timeout is sent once.
func TestKeepaliveForRingingAndUnknown(t *testing.T) {
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	for _, cid := range []string{id, "01JB2Z6V9K3M4N5P6Q7R8S9T0B"} {
		b.h.Reset()
		featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.keepalive", `{"call_id":"`+cid+`"}`)
		if e := b.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "unavailable" {
			t.Fatalf("%s: not answered unavailable", cid)
		}
	}
	if c, _ := b.f.Get(id); c.State != StateRinging {
		t.Fatal("a keep-alive changed a ringing call")
	}
	tickAt(b, t0.Add(OfferTTL))
	if missedCount(b) != 1 {
		t.Fatal("no missed call")
	}
	b.h.Reset()
	tickAt(b, t0.Add(2*OfferTTL))
	if len(b.h.Sent) != 0 || missedCount(b) != 0 {
		t.Fatalf("a second housekeeping after the timeout: %+v", b.h.Sent)
	}
}

// keepalive in call.answer: any value but true is refused.
func TestAnswerKeepaliveFlag(t *testing.T) {
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	body := strings.TrimSuffix(answerBody("dev-app", id, make([]byte, callwire.EncSize)), "}")
	for _, v := range []string{"false", `"true"`, "1"} {
		if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", body+`,"keepalive":`+v+`}`); r.Code != "bad_request" {
			t.Fatalf("keepalive %s: %q", v, r.Code)
		}
	}
	if c, _ := b.f.Get(id); c.State != StateRinging {
		t.Fatal("a refused answer changed the call")
	}
}

// A collect gap (M1, the lead's review): the vault did not collect for
// 100 s, so the device's keep-alives may not have reached it. The batch
// that ends the gap counts its own keep-alive before the silence is judged
// (BatchEnd after the messages), and without one the count starts again at
// the gap's end, as at the unlock.
func TestCollectGapDoesNotEndLiveCalls(t *testing.T) {
	for _, withKA := range []bool{true, false} {
		b, id := watchedCall(t, true)
		answered := t0.Add(time.Second)
		collect(b, answered, answered.Add(20*time.Second))
		after := answered.Add(120 * time.Second) // 100 s with no collect
		sess := vault.NewSession(context.Background(), b.h, vault.PeerInfo{}, after, nil)
		b.f.Tick(sess)
		if withKA {
			featuretest.Call(b.f, b.h, after, "app", "call.keepalive", `{"call_id":"`+id+`"}`)
		}
		b.f.BatchEnd(sess)
		if c, _ := b.f.Get(id); c.State != StateActive {
			t.Fatalf("keep-alive %v: a collect gap ended a live call", withKA)
		}
		collect(b, after, after.Add(90*time.Second))
		if c, _ := b.f.Get(id); c.State != StateActive {
			t.Fatalf("keep-alive %v: ended within 90 s of the gap's end", withKA)
		}
		tickAt(b, after.Add(91*time.Second))
		if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
			t.Fatalf("keep-alive %v: not ended 90 s after the gap's end", withKA)
		}
	}
}

// The count of an outgoing watched call starts at the peer's answer: still
// active at answer + 90 s with no keep-alive, failed at + 91 s. An outgoing
// call started without keepalive is not watched.
func TestOutgoingCountFromThePeersAnswer(t *testing.T) {
	for _, ka := range []bool{true, false} {
		a, b := newSide("cB"), newSide("cA")
		link(a, b)
		sk, _ := callwire.NewOfferKey()
		start := startBody("cB", sk.Public().Bytes())
		if ka {
			start = strings.TrimSuffix(start, "}") + `,"keepalive":true}`
		}
		r := featuretest.Call(a.f, a.h, t0, "app", "call.start", start)
		id := str(t, r.Body, "call_id")
		off := a.sent(t, "cB", "call.offer")
		featuretest.CallExp(b.f, b.h, t0, off.Opt.Exp, "connection:cA", "call.offer", string(off.Body))
		ring := b.sent(t, "devices", "call.offer")
		ek, _ := obj(t, ring.Body).Base64("ek", callwire.EKSize)
		enc, _, _ := callwire.Answer(ek, id)
		featuretest.Call(b.f, b.h, t0.Add(5*time.Second), "app", "call.answer", answerBody("dev-app", id, enc))
		answered := t0.Add(5 * time.Second)
		featuretest.Call(a.f, a.h, answered, "connection:cB", "call.answer", string(b.sent(t, "cA", "call.answer").Body))
		if c, _ := a.f.Get(id); c.Watched != ka {
			t.Fatalf("keepalive %v: watched %v", ka, c.Watched)
		}
		collect(a, answered, answered.Add(90*time.Second))
		if c, _ := a.f.Get(id); c.State != StateActive {
			t.Fatalf("keepalive %v: ended within 90 s of the peer's answer", ka)
		}
		tickAt(a, answered.Add(91*time.Second))
		c, _ := a.f.Get(id)
		if ka && (c.State != StateEnded || c.Reason != "failed") {
			t.Fatal("not ended 91 s after the peer's answer")
		}
		if !ka && c.State != StateActive {
			t.Fatal("an unwatched outgoing call was ended")
		}
	}
}

// A keep-alive for an active call past the 12 h limit (L1) is answered
// unavailable and does not count.
func TestKeepalivePastTheCallLimit(t *testing.T) {
	b, id := watchedCall(t, true)
	late := t0.Add(MaxCallDuration + 2*time.Second)
	b.h.Reset()
	featuretest.Call(b.f, b.h, late, "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	if e := b.sent(t, "dev-app", "call.end"); str(t, e.Body, "reason") != "unavailable" || !e.Opt.MemoryOnly {
		t.Fatal("a keep-alive past 12 h not answered with an ephemeral unavailable")
	}
}

// (§10.10, a relay that refuses every collect) The housekeeping rounds the
// vault makes while its collects are refused (every 25 s, Collected false)
// are no collecting: 120 s of them neither end a watched call nor end the
// gap, and at the first collect that returns its count starts again, as
// after any gap in collecting.
func TestRefusedCollectRoundsDoNotEndLiveCalls(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	collect(b, answered, answered.Add(20*time.Second))
	last := answered.Add(20 * time.Second)
	sent := len(b.h.Sent)
	for at := last.Add(25 * time.Second); !at.After(last.Add(120 * time.Second)); at = at.Add(25 * time.Second) {
		sess := vault.NewRoundSession(context.Background(), b.h, at)
		b.f.Tick(sess)
		b.f.BatchEnd(sess)
	}
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("housekeeping rounds while collects were refused ended a live call")
	}
	for _, m := range b.h.Sent[sent:] {
		if m.Type == "call.end" {
			t.Fatalf("call.end sent during refused collects: to %s, %s", m.To, m.Body)
		}
	}
	back := last.Add(125 * time.Second) // the first collect that returns
	collect(b, back.Add(-20*time.Second), back)
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("the first collect after the refusals ended the call (the gap was not seen)")
	}
	collect(b, back, back.Add(90*time.Second))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of the collects' return")
	}
	tickAt(b, back.Add(91*time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatal("not ended 90 s after the collects' return")
	}
}

// heldAt runs one empty batch at now whose collector still holds a message
// brought by a collect that started at since (Session.HandledThrough).
func heldAt(s *side, now, since time.Time) {
	sess := vault.NewHeldSession(context.Background(), s.h, now, since)
	s.f.Tick(sess)
	s.f.BatchEnd(sess)
}

// A relay-key rotation's collector holds messages back for their order (at
// least 90 s, an hour behind an old mailbox's retry_after). Its batches are
// Collected, and the silence is judged at the start of the earliest collect
// still held: an hour's hold, the device's keep-alives among the held
// messages, ends no watched call; once they are handled the count goes on
// from them.
func TestHeldKeepalivesDoNotEndLiveCalls(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	collect(b, answered, answered.Add(20*time.Second))
	holdFrom := answered.Add(25 * time.Second) // the first collect that is held
	holdTo := holdFrom.Add(time.Hour)
	for at := holdFrom; !at.After(holdTo); at = at.Add(5 * time.Second) {
		heldAt(b, at, holdFrom)
	}
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("an hour's hold of the device's keep-alives ended a live call")
	}
	given := holdTo.Add(5 * time.Second) // the hold's end: its keep-alives handled
	sess := vault.NewSession(context.Background(), b.h, vault.PeerInfo{}, given, nil)
	b.f.Tick(sess)
	featuretest.Call(b.f, b.h, given, "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	b.f.BatchEnd(sess)
	collect(b, given, given.Add(90*time.Second))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of the held keep-alives' handling")
	}
	tickAt(b, given.Add(91*time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatal("not ended 90 s after the last keep-alive")
	}
}

// Another peer's messages held one after the other (each about 90 s) do not
// put off a silent device's end: the silence is judged at the earliest
// held collect, 90 s behind, so the call ends about 90 s later than with
// nothing held, not never.
func TestASilentDeviceEndsWhileOthersAreHeld(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	var ended time.Time
	for at := answered.Add(5 * time.Second); at.Before(answered.Add(10 * time.Minute)); at = at.Add(5 * time.Second) {
		heldAt(b, at, at.Add(-90*time.Second))
		if c, _ := b.f.Get(id); c.State == StateEnded && ended.IsZero() {
			ended = at
		}
	}
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatal("a silent device's call never ended while others' messages were held")
	}
	if d := ended.Sub(answered); d <= 180*time.Second || d > 190*time.Second {
		t.Fatalf("ended %v after the answer, want just past 180 s (90 s of silence by the earliest held collect)", d)
	}
}

// A call active at the unlock counts from the first batch that looks at it,
// by its time, even when messages are held then: the hold's start is no
// time the vault saw the call. It is judged by the earliest held collect
// after that.
func TestKeepaliveCountsFromTheUnlockDuringAHold(t *testing.T) {
	b, id := watchedCall(t, true)
	state, err := b.f.Save()
	if err != nil {
		t.Fatal(err)
	}
	f2 := New(Options{})
	if err := f2.Load(state); err != nil {
		t.Fatal(err)
	}
	b.f = f2
	unlock := t0.Add(time.Hour)
	heldAt(b, unlock, unlock.Add(-80*time.Second)) // a hold that began before the unlock's first look
	for at := unlock.Add(5 * time.Second); !at.After(unlock.Add(90 * time.Second)); at = at.Add(5 * time.Second) {
		heldAt(b, at, at) // nothing held from before: judged at its time
	}
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatal("ended within 90 s of the unlock's first look")
	}
	tickAt(b, unlock.Add(91*time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatal("not ended 90 s after the unlock's first look")
	}
}

// §10.10 "Ring timer" (0.101.12): an offer held back for its order during a
// relay-key rotation, alive at the start of its first collect and expired
// when handled, rings nothing and sends nothing; it is recorded as one
// missed call, ended timeout, not counted toward the unanswered-call
// limits. Glare is judged as for a dead offer, with no effect: where the
// offer would win, the member's own ringing call keeps ringing; where the
// member's call has the lower call_id, the offer is dropped
// (drop.call_glare), with no record and no missed call. An offer handled as
// collected is unchanged: one whose exp is now still rings.
func TestAnOfferExpiredInTheHoldIsAMissedCall(t *testing.T) {
	a, b := newSide("cB"), newSide("cA")
	link(a, b)
	lo, hi := newCallID("dead"), newCallID("dead")
	if !(lo < hi) {
		t.Fatal("test ids out of order")
	}
	ska, _ := callwire.NewOfferKey()
	skb, _ := callwire.NewOfferKey()
	if r := featuretest.Call(a.f, a.h, t0, "app", "call.start", startBodyID("cB", lo, ska.Public().Bytes())); !r.OK() {
		t.Fatal(r.Code)
	}
	if r := featuretest.Call(b.f, b.h, t0, "app", "call.start", startBodyID("cA", hi, skb.Public().Bytes())); !r.OK() {
		t.Fatal(r.Code)
	}
	offLo := a.sent(t, "cB", "call.offer")
	b.h.Reset()
	// a's offer (lo, which would win glare) held, handled after its exp.
	b.h.HeldFrom = t0
	late := offLo.Opt.Exp.Add(time.Second)
	featuretest.CallExp(b.f, b.h, late, offLo.Opt.Exp, "connection:cA", "call.offer", string(offLo.Body))
	if c, ok := b.f.Get(lo); !ok || c.State != StateEnded || c.Reason != "timeout" || c.Media == "" {
		t.Fatalf("an offer expired in the hold: %+v %v, want ended timeout, with its media", c, ok)
	}
	if c, _ := b.f.Get(hi); c.State != StateRinging {
		t.Fatalf("an offer expired in the hold ended the member's own call: %+v", c)
	}
	if len(b.h.Sent) != 0 || b.h.HasActivity("drop.call_glare") {
		t.Fatalf("an offer expired in the hold sent %+v", b.h.Sent)
	}
	if n := missedCount(b); n != 1 {
		t.Fatalf("%d missed calls from an offer expired in the hold, want 1", n)
	}
	if n := len(b.f.unanswered["cA"]); n != 0 {
		t.Fatalf("an offer expired in the hold counted toward the limits: %d", n)
	}
	tickAt(b, late.Add(OfferTTL))
	if n := missedCount(b); n != 1 {
		t.Fatalf("%d missed calls after the ring timer, want still 1", n)
	}

	// The member's own call has the lower call_id: the offer is dropped as
	// glare drops a dead one, with no record.
	a2, b2 := newSide("cB"), newSide("cA")
	link(a2, b2)
	lo2, hi2 := newCallID("dead"), newCallID("dead")
	sk1, _ := callwire.NewOfferKey()
	sk2, _ := callwire.NewOfferKey()
	if r := featuretest.Call(a2.f, a2.h, t0, "app", "call.start", startBodyID("cB", hi2, sk1.Public().Bytes())); !r.OK() {
		t.Fatal(r.Code)
	}
	// The member's own call, still ringing when the held offer is handled.
	if r := featuretest.Call(b2.f, b2.h, t0.Add(30*time.Second), "app", "call.start", startBodyID("cA", lo2, sk2.Public().Bytes())); !r.OK() {
		t.Fatal(r.Code)
	}
	offHi := a2.sent(t, "cB", "call.offer")
	b2.h.Reset()
	b2.h.HeldFrom = t0
	featuretest.CallExp(b2.f, b2.h, offHi.Opt.Exp.Add(time.Second), offHi.Opt.Exp, "connection:cA", "call.offer", string(offHi.Body))
	if c, ok := b2.f.Get(hi2); ok || !b2.h.HasActivity("drop.call_glare") || missedCount(b2) != 0 {
		t.Fatalf("an expired held offer the member's own call wins against: %+v %v, glare %v, %d missed, %+v", c, ok, b2.h.HasActivity("drop.call_glare"), missedCount(b2), b2.h.Activities)
	}
	if c, _ := b2.f.Get(lo2); c.State != StateRinging {
		t.Fatalf("the member's own call: %+v", c)
	}

	// A batch that starts before the offer's exp whose handler runs after it
	// (HandledAt): a missed call too.
	d := newSide("cA")
	d.h.HeldFrom, d.h.Clock = t0, t0.Add(time.Minute)
	skd, _ := callwire.NewOfferKey()
	idd := "01JB2Z6V9K3M4N5P6Q7R8S9T0C"
	featuretest.CallExp(d.f, d.h, t0.Add(10*time.Second), t0.Add(30*time.Second), "connection:cA", "call.offer", peerOffer("cA", idd, "audio", skd.Public().Bytes()))
	if c, ok := d.f.Get(idd); !ok || c.Reason != "timeout" || missedCount(d) != 1 {
		t.Fatalf("an offer handled after its exp, in a batch that began before it: %+v %v", c, ok)
	}

	// A held vault (§3.6.3): unavailable. A take-back mark names it (§8.4):
	// hangup. Past the unanswered-call limit: recorded as any offer then
	// (unavailable, drop.call_rate), still not counted.
	for _, v := range []struct{ name, reason string }{{"held vault", "unavailable"}, {"taken back", "hangup"}, {"past the limit", "unavailable"}} {
		e := newSide("cA")
		ske, _ := callwire.NewOfferKey()
		id := newCallID("dead")
		switch v.name {
		case "held vault":
			e.h.Hold = vault.OwnerCheckHeld
		case "taken back":
			e.h.MarkTakenBack("cA", "call.end", id, t0)
		case "past the limit":
			e.f.unanswered["cA"] = []time.Time{t0, t0, t0}
		}
		e.h.HeldFrom = t0
		featuretest.CallExp(e.f, e.h, t0.Add(40*time.Second), t0.Add(30*time.Second), "connection:cA", "call.offer", peerOffer("cA", id, "audio", ske.Public().Bytes()))
		if c, ok := e.f.Get(id); !ok || c.State != StateEnded || c.Reason != v.reason {
			t.Fatalf("%s: %+v %v, want ended %s", v.name, c, ok, v.reason)
		}
		if missedCount(e) != 1 || len(e.h.Sent) != 0 {
			t.Fatalf("%s: %d missed calls, sent %+v", v.name, missedCount(e), e.h.Sent)
		}
		if v.name == "past the limit" && (!e.h.HasActivity("drop.call_rate") || len(e.f.unanswered["cA"]) != 3) {
			t.Fatalf("past the limit: rate audited %v, %d counted", e.h.HasActivity("drop.call_rate"), len(e.f.unanswered["cA"]))
		}
		if v.name != "past the limit" && len(e.f.unanswered["cA"]) != 0 {
			t.Fatalf("%s: counted toward the limits", v.name)
		}
	}

	// Not held: an offer whose exp is its handling time rings, as before.
	c := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0B"
	featuretest.CallExp(c.f, c.h, t0, t0, "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	if call, ok := c.f.Get(id); !ok || call.State != StateRinging {
		t.Fatalf("an offer handled as collected at its exp: %+v %v", call, ok)
	}
}

// While an old mailbox's collects keep failing (up to its 13-day stop), the
// horizon stays at its last collect and no silence is judged; a watched
// call is judged at the batch's time once it is MaxCallDuration old, so a
// silent device's call ends at its 12 h, not before.
func TestAHeldOffCallEndsAtItsTwelveHours(t *testing.T) {
	b, id := watchedCall(t, true)
	answered := t0.Add(time.Second)
	collect(b, answered, answered.Add(20*time.Second))
	stuck := answered.Add(20 * time.Second) // the old mailbox's last collect
	end := answered.Add(MaxCallDuration)
	for at := stuck.Add(20 * time.Second); at.Before(end); at = at.Add(20 * time.Second) {
		heldAt(b, at, stuck) // collecting every 20 s: no gap
	}
	heldAt(b, end.Add(-time.Second), stuck)
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatalf("ended before its 12 h while held off: %+v", c)
	}
	heldAt(b, end, stuck)
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatalf("not ended at its 12 h: %+v", c)
	}
}

// A collect that ends a mailbox's gap (Session.CollectGap: an old mailbox
// whose relay asked to wait, or whose collects failed, during a relay-key
// rotation) starts the watched calls' count again, as any gap in
// collecting does: the keep-alives deposited there meanwhile may be past
// their exp. Not more than CollectGap: no restart.
func TestAMailboxsGapStartsTheCountAgain(t *testing.T) {
	for _, gap := range []time.Duration{CollectGap, 5 * time.Minute} {
		b, id := watchedCall(t, true)
		answered := t0.Add(time.Second)
		collect(b, answered, answered.Add(80*time.Second))
		at := answered.Add(85 * time.Second)
		sess := vault.NewSession(context.Background(), b.h, vault.PeerInfo{}, at, nil)
		sess.SetCollectGap(gap)
		b.f.Tick(sess)
		b.f.BatchEnd(sess)
		collect(b, at, answered.Add(95*time.Second))
		c, _ := b.f.Get(id)
		if restart := gap > CollectGap; restart != (c.State == StateActive) {
			t.Fatalf("gap %v: %+v (want the count started again %v)", gap, c.State, restart)
		}
	}
}

// The 12 h bound holds whatever the gaps: an old mailbox failing and
// returning about once a minute ends a gap each time (CollectGap), which
// starts the 90 s count again, but a watched call MaxCallDuration old is
// judged from when its device was last heard from. A dead device's call
// ends at the first batch at or past its 12 h, also when a gap ends in
// that batch; a device still heard from goes on.
func TestTheTwelveHourBoundHoldsWhateverTheGaps(t *testing.T) {
	for _, live := range []bool{false, true} {
		b, id := watchedCall(t, true)
		answered := t0.Add(time.Second)
		end := answered.Add(MaxCallDuration)
		batch := func(at time.Time, gap bool) {
			sess := vault.NewHeldSession(context.Background(), b.h, at, at.Add(-20*time.Second))
			if gap {
				sess.SetCollectGap(5 * time.Minute)
			}
			b.f.Tick(sess)
			if live && at.Sub(answered)%(30*time.Second) == 0 {
				featuretest.Call(b.f, b.h, at, "app", "call.keepalive", `{"call_id":"`+id+`"}`)
			}
			b.f.BatchEnd(sess)
		}
		n := 0
		for at := answered.Add(20 * time.Second); at.Before(end); at = at.Add(20 * time.Second) {
			n++
			batch(at, n%3 == 0) // a gap ends about once a minute
		}
		if c, _ := b.f.Get(id); c.State != StateActive {
			t.Fatalf("live %v: ended before its 12 h: %+v", live, c)
		}
		batch(end, true) // a gap ending right at the deadline
		c, _ := b.f.Get(id)
		if live != (c.State == StateActive) || !live && c.Reason != "failed" {
			t.Fatalf("live %v: at its 12 h: %+v", live, c)
		}
	}
}

// A call active at the unlock is heard from at its first look, also when
// that batch ends a mailbox's gap (Tick's restart is the first look then):
// one whose first look comes 30 s before its 12 h is not ended at the 12 h,
// only 90 s after that look with nothing heard.
func TestTheTwelveHourBoundCountsFromTheFirstLook(t *testing.T) {
	for _, gap := range []bool{false, true} {
		b, id := watchedCall(t, true)
		state, err := b.f.Save()
		if err != nil {
			t.Fatal(err)
		}
		f2 := New(Options{})
		if err := f2.Load(state); err != nil {
			t.Fatal(err)
		}
		b.f = f2
		end := t0.Add(time.Second).Add(MaxCallDuration)
		unlock := end.Add(-30 * time.Second)
		sess := vault.NewSession(context.Background(), b.h, vault.PeerInfo{}, unlock, nil)
		if gap {
			sess.SetCollectGap(5 * time.Minute)
		}
		b.f.Tick(sess)
		b.f.BatchEnd(sess)
		collect(b, unlock, end)
		if c, _ := b.f.Get(id); c.State != StateActive {
			t.Fatalf("gap %v: ended at its 12 h, 30 s after the unlock's first look: %+v", gap, c)
		}
		collect(b, end, unlock.Add(91*time.Second))
		if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
			t.Fatalf("gap %v: not ended 90 s after the first look: %+v", gap, c)
		}
	}
}

// An offer's longest lifetime (twice OfferTTL) is judged where its exp is:
// for one held for order, at its first collect (§10.10, ExpAtCollect). One
// whose exp was too far then does not pass because it waited in the hold.
func TestAHeldOffersLifetimeIsJudgedAtItsCollect(t *testing.T) {
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := newCallID("long")
	b.h.HeldFrom = t0
	exp := t0.Add(3 * OfferTTL)
	featuretest.CallExp(b.f, b.h, exp.Add(-10*time.Second), exp, "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	if c, ok := b.f.Get(id); ok {
		t.Fatalf("a held offer whose exp was too far at its collect was taken: %+v", c)
	}
}

// A collect starts up to a long poll's wait before the offer it brings
// reaches the relay: an offer judged at its collect may be that much
// further ahead (§10.10 "Ringing"). A caller whose clock is 30 s ahead,
// collected 25 s before the offer arrived, still rings; past that it is
// refused, and an offer judged at its handling keeps the 90 s.
func TestAHeldOfferMayBeAheadByALongPoll(t *testing.T) {
	for _, tc := range []struct {
		name  string
		held  bool
		ahead time.Duration // exp beyond the judging point
		rings bool
	}{
		{"held, clock 30 s ahead", true, 2*OfferTTL + 10*time.Second, true},
		{"held, at the bound", true, 2*OfferTTL + vault.LongPollWait, true},
		{"held, past the bound", true, 2*OfferTTL + vault.LongPollWait + time.Second, false},
		{"not held, past 90 s", false, 2*OfferTTL + 10*time.Second, false},
	} {
		b := newSide("cA")
		sk, _ := callwire.NewOfferKey()
		id := newCallID("ahead")
		handled := t0
		if tc.held {
			b.h.HeldFrom = t0
			handled = t0.Add(vault.LongPollWait)
		}
		featuretest.CallExp(b.f, b.h, handled, t0.Add(tc.ahead), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
		c, ok := b.f.Get(id)
		if rings := ok && c.State == StateRinging; rings != tc.rings {
			t.Fatalf("%s: rings %v, want %v (%+v)", tc.name, rings, tc.rings, c)
		}
	}
}
