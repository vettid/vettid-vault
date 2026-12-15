package calls

import (
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// (§10.10 "Liveness") A watched call's 90 s count starts when its answer is handled (Session.HandledAt), not at
// the batch's start: a device answer handled late in a long batch is not ended at exactly 90 s of silence or
// before.
func TestADeviceAnswersSilenceCountsFromItsHandling(t *testing.T) {
	b := newSide("cA")
	sk, _ := callwire.NewOfferKey()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
	featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
	handled := t0.Add(61 * time.Second)
	b.h.Clock = handled // the batch began at t0+1 s; the answer is handled 60 s into it
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Second), "app", "call.answer", answerKA("dev-app", id, make([]byte, callwire.EncSize))); r.Code != "" {
		t.Fatalf("answer: %s", r.Code)
	}
	b.h.Clock = time.Time{}
	collect(b, handled, handled.Add(KeepaliveSilence))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatalf("ended within 90 s of the answer's handling (counted from the batch's start): %+v", c)
	}
	tickAt(b, handled.Add(KeepaliveSilence+time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded || c.Reason != "failed" {
		t.Fatalf("not ended after more than 90 s of silence: %+v", c)
	}
}

// The same for a keep-alive handled late in its batch: the count starts again at its handling.
func TestAKeepalivesCountStartsAtItsHandling(t *testing.T) {
	b, id := watchedCall(t, true) // answered at t0+1 s
	collect(b, t0.Add(time.Second), t0.Add(41*time.Second))
	handled := t0.Add(81 * time.Second)
	b.h.Clock = handled // the batch began at t0+41 s
	featuretest.Call(b.f, b.h, t0.Add(41*time.Second), "app", "call.keepalive", `{"call_id":"`+id+`"}`)
	b.h.Clock = time.Time{}
	collect(b, t0.Add(41*time.Second), handled) // no gap in collecting: the count is not started again by one
	collect(b, handled, handled.Add(KeepaliveSilence))
	if c, _ := b.f.Get(id); c.State != StateActive {
		t.Fatalf("ended within 90 s of the keep-alive's handling: %+v", c)
	}
	tickAt(b, handled.Add(KeepaliveSilence+time.Second))
	if c, _ := b.f.Get(id); c.State != StateEnded {
		t.Fatalf("not ended after more than 90 s of silence: %+v", c)
	}
}

// The peer's answer to an outgoing watched call: the count starts at the answer's handling too.
func TestAPeerAnswersSilenceCountsFromItsHandling(t *testing.T) {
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
	ek, _ := obj(t, b.sent(t, "devices", "call.offer").Body).Base64("ek", callwire.EKSize)
	enc, _, err := callwire.Answer(ek, id)
	if err != nil {
		t.Fatal(err)
	}
	featuretest.Call(b.f, b.h, t0.Add(5*time.Second), "app", "call.answer", answerBody("dev-app", id, enc))
	fwd := b.sent(t, "cA", "call.answer")
	handled := t0.Add(65 * time.Second)
	a.h.Clock = handled // the batch began at t0+5 s
	featuretest.Call(a.f, a.h, t0.Add(5*time.Second), "connection:cB", "call.answer", string(fwd.Body))
	a.h.Clock = time.Time{}
	if c, _ := a.f.Get(id); c.State != StateActive || !c.Watched {
		t.Fatalf("caller's record: %+v", c)
	}
	collect(a, handled, handled.Add(KeepaliveSilence))
	if c, _ := a.f.Get(id); c.State != StateActive {
		t.Fatalf("ended within 90 s of the answer's handling: %+v", c)
	}
	tickAt(a, handled.Add(KeepaliveSilence+time.Second))
	if c, _ := a.f.Get(id); c.State != StateEnded {
		t.Fatalf("not ended after more than 90 s of silence: %+v", c)
	}
}

// A call answered and ended in one batch: the history's ended_at is the end's handling, never before answered_at,
// also when the clock read at the end is behind the answer's (a clock stepped back).
func TestAnEndInTheAnswersBatchIsNotStampedBeforeIt(t *testing.T) {
	for _, c := range []struct {
		name    string
		endedAt time.Duration // the clock when the end is handled, from t0
		want    time.Duration // the history's ended_at, from t0
	}{
		{"later in the batch", 40 * time.Second, 40 * time.Second},
		{"a clock stepped back", 20 * time.Second, 30 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newSide("cA")
			sk, _ := callwire.NewOfferKey()
			id := "01JB2Z6V9K3M4N5P6Q7R8S9T0A"
			featuretest.CallExp(b.f, b.h, t0, t0.Add(OfferTTL), "connection:cA", "call.offer", peerOffer("cA", id, "audio", sk.Public().Bytes()))
			batch := t0.Add(time.Second)
			b.h.Clock = t0.Add(30 * time.Second)
			if r := featuretest.Call(b.f, b.h, batch, "app", "call.answer", answerBody("dev-app", id, make([]byte, callwire.EncSize))); r.Code != "" {
				t.Fatalf("answer: %s", r.Code)
			}
			b.h.Clock = t0.Add(c.endedAt)
			featuretest.Call(b.f, b.h, batch, "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`)
			b.h.Clock = time.Time{}
			r := featuretest.Call(b.f, b.h, batch, "app", "call.list", `{}`)
			if !r.OK() {
				t.Fatal(r.Code)
			}
			o, err := strictjson.ParseObject(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			arr, err := o.Array("calls")
			if err != nil || len(arr) != 1 {
				t.Fatalf("history: %s", r.Body)
			}
			e, err := strictjson.ParseObject(arr[0])
			if err != nil {
				t.Fatal(err)
			}
			answered, _ := e.String("answered_at")
			ended, _ := e.String("ended_at")
			if want := envelope.FormatTS(t0.Add(30 * time.Second)); answered != want {
				t.Fatalf("answered_at %s, want %s", answered, want)
			}
			if want := envelope.FormatTS(t0.Add(c.want)); ended != want {
				t.Fatalf("ended_at %s, want %s (answered_at %s)", ended, want, answered)
			}
		})
	}
}
