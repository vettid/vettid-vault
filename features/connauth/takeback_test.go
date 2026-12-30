package connauth

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
)

// challengeTo has a ask b for a sign-in at now, delivers the challenge to b
// and returns its request_id.
func challengeTo(t *testing.T, a, b *side, now time.Time) string {
	t.Helper()
	r := featuretest.Call(a.f, a.h, now, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`)
	if !r.OK() {
		t.Fatalf("request: %s", r.Code)
	}
	ch := last(t, a.h, "connection.authenticate.challenge")
	featuretest.CallExp(b.f, b.h, now, ch.Opt.Exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	id, _ := r.Obj(t).String("request_id")
	delete(a.f.d.Out, id) // a's own limit on open requests is not what these test
	return id
}

// VAULT-MESSAGING §8.4 (0.101.10): a challenge whose withdraw came first
// (its mark left) opens no ask and is not answered.
func TestTakeBackChallengeBeforeItArrives(t *testing.T) {
	a, b := pair()
	r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`)
	if !r.OK() {
		t.Fatal(r.Code)
	}
	id, _ := r.Obj(t).String("request_id")
	ch := last(t, a.h, "connection.authenticate.challenge")
	b.h.MarkTakenBack("cA", "connection.authenticate.withdraw", id, t0)
	featuretest.CallExp(b.f, b.h, t0, ch.Opt.Exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	if b.f.d.In[id] != nil || len(b.h.SentOfType("connection.authenticate.pending")) != 0 ||
		len(b.h.SentOfType("connection.authenticate.response")) != 0 || !b.h.HasActivity("drop.taken_back") {
		t.Fatal("a challenge withdrawn before it arrived opened an ask or was answered")
	}
}

// §8.4: 40 sign-ins, each withdrawn twice (§10.4 allows a second): no
// withdraw names an id the vault does not know, so none leaves a mark;
// nor one for a challenge the member answered. An unknown id names itself.
func TestTakeBackWithdrawnTwiceLeavesNoMark(t *testing.T) {
	a, b := pair()
	var first string
	for i := 0; i < 40; i++ {
		now := t0.Add(time.Duration(i) * time.Second)
		id := challengeTo(t, a, b, now)
		if i == 0 {
			first = id
		}
		body := []byte(`{"request_id":"` + id + `"}`)
		for j := 0; j < 2; j++ {
			ref, is, _ := b.f.Withdraws(wdSession("cA"), "connection.authenticate.withdraw", body)
			if !is || ref != "" {
				t.Fatalf("sign-in %d, withdraw %d: names %q, a mark", i, j+1, ref)
			}
			featuretest.Call(b.f, b.h, now, "connection:cA", "connection.authenticate.withdraw", string(body))
		}
	}
	// At most 32 ended a connection: past them the soonest forgotten goes,
	// and a withdraw for it names it.
	n := 0
	for _, e := range b.f.d.Ended {
		if e.Conn == "cA" {
			n++
		}
	}
	if n != endedMax {
		t.Fatalf("%d ended challenges kept for one connection, want %d", n, endedMax)
	}
	if ref, _, _ := b.f.Withdraws(wdSession("cA"), "connection.authenticate.withdraw", []byte(`{"request_id":"`+first+`"}`)); ref != first {
		t.Fatalf("the first of 40 ended still known past the 32: %q", ref)
	}
	// One the member answered, then withdrawn (crossing the answer).
	id := challengeTo(t, a, b, t0.Add(time.Minute))
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Minute), "app", "connection.authenticate.deny", `{"request_id":"`+id+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if ref, _, match := b.f.Withdraws(wdSession("cA"), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); match || ref != "" {
		t.Fatalf("answered: %q %v", ref, match)
	}
	// It is known for 13 minutes after it ended, and forgotten past them.
	b.f.expire(t0.Add(time.Minute + 13*time.Minute - time.Second))
	if ref, _, _ := b.f.Withdraws(wdSession("cA"), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); ref != "" {
		t.Fatalf("an ended challenge forgotten within its 13 minutes: %q", ref)
	}
	b.f.expire(t0.Add(time.Minute + 13*time.Minute + time.Second))
	if ref, _, _ := b.f.Withdraws(wdSession("cA"), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); ref != id {
		t.Fatalf("an ended challenge still known past its 13 minutes: %q", ref)
	}
}
