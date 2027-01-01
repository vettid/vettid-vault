package connauth

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/peerwire"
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
			ref, is, _ := b.f.Withdraws(wdSessionAt("cA", now), "connection.authenticate.withdraw", body)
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
	if ref, _, _ := b.f.Withdraws(wdSessionAt("cA", t0.Add(40*time.Second)), "connection.authenticate.withdraw", []byte(`{"request_id":"`+first+`"}`)); ref != first {
		t.Fatalf("the first of 40 ended still known past the 32: %q", ref)
	}
	// One the member answered, then withdrawn (crossing the answer).
	id := challengeTo(t, a, b, t0.Add(time.Minute))
	if r := featuretest.Call(b.f, b.h, t0.Add(time.Minute), "app", "connection.authenticate.deny", `{"request_id":"`+id+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if ref, _, match := b.f.Withdraws(wdSessionAt("cA", t0.Add(time.Minute)), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); match || ref != "" {
		t.Fatalf("answered: %q %v", ref, match)
	}
	// It is known for 15 minutes after it ended, and forgotten past them.
	b.f.expire(t0.Add(time.Minute + 15*time.Minute - time.Second))
	if ref, _, _ := b.f.Withdraws(wdSessionAt("cA", t0.Add(time.Minute+15*time.Minute-time.Second)), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); ref != "" {
		t.Fatalf("an ended challenge forgotten within its 15 minutes: %q", ref)
	}
	b.f.expire(t0.Add(time.Minute + 15*time.Minute + time.Second))
	if ref, _, _ := b.f.Withdraws(wdSessionAt("cA", t0.Add(time.Minute+15*time.Minute+time.Second)), "connection.authenticate.withdraw", []byte(`{"request_id":"`+id+`"}`)); ref != id {
		t.Fatalf("an ended challenge still known past its 15 minutes: %q", ref)
	}
}

// §8.4: "known" is judged by the time, not by the last sweep: an ended
// challenge past its 15 minutes is forgotten though expire has not run. A
// challenge held back and handled after its exp (it arrives dead) stays
// known as ended: its withdraw leaves no mark.
func TestTakeBackKnownByTheTime(t *testing.T) {
	a, b := pair()
	id := challengeTo(t, a, b, t0)
	featuretest.Call(b.f, b.h, t0, "connection:cA", "connection.authenticate.withdraw", `{"request_id":"`+id+`"}`)
	body := []byte(`{"request_id":"` + id + `"}`)
	if ref, _, _ := b.f.Withdraws(wdSessionAt("cA", t0.Add(15*time.Minute+time.Second)), "connection.authenticate.withdraw", body); ref != id {
		t.Fatalf("an ended challenge past its 15 minutes, before a sweep: %q", ref)
	}

	a, b = pair()
	r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`)
	dead, _ := r.Obj(t).String("request_id")
	ch := last(t, a.h, "connection.authenticate.challenge")
	b.h.HeldFrom = t0
	featuretest.CallExp(b.f, b.h, t0.Add(2*time.Minute), t0.Add(time.Minute), "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	if len(b.f.d.In) != 0 {
		t.Fatal("setup: the held challenge did not arrive dead")
	}
	if ref, _, _ := b.f.Withdraws(wdSessionAt("cA", t0.Add(3*time.Minute)), "connection.authenticate.withdraw", []byte(`{"request_id":"`+dead+`"}`)); ref != "" {
		t.Fatalf("a challenge that arrived dead is not known: %q", ref)
	}
}

// §8.4: a challenge id the vault knows from elsewhere leaves no mark when
// a contact withdraws it: the vault's own open challenge, and one open
// from another contact (neither is the contact's to withdraw).
func TestTakeBackChallengeKnownElsewhere(t *testing.T) {
	a, b := pair()
	r := featuretest.Call(b.f, b.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cA","context":"sign-in"}`)
	if !r.OK() {
		t.Fatal(r.Code)
	}
	own, _ := r.Obj(t).String("request_id")
	if b.f.d.Out[own] == nil {
		t.Fatal("setup: the vault's own challenge is not open")
	}
	if ref, is, match := b.f.Withdraws(wdSessionAt("cA", t0), "connection.authenticate.withdraw", []byte(`{"request_id":"`+own+`"}`)); !is || match || ref != "" {
		t.Fatalf("the vault's own challenge: %q %v %v", ref, is, match)
	}

	other := challengeTo(t, a, b, t0)
	b.f.d.In[other].Conn = "cC"
	if ref, is, match := b.f.Withdraws(wdSessionAt("cA", t0), "connection.authenticate.withdraw", []byte(`{"request_id":"`+other+`"}`)); !is || match || ref != "" {
		t.Fatalf("another contact's open challenge: %q %v %v", ref, is, match)
	}
	featuretest.Call(b.f, b.h, t0, "connection:cA", "connection.authenticate.withdraw", `{"request_id":"`+other+`"}`)
	if b.f.d.In[other] == nil {
		t.Fatal("another contact's challenge was closed by this one's withdraw")
	}
}

// §8.4: only a ULID can be a challenge's id; anything else names nothing.
func TestTakeBackChallengeIDMustBeAULID(t *testing.T) {
	_, b := pair()
	if ref, is, _ := b.f.Withdraws(wdSessionAt("cA", t0), "connection.authenticate.withdraw", []byte(`{"request_id":"not-a-ulid-but-64-bytes-of-anything-0123456789012345678901234567"}`)); !is || ref != "" {
		t.Fatalf("a non-ULID id: %q %v", ref, is)
	}
}

// §8.4: every way a received challenge ends keeps its id known as ended,
// so that its withdraw leaves no mark: dropped for a bad document, past
// the pending limit, suppressed, approved, expired.
func TestTakeBackEndedAtEachEnd(t *testing.T) {
	known := func(f *Feature, id string) bool { _, ok := f.d.Ended[id]; return ok }
	// A bad document from a service, and a person's approval approved.
	m, _ := member()
	bad := docChallenge(t, m, "cS", `{"action":"A","payload":{},"summary":""}`, false, peerwire.PurposeApproval)
	if !known(m.f, bad.RequestID) {
		t.Error("dropped for its document: not known")
	}
	p := docChallenge(t, m, "cP", `{"action":"A","payload":{},"summary":""}`, true, peerwire.PurposeApproval)
	if r := call(m, "app", "connection.authenticate.approve", `{"request_id":"`+p.RequestID+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if !known(m.f, p.RequestID) {
		t.Error("approved: not known")
	}
	// Past the pending limit.
	a, b := pair()
	var ids []string
	for i := 0; i <= MaxPendingIn; i++ {
		r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`)
		id, _ := r.Obj(t).String("request_id")
		ids = append(ids, id)
		ch := last(t, a.h, "connection.authenticate.challenge")
		featuretest.CallExp(b.f, b.h, t0, ch.Opt.Exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
		delete(a.f.d.Out, id)
	}
	if b.f.d.In[ids[MaxPendingIn]] != nil || !known(b.f, ids[MaxPendingIn]) {
		t.Error("past the pending limit: not known")
	}
	// Expired (10 minutes): known 15 minutes past its exp.
	b.f.expire(t0.Add(11 * time.Minute))
	if !known(b.f, ids[0]) {
		t.Error("expired: not known")
	}
	// Suppressed (muted).
	a, b = pair()
	b.h.AsksOn = true
	b.h.Asks = map[string]*vault.AskState{"cA": {Muted: true}}
	r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`)
	sid, _ := r.Obj(t).String("request_id")
	ch := last(t, a.h, "connection.authenticate.challenge")
	featuretest.CallExp(b.f, b.h, t0, ch.Opt.Exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	if b.f.d.In[sid] != nil || !known(b.f, sid) {
		t.Error("suppressed: not known")
	}
}

// §8.4: a removed connection's ended challenges go with it.
func TestTakeBackEndedClearedWithTheConnection(t *testing.T) {
	_, b := pair()
	b.f.ended("01JB2Z6V9K3M4N5P6Q7R8S9TA1", "cA", t0)
	b.f.ended("01JB2Z6V9K3M4N5P6Q7R8S9TA2", "cX", t0)
	b.f.ConnectionRemoved(nil, "cA")
	if _, ok := b.f.d.Ended["01JB2Z6V9K3M4N5P6Q7R8S9TA1"]; ok || len(b.f.d.Ended) != 1 {
		t.Fatalf("after the connection was removed: %+v", b.f.d.Ended)
	}
}
