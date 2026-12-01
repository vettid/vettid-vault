package calls

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// These tests pin the literal values of §10.10 "Changing a call" (30 s, 5 s,
// 90 s, 10 minutes) rather than the package's constants, and the per-call and
// per-kind keys of the rate cap and the audit coalescing.

// devOffer is the call's device's offer on side s.
func (s *side) devOffer(now time.Time, id string, seq int, outgoing bool) featuretest.Result {
	p := inP("cA")
	if outgoing {
		p = outP("cB")
	}
	return featuretest.Call(s.f, s.h, now, "app", "call.update", devUpdate("dev-app", id, seq, UpdateOffer, "audio", p, ""))
}

// A very late answer (after the open offer was cleared) to a seq other than
// the device's last offer's is dropped, and the one to the last offer still
// goes afterwards.
func TestUpdateVeryLateAnswerOtherSeq(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	if r := a.devOffer(t1, id, 3, true); !r.OK() {
		t.Fatal(r.Code)
	}
	late := t1.Add(time.Minute)
	tickAt(a, late)
	if st := a.upd(t, id); st.Open != nil || st.OwnLast != 3 {
		t.Fatalf("housekeeping %+v", st)
	}
	a.h.Reset()
	for _, seq := range []int{1, 2, 4} {
		a.peer(late, "cB", peerUpd{conn: "cB", id: id, seq: seq, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	}
	if len(a.h.SentOfType("call.update")) != 0 || a.drops("drop.call_update") != 1 || a.upd(t, id).OwnLast != 3 {
		t.Fatalf("a very late answer to another seq went through: %+v", a.h.Sent)
	}
	a.peer(late, "cB", peerUpd{conn: "cB", id: id, seq: 3, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if len(a.h.SentOfType("call.update")) != 1 {
		t.Fatal("the very late answer to the last offer was dropped")
	}
}

// The rate count is per call: a second call of the same vault is not capped
// by the first's 10 offers. A synthetic, defensive check: a vault has one
// live call at a time (busyExcept), so the second call is a copy of the
// first's record under another id, never in f.alive.
func TestUpdateRatePerCall(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	c2 := *b.f.calls[id]
	c2.ID, c2.Upd = newCallID("upd-second"), nil
	c2.PeerDeviceIK = append([]byte(nil), c2.PeerDeviceIK...)
	b.f.calls[c2.ID] = &c2
	at := t1
	for seq := 1; seq <= 10; seq++ {
		if r := b.devOffer(at, id, seq, false); !r.OK() {
			t.Fatalf("offer %d: %q", seq, r.Code)
		}
		at = at.Add(30 * time.Second)
	}
	if r := b.devOffer(at, c2.ID, 1, false); !r.OK() {
		t.Fatalf("the other call: %q %s", r.Code, r.Body)
	}
	if r := b.devOffer(at, id, 11, false); r.Code != "limit" {
		t.Fatalf("the first call's 11th: %q", r.Code)
	}
	if n := len(b.f.updRate[updateRateKey(c2.ID, true)]); n != 1 {
		t.Fatalf("the other call's count %d", n)
	}
}

// An accepted offer from the device has exp exactly the vault's clock plus
// 30 s, in the reply, the V↔V body and the record.
func TestUpdateTTLIs30s(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	now := t1.Add(123 * time.Millisecond)
	r := b.devOffer(now, id, 1, false)
	if !r.OK() {
		t.Fatal(r.Code)
	}
	want := t1.Add(30*time.Second + 123*time.Millisecond)
	if o := r.Obj(t); mustStr(t, o, "exp") != envelope.FormatTS(want) || mustStr(t, o, "now") != envelope.FormatTS(now) {
		t.Fatalf("reply %s", r.Body)
	}
	if got := mustStr(t, obj(t, b.sent(t, "cA", "call.update").Body), "exp"); got != envelope.FormatTS(want) {
		t.Fatalf("V↔V exp %s", got)
	}
	if st := b.upd(t, id); st.Open == nil || !st.Open.Exp.Equal(want) {
		t.Fatalf("record %+v", st.Open)
	}
}

// The 5 s grace: the own device's open offer is kept for its answer until
// exp + 5 s and cleared at it; the peer's is cleared at exp. An answer in the
// last millisecond of the grace goes.
func TestUpdateGraceIs5s(t *testing.T) {
	a, id := activeOut(t, "cB", false)
	if r := a.devOffer(t1, id, 1, true); !r.OK() {
		t.Fatal(r.Code)
	}
	exp := t1.Add(30 * time.Second)
	if op := a.upd(t, id).Open; op == nil || !op.limit().Equal(exp.Add(5*time.Second)) {
		t.Fatalf("limit %+v", op)
	}
	tickAt(a, exp.Add(5*time.Second-time.Millisecond))
	if a.upd(t, id).Open == nil {
		t.Fatal("cleared before exp + 5 s")
	}
	tickAt(a, exp.Add(5*time.Second))
	if a.upd(t, id).Open != nil {
		t.Fatal("not cleared at exp + 5 s")
	}
	// The answer in the grace's last millisecond, through the open offer.
	a2, id2 := activeOut(t, "cB", false)
	a2.devOffer(t1, id2, 1, true)
	a2.h.Reset()
	tickAt(a2, exp.Add(5*time.Second-time.Millisecond))
	a2.peer(exp.Add(5*time.Second-time.Millisecond), "cB", peerUpd{conn: "cB", id: id2, seq: 1, role: UpdateAnswer, media: "audio", p: outP("cB")}.body())
	if st := a2.upd(t, id2); len(a2.h.SentOfType("call.update")) != 1 || st.Open != nil || st.OwnLast != 0 {
		t.Fatalf("the answer in the grace: %+v", st)
	}
	// The peer's open offer: no grace.
	b, bid := activeIn(t, "cA", false)
	pexp := t1.Add(47 * time.Second)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: bid, seq: 1, role: UpdateOffer, media: "audio", exp: pexp, p: inP("cA")}.body())
	if op := b.upd(t, bid).Open; op == nil || !op.limit().Equal(pexp) {
		t.Fatalf("peer limit %+v", op)
	}
	tickAt(b, pexp.Add(-time.Millisecond))
	if b.upd(t, bid).Open == nil {
		t.Fatal("the peer's cleared before exp")
	}
	tickAt(b, pexp)
	if b.upd(t, bid).Open != nil {
		t.Fatal("the peer's not cleared at exp")
	}
}

// A peer's offer reaches the device with the exp the vault accepted, not one
// it made up; the record keeps it too.
func TestUpdatePeerExpKept(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	exp := t1.Add(47*time.Second + 250*time.Millisecond)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: exp, p: inP("cA")}.body())
	if got := mustStr(t, obj(t, b.sent(t, "dev-app", "call.update").Body), "exp"); got != envelope.FormatTS(exp) {
		t.Fatalf("V→D exp %s, want %s", got, envelope.FormatTS(exp))
	}
	if st := b.upd(t, id); st.Open == nil || !st.Open.Exp.Equal(exp) {
		t.Fatalf("record %+v", st.Open)
	}
}

// The audit coalescing is per kind: a drop.call_update and a drop.call_share
// for the same call within the minute are both audited; a second of each kind
// is not.
func TestUpdateDropAuditPerKind(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	far := peerUpd{conn: "cA", id: id, seq: 40, role: UpdateOffer, media: "audio", exp: t1.Add(30 * time.Second), p: inP("cA")}.body()
	badSig := peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(30 * time.Second), p: inP("cA"), signedSeq: 2}.body()
	b.peer(t1, "cA", far)
	b.peer(t1.Add(time.Second), "cA", badSig)
	b.peer(t1.Add(2*time.Second), "cA", far)
	b.peer(t1.Add(3*time.Second), "cA", badSig)
	if b.drops("drop.call_update") != 1 || b.drops("drop.call_share") != 1 {
		t.Fatalf("audits %+v", b.h.Activities)
	}
}

// At the call's end its rate counts are gone.
func TestUpdateRateForgottenAtEnd(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	if r := b.devOffer(t1, id, 1, false); !r.OK() {
		t.Fatal(r.Code)
	}
	b.peer(t1.Add(31*time.Second), "cA", peerUpd{conn: "cA", id: id, seq: 2, role: UpdateOffer, media: "audio", exp: t1.Add(60 * time.Second), p: inP("cA")}.body())
	if len(b.f.updRate[updateRateKey(id, true)]) != 1 || len(b.f.updRate[updateRateKey(id, false)]) != 1 {
		t.Fatalf("setup %v", b.f.updRate)
	}
	if r := featuretest.Call(b.f, b.h, t1.Add(40*time.Second), "app", "call.end", `{"call_id":"`+id+`","reason":"hangup"}`); !r.OK() {
		t.Fatalf("end: %q", r.Code)
	}
	if c, _ := b.f.Get(id); c.State != StateEnded {
		t.Fatalf("not ended %+v", c)
	}
	_, own := b.f.updRate[updateRateKey(id, true)]
	_, peer := b.f.updRate[updateRateKey(id, false)]
	if own || peer {
		t.Fatalf("rate counts kept after the end: %v", b.f.updRate)
	}
}

// A peer's offer whose exp has passed is recorded but not counted: ten of
// them leave the peer's side free for ten more.
func TestUpdateExpiredPeerOfferNotCounted(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	seq := 0
	for i := 0; i < 10; i++ {
		seq++
		b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: seq, role: UpdateOffer, media: "audio", exp: t1.Add(-time.Second), p: inP("cA")}.body())
	}
	if st := b.upd(t, id); st.Highest != 10 || st.Open != nil || len(b.h.SentOfType("call.update")) != 0 {
		t.Fatalf("recorded %+v", st)
	}
	if n := len(b.f.updRate[updateRateKey(id, false)]); n != 0 {
		t.Fatalf("expired offers counted: %d", n)
	}
	seq++
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: seq, role: UpdateOffer, media: "audio", exp: t1.Add(30 * time.Second), p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 1 || st.Open == nil || st.Open.Seq != seq {
		t.Fatalf("a live offer after ten expired ones: %+v", st)
	}
}

// A peer's offer dropped by the rate cap is not left open: the device's own
// offer at that moment is accepted, not busy.
func TestUpdateCappedPeerOfferNotOpen(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	at := t1 // every round at one instant, well inside the 10-minute window
	for seq := 1; seq <= 10; seq++ {
		b.peer(at, "cA", peerUpd{conn: "cA", id: id, seq: seq, role: UpdateOffer, media: "audio", exp: at.Add(30 * time.Second), p: inP("cA")}.body())
		if r := featuretest.Call(b.f, b.h, at, "app", "call.update", devUpdate("dev-app", id, seq, UpdateAnswer, "audio", inP("cA"), "")); !r.OK() {
			t.Fatalf("answer %d: %q", seq, r.Code)
		}
	}
	b.h.Reset()
	b.peer(at, "cA", peerUpd{conn: "cA", id: id, seq: 11, role: UpdateOffer, media: "audio", exp: at.Add(30 * time.Second), p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 0 || st.Open != nil || st.Highest != 11 {
		t.Fatalf("the capped offer: %+v %+v", st, st.Open)
	}
	if r := b.devOffer(at, id, 12, false); !r.OK() {
		t.Fatalf("the device's own after a capped peer offer: %q", r.Code)
	}
}

// A peer's offer's exp is at most 90 s ahead: exactly 90 s is taken, 90 s
// and a millisecond is dropped.
func TestUpdateMaxPeerExpIs90s(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(90*time.Second + time.Millisecond), p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 0 || st.Highest != 0 || b.drops("drop.call_update") != 1 {
		t.Fatalf("90 s + 1 ms ahead: %+v", st)
	}
	b.peer(t1, "cA", peerUpd{conn: "cA", id: id, seq: 1, role: UpdateOffer, media: "audio", exp: t1.Add(90 * time.Second), p: inP("cA")}.body())
	if st := b.upd(t, id); len(b.h.SentOfType("call.update")) != 1 || st.Highest != 1 {
		t.Fatalf("90 s ahead: %+v", st)
	}
}

// The rate window is exactly 10 minutes: the 11th offer is capped a
// millisecond before 10 minutes after the first, and taken at 10 minutes.
func TestUpdateRateWindowIs10Minutes(t *testing.T) {
	b, id := activeIn(t, "cA", false)
	at := t1
	for seq := 1; seq <= 10; seq++ {
		if r := b.devOffer(at, id, seq, false); !r.OK() {
			t.Fatalf("offer %d: %q", seq, r.Code)
		}
		at = at.Add(30 * time.Second)
	}
	if r := b.devOffer(t1.Add(10*time.Minute-time.Millisecond), id, 11, false); r.Code != "limit" {
		t.Fatalf("just inside 10 minutes: %q", r.Code)
	}
	if r := b.devOffer(t1.Add(10*time.Minute), id, 11, false); !r.OK() {
		t.Fatalf("at 10 minutes: %q", r.Code)
	}
}
