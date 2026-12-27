package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// The links of one message cost one full prune of the seen links, not
// one per link followed: in the loop only the link followed leaves the
// seen links, and those waiting for the seen door.
func TestStateLinksOnePrunePerMessage(t *testing.T) {
	f, a := rotationFx(t)
	var ls []json.RawMessage
	k := a
	for range 5 {
		var l json.RawMessage
		l, k = newLink(t, f, k)
		ls = append(ls, l)
	}
	q, p, unlock := q1(f)
	defer unlock()
	// The first arrives alone first and is kept as seen (rule C), not yet
	// through the seen door.
	r0, _ := handshake.ParseRotation(ls[0])
	if q.rotationConflict(p, r0, f.clk) || len(p.Seen) != 1 || len(p.seenHeld) != 1 {
		t.Fatalf("setup: seen %d, held %d", len(p.Seen), len(p.seenHeld))
	}
	n, prunes := len(p.Chain), q.seenPrunes
	q.dispatch(context.Background(), p, rotateMsg("01JAAAAAAAAAAAAAAAAAAAAAAA", f.clk, ls...), q.sessions[p.ID].Current(), nil, nil, f.clk)
	if got := q.seenPrunes - prunes; got != 1 {
		t.Fatalf("%d full prunes for one message of %d links, want 1", got, len(ls))
	}
	if len(p.Chain) != n+len(ls) || len(p.Seen) != 0 || len(p.seenHeld) != 0 || p.Fork != nil {
		t.Fatalf("chain %d→%d, seen %d, held %d, fork %+v", n, len(p.Chain), len(p.Seen), len(p.seenHeld), p.Fork)
	}
}

// dropSeenLink takes the link followed out of the seen links and out of
// those waiting for the seen door, and only that link.
func TestStateDropSeenLink(t *testing.T) {
	f, a := rotationFx(t)
	l0, k0 := newLink(t, f, a)
	l1, _ := newLink(t, f, k0)
	other, _ := newLink(t, f, a) // the same old key, another new key
	p := &Peer{Seen: []json.RawMessage{l0, other, l1}, seenHeld: []json.RawMessage{l0, l1}, SeenTerm: 2}
	r0, _ := handshake.ParseRotation(l0)
	dropSeenLink(p, r0)
	if len(p.Seen) != 2 || !bytes.Equal(p.Seen[0], other) || !bytes.Equal(p.Seen[1], l1) {
		t.Fatalf("seen %d: want the other two, in order", len(p.Seen))
	}
	if len(p.seenHeld) != 1 || !bytes.Equal(p.seenHeld[0], l1) {
		t.Fatalf("held %d: want l1 alone", len(p.seenHeld))
	}
	if p.SeenTerm != 0 {
		t.Fatalf("seen term %d: one charged link left, none before the newest", p.SeenTerm)
	}
}

// A door's measure leaves the seen links as they were: those not yet
// through the seen door are left out of what is measured, and back in
// memory after it.
func TestStateMeasureKeepsHeldSeen(t *testing.T) {
	f, a := rotationFx(t)
	l, _ := newLink(t, f, a)
	q, p, unlock := q1(f)
	defer unlock()
	r, _ := handshake.ParseRotation(l)
	q.rotationConflict(p, r, f.clk)
	if len(p.Seen) != 1 || len(p.seenHeld) != 1 {
		t.Fatalf("setup: seen %d, held %d", len(p.Seen), len(p.seenHeld))
	}
	q.measuredYes(func() bool { return false })
	if len(p.Seen) != 1 || !bytes.Equal(p.Seen[0], r.Marshal()) || len(p.seenHeld) != 1 {
		t.Fatalf("after the measure: seen %d, held %d", len(p.Seen), len(p.seenHeld))
	}
}

// Another contact's answer links count for that contact only: a link from
// a key only they reach is not relevant here, so rule C keeps it not.
func TestStateAnswerLinksOwnContactOnly(t *testing.T) {
	f, a := rotationFx(t)
	l1, k1 := newLink(t, f, a)
	l2, _ := newLink(t, f, k1)
	q, p, unlock := q1(f)
	defer unlock()
	q.st.Awaiting["other-answer"] = &AwaitingHS{ID: "other-answer", PeerID: "another-contact", Purpose: handshake.PurposeRekey, Links: []json.RawMessage{l1}}
	defer delete(q.st.Awaiting, "other-answer")
	if got := q.answerLinks(p); len(got) != 0 {
		t.Fatalf("%d answer links of another contact's answer", len(got))
	}
	r2, _ := handshake.ParseRotation(l2)
	q.rotationConflict(p, r2, f.clk)
	if len(p.Seen) != 0 {
		t.Fatalf("seen %d: a link only another contact's answer reaches was kept", len(p.Seen))
	}
}

// §7.5: a rekey answer's links are kept as seen when the answer ends
// without its hs.fin, as a reconnect answer's are.
func TestStateRekeyAnswerLinksLapse(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	f.rotate(0) // its rekey's hs.init carries the link
	f.lose(0, 1, kRotate)
	f.deliver(0, 1, kHSInit)
	if f.lose(1, 0, kHSResp) != 1 {
		t.Fatal("setup: no hs.resp")
	}
	q, p, unlock := q1(f)
	if len(q.answerLinks(p)) != 1 || len(p.Seen) != 0 {
		unlock()
		t.Fatalf("setup: answer links %d, seen %d", len(q.answerLinks(p)), len(p.Seen))
	}
	n := len(p.Chain)
	unlock()
	f.advance(HandshakeTTL + time.Minute)
	f.tick(1)
	q, p, unlock = q1(f)
	defer unlock()
	rots := f.d[0].m.st.Rotations
	if len(q.answerLinks(p)) != 0 || len(p.Chain) != n || len(p.Seen) != 1 || !bytes.Equal(p.Seen[0], rots[len(rots)-1]) {
		t.Fatalf("answer links %d, chain %d→%d, seen %d: the lapsed rekey answer's link should be kept as seen; audits %v",
			len(q.answerLinks(p)), n, len(p.Chain), len(p.Seen), auditEvents(q))
	}
	if p.Fork != nil || p.Conflict != nil {
		t.Fatalf("suspended: fork %+v, conflict %v", p.Fork, p.Conflict != nil)
	}
}

// answerIssued is the tokens side 1's answer to p holds.
func answerIssued(t *testing.T, q *Manager, p *Peer) []IssuedToken {
	t.Helper()
	var out []IssuedToken
	for _, id := range sortedKeys(q.st.Awaiting) {
		if aw := q.st.Awaiting[id]; aw.PeerID == p.ID {
			out = append(out, aw.Issued...)
		}
	}
	if len(out) == 0 {
		t.Fatal("setup: the answer holds no token")
	}
	return out
}

// deniedAll fails unless every token in issued is denied: recorded
// denied, its revocation by jti queued, or sent to d's relay.
func deniedAll(t *testing.T, q *Manager, d *devFixture, issued []IssuedToken) {
	t.Helper()
	for _, it := range issued {
		denied := false
		for _, s := range q.st.Issued {
			denied = denied || s.JTI == it.JTI && s.Denied
		}
		for _, e := range q.st.Outbox {
			denied = denied || e.Op == OpRevoke && e.Kind == "jti" && e.Value == it.JTI
		}
		denied = denied || d.relayRevoked("jti", it.JTI)
		if !denied {
			t.Fatalf("token %s not denied after the refusal", it.JTI)
		}
	}
}
