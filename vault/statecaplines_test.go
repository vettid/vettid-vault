package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// rekeyAnswers counts side s's rekey answers awaiting hs.fin for its
// contact: on the current line (its reservation) and on other lines (the
// evidence term).
func (f *r29Fx) rekeyAnswers(s int) (current, other int) {
	f.do(s, func(m *Manager, p *Peer) {
		for _, aw := range m.st.Awaiting {
			if aw.New != nil || aw.PeerID != p.ID || aw.Purpose != handshake.PurposeRekey {
				continue
			}
			if aw.Acct == AcctEvidence {
				other++
			} else {
				current++
			}
		}
	})
	return
}

// §7.5 rules 1 to 3: a hostile contact that opens rekey lines without end,
// here P rotating its ik six times without Q following, rekeying under
// each. Q answers every line it can open, keeps at most three of
// the other lines (the oldest go first), its answer to P's own rekey on the
// current line stays, and every account stays within its bound.
func TestStateRekeyLinesBounded(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	snap := f.snapshot(0)
	cur := append([]byte(nil), f.cur(1)...)
	// The current line: a copy on the ik Q holds, rekeying Q's epoch.
	f.startCopy(0, snap)
	f.rekey(2)
	if f.deliver(2, 1, kHSInit) != 1 {
		t.Fatal("setup: no rekey hs.init on the current line")
	}
	// Other lines: P rotates again and again, its identity.rotate held
	// back, and rekeys under each new ik.
	var firstInit []byte
	var firstJTI, firstTh1 string
	for i := range 6 {
		f.advance(time.Second) // each line's answer later than the last
		f.rotate(0)
		f.rekey(0)
		if i == 0 {
			firstInit, firstJTI = f.peekKind(0, 1, kHSInit)
		}
		if f.deliver(0, 1, kHSInit) != 1 {
			t.Fatalf("line %d: no rekey hs.init", i)
		}
		if i == 0 {
			for th1 := range f.evidenceTh1s(1) {
				firstTh1 = th1
			}
		}
		current, other := f.rekeyAnswers(1)
		if current != 1 {
			t.Fatalf("line %d: %d answers on the current line, want the copy's one; Q's audits %v", i, current, auditEvents(f.m(1)))
		}
		if other != min(i+1, maxOtherLineAnswer) {
			t.Fatalf("line %d: %d answers on other lines, want %d; Q's audits %v", i, other, min(i+1, maxOtherLineAnswer), auditEvents(f.m(1)))
		}
		if dropped := slices.Contains(auditEvents(f.m(1)), "rekey_line_dropped"); dropped != (i >= maxOtherLineAnswer) {
			t.Fatalf("line %d: a line pushed out by the cap audited %v", i, dropped)
		}
	}
	if !bytes.Equal(f.cur(1), cur) {
		t.Fatal("the lines moved Q's current epoch")
	}
	// The first line's hs.init, replayed after its answer and mark left the
	// evidence term: answered again at most; its hs.fin can't follow (P
	// gave that rekey up), so no second activation and no change to the
	// connection or its epoch.
	if f.evidenceTh1s(1)[firstTh1] {
		t.Fatal("the first line's answer is still held")
	}
	f.lose(1, 0, kHSResp) // the lines' answers never reach P
	q := f.m(1)
	q.mu.Lock()
	before := *f.p(1)
	epochs := len(f.p(1).Epochs)
	q.mu.Unlock()
	replay(t, f, 1, firstInit, firstJTI)
	if !f.evidenceTh1s(1)[firstTh1] {
		t.Fatalf("the replay was not answered again; Q's audits %v", auditEvents(q))
	}
	f.deliver(1, 0, kHSResp)
	f.deliver(0, 1, kHSFin)
	q.mu.Lock()
	after := f.p(1)
	changed := !bytes.Equal(after.LastEpochID, before.LastEpochID) || after.State != before.State ||
		len(after.Epochs) != epochs || !bytes.Equal(after.IK, before.IK)
	q.mu.Unlock()
	if changed {
		t.Fatalf("a replay of a dropped answer's hs.init changed the connection: epoch %v state %v->%v epochs %d->%d ik %v; Q's audits %v",
			bytes.Equal(after.LastEpochID, before.LastEpochID), before.State, after.State, epochs, len(after.Epochs),
			bytes.Equal(after.IK, before.IK), auditEvents(q)[max(0, len(auditEvents(q))-6):])
	}
	f.do(1, func(m *Manager, _ *Peer) {
		m.dirty = true
		if err := m.persist(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		for _, acct := range []Account{AcctOwn, AcctWithdraw, AcctCopies, AcctEvidence, AcctSpare, AcctAudit, AcctLinks, AcctRequests, AcctFeed} {
			if m.acctUsed(acct) > m.accountBound(acct) {
				t.Fatalf("%s at %d, past its bound %d", acct, m.acctUsed(acct), m.accountBound(acct))
			}
		}
	})
}

// §7.5 rule 3: with the evidence term full, the oldest answer of the
// contact holding the most goes, with an audit entry; another contact's
// evidence stays.
func TestStateEvidenceTermDropsMost(t *testing.T) {
	d := newDevFixture(t)
	a, b := d.addSessionConn(t, 0), d.addSessionConn(t, 1)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	mk := func(p *Peer, at int) *AwaitingHS {
		return &AwaitingHS{PeerID: p.ID, Purpose: handshake.PurposeRekey, Acct: AcctEvidence, For: p.ID,
			Created: now.Add(time.Duration(at) * time.Second)}
	}
	one := awaitingSize(mk(a, 0))
	d.m.opt.StateEvidence = 4*one + one/2 // four answers fit, a fifth does not
	put := func(p *Peer, _ int, at int) string {
		aw := mk(p, at)
		n := awaitingSize(aw)
		if !d.m.takeEvidence(p, n, now) {
			t.Fatalf("an answer of %d bytes not taken at %d: used %d of %d", n, at, d.m.acctUsed(AcctEvidence), d.m.accountBound(AcctEvidence))
		}
		id := d.m.newID(now)
		d.m.st.Awaiting[id] = aw
		return id
	}
	keep := put(b, 1000, 0)
	first := put(a, 1000, 1)
	put(a, 1000, 2)
	put(a, 1000, 3)
	put(a, 1000, 4) // past 4000: a holds the most, its oldest goes
	if _, ok := d.m.st.Awaiting[first]; ok {
		t.Fatal("the oldest answer of the contact with the most was kept")
	}
	if _, ok := d.m.st.Awaiting[keep]; !ok {
		t.Fatal("another contact's evidence was dropped")
	}
	if !slices.Contains(auditEvents(d.m), "evidence_answer_dropped") {
		t.Fatal("no audit entry for the dropped answer")
	}
	// A relay that keeps replaying a's old hs.inits: each new answer of a's
	// pushes out a's own oldest, never b's.
	for i := range 40 {
		put(a, 1000, 5+i)
		if _, ok := d.m.st.Awaiting[keep]; !ok {
			t.Fatalf("replay %d pushed out another contact's evidence", i)
		}
	}
	// By bytes, not by count: a contact with one large answer pushes out its
	// own, not another's two small ones.
	for _, id := range sortedKeys(d.m.st.Awaiting) {
		if aw := d.m.st.Awaiting[id]; aw.Acct == AcctEvidence {
			d.m.freeAnswer(d.m.peer(aw.PeerID), id, now)
		}
	}
	small1, small2 := put(b, 0, 100), put(b, 0, 101)
	// A contact holding nothing sends one answer larger than all of b's:
	// counted with it, it holds the most, so it is refused, not b's.
	huge := mk(a, 102)
	huge.Links = []json.RawMessage{json.RawMessage(`"` + strings.Repeat("x", 3*one) + `"`)}
	if d.m.takeEvidence(a, awaitingSize(huge), now) {
		t.Fatal("a's answer, larger than all of b's, was taken")
	}
	if d.m.st.Awaiting[small1] == nil || d.m.st.Awaiting[small2] == nil {
		t.Fatal("b's answers were pushed out by a newcomer's larger one")
	}
	big := mk(a, 102)
	big.Links = []json.RawMessage{json.RawMessage(`"` + strings.Repeat("x", one*5/4) + `"`)}
	bigID := d.m.newID(now)
	if !d.m.takeEvidence(a, awaitingSize(big), now) {
		t.Fatalf("a's large answer not taken: used %d of %d, big %d, one %d", d.m.acctUsed(AcctEvidence), d.m.accountBound(AcctEvidence), awaitingSize(big), one)
	}
	d.m.st.Awaiting[bigID] = big
	if !d.m.takeEvidence(a, awaitingSize(big), now) { // a's next large one: a holds the most bytes
		t.Fatal("a's second large answer not taken")
	}
	if _, ok := d.m.st.Awaiting[bigID]; ok {
		t.Fatal("a's own large answer stayed while it held the most bytes")
	}
	if d.m.st.Awaiting[small1] == nil || d.m.st.Awaiting[small2] == nil {
		t.Fatal("b's smaller answers were pushed out by a's larger one")
	}
}

// peekKind returns the payload of side from's first deposit of kind k to
// side to, left in place.
func (f *r29Fx) peekKind(from, to, k int) (payload []byte, jti string) {
	f.t.Helper()
	fm := f.m(from)
	fm.mu.Lock()
	_ = fm.flushThenDrain(context.Background())
	fm.mu.Unlock()
	d := f.d[from]
	d.relay.mu.Lock()
	defer d.relay.mu.Unlock()
	for _, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err == nil && dep.mailbox == f.m(to).st.Relay.Mailbox && f.kindOf(from, to, env) == k {
			if c, err := relayauth.ParseToken(dep.token, f.pk(to)); err == nil {
				jti = c.Jti
			}
			return append([]byte(nil), dep.payload...), jti
		}
	}
	f.t.Fatal("nothing deposited")
	return nil, ""
}

// replay hands payload to side to again, as a relay replaying it would.
func replay(t *testing.T, f *r29Fx, to int, payload []byte, jti string) {
	t.Helper()
	msg := Message{MsgID: fmt.Sprintf("replay%d", time.Now().UnixNano()), Sender: relayauth.EncodeKey(f.pk(0)), JTI: jti, Payload: payload}
	if err := f.m(to).ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg}); err != nil {
		t.Fatal(err)
	}
}

// evidenceTh1s is the set of th1s of side s's answers in the evidence term.
func (f *r29Fx) evidenceTh1s(s int) map[string]bool {
	out := map[string]bool{}
	f.do(s, func(m *Manager, _ *Peer) {
		for _, aw := range m.st.Awaiting {
			if aw.Acct == AcctEvidence {
				out[string(aw.Th1)] = true
			}
		}
	})
	return out
}

// §7.5: identity links with content full. A contact's newest link and the
// reserveCompactLinks compact ones before it fit in its reservation, the
// next four go to the link term, the one after suspends it (storage, not
// fork evidence; a feed item names storage). Two contacts: neither uses up
// the other's four.
func TestStateLinkTerm(t *testing.T) {
	d := newDevFixture(t)
	a, b := d.addSessionConn(t, 0), d.addSessionConn(t, 1)
	sink := sinkOf(d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	var rots []*handshake.Rotation
	held := 1 + reserveCompactLinks + maxTermLinks // the newest, the compact ones, the term's
	for range 2*held + 1 {
		if err := d.m.rotateIdentity(now); err != nil {
			t.Fatal(err)
		}
		r, err := handshake.ParseRotation(d.m.st.Rotations[len(d.m.st.Rotations)-1])
		if err != nil {
			t.Fatal(err)
		}
		rots = append(rots, r)
	}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.m.opt.StateLimit = d.m.stateUsed() // content full
	follow := func(p *Peer, r *handshake.Rotation) {
		d.m.followLinks(p, []*handshake.Rotation{r}, nil, now)
		d.m.dirty = true
		if err := d.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if d.m.stateUsed() > d.m.stateLimit() {
			t.Fatalf("content at %d, past L %d", d.m.stateUsed(), d.m.stateLimit())
		}
		if d.m.acctUsed(AcctLinks) > d.m.accountBound(AcctLinks) {
			t.Fatalf("the link term at %d, past %d", d.m.acctUsed(AcctLinks), d.m.accountBound(AcctLinks))
		}
	}
	for i := range held {
		follow(a, rots[i])
		if a.Fork != nil || !bytes.Equal(a.IK, rots[i].NewIK) {
			t.Fatalf("a's link %d not followed at once", i+1)
		}
	}
	if a.LinkTerm != maxTermLinks {
		t.Fatalf("a holds %d links in the term, want %d", a.LinkTerm, maxTermLinks)
	}
	for i := held; i < 2*held; i++ { // b's own four, untouched by a's
		follow(b, rots[i])
		if b.Fork != nil || !bytes.Equal(b.IK, rots[i].NewIK) {
			t.Fatalf("b's link %d not followed", i-held+1)
		}
	}
	if b.LinkTerm != maxTermLinks {
		t.Fatalf("b holds %d links in the term, want %d", b.LinkTerm, maxTermLinks)
	}
	follow(a, rots[2*held])
	if a.Fork == nil || a.Fork.Reason != "storage" || bytes.Equal(a.IK, rots[2*held].NewIK) {
		t.Fatalf("a's link %d: suspended %+v, followed %v", held+1, a.Fork, bytes.Equal(a.IK, rots[2*held].NewIK))
	}
	told := false
	for _, it := range sink.got {
		told = told || it.Kind == "connection.suspended_storage" && it.ConnectionID == a.ID
	}
	if !told {
		t.Fatal("the member was not told of the storage suspension")
	}
	if b.Fork != nil {
		t.Fatal("b was suspended for a's links")
	}
	// Room again: the term's links go back to content.
	d.m.opt.StateLimit = d.m.stateUsed() + 64<<10
	d.m.releaseTermLinks(b)
	if b.LinkTerm != 0 {
		t.Fatal("b's links stayed in the term with room in content")
	}
}

// §7.5 through the real dispatch: Q full, P rotates 12 times. Q follows
// each link at once (in P's reservation, the newest and 10 compact, the
// last pushing the first into the link term); once space is freed the pair goes on and the term is
// free again. Every write checks the accounts.
func TestStateLinksFollowedWhenFull(t *testing.T) {
	checkEveryWrite(t)
	f := newR29Fx(t)
	f.longTokens()
	f.do(1, func(m *Manager, _ *Peer) {
		m.dirty = true
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		m.opt.StateLimit = m.stateUsed() // content full
	})
	n := reserveCompactLinks + 2 // the last pushes the first compact link into the term
	for i := range n {
		f.rotate(0)
		f.settle()
		var pIK []byte
		f.do(0, func(m *Manager, _ *Peer) { pIK = m.keys.ik.Public().(ed25519.PublicKey) })
		f.do(1, func(m *Manager, p *Peer) {
			if p.Fork != nil || !bytes.Equal(p.IK, pIK) {
				t.Fatalf("rotation %d: Q did not follow (suspended %+v)", i+1, p.Fork)
			}
			if i == n-1 && p.LinkTerm != 1 {
				t.Fatalf("Q holds %d of P's links in the term, want 1", p.LinkTerm)
			}
		})
	}
	// Space freed: the pair goes on, without a reconnect by hand, and P's
	// links leave the term.
	f.do(1, func(m *Manager, _ *Peer) { m.opt.StateLimit += 1 << 20 })
	f.note(0, "after")
	f.settle()
	if !slices.Contains(f.got[1], `{"n":"after"}`) {
		ev := auditEvents(f.m(1))
		t.Fatalf("the pair does not go on after space was freed; Q audits %v", ev[max(0, len(ev)-8):])
	}
	f.tick(1)
	f.do(1, func(m *Manager, p *Peer) {
		m.releaseTermLinks(p)
		if p.LinkTerm != 0 {
			t.Fatal("P's links stayed in the term with room in content")
		}
	})
}
