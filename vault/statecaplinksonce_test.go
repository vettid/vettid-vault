package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// linksAtOnce: side 0 rotates k times after a first link side 1 followed,
// side 1 missing each identity.rotate but the last, which carries the
// whole chain (S8). Before it arrives side 1's content is full, and its
// link term is full too with termFull. It returns the fixture after the
// last identity.rotate was handled and the state written.
func linksAtOnce(t *testing.T, k int, termFull bool) *r29Fx {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle() // the first link: followed, no room needed
	for i := 1; i < k; i++ {
		f.rotate(0)
		if f.lose(0, 1, kRotate) != 1 {
			t.Fatalf("setup: identity.rotate %d not lost", i)
		}
	}
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit = q.acctUsed(AcctContent)
	if termFull {
		// Content stays full whatever its slack (marks that end, the
		// exact measure): no compact link finds room there.
		q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent)-4096, 1
	}
	q.mu.Unlock()
	f.rotate(0)
	f.settle()
	return f
}

// §7.5: links that arrive together in one identity.rotate are followed
// without a place as seen each: the place a followed link needs is its
// own. With content full and the link term free, 2 to 11 at once are all
// followed; with the term full too, the reservation holds the newest and
// reserveCompactLinks before it, so the first link that would push one
// out is the refused link: kept as seen, those after it not kept, and the
// contact paused on the last key followed.
func TestStateLinksAtOnceByRotation(t *testing.T) {
	heavyState(t)
	for _, termFull := range []bool{false, true} {
		for k := 2; k <= 11; k++ {
			t.Run(fmt.Sprintf("term full %v, %d links", termFull, k), func(t *testing.T) {
				f := linksAtOnce(t, k, termFull)
				q := f.m(1)
				q.mu.Lock()
				defer q.mu.Unlock()
				p := f.p(1)
				followed := min(k, reserveCompactLinks) // with the first link: the newest and reserveCompactLinks before it
				if !termFull {
					followed = k
				}
				if len(p.Chain) != 1+followed {
					t.Fatalf("chain %d, want %d; audits %v", len(p.Chain), 1+followed, auditEvents(q))
				}
				if followed == k {
					if p.Fork != nil || !bytes.Equal(p.IK, f.d[0].m.keys.ik.Public().(ed25519.PublicKey)) || len(p.Seen) != 0 {
						t.Fatalf("fork %+v, seen %d: all %d should be followed", p.Fork, len(p.Seen), k)
					}
					return
				}
				if p.Fork == nil || p.Fork.Reason != "storage" {
					t.Fatalf("not paused: %+v", p.Fork)
				}
				if len(p.Seen) != 1 || len(p.seenHeld) != 0 {
					t.Fatalf("seen %d (held %d): want the refused link alone, through the door", len(p.Seen), len(p.seenHeld))
				}
				rots := f.d[0].m.st.Rotations
				if !bytes.Equal(p.Seen[0], rots[1+followed]) {
					t.Fatal("the link kept as seen is not the first refused")
				}
			})
		}
	}
}

// rotateMsg is an identity.rotate carrying links, the last as rotation.
func rotateMsg(id string, ts time.Time, links ...json.RawMessage) *envelope.Inner {
	parts := make([]string, len(links))
	for i, l := range links {
		parts[i] = string(l)
	}
	body := `{"rotation":` + parts[len(parts)-1] + `,"rotations":[` + strings.Join(parts, ",") + `]}`
	return &envelope.Inner{ID: id, Type: "identity.rotate", TS: ts, Body: []byte(body)}
}

// newLink is a link from old to a new key of its own, with its key.
func newLink(t *testing.T, f *r29Fx, old ed25519.PrivateKey) (json.RawMessage, ed25519.PrivateKey) {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	r, err := handshake.NewRotation(old, k, f.d[0].m.keys.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	return r.Marshal(), k
}

// rotationFx: side 1 has followed side 0's first link; its content is
// full and its link term free. It returns side 0's current key, which
// side 1 holds.
func rotationFx(t *testing.T) (*r29Fx, ed25519.PrivateKey) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit = q.acctUsed(AcctContent)
	q.mu.Unlock()
	return f, f.d[0].m.keys.ik
}

// handleRotate hands side 1 an identity.rotate under its current epoch and
// writes the state.
func handleRotate(t *testing.T, f *r29Fx, in *envelope.Inner) {
	t.Helper()
	q := f.m(1)
	p := f.p(1)
	q.dispatch(context.Background(), p, in, q.sessions[p.ID].Current(), nil, nil, f.clk)
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}

// Everything is checked before anything is followed: a fifth link that
// does not verify, or that is a second successor of a key the message
// itself names, leaves none of the four before it followed. Two
// successors of one key in one message are a conflict, in either order
// and with other links between them; the same message again changes
// nothing.
func TestStateLinksAtOnceCheckedFirst(t *testing.T) {
	chain := func(t *testing.T, f *r29Fx, a ed25519.PrivateKey, n int) ([]json.RawMessage, []ed25519.PrivateKey) {
		var ls []json.RawMessage
		ks := []ed25519.PrivateKey{a}
		for range n {
			l, k := newLink(t, f, ks[len(ks)-1])
			ls, ks = append(ls, l), append(ks, k)
		}
		return ls, ks
	}
	cases := []struct {
		name     string
		build    func(t *testing.T, f *r29Fx, a ed25519.PrivateKey) []json.RawMessage
		conflict bool
	}{
		{"fifth does not verify", func(t *testing.T, f *r29Fx, a ed25519.PrivateKey) []json.RawMessage {
			ls, _ := chain(t, f, a, 5)
			var r map[string]any
			_ = json.Unmarshal(ls[4], &r)
			sig, _ := r["sig_new"].(string)
			r["sig_new"] = strings.Repeat("A", len(sig)-2) + "A="
			ls[4], _ = json.Marshal(r)
			return ls
		}, false},
		{"fifth a second successor of the fourth's old key", func(t *testing.T, f *r29Fx, a ed25519.PrivateKey) []json.RawMessage {
			ls, ks := chain(t, f, a, 4)
			other, _ := newLink(t, f, ks[3])
			return append(ls, other)
		}, true},
		{"A to B, then A to C", func(t *testing.T, f *r29Fx, a ed25519.PrivateKey) []json.RawMessage {
			b, _ := newLink(t, f, a)
			c, _ := newLink(t, f, a)
			return []json.RawMessage{b, c}
		}, true},
		{"A to C, then A to B, links between", func(t *testing.T, f *r29Fx, a ed25519.PrivateKey) []json.RawMessage {
			c, kc := newLink(t, f, a)
			d, _ := newLink(t, f, kc)
			b, _ := newLink(t, f, a)
			return []json.RawMessage{c, d, b}
		}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, a := rotationFx(t)
			ls := c.build(t, f, a)
			q := f.m(1)
			q.mu.Lock()
			defer q.mu.Unlock()
			p := f.p(1)
			ik, n := append([]byte(nil), p.IK...), len(p.Chain)
			handleRotate(t, f, rotateMsg("01JAAAAAAAAAAAAAAAAAAAAAAA", f.clk, ls...))
			if len(p.Chain) != n || !bytes.Equal(p.IK, ik) {
				t.Fatalf("followed %d links", len(p.Chain)-n)
			}
			if got := p.Conflict != nil; got != c.conflict {
				t.Fatalf("conflict %v, want %v; audits %v", got, c.conflict, auditEvents(q))
			}
			if !c.conflict && p.Fork != nil {
				t.Fatalf("suspended: %+v", p.Fork)
			}
		})
	}
	t.Run("the same message again", func(t *testing.T) {
		f, a := rotationFx(t)
		ls, _ := chain(t, f, a, 3)
		q := f.m(1)
		q.mu.Lock()
		defer q.mu.Unlock()
		p := f.p(1)
		in := rotateMsg("01JAAAAAAAAAAAAAAAAAAAAAAA", f.clk, ls...)
		handleRotate(t, f, in)
		n, seen, audits := len(p.Chain), len(p.Seen), len(q.st.Audit)
		if p.Fork != nil || p.Conflict != nil {
			t.Fatalf("suspended at the first: %+v", p.Fork)
		}
		in2 := rotateMsg("01JAAAAAAAAAAAAAAAAAAAAAAB", f.clk, ls...)
		handleRotate(t, f, in2)
		if len(p.Chain) != n || len(p.Seen) != seen || p.Fork != nil || p.Conflict != nil {
			t.Fatalf("again: chain %d→%d, seen %d→%d, fork %+v", n, len(p.Chain), seen, len(p.Seen), p.Fork)
		}
		for _, e := range q.st.Audit[audits:] {
			if strings.Contains(e.Event, "conflict") || strings.Contains(e.Event, "fork") {
				t.Fatalf("again audited %s", e.Event)
			}
		}
	})
}

// One write holds the links followed, the refused one kept as seen and the
// pause: when it fails, the stored state has none of them; the next write
// stores all of them.
func TestStateLinksAtOnceOneWrite(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	q.mu.Unlock()
	a := f.d[0].m.keys.ik
	var ls []json.RawMessage
	k := a
	for range reserveCompactLinks + 2 {
		var l json.RawMessage
		l, k = newLink(t, f, k)
		ls = append(ls, l)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	n := len(p.Chain)
	dek := append([]byte(nil), q.dek...)
	good := q.opt.Store
	q.opt.Store = &faultStore{Store: f.d[1].store, failState: 1 << 20}
	q.dispatch(context.Background(), p, rotateMsg("01JAAAAAAAAAAAAAAAAAAAAAAA", f.clk, ls...), q.sessions[p.ID].Current(), nil, nil, f.clk)
	q.dirty = true
	if err := q.persist(context.Background(), false); err == nil {
		t.Fatal("setup: the write did not fail")
	}
	if p.Fork == nil || len(p.Chain) != n+reserveCompactLinks {
		t.Fatalf("setup: in memory chain %d, fork %+v", len(p.Chain), p.Fork)
	}
	sp := storedState(t, f.d[1], dek).Connections[p.ID]
	if len(sp.Chain) != n || sp.Fork != nil || len(sp.Seen) != 0 {
		t.Fatalf("stored after the failed write: chain %d, fork %+v, seen %d", len(sp.Chain), sp.Fork, len(sp.Seen))
	}
	q.opt.Store = good
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	sp = storedState(t, f.d[1], dek).Connections[p.ID]
	if len(sp.Chain) != n+reserveCompactLinks || sp.Fork == nil || sp.Fork.Reason != "storage" || len(sp.Seen) != 1 || !bytes.Equal(sp.Seen[0], ls[reserveCompactLinks]) {
		t.Fatalf("stored: chain %d, fork %+v, seen %d", len(sp.Chain), sp.Fork, len(sp.Seen))
	}
}

// reconnectLinks: side 0 rotates k times after a first link side 1
// followed, side 1 missing all of it; side 1's content is full, and its
// link term too with termFull; then side 0 reconnects, the hs.init
// carrying the whole chain.
func reconnectLinks(t *testing.T, k int, termFull bool) *r29Fx {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	for range k {
		f.rotate(0)
		f.lose(0, 1, kAny)
	}
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit = q.acctUsed(AcctContent)
	if termFull {
		// Content stays full whatever its slack (marks that end, the
		// exact measure): no compact link finds room there.
		q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent)-4096, 1
	}
	q.mu.Unlock()
	f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
	return f
}

// §7.5 for a reconnect: its links wait in the answer, with no place as
// seen, and are followed one at a time at its hs.fin. As for an
// identity.rotate, the first that finds no room is kept as seen and the
// contact paused, and then the reconnect establishes nothing: no epoch,
// its tokens denied.
func TestStateLinksAtOnceByReconnect(t *testing.T) {
	heavyState(t)
	for _, termFull := range []bool{false, true} {
		for k := 2; k <= 11; k++ {
			t.Run(fmt.Sprintf("term full %v, %d links", termFull, k), func(t *testing.T) {
				f := reconnectLinks(t, k, termFull)
				q := f.m(1)
				before := map[string]bool{}
				q.mu.Lock()
				for _, it := range q.st.Issued {
					before[it.JTI] = true
				}
				q.mu.Unlock()
				f.deliver(0, 1, kHSInit)
				q.mu.Lock()
				p := f.p(1)
				if p.Fork != nil || len(p.Seen) != 0 || len(q.answerLinks(p)) == 0 {
					q.mu.Unlock()
					t.Fatalf("at the hs.init: fork %+v, seen %d, answer links %d; audits %v", p.Fork, len(p.Seen), len(q.answerLinks(p)), auditEvents(q))
				}
				epochs := len(p.Epochs)
				q.mu.Unlock()
				f.settle()
				q.mu.Lock()
				defer q.mu.Unlock()
				followed := k
				if termFull {
					followed = min(k, reserveCompactLinks)
				}
				if len(p.Chain) != 1+followed {
					t.Fatalf("chain %d, want %d; audits %v", len(p.Chain), 1+followed, auditEvents(q))
				}
				if followed == k {
					if p.Fork != nil || len(p.Seen) != 0 || !bytes.Equal(p.IK, f.d[0].m.keys.ik.Public().(ed25519.PublicKey)) {
						t.Fatalf("fork %+v, seen %d: all %d should be followed", p.Fork, len(p.Seen), k)
					}
					return
				}
				if p.Fork == nil || p.Fork.Reason != "storage" || len(p.Seen) != 1 || len(p.seenHeld) != 0 {
					t.Fatalf("fork %+v, seen %d (held %d): want paused, the refused link kept", p.Fork, len(p.Seen), len(p.seenHeld))
				}
				if !bytes.Equal(p.Seen[0], f.d[0].m.st.Rotations[1+followed]) {
					t.Fatal("the link kept as seen is not the first refused")
				}
				if len(p.Epochs) != epochs {
					t.Fatalf("an epoch was recorded: %d → %d", epochs, len(p.Epochs))
				}
				for _, it := range q.st.Issued {
					if it.PeerID == p.ID && !it.Denied && !before[it.JTI] {
						t.Fatalf("a token of the reconnect is not denied: %+v", it.JTI)
					}
				}
			})
		}
	}
}

// q1 locks side 1 and gives its peer record of side 0.
func q1(f *r29Fx) (*Manager, *Peer, func()) {
	q := f.m(1)
	q.mu.Lock()
	return q, f.p(1), q.mu.Unlock
}

// §7.5: an answer's links are kept as seen when the answer ends without
// its hs.fin, however it ends: the handshake TTL, at a tick or across a
// lock. In a full vault two links then pause the contact (the one case
// left). A retried reconnect's answer takes the links over (no nearer a
// pause with each try); links followed by then need no place; and rule C
// runs again at the hs.fin.
func TestStateAnswerLinksLapse(t *testing.T) {
	lapsed := func(t *testing.T, f *r29Fx) {
		q, p, unlock := q1(f)
		defer unlock()
		if p.Fork == nil || p.Fork.Reason != "storage" || len(p.Seen) != 1 {
			t.Fatalf("fork %+v, seen %d: the lapsed answer's links should be kept, the second pausing; audits %v", p.Fork, len(p.Seen), auditEvents(q))
		}
	}
	answered := func(t *testing.T) *r29Fx {
		f := reconnectLinks(t, 2, true)
		f.deliver(0, 1, kHSInit)
		if f.lose(1, 0, kHSResp) != 1 {
			t.Fatal("setup: no hs.resp")
		}
		q, p, unlock := q1(f)
		defer unlock()
		if p.Fork != nil || len(p.Seen) != 0 || len(q.answerLinks(p)) == 0 {
			t.Fatalf("setup: fork %+v, seen %d", p.Fork, len(p.Seen))
		}
		return f
	}
	t.Run("the TTL", func(t *testing.T) {
		f := answered(t)
		f.advance(HandshakeTTL + time.Minute)
		f.tick(1)
		lapsed(t, f)
	})
	t.Run("across a lock", func(t *testing.T) {
		f := answered(t)
		f.advance(HandshakeTTL + time.Minute)
		f.restart(1)
		q, _, unlock := q1(f)
		q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
		unlock()
		f.tick(1)
		lapsed(t, f)
	})
	t.Run("retried", func(t *testing.T) {
		f := answered(t)
		for i := range MaxReconnectAnswers + 1 { // the last retry drops the oldest answer (the cap)
			f.advance(time.Hour)
			f.do(0, func(m *Manager, p *Peer) {
				// Side 0 gives up on its try and starts another: a new
				// hs.init, whose answer replaces the one side 1 holds.
				for _, id := range sortedKeys(m.st.Outgoing) {
					if og := m.st.Outgoing[id]; og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect {
						m.abandonOutgoing(id, f.clk)
					}
				}
				m.abandonPending(p, "test", false, f.clk)
				m.startReconnect(p, f.clk)
			})
			if n := f.deliver(0, 1, kHSInit); n != 1 {
				t.Fatalf("retry: %d hs.init delivered", n)
			}
			if f.lose(1, 0, kHSResp) != 1 {
				t.Fatal("retry: no hs.resp")
			}
			f.tick(1)
			q, p, unlock := q1(f)
			answers := 0
			for _, aw := range q.st.Awaiting {
				if aw.PeerID == p.ID {
					answers++
				}
			}
			if p.Fork != nil || len(p.Seen) != 0 || answers != min(i+2, MaxReconnectAnswers) || len(q.answerLinks(p)) == 0 {
				unlock()
				t.Fatalf("after a retry: fork %+v, seen %d, answers %d holding %d links; audits %v", p.Fork, len(p.Seen), answers, len(q.answerLinks(p)), auditEvents(q))
			}
			unlock()
		}
	})
	t.Run("followed by then", func(t *testing.T) {
		f := answered(t)
		f.rotate(0) // its identity.rotate carries the chain: followed
		f.settle()
		f.advance(HandshakeTTL + time.Minute)
		f.tick(1)
		_, p, unlock := q1(f)
		defer unlock()
		if p.Fork != nil || len(p.Seen) != 0 {
			t.Fatalf("fork %+v, seen %d: links followed since need no place", p.Fork, len(p.Seen))
		}
	})
	t.Run("an answer's links are kept for rule C", func(t *testing.T) {
		// Side 0's key that side 1 holds, kept before side 0 rotates on.
		f := newR29Fx(t)
		f.longTokens()
		f.rotate(0)
		f.settle()
		held := append(ed25519.PrivateKey(nil), f.d[0].m.keys.ik...)
		for range 2 {
			f.rotate(0)
			f.lose(0, 1, kAny)
		}
		f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
		f.deliver(0, 1, kHSInit)
		f.lose(1, 0, kHSResp)
		q, p, unlock := q1(f)
		defer unlock()
		if len(p.Seen) != 0 || len(q.answerLinks(p)) == 0 {
			t.Fatalf("setup: seen %d, answer links %d", len(p.Seen), len(q.answerLinks(p)))
		}
		// Another successor of the key held, while only the answer holds
		// its link: a second successor.
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		c, err := handshake.NewRotation(held, other, f.d[0].m.keys.kem.Public())
		if err != nil {
			t.Fatal(err)
		}
		if !q.rotationConflict(p, c, f.clk) || p.Conflict == nil {
			t.Fatalf("a second successor of an answer's link is no conflict; audits %v", auditEvents(q))
		}
	})
	t.Run("rule C again at the hs.fin", func(t *testing.T) {
		f := reconnectLinks(t, 2, false)
		f.deliver(0, 1, kHSInit)
		q, p, unlock := q1(f)
		n, issued := len(p.Chain), answerIssued(t, q, p)
		// A second successor of the answer's first fresh link arrives
		// before its hs.fin: kept as seen (planted).
		fresh, _ := handshake.ParseRotation(f.d[0].m.st.Rotations[1])
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		p.Seen = append(p.Seen, (&handshake.Rotation{OldIK: fresh.OldIK, NewIK: other.Public().(ed25519.PublicKey),
			NewKEM: f.d[0].m.keys.kem.Public(), SigOld: make([]byte, 64), SigNew: make([]byte, 64)}).Marshal())
		unlock()
		f.settle()
		q, p, unlock = q1(f)
		defer unlock()
		if p.Conflict == nil || len(p.Chain) != n {
			t.Fatalf("conflict %v, chain %d→%d; audits %v", p.Conflict != nil, n, len(p.Chain), auditEvents(q))
		}
		deniedAll(t, q, f.d[1], issued) // the reconnect's tokens
	})
}

// §7.5: evidence keeps its precedence over the storage pause also when the
// links of the answers a conflict abandoned find no room at the write:
// the contact stays suspended for the conflict alone (so resolving it is
// all it takes), and those links are not kept.
func TestStateConflictNotPausedForStorage(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	held := append(ed25519.PrivateKey(nil), f.d[0].m.keys.ik...)
	for range 2 {
		f.rotate(0)
		f.lose(0, 1, kAny)
	}
	f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
	f.deliver(0, 1, kHSInit)
	f.lose(1, 0, kHSResp)
	q, p, unlock := q1(f)
	defer unlock()
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	c, err := handshake.NewRotation(held, other, f.d[0].m.keys.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !q.rotationConflict(p, c, f.clk) || p.Conflict == nil {
		t.Fatal("setup: no conflict")
	}
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if p.Fork != nil || p.Conflict == nil || len(p.seenHeld) != 0 {
		t.Fatalf("conflict %v, fork %+v, held %d: want the conflict alone", p.Conflict != nil, p.Fork, len(p.seenHeld))
	}
}

// §7.5: a link from a key that only a pending answer's links reach is kept
// as seen (rule C), as when those links were seen.
func TestStateSeenBeyondAnswerChain(t *testing.T) {
	f := reconnectLinks(t, 2, false)
	f.deliver(0, 1, kHSInit)
	f.lose(1, 0, kHSResp)
	q, p, unlock := q1(f)
	defer unlock()
	if len(p.Seen) != 0 || len(q.answerLinks(p)) == 0 {
		t.Fatalf("setup: seen %d, answer links %d", len(p.Seen), len(q.answerLinks(p)))
	}
	l, _ := newLink(t, f, f.d[0].m.keys.ik) // from side 0's current key, which only the answer reaches
	r, _ := handshake.ParseRotation(l)
	q.rotationConflict(p, r, f.clk)
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if len(p.Seen) != 1 {
		t.Fatalf("seen %d: a link beyond the answer's chain is not kept", len(p.Seen))
	}
}

// §7.5: rule C runs again at a rekey's hs.fin, before its links are
// followed: a second successor arrived since the hs.init leaves none
// followed.
func TestStateRekeyFinRuleCAgain(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	f.rotate(0) // its rekey's hs.init carries the link
	f.lose(0, 1, kRotate)
	if b, _ := f.peekKind(0, 1, kHSInit); b == nil {
		t.Fatal("setup: no rekey hs.init")
	}
	f.deliver(0, 1, kHSInit)
	q, p, unlock := q1(f)
	if len(q.answerLinks(p)) == 0 {
		unlock()
		t.Fatal("setup: the rekey's answer holds no link")
	}
	n, epoch := len(p.Chain), append([]byte(nil), p.LastEpochID...)
	for _, aw := range q.st.Awaiting {
		if aw.PeerID == p.ID && len(aw.Issued) != 0 {
			unlock()
			t.Fatal("setup: a rekey answer holds tokens") // none is minted for a rekey
		}
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	p.Seen = append(p.Seen, (&handshake.Rotation{OldIK: append([]byte(nil), p.IK...), NewIK: other.Public().(ed25519.PublicKey),
		NewKEM: f.d[0].m.keys.kem.Public(), SigOld: make([]byte, 64), SigNew: make([]byte, 64)}).Marshal())
	unlock()
	f.settle()
	q, p, unlock = q1(f)
	defer unlock()
	if p.Conflict == nil || len(p.Chain) != n {
		t.Fatalf("conflict %v, chain %d→%d; audits %v", p.Conflict != nil, n, len(p.Chain), auditEvents(q))
	}
	if !bytes.Equal(p.LastEpochID, epoch) {
		t.Fatal("the refused rekey established its epoch")
	}
}

// §7.5: a pause the seen door makes at the write abandons the contact's
// answers, whose links are then kept as seen too: the same write settles
// them, so it stores none that skipped the door.
func TestStateSettleAfterPauseSettlesAgain(t *testing.T) {
	f := reconnectLinks(t, 2, false)
	f.deliver(0, 1, kHSInit)
	f.lose(1, 0, kHSResp)
	q, p, unlock := q1(f)
	defer unlock()
	if len(q.answerLinks(p)) == 0 {
		t.Fatal("setup: the answer holds no link")
	}
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent)-4096, 1
	// Two links beyond the answer's chain, kept as seen: the second finds
	// no room at the write.
	l1, k1 := newLink(t, f, f.d[0].m.keys.ik)
	l2, _ := newLink(t, f, k1)
	for _, l := range []json.RawMessage{l1, l2} {
		r, _ := handshake.ParseRotation(l)
		q.rotationConflict(p, r, f.clk)
	}
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if p.Fork == nil || p.Fork.Reason != "storage" {
		t.Fatalf("not paused: %+v", p.Fork)
	}
	if len(q.answerLinks(p)) != 0 || len(p.seenHeld) != 0 {
		t.Fatalf("answer links %d, held after the write %d", len(q.answerLinks(p)), len(p.seenHeld))
	}
}
