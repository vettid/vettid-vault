package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// §7.5: a paused contact's ordinary messages are dropped
// (fork_suspended_drop), not handled.
func TestStatePausedMessagesDropped(t *testing.T) {
	f, _ := storageSuspended(t)
	room(f)
	f.note(0, "while-paused")
	f.settle()
	for _, b := range f.got[1] {
		if bytes.Contains([]byte(b), []byte("while-paused")) {
			t.Fatal("a paused contact's message was handled")
		}
	}
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	if f.p(1).Fork == nil || f.p(1).Fork.Reason != "storage" {
		t.Fatalf("the pause changed: %+v", f.p(1).Fork)
	}
}

// §7.5: evidence that replaces the reason storage gives its feed item
// (connection.fork_suspected, high), told as ever.
func TestStatePausedEvidenceTold(t *testing.T) {
	f, _ := storageSuspended(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	oldIK := f.d[0].m.keys.ik
	_, honestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, copyPriv, _ := ed25519.GenerateKey(rand.Reader)
	kem := f.d[0].m.keys.kem.Public()
	honest, _ := handshake.NewRotation(oldIK, honestPriv, kem)
	p.Seen = append(p.Seen, honest.Marshal())
	other, _ := handshake.NewRotation(oldIK, copyPriv, kem)
	before := len(f.sink[1].got)
	if !q.storageEvidence(p, []*handshake.Rotation{other}, f.clk) || p.Fork.Reason != "" {
		t.Fatalf("not evidence: %+v", p.Fork)
	}
	told := false
	for _, a := range f.sink[1].got[before:] {
		told = told || a.Feed && a.Kind == "connection.fork_suspected" && a.Priority == "high"
	}
	if !told {
		t.Fatal("the evidence replacing the pause was not told")
	}
}

// §7.5 with §3.4.1: during a pause, a link from a key the member rejected
// at a resolve (or one reached only through it) is no successor: not
// evidence, though another link from that key is kept.
func TestStatePausedRejectedKeySuccessor(t *testing.T) {
	f, _ := storageSuspended(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	_, b, _ := ed25519.GenerateKey(rand.Reader)
	_, c, _ := ed25519.GenerateKey(rand.Reader)
	_, d, _ := ed25519.GenerateKey(rand.Reader)
	kem := f.d[0].m.keys.kem.Public()
	p.Rejected = append(p.Rejected, RejectedSuccessor{OldIK: p.IK, NewIK: b.Public().(ed25519.PublicKey)})
	kept, _ := handshake.NewRotation(b, c, kem)
	p.Seen = append(p.Seen, kept.Marshal())
	succ, _ := handshake.NewRotation(b, d, kem)
	if q.storageEvidence(p, []*handshake.Rotation{succ}, f.clk) || p.Fork.Reason != "storage" {
		t.Fatalf("a successor of a rejected key counted as evidence: %+v", p.Fork)
	}
}

// §7.5: the seen links but the newest go to content, and with content
// full into the link term, at most 4 a contact; the next one that finds
// no room pauses the contact at the write, and is not kept.
func TestStateSeenTermCap(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.opt.StateLimit = q.acctUsed(AcctContent)
	p := f.p(1)
	k := f.d[0].m.keys.ik
	kem := f.d[0].m.keys.kem.Public()
	for i := 1; i <= 1+maxTermLinks+1; i++ {
		_, next, _ := ed25519.GenerateKey(rand.Reader)
		r, err := handshake.NewRotation(k, next, kem)
		if err != nil {
			t.Fatal(err)
		}
		k = next
		q.rotationConflict(p, r, f.clk) // kept as seen, not followed
		q.dirty = true
		if err := q.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if i <= 1+maxTermLinks {
			if p.Fork != nil || len(p.Seen) != i || p.SeenTerm != i-1 {
				t.Fatalf("seen link %d: fork %+v, seen %d, in the term %d", i, p.Fork, len(p.Seen), p.SeenTerm)
			}
			continue
		}
		if p.Fork == nil || p.Fork.Reason != "storage" || len(p.Seen) != 1+maxTermLinks || p.SeenTerm != maxTermLinks {
			t.Fatalf("past the term's 4: fork %+v, seen %d, in the term %d", p.Fork, len(p.Seen), p.SeenTerm)
		}
	}
}

// §7.5: a contact's earlier links kept compact still answer PriorIdentity
// (§10.8: a name kept across the contact's own rotation).
func TestStatePriorIdentityCompact(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	first := f.d[0].m.keys.ik.Public().(ed25519.PublicKey)
	for range 3 {
		f.rotate(0)
		f.settle()
	}
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	if len(p.Chain) != 3 || p.Chain[0][0] != '"' {
		t.Fatalf("setup: chain %d, the first not compact", len(p.Chain))
	}
	if !(managerHost{m: q}).PriorIdentity(p.ID, first) {
		t.Fatal("a compact link's old key is not a prior identity")
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	if (managerHost{m: q}).PriorIdentity(p.ID, stranger.Public().(ed25519.PublicKey)) {
		t.Fatal("a stranger's key is a prior identity")
	}
}

// §7.5 "Transitive rejection" over compact links: a key the dropped line
// reaches is not newly rejected when the kept line reaches it through a
// followed link kept compact (k1 to x, the only way from the kept line
// to z).
func TestStateTransitiveRejectionCompact(t *testing.T) {
	f := newIKL(t, "")
	y, z, w, x := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90), rcKey(t, 0xa0)
	chosen, dropped := rcLink(t, f.k0, f.k1), rcLink(t, f.k0, y)
	p := &Peer{IK: rcPub(z), Chain: []json.RawMessage{chosen.CompactKnown(), rcLink(t, f.k1, x).CompactKnown(), rcLink(t, x, z).Marshal()},
		Seen:     rawLinks(rcLink(t, y, z), rcLink(t, y, w)),
		Conflict: &RotationConflict{OldIK: f.ik0(), Statements: rawLinks(dropped, chosen)},
	}
	pl := proposeKept(p, f.ik0(), chosen.Marshal(), chosen)
	if pl.reason != "" {
		t.Fatalf("reason %q", pl.reason)
	}
	in := func(k rcKeys) bool {
		for _, l := range pl.line {
			if bytes.Equal(l.NewIK, rcPub(k)) {
				return true
			}
		}
		return false
	}
	if in(z) || !in(w) {
		t.Fatalf("line: z %v (reached by the kept line through a compact link), w %v", in(z), in(w))
	}
}
