package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// The R29RP_RELAYROT relay model, tested directly: the paths the random
// searches never reach (they delete no vault) must still be able to fire.

// rrModelWorld is a world of the relay-rotation mode and side 0's relay
// for its first key.
func rrModelWorld(t *testing.T) (*rpWorld, *rrRelay) {
	t.Helper()
	w := rpNewWorld(t, 1, false, rpModes{relayrot: true})
	r := &rrRelay{stubRelay: w.f.d[0].relay, key: w.f.m(0).keys.relay, side: 0, w: w}
	if r.mailbox() != w.mbox[0] {
		t.Fatal("setup: side 0's relay is not for its mailbox")
	}
	return w, r
}

// rrNewKey is a fresh relay key.
func rrNewKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rrQueue puts message id (note id note) in mailbox mb of side s,
// deposited at with the relay's T at exp.
func (w *rpWorld) rrQueue(s int, mb, id, note string, at, exp time.Time) {
	w.rr.mu.Lock()
	defer w.rr.mu.Unlock()
	w.q[s] = append(w.q[s], rpMsg{m: Message{MsgID: id}, at: at, exp: exp, from: 1 - s, typ: "test.note", note: note, mb: mb})
}

// rrQueued is the ids of what waits in mailbox mb of side s.
func (w *rpWorld) rrQueued(s int, mb string) []string {
	w.rr.mu.Lock()
	defer w.rr.mu.Unlock()
	var ids []string
	for _, m := range w.q[s] {
		if m.mb == mb {
			ids = append(ids, m.m.MsgID)
		}
	}
	return ids
}

// Deleting a mailbox drops its queue and cascades to a predecessor still
// in its grace (RELAY-PROTOCOL §6.7), whose queue goes too: each copy
// with T left is a loss, recorded in removedNotes.
func TestRRModelDeleteCascadesAndPurges(t *testing.T) {
	w, r := rrModelWorld(t)
	ctx := context.Background()
	k1 := rrNewKey(t)
	if _, err := r.Rotate(ctx, k1); err != nil {
		t.Fatal(err)
	}
	old, nw := w.mbox[0], r.WithKey(k1).(*rrRelay).mailbox()
	now := w.f.clk
	w.rrQueue(0, old, "m-old", "n-old", now, now.Add(rpTTL))
	w.rrQueue(0, nw, "m-new", "n-new", now, now.Add(rpTTL))
	w.f.clk = now.Add(time.Hour) // inside the old one's grace
	removals := w.rr.removals
	if err := r.WithKey(k1).DeleteMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	if n := w.rr.removals - removals; n != 2 {
		t.Fatalf("%d mailboxes removed, want the successor and its predecessor in grace", n)
	}
	for _, mb := range []string{old, nw} {
		if w.rr.live(mb, w.f.clk) != nil {
			t.Fatalf("%s still live after the deletion", short(mb))
		}
		if q := w.rrQueued(0, mb); len(q) != 0 {
			t.Fatalf("%s's queue kept %v", short(mb), q)
		}
	}
	if !w.rrRemovedNote("n-old") || !w.rrRemovedNote("n-new") {
		t.Fatal("the dropped copies are not recorded as dropped with their mailbox")
	}
	if w.ttlNote["n-old"] || w.ttlNote["n-new"] {
		t.Fatal("copies with T left booked as TTL drops")
	}
	// A mailbox the deleted one does not succeed (side 1's) is untouched.
	if w.rr.live(w.mbox[1], w.f.clk) == nil {
		t.Fatal("the other side's mailbox went with the deletion")
	}
}

// A mailbox past its grace that rrExpire has not swept yet is deleted as
// removed at its grace's end: its queue is judged then (a copy whose T
// ends after the grace's end is a loss, not a TTL drop). Its tombstone
// bound runs from the sweep's time, as the relay's sweep and deletion set
// it, not from the grace's end.
func TestRRModelDeletePastGraceSweptFirst(t *testing.T) {
	w, r := rrModelWorld(t)
	ctx := context.Background()
	t0 := w.f.clk
	k1 := rrNewKey(t)
	if _, err := r.Rotate(ctx, k1); err != nil {
		t.Fatal(err)
	}
	old, succ := w.mbox[0], r.WithKey(k1).(*rrRelay).mailbox()
	end := t0.Add(rrGrace)
	// T ends a day after the grace: a loss at the grace's end, a TTL drop
	// had the removal been judged at the deletion's time.
	w.rrQueue(0, old, "m1", "n1", t0.Add(24*time.Hour), t0.Add(24*time.Hour).Add(rpTTL))
	w.f.clk = end.Add(48 * time.Hour) // past the grace, and past the copy's T; not swept
	swept := w.f.clk
	if err := r.DeleteMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	if !w.rrRemovedNote("n1") || w.ttlNote["n1"] {
		t.Fatalf("copy judged at the deletion's time: removed %v, ttl %v", w.rrRemovedNote("n1"), w.ttlNote["n1"])
	}
	w.rr.mu.Lock()
	nb := w.rr.mb[old].notBefore
	w.rr.mu.Unlock()
	if !nb.Equal(swept.Add(rrTombstone)) {
		t.Fatalf("tombstone bound %v, want %v (from the sweep's time, not the grace's end %v)", nb, swept.Add(rrTombstone), end)
	}
	// Deleting a mailbox already gone ends nothing else: its successor
	// lives on.
	if w.rr.live(succ, w.f.clk) == nil {
		t.Fatal("the successor went with the deletion of its swept predecessor")
	}
}

// The cascade follows a chain: deleting the last of three mailboxes
// (two rotations inside the grace) deletes both predecessors.
func TestRRModelDeleteCascadesAlongAChain(t *testing.T) {
	w, r := rrModelWorld(t)
	ctx := context.Background()
	k1, k2 := rrNewKey(t), rrNewKey(t)
	if _, err := r.Rotate(ctx, k1); err != nil {
		t.Fatal(err)
	}
	w.f.clk = w.f.clk.Add(time.Hour)
	if _, err := r.WithKey(k1).(*rrRelay).Rotate(ctx, k2); err != nil {
		t.Fatal(err)
	}
	mbs := []string{w.mbox[0], r.WithKey(k1).(*rrRelay).mailbox(), r.WithKey(k2).(*rrRelay).mailbox()}
	w.f.clk = w.f.clk.Add(time.Hour)
	removals := w.rr.removals
	if err := r.WithKey(k2).DeleteMailbox(ctx); err != nil {
		t.Fatal(err)
	}
	if n := w.rr.removals - removals; n != 3 {
		t.Fatalf("%d mailboxes removed, want the last and both its predecessors", n)
	}
	for _, mb := range mbs {
		if w.rr.live(mb, w.f.clk) != nil {
			t.Fatalf("%s still live after the deletion", short(mb))
		}
	}
}

// An ack to a mailbox that is gone answers mailbox_unknown and removes
// nothing; under a lease nothing is removed either.
func TestRRModelAckToAGoneMailbox(t *testing.T) {
	w, _ := rrModelWorld(t)
	ctx := context.Background()
	mb := w.mbox[0]
	w.rrQueue(0, mb, "m1", "", w.f.clk, w.f.clk.Add(rpTTL))
	c := &rrCollector{w: w, mb: mb}
	w.rr.mu.Lock()
	w.rr.lease = true
	w.rr.mu.Unlock()
	if err := c.Ack(ctx, "m1"); err != nil || len(w.rrQueued(0, mb)) != 1 {
		t.Fatalf("leased ack: %v, queue %v", err, w.rrQueued(0, mb))
	}
	w.rr.mu.Lock()
	w.rr.lease = false
	w.rr.remove(mb, w.f.clk) // gone, its queue left to show the ack does not touch it
	w.rr.mu.Unlock()
	if err := c.Ack(ctx, "m1"); !errors.Is(err, errRRUnknown) {
		t.Fatalf("ack to a gone mailbox: %v, want mailbox_unknown", err)
	}
	if q := w.rrQueued(0, mb); len(q) != 1 {
		t.Fatalf("ack to a gone mailbox removed from its queue: %v", q)
	}
}

// The signer check (RELAY-PROTOCOL §5.3 step 7): a deposit signed by a key
// other than the one its token names is refused signature_invalid, except
// for a token whose sub is "*" (an open token names no key).
func TestRRModelSignerCheck(t *testing.T) {
	w, _ := rrModelWorld(t)
	peer := &rrRelay{stubRelay: w.f.d[1].relay, key: w.f.m(1).keys.relay, side: 1, w: w}
	if peer.mailbox() != w.mbox[1] {
		t.Fatal("setup: side 1's relay is not for its mailbox")
	}
	signer := pubOf(w.f.m(0).keys.relay)
	other := pubOf(rrNewKey(t))
	named, err := peer.MintToken(signer, time.Hour, "jti-named", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	open, err := peer.MintOpenToken(time.Hour, "jti-open")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		tok     string
		by      ed25519.PublicKey
		refused bool
	}{
		{"named, signed by it", named, signer, false},
		{"named, signed by another key", named, other, true},
		{"open (sub *), signed by any key", open, other, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w.rr.mu.Lock()
			w.rr.depSigner = c.by
			w.rr.mu.Unlock()
			err := w.check(0, w.mbox[1], c.tok, []byte("x"))
			var re *relayclient.Error
			if got := errors.As(err, &re) && re.Code == "signature_invalid"; got != c.refused {
				t.Fatalf("check: %v, want refused %v", err, c.refused)
			}
		})
	}
	w.rr.mu.Lock()
	w.rr.depSigner = nil
	w.rr.mu.Unlock()
}
