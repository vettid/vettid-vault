package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// storageSuspended suspends side 0 on side 1 for storage: P's second
// rotation pushes its first link out of Q's newest place with no room in
// content nor in the link term. It returns the link Q refused.
func storageSuspended(t *testing.T) *r29Fx {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle() // the first link: followed, no room needed
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	q.mu.Unlock()
	f.rotate(0)
	f.settle()
	q.mu.Lock()
	defer q.mu.Unlock()
	if fk := f.p(1).Fork; fk == nil || fk.Reason != "storage" || len(fk.Refused) == 0 {
		t.Fatalf("setup: not suspended for storage: %+v; audits %v", fk, auditEvents(q))
	}
	return f
}

// room gives side 1 room again, and lets P's rekey that was dropped
// while suspended lapse, so that P rekeys again.
func room(f *r29Fx) {
	f.advance(HandshakeTTL + time.Minute)
	f.tick(0)
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit, q.opt.StateLinks = 0, 0
	q.mu.Unlock()
}

// §7.5 (round 6, A5): a storage suspension ends by itself once there is
// room and the contact's links come again under its current epoch (a
// rekey hs.init), checked as ever; the rekey then completes, and the
// member's feed has one storage item, replaced in place.
func TestStateStorageReturn(t *testing.T) {
	f := storageSuspended(t)
	room(f)
	f.rekey(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	if f.p(1).Fork != nil {
		t.Fatalf("still suspended; audits %v", auditEvents(q))
	}
	if !bytes.Equal(f.cur(0), f.cur(1)) {
		t.Fatalf("the handshake that brought the return did not complete: %x / %x", f.cur(0), f.cur(1))
	}
	items := 0
	for _, a := range f.sink[1].got {
		if a.Feed && (a.Kind == "connection.suspended_storage" || a.Kind == "connection.resumed_storage") {
			items++
			if a.Key != "storage" || a.Replace != storageItems {
				t.Fatalf("a storage item that does not replace the last: %+v", a)
			}
		}
	}
	if items != 2 {
		t.Fatalf("%d storage items recorded, want the suspension's and the return's", items)
	}
}

// Evidence replaces the reason storage, never the other way round, in
// either order; a suspension for evidence never ends by itself.
func TestStateStorageAndEvidenceEitherOrder(t *testing.T) {
	t.Run("storage then evidence", func(t *testing.T) {
		f := storageSuspended(t)
		q := f.m(1)
		q.mu.Lock()
		q.suspendForkRef(f.p(1), "epoch", f.clk)
		reason := f.p(1).Fork.Reason
		q.mu.Unlock()
		if reason != "" {
			t.Fatalf("evidence after storage left the reason %q", reason)
		}
		room(f)
		f.rekey(0)
		f.settle()
		q.mu.Lock()
		defer q.mu.Unlock()
		if f.p(1).Fork == nil {
			t.Fatal("a suspension for evidence ended by itself")
		}
	})
	t.Run("evidence then storage", func(t *testing.T) {
		f := newR29Fx(t)
		q := f.m(1)
		q.mu.Lock()
		defer q.mu.Unlock()
		q.suspendForkRef(f.p(1), "epoch", f.clk)
		q.suspendStorage(f.p(1), f.clk, false)
		if fk := f.p(1).Fork; fk == nil || fk.Reason != "" || len(fk.Refused) != 0 {
			t.Fatalf("storage after evidence changed it: %+v", fk)
		}
	})
}

// A copy that brings its own successor of a refused link's old ik as the
// return: a valid (signed) second successor is fork evidence and the pause
// becomes a suspension on evidence; an unsigned one is nothing, and the
// pause stays as it was.
func TestStateStorageReturnCopysLink(t *testing.T) {
	f := storageSuspended(t)
	room(f)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	oldPub, oldPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, honestPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, copyPriv, _ := ed25519.GenerateKey(rand.Reader)
	kem := f.d[0].m.keys.kem.Public()
	honest, err := handshake.NewRotation(oldPriv, honestPriv, kem)
	if err != nil {
		t.Fatal(err)
	}
	p.Fork.Refused = []RefusedLink{{OldIK: append([]byte(nil), oldPub...), NewIK: append([]byte(nil), honest.NewIK...)}}
	unsigned := &handshake.Rotation{OldIK: oldPub, NewIK: copyPriv.Public().(ed25519.PublicKey)}
	if q.storageResume(p, []*handshake.Rotation{unsigned}, nil, f.clk) {
		t.Fatal("ended with an unsigned link")
	}
	if p.Fork == nil || p.Fork.Reason != "storage" {
		t.Fatalf("an unsigned link changed the pause: %+v", p.Fork)
	}
	signed, err := handshake.NewRotation(oldPriv, copyPriv, kem)
	if err != nil {
		t.Fatal(err)
	}
	if q.storageResume(p, []*handshake.Rotation{signed}, nil, f.clk) {
		t.Fatal("ended with a copy's link")
	}
	if p.Fork == nil || p.Fork.Reason != "" {
		t.Fatalf("a valid second successor is not evidence: %+v", p.Fork)
	}
}

// Room for only some of the missing links: the link door takes them all
// at once, so none is stored and the suspension stays, with nothing of
// the try left (one write).
func TestStateStorageReturnPartialRoom(t *testing.T) {
	f := storageSuspended(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1 // content and the link term full again
	p := f.p(1)
	fk := p.Fork
	chain, seen, ik := len(p.Chain), len(p.Seen), append([]byte(nil), p.IK...)
	links := []*handshake.Rotation{{OldIK: fk.Refused[0].OldIK, NewIK: fk.Refused[0].NewIK}}
	if q.storageResume(p, links, nil, f.clk) {
		t.Fatal("ended without room")
	}
	if p.Fork != fk || len(p.Chain) != chain || len(p.Seen) != seen || !bytes.Equal(p.IK, ik) {
		t.Fatalf("a failed return left changes: fork %v, chain %d->%d, seen %d->%d", p.Fork == fk, chain, len(p.Chain), seen, len(p.Seen))
	}
}

// The return after a restart: the suspension and the links it refused are
// in the stored state.
func TestStateStorageReturnAfterRestart(t *testing.T) {
	f := storageSuspended(t)
	f.restart(1)
	q := f.m(1)
	q.mu.Lock()
	n := 0
	if fk := f.p(1).Fork; fk != nil {
		n = len(fk.Refused)
	}
	q.mu.Unlock()
	if n == 0 {
		t.Fatal("the refused links not kept across the restart")
	}
	room(f)
	f.rekey(0)
	f.settle()
	q.mu.Lock()
	defer q.mu.Unlock()
	if f.p(1).Fork != nil {
		t.Fatalf("not ended after the restart; audits %v", auditEvents(q))
	}
}

// The return's links: each refused link exactly and in order, and for a
// reconnect, from the last refused link's new key; otherwise nothing
// changes (round 7, A5).
func TestStateStorageReturnLinksChecked(t *testing.T) {
	f := storageSuspended(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	fk := p.Fork
	rl := fk.Refused[len(fk.Refused)-1]
	link := &handshake.Rotation{OldIK: rl.OldIK, NewIK: rl.NewIK}
	unrelated := &handshake.Rotation{OldIK: append([]byte{0x01}, rl.NewIK[1:]...), NewIK: append([]byte{0x02}, rl.NewIK[1:]...)}
	if q.storageReturnLinks(p, []*handshake.Rotation{unrelated}) {
		t.Fatal("accepted without the refused link")
	}
	if !q.storageReturnLinks(p, []*handshake.Rotation{unrelated, link}) {
		t.Fatal("refused the refused link among others")
	}
	if q.storageReturnCandidate(p, []*handshake.Rotation{link}, unrelated.NewIK) {
		t.Fatal("a reconnect answered from another key than the last refused link's")
	}
	if !q.storageReturnCandidate(p, []*handshake.Rotation{link}, rl.NewIK) {
		t.Fatal("a reconnect from the last refused link's key not answered")
	}
	p.State = PeerStale // only an active connection's pause ends this way
	if q.storageReturnLinks(p, []*handshake.Rotation{link}) {
		t.Fatal("a stale connection's pause would end")
	}
	p.State = PeerActive
	// Two refused links out of order.
	fk.Refused = append([]RefusedLink{{OldIK: unrelated.OldIK, NewIK: unrelated.NewIK}}, fk.Refused...)
	if q.storageReturnLinks(p, []*handshake.Rotation{link, unrelated}) {
		t.Fatal("accepted the refused links out of order")
	}
	if p.Fork != fk || fk.Reason != "storage" {
		t.Fatal("a check changed the pause")
	}
}

// Room short again between the reconnect's hs.init and its hs.fin: the
// pause stays exactly as it was, nothing half-stored.
func TestStateStorageReturnRoomGoneAtFin(t *testing.T) {
	f := storageSuspended(t)
	room(f)
	f.rekey(0)
	if f.deliver(0, 1, kHSInit) == 0 {
		t.Fatal("setup: no hs.init")
	}
	if f.deliver(1, 0, kHSResp) == 0 {
		t.Fatalf("setup: the return's hs.init was not answered; audits %v", auditEvents(f.m(1)))
	}
	q := f.m(1)
	q.mu.Lock()
	p := f.p(1)
	chain, ik := len(p.Chain), append([]byte(nil), p.IK...)
	q.dirty = true
	_ = q.persist(context.Background(), false)
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1 // no room again
	q.mu.Unlock()
	f.deliver(0, 1, kHSFin)
	q.mu.Lock()
	defer q.mu.Unlock()
	if p.Fork == nil || p.Fork.Reason != "storage" || len(p.Chain) != chain || !bytes.Equal(p.IK, ik) {
		t.Fatalf("not paused as before: fork %+v, chain %d->%d", p.Fork, chain, len(p.Chain))
	}
}

// A link refused at the seen door is followed when it comes again (the
// links that bring it follow it, and a followed link is no longer kept as
// seen): it counts as stored, and the pause ends (round 7 review, H1).
func TestStateStorageReturnSeenRefusedThenFollowed(t *testing.T) {
	f := storageSuspended(t)
	q := f.m(1)
	q.mu.Lock()
	for i := range f.p(1).Fork.Refused {
		f.p(1).Fork.Refused[i].Seen = true // refused at the seen door
	}
	q.mu.Unlock()
	room(f)
	f.rekey(0)
	f.settle()
	q.mu.Lock()
	defer q.mu.Unlock()
	if f.p(1).Fork != nil {
		t.Fatalf("a pause refused at the seen door did not end; audits %v", auditEvents(q))
	}
}
