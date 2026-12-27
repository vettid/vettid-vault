package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// storageSuspended pauses side 0 on side 1 for storage: with side 1's
// content full and its link term at one byte, side 0 rotates until its
// followed links no longer fit in side 1's reservation (§7.5: the newest
// and reserveCompactLinks compact ones before it). It returns the fixture
// and how many rotations that took.
func storageSuspended(t *testing.T) (*r29Fx, int) {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle() // the first link: followed, no room needed
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	q.mu.Unlock()
	for n := 2; n <= reserveCompactLinks+4; n++ {
		f.rotate(0)
		f.settle()
		q.mu.Lock()
		fk := f.p(1).Fork
		q.mu.Unlock()
		if fk != nil {
			if fk.Reason != "storage" {
				t.Fatalf("setup: suspended, not for storage: %+v", fk)
			}
			return f, n
		}
	}
	t.Fatalf("setup: not paused after %d rotations; audits %v", reserveCompactLinks+4, auditEvents(q))
	return nil, 0
}

// room gives side 1 room again, and lets P's rekey that was dropped while
// paused lapse, so that P rekeys again.
func room(f *r29Fx) {
	f.advance(HandshakeTTL + time.Minute)
	f.tick(0)
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit, q.opt.StateLinks = 0, 0
	q.mu.Unlock()
}

// §7.5: an honest contact is paused only once its followed links no longer
// fit in the reservation; the pause is told once (one storage item), and
// it does not end by itself: with room again, the contact's rekey is
// answered nothing. A new invitation may replace it.
func TestStateStoragePauseStays(t *testing.T) {
	f, n := storageSuspended(t)
	t.Logf("paused at the contact's rotation %d", n)
	if n < reserveCompactLinks+2 {
		t.Fatalf("paused at rotation %d: the reservation holds the newest and %d compact links", n, reserveCompactLinks)
	}
	room(f)
	f.rekey(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	if p.Fork == nil || p.Fork.Reason != "storage" {
		t.Fatalf("the pause ended by itself: %+v", p.Fork)
	}
	if !p.replaceable() {
		t.Fatal("a new invitation may not replace it")
	}
	items := 0
	for _, a := range f.sink[1].got {
		if a.Feed && a.Kind == "connection.suspended_storage" {
			items++
			if a.Key != "storage" || a.Replace != storageItems {
				t.Fatalf("a storage item that does not replace the last: %+v", a)
			}
		}
	}
	if items != 1 {
		t.Fatalf("%d storage items, want 1", items)
	}
}

// Evidence replaces the reason storage, never the other way round, in
// either order.
func TestStateStorageAndEvidenceEitherOrder(t *testing.T) {
	t.Run("storage then evidence", func(t *testing.T) {
		f, _ := storageSuspended(t)
		q := f.m(1)
		q.mu.Lock()
		defer q.mu.Unlock()
		q.suspendForkRef(f.p(1), "epoch", f.clk)
		if reason := f.p(1).Fork.Reason; reason != "" {
			t.Fatalf("evidence after storage left the reason %q", reason)
		}
	})
	t.Run("evidence then storage", func(t *testing.T) {
		f := newR29Fx(t)
		q := f.m(1)
		q.mu.Lock()
		defer q.mu.Unlock()
		q.suspendForkRef(f.p(1), "epoch", f.clk)
		q.suspendStorage(f.p(1), f.clk)
		if fk := f.p(1).Fork; fk == nil || fk.Reason != "" {
			t.Fatalf("storage after evidence changed it: %+v", fk)
		}
	})
}

// During a pause a valid (signed) other successor of a link kept for the
// contact, followed (compact or full) or seen, is fork evidence: it
// replaces the reason storage. An unsigned one, or the same link again, is
// nothing.
func TestStateStorageEvidence(t *testing.T) {
	for _, kept := range []string{"compact", "full", "seen", "rejected"} {
		t.Run(kept, func(t *testing.T) {
			f, _ := storageSuspended(t)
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
			switch kept {
			case "compact":
				p.Chain = append([]json.RawMessage{honest.CompactKnown()}, p.Chain...)
			case "full":
				p.Chain = append(p.Chain, honest.Marshal()) // as if the newest
			case "seen":
				p.Seen = append(p.Seen, honest.Marshal())
			case "rejected": // dropped at an earlier resolve: no successor
				p.Seen = append(p.Seen, honest.Marshal())
				p.Rejected = append(p.Rejected, RejectedSuccessor{OldIK: honest.OldIK, NewIK: honest.NewIK})
			}
			unsigned := &handshake.Rotation{OldIK: oldPub, NewIK: copyPriv.Public().(ed25519.PublicKey)}
			if q.storageEvidence(p, []*handshake.Rotation{unsigned, honest}, f.clk) || p.Fork.Reason != "storage" {
				t.Fatalf("an unsigned link, or the same link, changed the pause: %+v", p.Fork)
			}
			signed, err := handshake.NewRotation(oldPriv, copyPriv, kem)
			if err != nil {
				t.Fatal(err)
			}
			if kept == "full" {
				// The member dropped this very successor at a resolve: the
				// copy sending it again is refused, not evidence.
				dropped, err := handshake.NewRotation(oldPriv, copyPriv, kem)
				if err != nil {
					t.Fatal(err)
				}
				p.Rejected = append(p.Rejected, RejectedSuccessor{OldIK: dropped.OldIK, NewIK: dropped.NewIK})
				if q.storageEvidence(p, []*handshake.Rotation{dropped}, f.clk) || p.Fork.Reason != "storage" {
					t.Fatalf("a dropped successor sent again counted as evidence: %+v", p.Fork)
				}
				p.Rejected = nil
			}
			if kept == "rejected" {
				if q.storageEvidence(p, []*handshake.Rotation{signed}, f.clk) || p.Fork.Reason != "storage" {
					t.Fatalf("a successor of a rejected link counted as evidence: %+v", p.Fork)
				}
				return
			}
			if !q.storageEvidence(p, []*handshake.Rotation{signed}, f.clk) || p.Fork.Reason != "" {
				t.Fatalf("a valid other successor is not evidence: %+v", p.Fork)
			}
		})
	}
}

// Rule C runs on the links a paused contact's messages carry, after the
// sender checks and before the drop: through dispatch (identity.rotate,
// a rekey's hs.init) and a reconnect's hs.init. A copy's successor kept
// as seen (here planted,
// unsigned, for the contact's genuine link) makes the genuine link the
// other successor.
func TestStateStorageEvidenceCarried(t *testing.T) {
	for _, via := range []string{"identity.rotate", "reconnect", "rekey"} {
		for _, planted := range []bool{false, true} {
			f, _ := storageSuspended(t)
			// The next link side 0 sends: its old key is side 0's current one.
			oldIK := f.d[0].m.keys.ik.Public().(ed25519.PublicKey)
			if planted {
				_, other, _ := ed25519.GenerateKey(rand.Reader)
				f.do(1, func(m *Manager, p *Peer) {
					p.Seen = append(p.Seen, (&handshake.Rotation{OldIK: oldIK, NewIK: other.Public().(ed25519.PublicKey),
						NewKEM: f.d[0].m.keys.kem.Public(), SigOld: make([]byte, 64), SigNew: make([]byte, 64)}).Marshal())
				})
			}
			switch via {
			case "identity.rotate":
				f.rotate(0)
			case "reconnect":
				f.rotate(0)
				f.lose(0, 1, kAny) // its identity.rotate lost: the reconnect carries the link
				f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
			case "rekey":
				f.rotate(0) // the rotation starts a rekey: its hs.init carries the link
				f.lose(0, 1, kRotate)
				if b, _ := f.peekKind(0, 1, kHSInit); b == nil {
					t.Fatal("setup: no rekey hs.init")
				}
			}
			f.settle()
			q := f.m(1)
			q.mu.Lock()
			reason := f.p(1).Fork.Reason
			answered := false
			for _, aw := range q.st.Awaiting {
				answered = answered || aw != nil && aw.PeerID == f.p(1).ID
			}
			refused := auditedIn(q, "reconnect_refused")
			q.mu.Unlock()
			if via == "reconnect" && (answered || !refused) {
				t.Fatalf("planted %v: a paused contact's reconnect answered %v, refused %v", planted, answered, refused)
			}
			if want := map[bool]string{false: "storage", true: ""}[planted]; reason != want {
				t.Fatalf("%s, planted %v: reason %q, want %q", via, planted, reason, want)
			}
		}
	}
}

// The pause's record has no way back: an identity.rotate that brings the
// links again under the current epoch is dropped and changes nothing.
func TestStateStoragePausedRotateDropped(t *testing.T) {
	f, _ := storageSuspended(t)
	room(f)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	ik, chain := append([]byte(nil), p.IK...), len(p.Chain)
	in := &envelope.Inner{ID: "01JAAAAAAAAAAAAAAAAAAAAAAA", Type: "identity.rotate", TS: f.clk, Body: []byte(`{"rotation":` + string(f.d[0].m.st.Rotations[len(f.d[0].m.st.Rotations)-1]) + `}`)}
	q.dispatch(context.Background(), p, in, q.sessions[p.ID].Current(), nil, nil, f.clk)
	if p.Fork == nil || p.Fork.Reason != "storage" || !ed25519.PublicKey(p.IK).Equal(ed25519.PublicKey(ik)) || len(p.Chain) != chain {
		t.Fatal("a paused contact's identity.rotate changed it")
	}
	if !auditedIn(q, "fork_suspended_drop") {
		t.Fatal("not dropped")
	}
}

// §7.5 with rule C: a paused contact's identity.rotate is judged for
// evidence under whatever epoch the record holds, the current one or an
// earlier one (a copy may send under an epoch it kept); a second successor
// replaces the pause, and without one the pause stays.
func TestStateStorageEvidenceEarlierEpoch(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		for _, planted := range []bool{false, true} {
			f, _ := storageSuspended(t)
			oldIK := f.d[0].m.keys.ik.Public().(ed25519.PublicKey)
			f.rotate(0)
			f.lose(0, 1, kAny) // its identity.rotate is handed in below
			q := f.m(1)
			q.mu.Lock()
			p := f.p(1)
			if planted {
				_, other, _ := ed25519.GenerateKey(rand.Reader)
				p.Seen = append(p.Seen, (&handshake.Rotation{OldIK: oldIK, NewIK: other.Public().(ed25519.PublicKey),
					NewKEM: f.d[0].m.keys.kem.Public(), SigOld: make([]byte, 64), SigNew: make([]byte, 64)}).Marshal())
			}
			kr := q.sessions[p.ID]
			ep := kr.Current()
			if earlier {
				ep = nil
				for i := range p.Epochs {
					var id [suite.EpochIDSize]byte
					copy(id[:], p.Epochs[i].ID)
					if e := kr.Find(id); e != nil && e != kr.Current() {
						ep = e
						break
					}
				}
				if ep == nil {
					q.mu.Unlock()
					t.Fatal("setup: no earlier epoch kept")
				}
			}
			rots := f.d[0].m.st.Rotations
			in := &envelope.Inner{ID: "01JAAAAAAAAAAAAAAAAAAAAAAA", Type: "identity.rotate", TS: f.clk, Body: []byte(`{"rotation":` + string(rots[len(rots)-1]) + `}`)}
			q.dispatch(context.Background(), p, in, ep, nil, nil, f.clk)
			reason := p.Fork.Reason
			q.mu.Unlock()
			if want := map[bool]string{false: "storage", true: ""}[planted]; reason != want {
				t.Fatalf("earlier epoch %v, planted %v: reason %q, want %q", earlier, planted, reason, want)
			}
		}
	}
}
