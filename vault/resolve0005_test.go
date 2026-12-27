package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// resolveTo runs connection.rotation.resolve for want from the member's
// app, under m.mu.
func (f *ikl) resolveTo(want ed25519.PublicKey) error {
	s := f.d.m.session(f.now())
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	_, err := f.d.m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+f.p.ID+`","new_ik":"`+b64(want)+`"}`))
	return err
}

// 0.100.5 §3.4 "Order": a resolve whose proposed kept chain is not
// admissible answers not_found, keeps the conflict and the suspension,
// changes nothing else, audits identity.rotate_resolve_refused with
// <fingerprint>:<reason>, and has the feed item (the two candidates)
// replace the conflict's. The walk of seen links from the current ik to
// the conflict's old_ik (Q followed neither statement): ik1 -> x, then the
// conflict x -> a | x -> b, keeping a.
func TestResolveRefusalSaysWhy(t *testing.T) {
	for _, c := range []struct{ name, want string }{
		{"path", ""},
		{"no path", "no_path"},
		{"fork", "fork"},
		{"the dropped key is no fork", ""},
		{"identical copies count once", ""},
		{"keep the later statement", ""},
		{"a seen cycle", "repeat"},
		{"an earlier-rejected successor is no fork", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIKL(t, "")
			x, a, b, y := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90), rcKey(t, 0xa0)
			f.rotate(f.cur)
			m := f.d.m
			m.mu.Lock()
			defer m.mu.Unlock()
			switch c.name {
			case "fork":
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, y).Marshal())
			case "the dropped key is no fork":
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, b).Marshal())
			case "identical copies count once":
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal())
			case "a seen cycle": // ik1 -> y -> ik1, never reaching x
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, y).Marshal(), rcLink(t, y, f.k1).Marshal())
			case "an earlier-rejected successor is no fork":
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, y).Marshal())
				f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik1(), NewIK: rcPub(y)})
			}
			if c.name != "no path" && c.name != "a seen cycle" {
				f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal())
			}
			f.p.Seen = append(f.p.Seen, rcLink(t, x, a).Marshal())
			f.p.Seen = append(f.p.Seen, rcLink(t, b, rcKey(t, 0xb0)).Marshal()) // the dropped key's own successor
			lineBefore := len(f.p.RejectedLine)
			if !m.rotationConflict(f.p, rcLink(t, x, b), f.now()) || f.p.Conflict == nil {
				t.Fatal("setup: no conflict")
			}
			want := candidates(f.p.Conflict)
			seen, rej := len(f.p.Seen), len(f.p.Rejected)+len(f.p.RejectedLine)
			keep, drop := a, b
			if c.name == "keep the later statement" {
				keep, drop = b, a // the dropped x -> a is the one in Seen
			}
			err := f.resolveTo(rcPub(keep))
			refused := f.d.audits("identity.rotate_resolve_refused")
			if c.want == "" {
				// The tip's ik and kem together (the kem never the dropped
				// copy's), and no copy of the dropped statement left seen.
				if err != nil || f.p.Conflict != nil || !bytes.Equal(f.p.IK, rcPub(keep)) || !bytes.Equal(f.p.KEM, keep.kem.Public().Bytes()) ||
					len(refused) != 0 || !f.p.rejected(rcPub(drop)) {
					t.Fatalf("not resolved: %v, refusals %d", err, len(refused))
				}
				for _, raw := range f.p.Seen {
					if r, _ := handshake.ParseRotation(raw); r != nil && bytes.Equal(r.OldIK, rcPub(x)) && bytes.Equal(r.NewIK, rcPub(drop)) {
						t.Fatal("the dropped statement stays seen")
					}
				}
				for i, raw := range f.p.Chain {
					if compact := raw[0] == '"'; compact != (i < len(f.p.Chain)-1) {
						t.Fatalf("link %d of %d compact %v: all but the newest are kept compact (§7.5)", i+1, len(f.p.Chain), compact)
					}
				}
				return
			}
			if err != errNotFound || f.p.Conflict == nil || !bytes.Equal(f.p.IK, f.ik1()) || len(f.p.Chain) != 1 || len(f.p.RejectedLine) != lineBefore ||
				len(f.p.Seen) != seen || len(f.p.Rejected)+len(f.p.RejectedLine) != rej {
				t.Fatalf("not refused with nothing changed: %v", err)
			}
			if len(refused) != 2 {
				t.Fatalf("%d records", len(refused))
			}
			au, fd := refused[0], refused[1]
			if !au.Audit || au.Feed || au.Ref != fingerprint(rcPub(a))+":"+c.want || au.ConnectionID != f.p.ID {
				t.Fatalf("the audit: %+v", au)
			}
			if fd.Audit || !fd.Feed || fd.Priority != "high" || fd.Ref != want || fd.Replace != "identity.rotate_conflict" || fd.Key != conflictKey(f.p.Conflict) {
				t.Fatalf("the feed item: %+v", fd)
			}
		})
	}
}

// Q followed the other statement: ik0 -> ik1 followed, the copy's ik0 -> y
// makes the conflict, and the member keeps y. The chain is Q's through ik0,
// then ik0 -> y; ik and kem both become y's (never ik1's kem).
func TestResolveReplacesTheFollowedSuccessor(t *testing.T) {
	f := newIKL(t, "")
	y := rcKey(t, 0x30)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.rotationConflict(f.p, rcLink(t, f.k0, y), f.now()) || f.p.Conflict == nil {
		t.Fatal("setup: no conflict")
	}
	if err := f.resolveTo(rcPub(y)); err != nil || f.p.Conflict != nil {
		t.Fatalf("refused: %v", err)
	}
	if len(f.p.Chain) != 1 || !bytes.Equal(f.p.IK, rcPub(y)) || !bytes.Equal(f.p.KEM, y.kem.Public().Bytes()) || !f.p.rejected(f.ik1()) {
		t.Fatalf("chain %d, ik y %v, kem y %v, ik1 rejected %v", len(f.p.Chain), bytes.Equal(f.p.IK, rcPub(y)),
			bytes.Equal(f.p.KEM, y.kem.Public().Bytes()), f.p.rejected(f.ik1()))
	}
}

// billie's case: Q followed ik0 -> ik1, the copy's ik0 -> y makes the
// conflict, and the member keeps ik1, the successor Q already followed.
// The resolve keeps Q's chain as it is (its tip and ik/kem stay) and
// always resolves, whatever y's seen line holds.
func TestResolveKeepsTheFollowedSuccessor(t *testing.T) {
	f := newIKL(t, "")
	y, z := rcKey(t, 0x30), rcKey(t, 0x60)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	chain, kem := len(f.p.Chain), append([]byte(nil), f.p.KEM...)
	f.p.Seen = append(f.p.Seen, rcLink(t, y, z).Marshal(), rcLink(t, z, f.k0).Marshal()) // back to ik0: a dishonest line
	if !m.rotationConflict(f.p, rcLink(t, f.k0, y), f.now()) || f.p.Conflict == nil {
		t.Fatal("setup: no conflict")
	}
	if err := f.resolveTo(f.ik1()); err != nil || f.p.Conflict != nil {
		t.Fatalf("keeping the followed successor refused: %v", err)
	}
	if len(f.p.Chain) != chain || !bytes.Equal(f.p.IK, f.ik1()) || !bytes.Equal(f.p.KEM, kem) {
		t.Fatal("the followed chain changed")
	}
	if !f.p.rejected(rcPub(y)) || !f.p.rejected(rcPub(z)) || f.p.rejected(f.ik0()) || f.p.rejected(f.ik1()) {
		t.Fatalf("rejections: y %v z %v ik0 %v ik1 %v", f.p.rejected(rcPub(y)), f.p.rejected(rcPub(z)), f.p.rejected(f.ik0()), f.p.rejected(f.ik1()))
	}
	if len(f.p.Seen) != 0 {
		t.Fatalf("the seen links from rejected keys stay: %d", len(f.p.Seen))
	}
}

// "Transitive rejection": a key reachable from the dropped successor is
// newly rejected only when it is not reachable independently from the
// kept line, and independence never passes through a key an earlier
// resolve rejected.
func TestTransitiveRejectionIndependence(t *testing.T) {
	f := newIKL(t, "")
	y, z, w, e, v, u := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90), rcKey(t, 0xa0), rcKey(t, 0xb0), rcKey(t, 0xc0)
	chosen, dropped := rcLink(t, f.k0, f.k1), rcLink(t, f.k0, y)
	p := &Peer{IK: f.ik1(), Chain: rawLinks(chosen),
		Seen: rawLinks(
			rcLink(t, y, z), rcLink(t, f.k1, z), // z: both lines; independent
			rcLink(t, y, w),                                      // w: the dropped line only
			rcLink(t, y, v), rcLink(t, f.k1, e), rcLink(t, e, v), // v: kept line only through e, rejected earlier
			rcLink(t, y, e), rcLink(t, e, u), // u: the dropped line through e (rejected earlier): still reached
		),
		Rejected: []RejectedSuccessor{{OldIK: f.ik1(), NewIK: rcPub(e)}},
		Conflict: &RotationConflict{OldIK: f.ik0(), Statements: rawLinks(dropped, chosen)},
	}
	pl := proposeKept(p, f.ik0(), chosen.Marshal(), chosen)
	if pl.reason != "" || pl.tip != nil {
		t.Fatalf("reason %q, tip %v", pl.reason, pl.tip != nil)
	}
	in := func(k rcKeys) bool {
		for _, l := range pl.line {
			if bytes.Equal(l.NewIK, rcPub(k)) {
				return true
			}
		}
		return false
	}
	if in(z) || !in(w) || !in(v) || in(e) || !in(u) || len(pl.line) != 3 {
		t.Fatalf("line: z %v w %v v %v e %v u %v (%d)", in(z), in(w), in(v), in(e), in(u), len(pl.line))
	}
	if len(pl.dropped) != 1 || !bytes.Equal(pl.dropped[0].NewIK, rcPub(y)) {
		t.Fatal("the dropped statement")
	}
}

// A chosen key an earlier resolve rejected fails rejected; nothing written.
func TestProposeKeptRejectedKey(t *testing.T) {
	f := newIKL(t, "")
	x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
	chosen := rcLink(t, f.k1, a)
	p := &Peer{IK: f.ik1(), Chain: rawLinks(rcLink(t, f.k0, f.k1)),
		Rejected: []RejectedSuccessor{{OldIK: rcPub(x), NewIK: rcPub(a)}},
		Conflict: &RotationConflict{OldIK: f.ik1(), Statements: rawLinks(rcLink(t, f.k1, b), chosen)}}
	if pl := proposeKept(p, f.ik1(), chosen.Marshal(), chosen); pl.reason != "rejected" {
		t.Fatalf("reason %q", pl.reason)
	}
	if len(p.Rejected) != 1 || len(p.RejectedLine) != 0 {
		t.Fatal("proposeKept wrote")
	}
}

func rcPub(k rcKeys) ed25519.PublicKey { return k.ik.Public().(ed25519.PublicKey) }

// The reason is the first failing step in chain order: a rejected key on
// Q's own links before the conflict comes before the followed repeat (Q
// followed the other statement) and before the walk's no_path (Q followed
// neither).
func TestProposeKeptFirstFailureInChainOrder(t *testing.T) {
	f := newIKL(t, "")
	k2, c, x, d := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90), rcKey(t, 0xa0)
	earlier := []RejectedSuccessor{{OldIK: rcPub(x), NewIK: f.ik1()}} // ik1 on Q's chain, rejected (defensive)
	chosen := rcLink(t, f.k1, c)
	p := &Peer{IK: rcPub(c), Chain: rawLinks(rcLink(t, f.k0, f.k1), rcLink(t, f.k1, k2), rcLink(t, k2, c)), Rejected: earlier,
		Conflict: &RotationConflict{OldIK: f.ik1(), Statements: rawLinks(rcLink(t, f.k1, k2), chosen)}}
	if pl := proposeKept(p, f.ik1(), chosen.Marshal(), chosen); pl.reason != "rejected" {
		t.Fatalf("followed the other: %q, want rejected (before repeat)", pl.reason)
	}
	far := rcLink(t, x, d) // old_ik x: no seen path to it
	q := &Peer{IK: f.ik1(), Chain: rawLinks(rcLink(t, f.k0, f.k1)), Rejected: earlier,
		Conflict: &RotationConflict{OldIK: rcPub(x), Statements: rawLinks(rcLink(t, x, c), far)}}
	if pl := proposeKept(q, rcPub(x), far.Marshal(), far); pl.reason != "rejected" {
		t.Fatalf("followed neither: %q, want rejected (before no_path)", pl.reason)
	}
}

// A relay fork found while a conflict is recorded: its feed item replaces
// the conflict's or a refused resolve's (0.100.5 rule C "Relay links"),
// matched by the conflict's candidates; with no conflict, a plain item.
func TestRelayForkItemReplacesTheConflicts(t *testing.T) {
	for _, conflict := range []bool{true, false} {
		f := newIKL(t, "")
		x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
		f.rotate(f.cur)
		m := f.d.m
		m.mu.Lock()
		f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal(), rcLink(t, x, a).Marshal())
		if conflict && (!m.rotationConflict(f.p, rcLink(t, x, b), f.now()) || f.p.Conflict == nil) {
			m.mu.Unlock()
			t.Fatal("setup: no conflict")
		}
		want := ""
		if conflict {
			want = conflictKey(f.p.Conflict)
		}
		m.suspendRelayFork(f.p, f.now())
		m.mu.Unlock()
		var got []Activity
		for _, a := range f.d.audits("connection.fork_suspected") {
			if a.Feed && a.Ref == "relay" {
				got = append(got, a)
			}
		}
		if len(got) != 1 || got[0].Key != want ||
			conflict != (got[0].Replace == "identity.rotate_conflict identity.rotate_resolve_refused") {
			t.Fatalf("conflict %v: %+v", conflict, got)
		}
	}
}

// Only a relay fork's item replaces the conflict's: an epoch fork found
// while a conflict is recorded makes its own item.
func TestEpochForkItemDuringAConflictIsItsOwn(t *testing.T) {
	f := newIKL(t, "")
	x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal(), rcLink(t, x, a).Marshal())
	if !m.rotationConflict(f.p, rcLink(t, x, b), f.now()) || f.p.Conflict == nil {
		m.mu.Unlock()
		t.Fatal("setup: no conflict")
	}
	m.suspendForkRef(f.p, "epoch", f.now())
	m.mu.Unlock()
	for _, a := range f.d.audits("connection.fork_suspected") {
		if a.Feed && (a.Replace != "" || a.Key != "") {
			t.Fatalf("an epoch fork's item replaces: %+v", a)
		}
	}
}

// The conflict's item carries the conflict's key (its old_ik and its two
// candidates), the one a refusal and a relay fork match.
func TestConflictItemCarriesItsKey(t *testing.T) {
	f := newIKL(t, "")
	x, a, b := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90)
	f.rotate(f.cur)
	m := f.d.m
	m.mu.Lock()
	f.p.Seen = append(f.p.Seen, rcLink(t, f.k1, x).Marshal(), rcLink(t, x, a).Marshal())
	ok := m.rotationConflict(f.p, rcLink(t, x, b), f.now()) && f.p.Conflict != nil
	var want string
	if ok {
		want = fingerprint(rcPub(x)) + ":" + candidates(f.p.Conflict)
	}
	m.mu.Unlock()
	got := f.d.audits("identity.rotate_conflict")
	if !ok || len(got) != 1 || got[0].Key != want || got[0].Ref != candidates(&RotationConflict{Statements: rawLinks(rcLink(t, x, a), rcLink(t, x, b))}) {
		t.Fatalf("the conflict's item: %+v", got)
	}
}

// With no followed link before the conflict, the start key is checked
// first: a rejected start reports rejected, not the walk's reason.
func TestProposeKeptChecksTheStartKey(t *testing.T) {
	f := newIKL(t, "")
	x, y, c, d := rcKey(t, 0x30), rcKey(t, 0x60), rcKey(t, 0x90), rcKey(t, 0xa0)
	rej := []RejectedSuccessor{{OldIK: rcPub(d), NewIK: f.ik1()}}
	chosen := rcLink(t, x, c)
	// Q followed neither: no chain, its ik (rejected) forks on the way.
	p := &Peer{IK: f.ik1(), Rejected: rej, Seen: rawLinks(rcLink(t, f.k1, x), rcLink(t, f.k1, y)),
		Conflict: &RotationConflict{OldIK: rcPub(x), Statements: rawLinks(rcLink(t, x, d), chosen)}}
	if pl := proposeKept(p, rcPub(x), chosen.Marshal(), chosen); pl.reason != "rejected" {
		t.Fatalf("followed neither: %q, want rejected (before fork)", pl.reason)
	}
	// The chain starts at the conflict's old_ik (i = 0), which is rejected.
	first := rcLink(t, f.k1, x)
	keep := rcLink(t, f.k1, c)
	q := &Peer{IK: rcPub(x), Rejected: rej, Chain: rawLinks(first),
		Conflict: &RotationConflict{OldIK: f.ik1(), Statements: rawLinks(first, keep)}}
	if pl := proposeKept(q, f.ik1(), keep.Marshal(), keep); pl.reason != "rejected" {
		t.Fatalf("chain from old_ik: %q, want rejected", pl.reason)
	}
	// Q followed the other statement from the rejected old_ik, and a later
	// followed link reaches the chosen key: rejected (the start), not
	// repeat (the followed key equal to the chosen one).
	r := &Peer{IK: rcPub(c), Rejected: rej, Chain: rawLinks(first, rcLink(t, x, c)),
		Conflict: &RotationConflict{OldIK: f.ik1(), Statements: rawLinks(first, keep)}}
	if pl := proposeKept(r, f.ik1(), keep.Marshal(), keep); pl.reason != "rejected" {
		t.Fatalf("followed the other to the chosen key: %q, want rejected (before repeat)", pl.reason)
	}
}
