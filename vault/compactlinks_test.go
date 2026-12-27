package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// §7.5: of a contact's followed links all but the newest are kept compact;
// the ancestors still know them, and the pair goes on.
func TestCompactChainAtFollow(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	first := append(ed25519.PublicKey(nil), f.d[0].m.keys.ik.Public().(ed25519.PublicKey)...)
	for range 3 {
		f.rotate(0)
		f.settle()
	}
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	if len(p.Chain) != 3 || p.Chain[0][0] != '"' || p.Chain[1][0] != '"' || p.Chain[2][0] != '{' {
		t.Fatalf("chain: %d links, %q...", len(p.Chain), p.Chain[0][:8])
	}
	if !p.ancestor(first) || !ed25519.PublicKey(p.IK).Equal(f.d[0].m.keys.ik.Public()) {
		t.Fatal("the compact links lost an ancestor, or the key")
	}
}

// A state from before compact links converts at its first load.
func TestCompactChainAtFirstLoad(t *testing.T) {
	k0, k1, k2 := rcKey(t, 0x10), rcKey(t, 0x20), rcKey(t, 0x30)
	l1, l2 := rcLink(t, k0, k1), rcLink(t, k1, k2)
	st := &State{Connections: map[string]*Peer{"c": {ID: "c", Kind: KindConnection, Chain: []json.RawMessage{l1.Marshal(), l2.Marshal()}}}}
	st.init()
	ch := st.Connections["c"].Chain
	if len(ch) != 2 || string(ch[0]) != string(l1.CompactKnown()) || string(ch[1]) != string(l2.Marshal()) {
		t.Fatalf("not converted: %s", ch[0])
	}
}

// A copy's other successor of a link now kept compact is a conflict like
// any other: both candidates are shown, and keeping the followed one keeps
// the chain and rejects the copy's.
func TestCompactPriorConflictResolves(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	oldPriv := append(ed25519.PrivateKey(nil), f.d[0].m.keys.ik...)
	for range 2 {
		f.rotate(0)
		f.settle()
	}
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	followed, err := handshake.ParseKnown(p.Chain[0])
	if err != nil || !followed.Compact() {
		t.Fatalf("setup: the first link is not compact: %v", err)
	}
	_, copyPriv, _ := ed25519.GenerateKey(rand.Reader)
	other, err := handshake.NewRotation(oldPriv, copyPriv, f.d[0].m.keys.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	if !q.rotationConflict(p, other, f.clk) || p.Conflict == nil {
		t.Fatal("no conflict with a compact prior")
	}
	if c := candidates(p.Conflict); strings.Count(c, "/") != 1 || !strings.Contains(c, fingerprint(followed.NewIK)) {
		t.Fatalf("candidates %q", c)
	}
	chain := len(p.Chain)
	s := q.session(f.clk)
	s.from = PeerInfo{ID: "app1", Kind: KindApp}
	if _, err := q.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"`+p.ID+`","new_ik":"`+b64(followed.NewIK)+`"}`)); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if p.Conflict != nil || len(p.Chain) != chain || !p.rejected(copyPriv.Public().(ed25519.PublicKey)) {
		t.Fatalf("not resolved to the followed link: conflict %v, chain %d", p.Conflict != nil, len(p.Chain))
	}
}

// A message sealed and queued directly, with no class from its caller (a
// re-deposit, an answer), takes its own class at the door (§7.5): a
// contact's content, a device's copies; none is queued unclassed.
func TestDirectSealTakesItsClass(t *testing.T) {
	d, ps := capFix(t, 1, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	p := ps[0]
	before := len(d.m.st.Outbox)
	if id := d.m.sealAndQueue(p, &envelope.Inner{ID: d.m.newID(now), Type: "message.receipt", TS: now, Body: []byte(`{}`)}); id == "" {
		t.Fatal("not queued")
	}
	e := d.m.st.Outbox[before]
	if d.m.unclassed != 0 || e.Acct != AcctContent || e.For != p.ID {
		t.Fatalf("unclassed %d (%v), class %s/%s", d.m.unclassed, d.m.unclassedTypes, e.Acct, e.For)
	}
}
