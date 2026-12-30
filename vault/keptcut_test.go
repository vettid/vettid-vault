package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// deliverID is deliver with the message's msg_id given.
func (f *svcFx) deliverID(payload []byte, jti, msgID string) {
	f.t.Helper()
	_ = f.d.m.ProcessBatch(context.Background(), &fakeCollector{},
		[]Message{{MsgID: msgID, Sender: relayauth.EncodeKey(f.n.addr.PK), JTI: jti, Payload: payload}})
}

// sealUnder seals a message of type typ under ep at ts and returns it and
// its inner id.
func (f *svcFx) sealUnder(ep *handshake.Epoch, typ string, ts time.Time) ([]byte, string) {
	f.t.Helper()
	id, _ := envelope.NewULID(ts)
	raw, err := ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: ts, Body: []byte(`{}`)})
	if err != nil {
		f.t.Fatal(err)
	}
	return raw, id
}

func (f *svcFx) taken(id string) bool {
	for k := range f.d.m.st.SeenInner {
		if strings.HasSuffix(k, "|"+id) {
			return true
		}
	}
	return false
}

// §3.4.1 "Epochs at a resolve", the kept-line cut-off (0.100.3): the vault
// followed ik0 -> ik1, then ik0 -> kr shows the conflict and the member
// keeps ik1. Under ik0's epoch (from before the split, which the copy
// holding kr holds too) messages are still taken until P, at ik1, answers
// the vault's reconnect (handshake messages fix nothing) and sends its
// first other message under the new epoch: that fixes the cut-off. Then a
// message under ik0's epoch deposited after it is refused
// superseded_epoch, suspends nothing and is not fork evidence; one
// deposited before it is taken.
func TestKeptLineCutOffEndsTheEpochFromBeforeTheSplit(t *testing.T) {
	f := newIKL(t, "")
	pre := f.cur
	preID := pre.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	meta := f.p.epochMeta(preID[:])
	if meta == nil || !meta.PreSplit || meta.KeptCut != nil {
		t.Fatalf("ik0's epoch at the resolve: %+v", meta)
	}

	og := f.outgoingFor(handshake.PurposeReconnect)
	if len(og) != 1 {
		t.Fatalf("setup: %d reconnects after the resolve", len(og))
	}
	var env []byte
	m.mu.Lock()
	for _, e := range m.st.Outbox {
		if e.ID == og[0].InitOutbox {
			env = e.Payload
		}
	}
	m.mu.Unlock()
	f.off += time.Minute
	fr := f.finOf(f.answer(og[0], env, f.k1, nil))
	if fr == nil {
		t.Fatal("setup: the reconnect at ik1 was not finished")
	}
	if f.p.epochMeta(preID[:]).KeptCut != nil {
		t.Fatal("a kept-line handshake fixed the cut-off")
	}
	f.off += time.Minute
	f.sendUnder(pre, "message.deliver", f.now()) // still taken: no cut-off yet
	early, earlyID := f.sealUnder(pre, "message.deliver", f.now())

	conf, _ := f.sealUnder(fr.Epoch, handshake.TypeConfirm, f.now())
	f.deliverID(conf, f.stJTI, "svc-500")
	if c := f.p.epochMeta(preID[:]).KeptCut; c == nil || c.Msg != "svc-500" {
		t.Fatalf("the kept line's first message did not fix the cut-off: %+v", c)
	}

	f.deliverID(early, f.stJTI, "svc-499") // deposited before the cut-off
	if !f.taken(earlyID) {
		t.Fatal("a message deposited before the cut-off was refused")
	}
	f.off += time.Minute
	late, lateID := f.sealUnder(pre, "message.deliver", f.now())
	refusals := m.peerKeyRefusals
	f.deliverID(late, f.stJTI, "svc-501")
	if f.taken(lateID) || m.peerKeyRefusals != refusals+1 || !f.refusedWith("superseded_epoch") {
		t.Fatal("a message under the epoch from before the split, deposited after the cut-off, was not refused superseded_epoch")
	}
	if f.p.Fork != nil || f.p.Conflict != nil || f.p.suspended() {
		t.Fatal("it suspended the connection")
	}
	// The cut-off never moves.
	conf2, _ := f.sealUnder(fr.Epoch, "message.deliver", f.now())
	f.deliverID(conf2, f.stJTI, "svc-502")
	if c := f.p.epochMeta(preID[:]).KeptCut; c.Msg != "svc-500" {
		t.Fatalf("the cut-off moved to %s", c.Msg)
	}
}

// §6.6 "Epoch history" and "Accepting ctx" (0.100.3): a service
// connection's history records each epoch's signer. At a resolve an entry
// the dropped key signed is marked rejected, and a reconnect or restore
// naming it is refused, even once the epoch's own record is gone; an entry
// without a signer is dropped; one from before the split stays a ctx.
func TestServiceHistoryAtAResolve(t *testing.T) {
	f := newIKL(t, "service")
	m := f.d.m
	kr := rcKey(t, 0x30)
	m.mu.Lock()
	n := len(f.p.History)
	if n == 0 || !bytes.Equal(f.p.History[n-1].Signer, f.ik0()) {
		m.mu.Unlock()
		t.Fatalf("the service history does not record the epoch signer: %+v", f.p.History)
	}
	byKR, unsigned, older := []byte("an epoch kr signed, 16 bytes..."[:16]), []byte("no signer, 16 b."), []byte("ik0 earlier, 16.")
	at := f.now().Add(-time.Hour)
	f.p.History = append([]EpochRecord{
		{ID: older, Activated: at, Superseded: at, Signer: f.ik0()},
		{ID: byKR, Activated: at, Superseded: at, Signer: kr.ik.Public().(ed25519.PublicKey)},
		{ID: unsigned, Activated: at, Superseded: at},
	}, f.p.History...)
	m.mu.Unlock()
	f.resolvedTo1(kr)
	m.mu.Lock()
	defer m.mu.Unlock()
	var got []string
	for _, r := range f.p.History {
		switch {
		case bytes.Equal(r.ID, unsigned):
			t.Fatal("an entry without a signer was kept")
		case bytes.Equal(r.ID, byKR) && !r.Rejected, bytes.Equal(r.ID, older) && r.Rejected:
			t.Fatalf("entry %q marked %v", r.ID, r.Rejected)
		}
		got = append(got, string(r.ID))
	}
	if k, _ := classifyCtx(f.p, handshake.EpochCtx(epochIDOf(byKR)), f.now()); k != ctxNone {
		t.Fatalf("a ctx naming an epoch the dropped key signed: %v, want refused", k)
	}
	// On a restore's replaced line too: refused, not a fork sign.
	f.p.Watch = &ForkWatch{Replaced: [][]byte{byKR}, Until: f.now().Add(time.Hour)}
	if k, _ := classifyCtx(f.p, handshake.EpochCtx(epochIDOf(byKR)), f.now()); k != ctxNone {
		t.Fatalf("a rejected epoch on a replaced line: %v, want refused", k)
	}
	f.p.Watch = nil
	if k, _ := classifyCtx(f.p, handshake.EpochCtx(epochIDOf(older)), f.now()); k != ctxOlder {
		t.Fatalf("a ctx naming an epoch from before the split: %v, want older (%v)", k, got)
	}
}

// §3.4.1 "Epochs at a resolve", the relay-provenance check (0.100.3): Q
// followed P's relay key. A resolve that rejects the key its provenance
// names (signer or ik reached), or finds a followed key without one,
// records a relay fork and answers not_found, changing nothing else; one
// whose provenance is on the kept line resolves. The key taken at connect
// needs none.
func TestResolveChecksTheRelayKeysProvenance(t *testing.T) {
	old, a, b, c2 := rkKey(1), rkKey(2), rkKey(3), rkKey(4)
	for _, c := range []struct {
		name    string
		prov    func(p *Peer)
		keep    ed25519.PrivateKey
		refused bool
	}{
		{"taken at connect", func(*Peer) {}, b, false},
		{"followed under the dropped key", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, Signer: rkPub(a), IK: rkPub(a)}
		}, b, true},
		{"followed under the kept key", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, Signer: rkPub(a), IK: rkPub(c2)}
		}, a, false},
		{"followed under a key from before the split, reaching the dropped one", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, Signer: rkPub(old), IK: rkPub(a)}
		}, b, true},
		{"followed before provenance was kept", func(p *Peer) {
			p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{PK: rkPub(rkKey(0x40))}}}
		}, b, true},
		{"followed under a key reached only through the dropped one", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, Signer: rkPub(old), IK: rkPub(c2)}
		}, b, true},
		{"a provenance without a signer", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, IK: rkPub(c2)}
		}, a, true},
		{"a provenance without an ik", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: p.Relay.PK, Signer: rkPub(a)}
		}, a, true},
		{"a provenance for another key", func(p *Peer) {
			p.RelayProv = &RelayProv{PK: rkPub(rkKey(0x40)), Signer: rkPub(old), IK: rkPub(old)}
		}, b, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			m := f.m
			now := time.Now()
			kem, _ := suite.GeneratePrivateKey()
			ra, _ := handshake.NewRotation(old, a, kem.Public())
			rb, _ := handshake.NewRotation(old, b, kem.Public())
			p := rkPeer(m, "c1", rkKey(0x41))
			rc, _ := handshake.NewRotation(a, c2, kem.Public())
			p.IK, p.Chain = rkPub(c2), []json.RawMessage{ra.Marshal(), rc.Marshal()} // a, then c2 reached only through it
			c.prov(p)
			m.mu.Lock()
			defer m.mu.Unlock()
			if !m.rotationConflict(p, rb, now) || p.Conflict == nil {
				t.Fatal("setup: no identity conflict")
			}
			s := m.session(now)
			s.from = PeerInfo{ID: "app1", Kind: KindApp}
			_, err := m.hRotationResolve(context.Background(), s, testInner(`{"connection_id":"c1","new_ik":"`+b64(rkPub(c.keep))+`"}`))
			if c.refused {
				if err != errNotFound || p.RelayFork == nil || p.Conflict == nil || !bytes.Equal(p.IK, rkPub(c2)) || len(p.Rejected) != 0 {
					t.Fatalf("not refused as a relay fork with nothing else changed: %v", err)
				}
				return
			}
			if err != nil || p.RelayFork != nil || p.Conflict != nil {
				t.Fatalf("not resolved: %v", err)
			}
		})
	}
}

// §3.4.1 "Epochs at a resolve": a kept-line handshake fixes no cut-off,
// P's hs.fin included (P starts the reconnect here); its first message
// after it does.
func TestKeptLineCutOffNotFixedByAnHsFin(t *testing.T) {
	f := newIKL(t, "")
	preID := f.cur.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	for _, og := range f.outgoingFor(handshake.PurposeReconnect) {
		m.mu.Lock()
		m.abandonOutgoing(og.ID, f.now())
		m.mu.Unlock()
	}
	f.off += time.Minute
	res := f.reconnect(preID[:])
	if res == nil {
		t.Fatal("setup: P's reconnect at ik1 was not answered")
	}
	if c := f.p.epochMeta(preID[:]).KeptCut; c != nil {
		t.Fatalf("P's kept-line hs.fin fixed the cut-off: %+v", c)
	}
	f.off += time.Minute
	f.sendUnder(res.Epoch, "message.deliver", f.now())
	if f.p.epochMeta(preID[:]).KeptCut == nil {
		t.Fatal("P's first message after its hs.fin did not fix the cut-off")
	}
}

// keptLine: an epoch whose signer is off the kept line (neither the
// current ik nor an ancestor) fixes no cut-off.
func TestKeptLineOnlyFromTheKeptLine(t *testing.T) {
	f := newIKL(t, "")
	preID := f.cur.ID()
	f.resolvedTo1(rcKey(t, 0x30))
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	off := &EpochMeta{ID: []byte("an epoch off the line, 32 bytes."), Signer: rcKey(t, 0x60).ik.Public().(ed25519.PublicKey)}
	in := &envelope.Inner{Type: "message.deliver"}
	if m.keptLine(f.p, off, in) || f.p.epochMeta(preID[:]).KeptCut != nil {
		t.Fatal("an epoch signed off the kept line fixed the cut-off")
	}
	kept := &EpochMeta{ID: []byte("an epoch on the kept line, 32 b."), Signer: f.ik1()}
	if m.keptLine(f.p, kept, in) || f.p.epochMeta(preID[:]).KeptCut == nil {
		t.Fatal("setup: a kept-line epoch did not fix it")
	}
}
