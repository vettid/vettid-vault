package vault

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The rotating side in a real pair (VAULT-MESSAGING §3.4.1 S1, S2): side 1
// (P) rotates its relay key; side 0 (Q, rotation on) follows its update and
// sends relay.token.issued for the new key. Until that token arrives P's
// note to Q waits (S1); after it, it goes with the new key and Q handles it.

// sigDep is one deposit with the key that signed it.
type sigDep struct {
	signer         ed25519.PublicKey
	mailbox, token string
	payload        []byte
}

// pairRelay is a relay that can rotate (rotRelay) and logs each deposit
// with its signing key, so that the pair's delivery names the right sender.
type pairRelay struct {
	*rotRelay
	mu  *sync.Mutex
	log *[]sigDep
}

func (r *pairRelay) Deposit(ctx context.Context, url, mailbox, token string, payload []byte) (string, error) {
	r.mu.Lock()
	*r.log = append(*r.log, sigDep{pubOf(r.key), mailbox, token, append([]byte(nil), payload...)})
	r.mu.Unlock()
	return r.rotRelay.Deposit(ctx, url, mailbox, token, payload)
}

func (r *pairRelay) WithKey(k ed25519.PrivateKey) Relay {
	return &pairRelay{rotRelay: &rotRelay{stubRelay: r.stubRelay, key: k, w: r.w}, mu: r.mu, log: r.log}
}

type rotatingSide struct {
	mu  sync.Mutex
	log []sigDep
	w   *rotWorld
}

// rotatingPair is rkPair with side 1 on a relay that can rotate, rotation
// on at both sides, and every peer advertising relay_follow.
func rotatingPair(t *testing.T) (*r29Fx, *rotatingSide) {
	t.Helper()
	f := rkPair(t)
	rs := &rotatingSide{w: newRotWorld()}
	rs.w.now = func() time.Time { return f.clk }
	f.do(1, func(m *Manager, _ *Peer) {
		m.opt.RelayKeyRotation, m.opt.RelayKeyRotationUnfinished = true, true
		m.opt.Relay = func(base string, key ed25519.PrivateKey) Relay {
			return &pairRelay{rotRelay: &rotRelay{stubRelay: &stubRelay{base: base, key: key, now: func() time.Time { return f.clk }}, key: key, w: rs.w},
				mu: &rs.mu, log: &rs.log}
		}
		m.relay = m.opt.Relay(m.st.Relay.URL, m.keys.relay)
		rs.w.live[m.st.Relay.Mailbox] = true
		followAll(m)
	})
	f.do(0, func(m *Manager, _ *Peer) { followAll(m) })
	return f, rs
}

// toQ delivers side 1's deposits to side 0's mailbox, each with the key
// that signed it as the sender, in one batch.
func (rs *rotatingSide) toQ(t *testing.T, f *r29Fx) int {
	t.Helper()
	f.do(1, func(*Manager, *Peer) {}) // flush and drain
	q := f.m(0)
	q.mu.Lock()
	mb, qpk := q.st.Relay.Mailbox, pubOf(q.keys.relay)
	q.mu.Unlock()
	rs.mu.Lock()
	var msgs []Message
	kept := rs.log[:0]
	for _, d := range rs.log {
		if d.mailbox != mb {
			kept = append(kept, d)
			continue
		}
		jti := ""
		if c, err := relayauth.ParseToken(d.token, qpk); err == nil {
			jti = c.Jti
		}
		pumped++
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("rot%d", pumped), Sender: relayauth.EncodeKey(d.signer), JTI: jti, Payload: d.payload})
	}
	rs.log = kept
	rs.mu.Unlock()
	if len(msgs) > 0 {
		if err := q.ProcessBatch(context.Background(), &fakeCollector{}, msgs); err != nil {
			t.Fatal(err)
		}
	}
	return len(msgs)
}

func TestRelayS1S2InARealPair(t *testing.T) {
	f, rs := rotatingPair(t)
	f.deliver(1, 0, kAny) // anything still queued from the pairing
	oldPK := pubOf(f.m(1).keys.relay)
	f.do(1, func(m *Manager, _ *Peer) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		m.relayKeyStep(context.Background(), false)
	})
	var keyFor, cur string
	f.do(1, func(m *Manager, p *Peer) {
		if m.st.Relay.Pending != nil || suite.EqualPublic(pubOf(m.keys.relay), oldPK) {
			t.Fatal("setup: side 1's relay key did not rotate")
		}
		keyFor, cur = m.st.Relay.Recipients[p.ID].KeyFor, m.ownRelaySub()
		m.sendTo(p, "test.note", []byte(`{"n":"in-s1"}`), f.clk)
	})
	if keyFor == cur {
		t.Fatal("setup: Q's key for P is already the current key")
	}
	if rs.toQ(t, f) == 0 {
		t.Fatal("nothing went to Q in S1")
	}
	if slices.Contains(f.got[0], `{"n":"in-s1"}`) {
		t.Fatal("P's note went to Q in S1")
	}
	if !suite.EqualPublic(f.p(0).Relay.PK, pubOf(f.m(1).keys.relay)) {
		t.Fatal("Q did not follow P's update")
	}
	f.deliver(0, 1, kAny) // Q's relay.token.issued for P's new key
	f.do(1, func(m *Manager, p *Peer) {
		if m.inS1(p.ID) {
			t.Fatal("Q's token for the new key did not end S1")
		}
	})
	rs.toQ(t, f)
	if !slices.Contains(f.got[0], `{"n":"in-s1"}`) {
		t.Fatalf("P's note did not reach Q after S2: %v", f.got[0])
	}
	// Nothing P sent after S2 was refused for its relay key: a handshake
	// that waited in S1 announces the key it is deposited with.
	for _, a := range f.m(0).st.Audit {
		if a.Event == "rekey_rejected" || a.Event == "reconnect_rejected" {
			t.Fatalf("Q refused P's %s after S2", a.Event)
		}
	}
}

// rotateP makes side 1's relay-key rotation in a rotating pair and returns
// its old key.
func rotateP(t *testing.T, f *r29Fx) ed25519.PublicKey {
	t.Helper()
	f.deliver(1, 0, kAny)
	oldPK := pubOf(f.m(1).keys.relay)
	f.do(1, func(m *Manager, _ *Peer) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		m.relayKeyStep(context.Background(), false)
		if m.st.Relay.Pending != nil || suite.EqualPublic(pubOf(m.keys.relay), oldPK) {
			t.Fatal("setup: side 1's relay key did not rotate")
		}
	})
	return oldPK
}

// RK8: during S1, Q's reconnect is answered by P with the hs.resp deposited
// on the carried token, which names P's old key; it announces P's current
// key with the link, so Q follows it at the hs.resp and the reconnect
// completes.
func TestRK8RespInARealPair(t *testing.T) {
	f, rs := rotatingPair(t)
	rotateP(t, f)
	f.lose(1, 0, kAny) // the update is lost: only the reconnect can tell Q
	rs.mu.Lock()
	rs.log = nil
	rs.mu.Unlock()
	oldMB := f.m(1).st.Relay.Old[0].Mailbox
	f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
	if toPOld(t, f, oldMB) == 0 {
		t.Fatal("Q's reconnect hs.init did not go to P's old mailbox")
	}
	if rs.toQ(t, f) == 0 {
		t.Fatal("P's hs.resp did not go in S1")
	}
	if !suite.EqualPublic(f.p(0).Relay.PK, pubOf(f.m(1).keys.relay)) {
		t.Fatal("Q did not follow the hs.resp's links to P's current key")
	}
	for _, a := range f.m(0).st.Audit {
		if a.Event == "reconnect_refused" || a.Event == "relay_unlinked" {
			t.Fatalf("Q refused: %s", a.Event)
		}
	}
}

// RK8: during S1, P's own reconnect hs.init, deposited on Q's reconnect
// token for P's old key, announces the current key with the link; Q
// answers it and follows at the hs.fin.
func TestRK8InitInARealPair(t *testing.T) {
	f, rs := rotatingPair(t)
	rotateP(t, f)
	f.lose(1, 0, kAny)
	rs.mu.Lock()
	rs.log = nil
	rs.mu.Unlock()
	f.do(1, func(m *Manager, p *Peer) {
		if !m.inS1(p.ID) {
			t.Fatal("setup: P is not in S1 toward Q")
		}
		m.startReconnect(p, f.clk)
	})
	if rs.toQ(t, f) == 0 {
		t.Fatal("P's hs.init did not go in S1")
	}
	f.deliver(0, 1, kAny) // Q's hs.resp
	rs.toQ(t, f)          // P's hs.fin
	if !suite.EqualPublic(f.p(0).Relay.PK, pubOf(f.m(1).keys.relay)) {
		t.Fatal("Q did not follow the hs.init's links at the hs.fin")
	}
	for _, a := range f.m(0).st.Audit {
		if a.Event == "reconnect_refused" || a.Event == "relay_unlinked" || a.Event == "superseded_relay" {
			t.Fatalf("Q refused: %s", a.Event)
		}
	}
}

// Rule U's follow of the peer's update takes the token it carries for the
// vault's current key: when the vault is itself in S1 toward that peer,
// that is S2 (both sides rotated).
func TestRelayS2AtTheFollowedUpdate(t *testing.T) {
	f, rs := rotatingPair(t)
	f.do(0, func(m *Manager, p *Peer) {
		// Q is in S1 toward P from a rotation of its own (its record of
		// P's key for it names a key it no longer uses as current).
		if m.st.Relay.Recipients == nil {
			m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: "an-earlier-key"}
	})
	rotateP(t, f)
	rs.toQ(t, f) // P's update, its token naming Q's current key
	f.do(0, func(m *Manager, p *Peer) {
		if !suite.EqualPublic(p.Relay.PK, pubOf(f.m(1).keys.relay)) {
			t.Fatal("setup: Q did not follow")
		}
		if m.inS1(p.ID) {
			t.Fatal("the followed update's token for Q's current key did not run S2")
		}
	})
}

// toPOld delivers side 0's deposits to side 1's mailbox mb (an old one P
// still collects) in one batch, collected from that mailbox.
func toPOld(t *testing.T, f *r29Fx, mb string) int {
	t.Helper()
	f.do(0, func(*Manager, *Peer) {})
	from, to := f.d[0], f.m(1)
	fromPK := pubOf(from.m.keys.relay)
	var msgs []Message
	from.relay.mu.Lock()
	kept := from.relay.deposits[:0]
	for _, dep := range from.relay.deposits {
		if dep.mailbox != mb {
			kept = append(kept, dep)
			continue
		}
		pumped++
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("old%d", pumped), Sender: relayauth.EncodeKey(fromPK), Payload: dep.payload})
	}
	from.relay.deposits = kept
	from.relay.mu.Unlock()
	if len(msgs) > 0 {
		if err := to.ProcessBatch(context.Background(), &oneMailboxCollector{mb: mb}, msgs); err != nil {
			t.Fatal(err)
		}
	}
	return len(msgs)
}

// bothRotating makes both sides of a rotating pair rotate-capable, each
// logging its deposits with the key that signed them.
func bothRotating(t *testing.T) (*r29Fx, [2]*rotatingSide) {
	t.Helper()
	f, rs1 := rotatingPair(t)
	rs0 := &rotatingSide{w: newRotWorld()}
	rs0.w.now = func() time.Time { return f.clk }
	f.do(0, func(m *Manager, _ *Peer) {
		m.opt.RelayKeyRotationUnfinished = true
		m.opt.Relay = func(base string, key ed25519.PrivateKey) Relay {
			return &pairRelay{rotRelay: &rotRelay{stubRelay: &stubRelay{base: base, key: key, now: func() time.Time { return f.clk }}, key: key, w: rs0.w},
				mu: &rs0.mu, log: &rs0.log}
		}
		m.relay = m.opt.Relay(m.st.Relay.URL, m.keys.relay)
		rs0.w.live[m.st.Relay.Mailbox] = true
	})
	return f, [2]*rotatingSide{rs0, rs1}
}

// rotateSide rotates side s's relay key.
func rotateSide(t *testing.T, f *r29Fx, s int) {
	t.Helper()
	old := pubOf(f.m(s).keys.relay)
	f.do(s, func(m *Manager, _ *Peer) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		m.relayKeyStep(context.Background(), false)
		if m.st.Relay.Pending != nil || suite.EqualPublic(pubOf(m.keys.relay), old) {
			t.Fatalf("setup: side %d's relay key did not rotate", s)
		}
	})
}

// deliverAny moves side from's logged deposits to any mailbox of side to's
// (current or old), each with its signer, one batch per mailbox.
func deliverAny(t *testing.T, f *r29Fx, rs [2]*rotatingSide, from, to int) int {
	t.Helper()
	f.do(from, func(*Manager, *Peer) {})
	m := f.m(to)
	m.mu.Lock()
	mbs := []string{m.st.Relay.Mailbox}
	for _, o := range m.st.Relay.Old {
		mbs = append(mbs, o.Mailbox)
	}
	keys := []ed25519.PublicKey{pubOf(m.keys.relay)}
	for _, k := range m.keys.oldRelay {
		keys = append(keys, pubOf(k))
	}
	m.mu.Unlock()
	jtiOf := func(tok string) string {
		for _, k := range keys {
			if c, err := relayauth.ParseToken(tok, k); err == nil {
				return c.Jti
			}
		}
		return ""
	}
	n := 0
	for _, mb := range mbs {
		r := rs[from]
		r.mu.Lock()
		var msgs []Message
		kept := r.log[:0]
		for _, d := range r.log {
			if d.mailbox != mb {
				kept = append(kept, d)
				continue
			}
			pumped++
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("any%d", pumped), Sender: relayauth.EncodeKey(d.signer), JTI: jtiOf(d.token), Payload: d.payload})
		}
		r.log = kept
		r.mu.Unlock()
		if len(msgs) == 0 {
			continue
		}
		var c Collector = &fakeCollector{}
		if mb != mbs[0] {
			c = &oneMailboxCollector{mb: mb}
		}
		if err := m.ProcessBatch(context.Background(), c, msgs); err != nil {
			t.Fatal(err)
		}
		n += len(msgs)
	}
	return n
}

// RK8 with both sides rotated and both updates lost: P's reconnect (links
// from its old key) reaches Q's old mailbox, Q answers with links from its
// own old key, each side's tokens naming the other's old key; the hs.fin
// completes it and each side follows the other.
func TestRK8BothSidesRotated(t *testing.T) {
	f, rs := bothRotating(t)
	f.deliver(0, 1, kAny)
	f.deliver(1, 0, kAny)
	rotateSide(t, f, 0)
	rotateSide(t, f, 1)
	for s := range 2 {
		f.do(s, func(*Manager, *Peer) {}) // drain: the updates are deposited
		rs[s].mu.Lock()
		rs[s].log = nil // and lost
		rs[s].mu.Unlock()
		f.lose(s, 1-s, kAny)
	}
	f.do(1, func(m *Manager, p *Peer) {
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect {
				return // the second write's restart is open already
			}
		}
		m.startReconnect(p, f.clk)
	})
	for range 4 { // hs.init, hs.resp, hs.fin and what follows
		deliverAny(t, f, rs, 1, 0)
		deliverAny(t, f, rs, 0, 1)
	}
	if !suite.EqualPublic(f.p(0).Relay.PK, pubOf(f.m(1).keys.relay)) {
		t.Fatal("Q did not follow P")
	}
	if !suite.EqualPublic(f.p(1).Relay.PK, pubOf(f.m(0).keys.relay)) {
		t.Fatal("P did not follow Q")
	}
	for s := range 2 {
		for _, a := range f.m(s).st.Audit {
			if a.Event == "token_unusable" || a.Event == "reconnect_bad_token" || a.Event == "relay_unlinked" {
				t.Fatalf("side %d refused: %s", s, a.Event)
			}
		}
	}
}
