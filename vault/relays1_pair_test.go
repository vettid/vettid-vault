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
