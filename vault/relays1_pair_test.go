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
	"github.com/vettid/vettid-vault/vms/peerwire"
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
// vault's current key, but between two vaults that moves nothing (0.100.2,
// §3.4.2 RK3, RK17): the vault stays in S1 toward the peer until the peer's
// relay.token.issued, which then runs S2 (both sides rotated).
func TestRelayRK17FollowedUpdateMovesNothing(t *testing.T) {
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
		if sub, _ := tokenSub(p.Standing.Token); sub != m.ownRelaySub() {
			t.Fatal("setup: the update's token does not name Q's current key")
		}
		if !m.inS1(p.ID) {
			t.Fatal("the followed update's token moved Q's key for P (S2)")
		}
		m.storeIssuedTo(p, peerwire.TokenIssuedBody(TokStanding, p.Standing.Token), m.now())
		if m.inS1(p.ID) {
			t.Fatal("P's relay.token.issued for Q's current key did not run S2")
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
		byID := map[string]sigDep{}
		kept := r.log[:0]
		for _, d := range r.log {
			if d.mailbox != mb {
				kept = append(kept, d)
				continue
			}
			pumped++
			id := fmt.Sprintf("any%d", pumped)
			byID[id] = d
			msgs = append(msgs, Message{MsgID: id, Sender: relayauth.EncodeKey(d.signer), JTI: jtiOf(d.token), Payload: d.payload})
		}
		r.log = kept
		r.mu.Unlock()
		if len(msgs) == 0 {
			continue
		}
		fc := &fakeCollector{}
		var c Collector = fc
		if mb != mbs[0] {
			oc := &oneMailboxCollector{mb: mb}
			fc, c = &oc.fakeCollector, oc
		}
		if err := m.ProcessBatch(context.Background(), c, msgs); err != nil {
			t.Fatal(err)
		}
		// As a relay does: a message not acked (rule T's deferral) is given again later.
		fc.mu.Lock()
		acked := map[string]bool{}
		for _, id := range fc.acked {
			acked[id] = true
		}
		fc.mu.Unlock()
		r.mu.Lock()
		for _, msg := range msgs {
			if !acked[msg.MsgID] {
				r.log = append(r.log, byID[msg.MsgID])
			}
		}
		r.mu.Unlock()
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
	for range 4 { // and what the follows bring: the answers, the prompts, relay.token.issued
		deliverAny(t, f, rs, 1, 0)
		deliverAny(t, f, rs, 0, 1)
	}
	bothOutOfS1(t, f)
	for s := range 2 {
		for _, a := range f.m(s).st.Audit {
			if a.Event == "token_unusable" || a.Event == "reconnect_bad_token" || a.Event == "relay_unlinked" {
				t.Fatalf("side %d refused: %s", s, a.Event)
			}
		}
	}
}

// bothOutOfS1 asserts that each side has left S1 toward the other and holds
// a standing token for its own current key from the other.
func bothOutOfS1(t *testing.T, f *r29Fx) {
	t.Helper()
	for s := range 2 {
		f.do(s, func(m *Manager, p *Peer) {
			if m.inS1(p.ID) {
				t.Fatalf("side %d is still in S1 toward the other", s)
			}
			if sub, _ := tokenSub(p.Standing.Token); sub != m.ownRelaySub() {
				t.Fatalf("side %d holds no standing token for its current key", s)
			}
			if !suite.EqualPublic(p.Relay.PK, pubOf(f.m(1-s).keys.relay)) {
				t.Fatalf("side %d did not follow the other", s)
			}
		})
	}
}

// Both sides rotate at once and their updates cross, nothing lost: each
// update carries tokens for the other side's earlier key (it has not
// followed yet), which rule T keeps as that peer's key for it (lead's
// ruling, GC #20678); each follows the other and both leave S1.
func TestRelayS1S2CrossingUpdates(t *testing.T) {
	f, rs := bothRotating(t)
	f.deliver(0, 1, kAny)
	f.deliver(1, 0, kAny)
	rotateSide(t, f, 0)
	rotateSide(t, f, 1)
	deliverAny(t, f, rs, 1, 0) // side 1's update: its tokens name side 0's earlier key
	f.do(0, func(m *Manager, p *Peer) {
		if sub, _ := tokenSub(p.Reconnect.Token); p.Reconnect.Token == "" || sub != m.st.Relay.Recipients[p.ID].KeyFor || !p.RelayAwaitRC.IsZero() {
			t.Fatal("the update's reconnect token for the vault's earlier key was not taken")
		}
	})
	for range 6 {
		deliverAny(t, f, rs, 1, 0)
		deliverAny(t, f, rs, 0, 1)
	}
	bothOutOfS1(t, f)
	for s := range 2 {
		for _, a := range f.sink[s].got {
			if a.Kind == "drop.peer_key" {
				t.Fatalf("side %d refused: %s", s, a.Ref)
			}
		}
	}
}

// Rule U's S2 runs after the update's reconnect token replaced the held
// one: an open reconnect that announced an earlier key is started again at
// the follow, on the new token, not left owed.
func TestRelayS2AtTheFollowedUpdateRestartsTheReconnect(t *testing.T) {
	f, rs := rotatingPair(t)
	var before string
	f.do(0, func(m *Manager, p *Peer) {
		if m.st.Relay.Recipients == nil {
			m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: "an-earlier-key"}
		m.startReconnect(p, f.clk)
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect {
				og.RelaySub, before = "an-earlier-key", og.ID // announced a key the vault no longer holds
			}
		}
		// The reconnect token held names another key (not the current one): a restart on it would wait.
		other := rkKey(0x6e)
		tok, err := relayauth.MintToken(other, relayauth.Claims{Iss: relayauth.MailboxID(rkPub(other)), Sub: relayauth.EncodeKey(rkPub(rkKey(0x6f))),
			Aud: "https://relay.example.org", Iat: f.clk.Add(-time.Minute), Exp: f.clk.Add(100 * 24 * time.Hour), Jti: "rc-other"})
		if err != nil {
			t.Fatal(err)
		}
		p.Reconnect = HeldToken{Token: tok, Exp: f.clk.Add(100 * 24 * time.Hour)}
	})
	if before == "" {
		t.Fatal("setup: no open reconnect")
	}
	rotateP(t, f)
	rs.toQ(t, f) // P's update, with a reconnect token for Q's current key
	f.do(0, func(m *Manager, p *Peer) {
		if m.st.Outgoing[before] != nil {
			t.Fatal("the reconnect announcing the earlier key was not started again at the follow")
		}
		if m.st.Relay.Recipients[p.ID].RestartOwed {
			t.Fatal("the restart was left owed although the update brought a reconnect token for the current key")
		}
	})
}

// A restart owed from an earlier S2 (it waited for a reconnect token for
// the current key) is made at the follow that brings one.
func TestRelayS2OwedRestartMadeAtTheFollow(t *testing.T) {
	f, rs := rotatingPair(t)
	var before string
	f.do(0, func(m *Manager, p *Peer) {
		if m.st.Relay.Recipients == nil {
			m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: m.ownRelaySub(), RestartOwed: true} // S2 was earlier
		m.startReconnect(p, f.clk)
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect {
				og.RelaySub, before = "an-earlier-key", og.ID
			}
		}
	})
	if before == "" {
		t.Fatal("setup: no open reconnect")
	}
	rotateP(t, f)
	rs.toQ(t, f)
	f.do(0, func(m *Manager, p *Peer) {
		if m.st.Outgoing[before] != nil || m.st.Relay.Recipients[p.ID].RestartOwed {
			t.Fatal("the owed restart was not made at the follow")
		}
	})
}

// pLastAuth is side 1's record of when it last heard side 0 (RK13).
func pLastAuth(f *r29Fx) (at time.Time) {
	f.do(1, func(m *Manager, p *Peer) {
		if rec := m.st.Relay.Recipients[p.ID]; rec != nil {
			at = rec.LastAuth
		}
	})
	return at
}

// RK13: a verified hs.resp to P's reconnect counts as hearing Q.
func TestS1ClockHeardAtTheResp(t *testing.T) {
	f, rs := rotatingPair(t)
	rotateP(t, f)
	f.lose(1, 0, kAny)
	rs.mu.Lock()
	rs.log = nil
	rs.mu.Unlock()
	f.do(1, func(m *Manager, p *Peer) {
		m.st.Relay.Recipients[p.ID].LastAuth = time.Time{}
		m.startReconnect(p, f.clk)
	})
	if rs.toQ(t, f) == 0 {
		t.Fatal("setup: P's hs.init did not go")
	}
	if !pLastAuth(f).IsZero() {
		t.Fatal("setup: heard before the answer")
	}
	f.deliver(0, 1, kAny) // Q's hs.resp
	if pLastAuth(f).IsZero() {
		t.Fatal("a verified hs.resp did not count as hearing Q")
	}
}

// RK13: a verified hs.fin to P's answer counts as hearing Q.
func TestS1ClockHeardAtTheFin(t *testing.T) {
	f, rs := rotatingPair(t)
	rotateP(t, f)
	f.lose(1, 0, kAny)
	rs.mu.Lock()
	rs.log = nil
	rs.mu.Unlock()
	oldMB := f.m(1).st.Relay.Old[0].Mailbox
	f.do(1, func(m *Manager, p *Peer) { m.st.Relay.Recipients[p.ID].LastAuth = time.Time{} })
	f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
	if toPOld(t, f, oldMB) == 0 {
		t.Fatal("setup: Q's hs.init did not go")
	}
	if !pLastAuth(f).IsZero() {
		t.Fatal("setup: heard at the hs.init (its signature is checked only at its hs.fin)")
	}
	rs.toQ(t, f)          // P's hs.resp
	f.deliver(0, 1, kAny) // Q's hs.fin, to P's current mailbox
	if pLastAuth(f).IsZero() {
		t.Fatal("a verified hs.fin did not count as hearing Q")
	}
}

// S2's restart after rule U's follow took the update's reconnect token: the
// restart, made at the peer's later relay.token.issued (between two vaults
// the follow moves nothing, §3.4.2 RK17), is deposited on the update's
// reconnect token, issued by the peer's new mailbox, not on one held for
// the mailbox it passed (even one naming the vault's current key).
func TestRelayS2RestartAtTheFollowUsesTheNewMailbox(t *testing.T) {
	f, rs := rotatingPair(t)
	var before string
	f.do(0, func(m *Manager, p *Peer) {
		if m.st.Relay.Recipients == nil {
			m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: "an-earlier-key", S1Since: f.clk, LastAuth: f.clk} // S1 just begun
		m.startReconnect(p, f.clk)
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == p.ID && og.Purpose == handshake.PurposeReconnect {
				og.RelaySub, before = "an-earlier-key", og.ID
			}
		}
		if sub, _ := tokenSub(p.Reconnect.Token); sub != m.ownRelaySub() {
			t.Fatal("setup: the held reconnect token does not name the current key")
		}
	})
	if before == "" {
		t.Fatal("setup: no open reconnect")
	}
	rotateP(t, f)
	var tokens []string
	f.do(0, func(m *Manager, _ *Peer) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if e.Handshake && e.PeerID == "" && e.Token != "" {
				tokens = append(tokens, e.Token) // a reconnect hs.init, on its reconnect token
			}
			return false
		}
	})
	rs.toQ(t, f)
	f.do(0, func(m *Manager, p *Peer) {
		if !m.inS1(p.ID) {
			t.Fatal("the follow moved the key for P (S2)")
		}
		// P's relay.token.issued for Q's current key: S2, and its restart.
		m.storeIssuedTo(p, peerwire.TokenIssuedBody(TokStanding, p.Standing.Token), m.now())
	})
	f.do(0, func(m *Manager, p *Peer) {
		m.opt.Hooks.DropDeposit = nil
		if m.st.Outgoing[before] != nil {
			t.Fatal("setup: not restarted")
		}
		if len(tokens) == 0 {
			t.Fatal("no restart's hs.init was deposited")
		}
		for _, tok := range tokens {
			if c, ok := unverifiedClaims(tok); !ok || c.Iss != p.Relay.Mailbox {
				t.Fatalf("the restart is deposited on a token of %q, not the followed mailbox %q", c.Iss, p.Relay.Mailbox)
			}
		}
	})
}
