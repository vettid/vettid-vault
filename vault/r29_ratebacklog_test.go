package vault

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// A backlog P drains after a lock is not dropped by §7.3's per-peer
// rate limit: Q's 70 notes, deposited while P was locked, are each
// handled once (rotation off).
func TestRateLimitBacklogAfterALock(t *testing.T) {
	w := rpNewWorld(t, 34092, testing.Verbose(), rpModes{})
	const p, q = 0, 1
	w.lock(p)
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.open(p)
	w.unlockCollect(p)
	got := w.f.handledIDs(p)
	missing := 0
	for _, id := range w.sent[q] {
		if got[id] != 1 {
			missing++
		}
	}
	rl := 0
	for _, a := range w.f.m(p).st.Audit {
		if a.Event == "rate_limited" {
			rl++
		}
	}
	if len(w.sent[q]) != 70 || missing != 0 {
		t.Fatalf("sent %d, not handled once %d, rate_limited audits %d", len(w.sent[q]), missing, rl)
	}
}

// The same with Q as the side that was away: its deposits fail while it is
// offline, and its backlog of 70 goes in one go when it is back.
func TestRateLimitBacklogFromTheSenderAway(t *testing.T) {
	w := rpNewWorld(t, 34106, testing.Verbose(), rpModes{})
	const p, q = 0, 1
	w.fail[q] = 1000 // every deposit refused (503) while Q is offline
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.fail[q] = 0
	w.f.advance(time.Minute)
	for i := 0; i < 5; i++ {
		w.pullBoth() // the outbox's retries, now accepted
		w.f.advance(time.Minute)
	}
	for i := 0; i < 10; i++ {
		w.collect(p, 32, false, false, nil)
	}
	got := w.f.handledIDs(p)
	for _, id := range w.sent[q] {
		if got[id] != 1 {
			t.Fatalf("%s handled %d times; sent %d", id, got[id], len(w.sent[q]))
		}
	}
}

// A flood is cut once the bucket is empty, and refills at 60 a minute.
func TestRateLimitFloodBounded(t *testing.T) {
	w := rpNewWorld(t, 34107, false, rpModes{})
	const p, q = 0, 1
	pid := ""
	w.do(p, func(m *Manager, peer *Peer) {
		pid = peer.ID
		m.buckets = map[string]*peerBucket{pid: {msg: 3 * peerBucketCost, rcpt: peerBucketCap, upk: peerBucketCap, at: w.f.clk}}
	})
	for i := 0; i < 5; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.collect(p, 32, false, false, nil)
	got := w.f.handledIDs(p)
	n := 0
	for _, id := range w.sent[q] {
		n += got[id]
	}
	if n != 3 {
		t.Fatalf("handled %d of 5 with a bucket of 3", n)
	}
	rl := 0
	for _, a := range w.f.m(p).st.Audit {
		if a.Event == "rate_limited" {
			rl++
		}
	}
	if rl != 2 {
		t.Fatalf("rate_limited %d, want 2", rl)
	}
	// A minute later the bucket holds 60 again.
	w.f.advance(time.Minute)
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	for i := 0; i < 5; i++ {
		w.collect(p, 32, false, false, nil)
	}
	got = w.f.handledIDs(p)
	n = 0
	for _, id := range w.sent[q][5:] {
		n += got[id]
	}
	if n != PeerBucketRefill {
		t.Fatalf("handled %d of 70 a minute later, want %d", n, PeerBucketRefill)
	}
}

// A copy takes nothing from the bucket: Q's deposit of X is stored as mA
// but its answer is lost, and Q's retry lands as mB, a fresh msg_id with
// the same inner id (§8.2 layer 2). With room for 2, X (mA), its copy
// (mB) and Y are all accounted for: X and Y handled once, nothing dropped.
func TestRateLimitCopyTakesNothing(t *testing.T) {
	w := rpNewWorld(t, 34108, false, rpModes{lost: true})
	const p, q = 0, 1
	w.do(p, func(m *Manager, peer *Peer) {
		m.buckets = map[string]*peerBucket{peer.ID: {msg: 2 * peerBucketCost, rcpt: peerBucketCap, upk: peerBucketCap, at: w.f.clk.Add(time.Hour)}}
	})
	w.fail[q] = 1 // X: stored, its answer lost
	w.exec(rpAction{Op: rpSend, A: q}, nil)
	w.pullBoth()
	for i := 0; i < 48*60 && len(w.q[p]) < 2; i++ { // Q's retry of X lands
		w.f.advance(time.Minute)
		w.pull(q)
	}
	if len(w.q[p]) != 2 {
		t.Fatalf("setup: %d deposits of X waiting, want 2", len(w.q[p]))
	}
	w.exec(rpAction{Op: rpSend, A: q}, nil) // Y
	w.pullBoth()
	for i := 0; i < 3; i++ {
		w.collect(p, 32, false, false, nil)
	}
	got := w.f.handledIDs(p)
	for _, id := range w.sent[q] {
		if got[id] != 1 {
			t.Fatalf("%s handled %d times (a copy took from the bucket?)", id, got[id])
		}
	}
	for _, a := range w.f.m(p).st.Audit {
		if a.Event == "rate_limited" {
			t.Fatal("a message dropped: the copy took from the bucket")
		}
	}
}

// rbDep is a deposit taken from the relay, undelivered.
type rbDep struct {
	payload []byte
	jti     string
}

// rbTake flushes from's deposits to to's mailbox and returns them,
// undelivered.
func rbTake(t *testing.T, from, to *devFixture) []rbDep {
	t.Helper()
	from.m.mu.Lock()
	from.m.flushThenDrain(context.Background())
	from.m.mu.Unlock()
	from.relay.mu.Lock()
	defer from.relay.mu.Unlock()
	toPK := to.m.keys.relay.Public().(ed25519.PublicKey)
	var out []rbDep
	kept := from.relay.deposits[:0]
	for _, dep := range from.relay.deposits {
		if dep.mailbox != to.m.st.Relay.Mailbox {
			kept = append(kept, dep)
			continue
		}
		jti := ""
		if c, err := relayauth.ParseToken(dep.token, toPK); err == nil {
			jti = c.Jti
		}
		out = append(out, rbDep{dep.payload, jti})
	}
	from.relay.deposits = kept
	return out
}

// rbGive delivers payload to to as from's message under msgID: a copy
// with a fresh msg_id, as a retry is (§8.2 layer 2).
func rbGive(t *testing.T, from, to *devFixture, msgID string, d rbDep) {
	t.Helper()
	pk := from.m.keys.relay.Public().(ed25519.PublicKey)
	if err := to.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: msgID, Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload}}); err != nil {
		t.Fatal(err)
	}
}

// rbSetBucket sets b's message bucket for its one connection to n messages.
func rbSetBucket(b *devFixture, n int) {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for id := range b.m.st.Connections {
		b.m.buckets = map[string]*peerBucket{id: {msg: time.Duration(n) * peerBucketCost, rcpt: peerBucketCap, upk: peerBucketCap, at: b.m.now()}}
	}
}

// rbSendUnknown has a send b one message of a type b does not know (b
// answers it unsupported_type, and caches the answer), and returns its
// payload, undelivered.
func rbSendUnknown(t *testing.T, a, b *devFixture) rbDep {
	t.Helper()
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "x.rate.test", []byte(`{}`), a.m.now())
	}
	a.m.mu.Unlock()
	ps := rbTake(t, a, b)
	if len(ps) != 1 {
		t.Fatalf("setup: %d deposits", len(ps))
	}
	return ps[0]
}

func rbAudits(d *devFixture, event string) (refs []string) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for _, a := range d.m.st.Audit {
		if a.Event == event {
			refs = append(refs, a.Ref)
		}
	}
	return refs
}

// §7.3: the answer to a copy, sent again, takes from the bucket of the
// copy's class; past it, the copy is acked and audited, and nothing is
// sent. With room for 3: the message and two copies are answered, three
// more copies are not.
func TestRateLimitResentAnswer(t *testing.T) {
	a, b := firstContact(t, connected)
	payload := rbSendUnknown(t, a, b)
	rbSetBucket(b, 3)
	for i := range 6 {
		rbGive(t, a, b, fmt.Sprintf("copy%d", i), payload)
	}
	if n := len(rbTake(t, b, a)); n != 3 {
		t.Fatalf("%d answers to a message and 5 copies with room for 3, want 3", n)
	}
	if n := len(rbAudits(b, "rate_limited")); n != 3 {
		t.Fatalf("%d rate_limited audits, want 3", n)
	}
}

// §7.3: the bucket is asked before the inner id is recorded, so a message
// dropped past it and sent again once there is room is handled, once; the
// audit names its inner id.
func TestRateLimitDroppedThenResent(t *testing.T) {
	a, b := firstContact(t, connected)
	payload := rbSendUnknown(t, a, b)
	rbSetBucket(b, 0)
	rbGive(t, a, b, "first", payload)
	refs := rbAudits(b, "rate_limited")
	if len(refs) != 1 || refs[0] == "" {
		t.Fatalf("rate_limited audits %q, want one with the inner id", refs)
	}
	if n := len(rbTake(t, b, a)); n != 0 {
		t.Fatalf("a dropped message answered %d times", n)
	}
	rbSetBucket(b, 10)
	rbGive(t, a, b, "again", payload)
	if n := len(rbTake(t, b, a)); n != 1 {
		t.Fatalf("the message sent again with room answered %d times, want once", n)
	}
	key := firstConn(b) + "|" + refs[0]
	b.m.mu.Lock()
	_, seen := b.m.st.SeenInner[key]
	b.m.mu.Unlock()
	if !seen {
		t.Fatal("the inner id of the message handled is not recorded")
	}
}

// §7.3: a removed connection's buckets go with it.
func TestRateBucketGoesWithTheConnection(t *testing.T) {
	a, b := firstContact(t, connected)
	rbGive(t, a, b, "one", rbSendUnknown(t, a, b))
	id := firstConn(b)
	b.m.mu.Lock()
	if b.m.buckets[id] == nil {
		b.m.mu.Unlock()
		t.Fatal("setup: no bucket")
	}
	b.m.removePeer(b.m.st.Connections[id], "", b.m.now())
	_, kept := b.m.buckets[id]
	b.m.mu.Unlock()
	if kept {
		t.Fatal("the bucket outlived its connection")
	}
}

func firstConn(d *devFixture) string {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for id := range d.m.st.Connections {
		return id
	}
	return ""
}

// §7.3: a message refused for its ts takes nothing. b runs 10 minutes
// behind: X, sealed at a's real time, is in b's future (§8.4) and refused;
// Y, sealed with a's clock as far behind, is handled, with room for one.
func TestRateLimitTSRefusedTakesNothing(t *testing.T) {
	a, b := firstContact(t, connected)
	x := rbSendUnknown(t, a, b)
	back := func() time.Time { return time.Now().Add(-10 * time.Minute) }
	a.m.mu.Lock()
	a.m.now = back
	a.m.mu.Unlock()
	y := rbSendUnknown(t, a, b)
	b.m.mu.Lock()
	b.m.now = back
	b.m.mu.Unlock()
	rbSetBucket(b, 1)
	rbGive(t, a, b, "x", x)
	rbGive(t, a, b, "y", y)
	if n := len(rbAudits(b, "stale_or_future")); n != 1 {
		t.Fatalf("%d stale_or_future audits, want X's", n)
	}
	if refs := rbAudits(b, "rate_limited"); len(refs) != 0 {
		t.Fatal("Y dropped: X, refused for its ts, took from the bucket")
	}
	if n := len(rbTake(t, b, a)); n != 1 {
		t.Fatalf("%d answers, want Y's", n)
	}
}

// §7.3: with a connection's message bucket empty, its connection.removed
// still passes (upkeep), and the connection is gone.
func TestRateLimitConnectionRemovedPasses(t *testing.T) {
	a, b := firstContact(t, connected)
	rbSetBucket(b, 0)
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "connection.removed", []byte(`{}`), a.m.now())
	}
	a.m.mu.Unlock()
	pump(t, a, b)
	if firstConn(b) != "" || len(rbAudits(b, "rate_limited")) != 0 {
		t.Fatal("connection.removed did not pass with the message bucket empty")
	}
}

// §7.3: the bucket's limit on a re-sent answer is a connection's: a
// device's copies are answered each time, whatever its bucket.
func TestRateLimitDeviceCopiesAnswered(t *testing.T) {
	d := newDevFixture(t)
	_ = d.responses(t)
	d.m.mu.Lock()
	d.m.buckets = map[string]*peerBucket{d.devPeer.ID: {at: d.m.now()}} // empty
	d.m.mu.Unlock()
	id, _ := envelope.NewULID(time.Now())
	in := &envelope.Inner{ID: id, Type: "x.rate.test", TS: time.Now(), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}}
	for i := range 3 {
		raw, err := d.ep.Seal(in)
		if err != nil {
			t.Fatal(err)
		}
		msg := Message{MsgID: fmt.Sprintf("dc%d", i), Sender: relayauth.EncodeKey(d.devPeer.Relay.PK), Payload: raw}
		if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg}); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	for _, r := range d.responses(t) {
		if r.Re == id {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("a device's request and two copies answered %d times, want 3", n)
	}
}
