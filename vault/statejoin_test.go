package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// The seen door pauses a contact at the write and a waiting member
// message ends there: its outcome is stored in the same write.
func TestStatePauseEndOutcomeSameWrite(t *testing.T) {
	f, o := outFx(t)
	f.rotate(1)
	f.settle()
	e, id := textMsg(f, o, false)
	q := f.m(0)
	pk := f.d[1].m.keys.ik
	_, np, _ := ed25519.GenerateKey(rand.Reader)
	r, err := handshake.NewRotation(pk, np, f.d[1].m.keys.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	if len(p.Chain) == 0 {
		t.Fatal("setup: no link")
	}
	p.Seen = []json.RawMessage{p.Chain[len(p.Chain)-1]}
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	q.rotationConflict(p, r, f.clk)
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	t.Logf("paused %v entry done %v audits %v", p.Fork != nil, e.Done, auditedIn(q, "undelivered_suspended"))
	t.Logf("after the write: dirty %v, ends in memory %d, stored outcomes %v (%s)", q.dirty, len(q.outcomeEnds), o.ended, id)
	if p.Fork == nil || !e.Done {
		t.Fatal("setup")
	}
	if len(q.outcomeEnds) != 0 || len(o.ended) != 1 {
		t.Errorf("the ended message's outcome is not in the write that stores its end")
	}
}

func joinBucket(b *devFixture) (msg, rcpt, upk int, id string) {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for id, k := range b.m.buckets {
		return int(k.msg / peerBucketCost), int(k.rcpt / peerBucketCost), int(k.upk / peerBucketCost), id
	}
	return -1, -1, -1, ""
}

// The state's gate holds messages back (on the estimate, behind one held
// back, a withdrawal waiting): each gives its bucket's token back; once
// there is room, each gets in with exactly one token.
func TestStateGateRefundsTheBucket(t *testing.T) {
	a, b, _ := sbPair(t, 1<<20)
	b.m.mu.Lock()
	b.m.addFeature(&revokeSink{held: map[string]bool{}})
	fixed := b.m.now()
	b.m.now = func() time.Time { return fixed }
	b.m.mu.Unlock()
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		for _, typ := range []string{"x.budget", "x.budget", "data.revoked", "message.receipt", "relay.mailbox.closed"} {
			a.m.sendTo(p, typ, []byte(`{"grant_id":"g"}`), a.m.now())
		}
	}
	a.m.mu.Unlock()
	deps := srTake(t, a, b)
	if len(deps) != 5 {
		t.Fatalf("deposits %d", len(deps))
	}
	pk := relayauth.EncodeKey(a.m.keys.relay.Public().(ed25519.PublicKey))
	give := func(tag string, is ...int) (acked []int) {
		var ms []Message
		for _, i := range is {
			ms = append(ms, Message{MsgID: fmt.Sprintf("%s-%d", tag, i), Sender: pk, JTI: deps[i].jti, Payload: deps[i].payload})
		}
		c := &fakeCollector{}
		if err := b.m.ProcessBatch(context.Background(), c, ms); err != nil {
			t.Fatal(err)
		}
		for _, id := range c.acked {
			var i int
			fmt.Sscanf(id, tag+"-%d", &i)
			acked = append(acked, i)
		}
		return acked
	}
	b.m.mu.Lock()
	for id := range b.m.st.Connections {
		b.m.buckets = map[string]*peerBucket{id: {msg: 3 * peerBucketCost, rcpt: 1 * peerBucketCost, upk: 1 * peerBucketCost, at: fixed}}
	}
	b.m.mu.Unlock()
	for round := 0; round < 4; round++ {
		b.m.mu.Lock()
		b.m.size.grown = 4 << 20
		b.m.mu.Unlock()
		ack := give("r", 0, 1, 2, 3, 4)
		m, r, u, _ := joinBucket(b)
		t.Logf("round %d: acked %v bucket %d %d %d", round, ack, m, r, u)
		if len(ack) != 0 || m != 3 || r != 1 || u != 1 {
			t.Errorf("round %d: not all held back with their tokens", round)
		}
	}
	ack := give("s", 0, 1, 2, 3, 4)
	m, r, u, _ := joinBucket(b)
	t.Logf("room: acked %v bucket %d %d %d", ack, m, r, u)
	if len(ack) != 5 || m != 0 || r != 0 || u != 0 || sbAudits(b, "rate_limited") != 0 {
		t.Errorf("not all in with exactly their tokens")
	}
}
