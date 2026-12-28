package vault

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// receiptsAt is the kinds of the receipts b deposited for a, by count.
func receiptsAt(t *testing.T, a, b *devFixture) map[string]int {
	t.Helper()
	k := map[string]int{}
	for _, in := range openAt(t, a, srTake(t, b, a)) {
		if in.Type == "message.receipt" {
			_, x := receiptIDKind(in.Body)
			k[x]++
		}
	}
	return k
}

// receiptBody is a delivered receipt for message id, at now.
func receiptBody(id string, now time.Time) []byte {
	return strictjson.NewBuilder().String("message_id", id).String("receipt", "delivered").String("at", envelope.FormatTS(now)).Bytes()
}

// A receipt from memory made while a reconnect is pending waits, and goes
// once the reconnect ends.
func TestReceiptWaitsForAPendingReconnect(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	if b.m.sendWith(p, "message.receipt", receiptBody("01JB2Z6V9K3M4N5P6Q7T000031", now), SendOptions{MemoryOnly: true}, now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	p.Pending = &PendingEpoch{Purpose: handshake.PurposeReconnect}
	b.m.drainOutbox(context.Background())
	n := len(b.m.volatile)
	p.Pending = nil
	b.m.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d waiting behind the reconnect, want 1", n)
	}
	if k := receiptsAt(t, a, b); k["delivered"] != 1 {
		t.Fatalf("after the reconnect: %v, want one delivered", k)
	}
}

// A receipt waiting for the write that stores its message does not age
// out while the write's backoff runs (up to 10 minutes): it goes after the
// write that succeeds.
func TestReceiptWaitsThroughTheWritesBackoff(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	if b.m.sendWith(p, "message.receipt", receiptBody("01JB2Z6V9K3M4N5P6Q7T000032", now), SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	for _, d := range []time.Duration{61 * time.Second, 5 * time.Minute, 10 * time.Minute} {
		b.m.now = func() time.Time { return now.Add(d) }
		b.m.drainOutbox(context.Background()) // the backoff's drains: no write yet
	}
	n := len(b.m.volatile)
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d waiting after 10 minutes of backoff, want 1", n)
	}
	if k := receiptsAt(t, a, b); k["delivered"] != 1 {
		t.Fatalf("after the write: %v, want one delivered", k)
	}
}

// A failed write keeps at most keptMax receipts waiting for the next one.
func TestReceiptsKeptAtAFailedWriteAreBounded(t *testing.T) {
	_, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	for i := range keptMax + 20 {
		id := ulidAt(t, now.Add(time.Duration(i)*time.Millisecond))
		if b.m.sendWith(p, "message.receipt", receiptBody(id, now), SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" {
			t.Fatal("setup: not sent")
		}
	}
	ss.mu.Lock()
	ss.max = 1 // every write refused
	ss.mu.Unlock()
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err == nil {
		t.Fatal("setup: the write went")
	}
	if n := len(b.m.volatile); n > keptMax {
		t.Fatalf("%d kept after a failed write, past %d", n, keptMax)
	}
}
