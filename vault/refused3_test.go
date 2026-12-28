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

// putHook is a relay whose PutBlob calls on first, outside the vault's lock
// (an upload runs without it).
type putHook struct {
	Relay
	on func()
}

func (r *putHook) PutBlob(ctx context.Context, url, mailbox, token string, data []byte) (string, time.Time, error) {
	r.on()
	return r.Relay.PutBlob(ctx, url, mailbox, token, data)
}

// A photo the contact refuses for room while its upload runs is not sent
// when the upload returns; one still sending goes on (the control).
func TestRefusedDuringTheUploadNotSent(t *testing.T) {
	for _, refuse := range []bool{false, true} {
		d := newDevFixture(t)
		id := "01JB2Z6V9K3M4N5P6Q7R8S9TB1"
		var e *AttEntry
		d.withLock(func(m *Manager) {
			m.st.Connections["c1"] = &Peer{ID: "c1", Kind: KindConnection, State: PeerActive,
				Relay: PeerRelay{URL: "https://relay.example.org", Mailbox: "mbox"}, Standing: HeldToken{Token: "v4.public.VEVTVA"}}
			e = &AttEntry{ID: id, Conn: "c1", Msg: "01JB2Z6V9K3M4N5P6Q7R8SPH11", Dir: DirOut, State: AttSending, CW: true,
				Key: make([]byte, 32), Thumb: []byte("thumbnail"), LatePending: true}
			m.st.attach().Entries[id] = e
			m.relay = &putHook{Relay: m.relay, on: func() {
				if refuse {
					d.withLock(func(*Manager) { e.State, e.Reason = AttFailed, ReasonUndelivered })
				}
			}}
			m.attStart(t.Context())
		})
		d.m.deliver(t.Context(), d.m.att, id, []byte("the photo"), false, false)
		d.withLock(func(*Manager) {
			if passed := !e.LatePending; passed == refuse {
				t.Fatalf("refused during the upload %v: went on past the upload's return %v", refuse, passed)
			}
		})
	}
}

// notReady is a feature whose credential is not ready (§3.5.7).
type notReady struct{ outOnly }

func (notReady) CredentialReady() bool  { return false }
func (notReady) CredentialExists() bool { return true }

// No refused receipt for a message the credential check (§3.5.7) would
// refuse anyway; with the credential ready, the same message is refused
// for room and told (the control).
func TestRefusedNotPastTheCredentialCheck(t *testing.T) {
	for _, ready := range []bool{true, false} {
		_, b, _ := sbPair(t, 0)
		b.m.mu.Lock()
		b.m.addFeature(newOutFake())
		if !ready {
			b.m.addFeature(notReady{outOnly{newOutFake()}})
		}
		p, now := b.m.peer(firstConn0(b.m)), b.m.now()
		in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7V000401", Type: "message.deliver", TS: now,
			Body: []byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7W000401","text":"x","sent_at":"` + envelope.FormatTS(now) + `"}`)}
		b.m.sendRefused(p, in, now)
		n := b.m.refusedSent[p.ID]
		b.m.mu.Unlock()
		if told := n == 1; told != ready {
			t.Fatalf("credential ready %v: refused receipt sent %v", ready, told)
		}
	}
}

// A receipt to a contact past its quarter goes from memory (the door's
// path), and still only after the write that stores its message.
func TestReceiptPastTheQuarterWaitsForTheWrite(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.opt.StateLimit = 4 * b.m.size.conn[p.ID]
	if !b.m.connPastQuarter(p.ID) {
		b.m.mu.Unlock()
		t.Fatal("setup: not past the quarter")
	}
	if b.m.sendTo(p, "message.receipt", receiptBody("01JB2Z6V9K3M4N5P6Q7T000041", now), now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	b.m.mu.Unlock()
	if k := receiptsAt(t, a, b); len(k) != 0 {
		t.Fatalf("before any write: %v", k)
	}
	b.m.mu.Lock()
	b.m.opt.StateLimit = 0
	b.m.dirty = true
	err := b.m.persist(context.Background(), false)
	b.m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if k := receiptsAt(t, a, b); k["delivered"] != 1 {
		t.Fatalf("after the write: %v, want one delivered", k)
	}
}
