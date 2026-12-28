package vault

import (
	"context"
	"strings"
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

// growthFake reports a fixed growth for one connection (ConnGrower).
type growthFake struct {
	outOnly
	conn string
	n    int
}

func (g *growthFake) ConnGrowth() map[string]int { return map[string]int{g.conn: g.n} }

// What a feature reports its connection's part can still gain is counted
// in the measure as if stored: in the quarter's check, the contact's share
// of content and the vault's use, each by exactly that much.
func TestMeasureCountsReportedGrowth(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	id := firstConn0(b.m)
	g := &growthFake{outOnly: outOnly{newOutFake()}, conn: id}
	b.m.addFeature(g)
	measure := func(n int) (conn, contact, used int) {
		g.n = n
		b.m.dirty = true
		if err := b.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		return b.m.size.conn[id], b.m.acctContact(id), b.m.stateUsed()
	}
	c0, k0, u0 := measure(0)
	c1, k1, u1 := measure(5000)
	if c1-c0 != 5000 || k1-k0 != 5000 || u1-u0 != 5000 {
		t.Fatalf("growth 5000 counted: quarter's measure %+d, contact's share %+d, use %+d", c1-c0, k1-k0, u1-u0)
	}
}

// A receipt released by a write after a long backoff with no drain in
// between still gets its minute from that write: held behind a pending
// reconnect at the write, it goes when the reconnect ends.
func TestReceiptMinuteFromTheReleasingWrite(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	if b.m.sendWith(p, "message.receipt", receiptBody("01JB2Z6V9K3M4N5P6Q7T000051", now), SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	later := now.Add(10 * time.Minute) // the backoff, no drain
	b.m.now = func() time.Time { return later }
	p.Pending = &PendingEpoch{Purpose: handshake.PurposeReconnect}
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.drainOutbox(context.Background()) // still behind the reconnect, just after the write
	n := len(b.m.volatile)
	p.Pending = nil
	b.m.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d waiting behind the reconnect after the write, want 1", n)
	}
	if k := receiptsAt(t, a, b); k["delivered"] != 1 {
		t.Fatalf("after the reconnect: %v, want one delivered", k)
	}
}

// The unlock's trim compares stored bytes with the limit: what features
// report can still grow is not stored, and no mark is dropped for it.
func TestUnlockTrimIgnoresGrowth(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	id := firstConn0(b.m)
	b.m.addFeature(&growthFake{outOnly: outOnly{newOutFake()}, conn: id, n: 200 << 10})
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	marks := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs)
	if marks == 0 {
		t.Fatal("setup: no marks")
	}
	b.m.opt.StateLimit = b.m.stateUsed() - b.m.acct.grows + 1000
	b.m.stateTrimAtUnlock()
	if n := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs); n != marks {
		t.Fatalf("%d of %d marks dropped for growth that is not stored", marks-n, marks)
	}
}

// Growth reported for a connection the vault no longer has is not counted.
func TestMeasureSkipsGrowthOfARemovedConnection(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	g := &growthFake{outOnly: outOnly{newOutFake()}, conn: "01JB2Z6V9K3M4N5P6Q7R8SGONE"}
	b.m.addFeature(g)
	measure := func(n int) int {
		g.n = n
		b.m.dirty = true
		if err := b.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		return b.m.stateUsed()
	}
	if u0, u1 := measure(0), measure(5000); u1 != u0 {
		t.Fatalf("a removed connection's growth counted: use %+d", u1-u0)
	}
}

// The door's own path (§7.5, §8.3): the whole limit is full while the
// contact is below its quarter. The delivered receipt the door does not
// take waits for the write that stores its message, and goes after it.
func TestReceiptAtTheFullLimitWaitsForTheWrite(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.opt.StateLimit = b.m.stateUsed()
	if b.m.connPastQuarter(p.ID) {
		b.m.mu.Unlock()
		t.Fatal("setup: the contact past its quarter")
	}
	if b.m.sendTo(p, "message.receipt", receiptBody("01JB2Z6V9K3M4N5P6Q7T000042", now), now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	b.m.mu.Unlock()
	if k := receiptsAt(t, a, b); len(k) != 0 {
		t.Fatalf("before the write: %v", k)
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

// §7.5: a member's send the door refuses for room answers limit storage,
// as ConnectionRoom does, and queues nothing; a send refused for another
// reason (here a relay conflict) keeps its own error. The contact's share
// of content is set 2,000 bytes below its quarter while its part is below
// it: no realistic vault gets there, since the part holds the share.
func TestDoorRefusalForRoomIsALimit(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	c := firstConn0(b.m)
	p := b.m.peer(c)
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q := b.m.stateLimit() / 4
	b.m.acct.measured.contact[c] = q - 2000
	if b.m.connPastQuarter(c) {
		t.Fatal("setup: the part at its quarter")
	}
	open := func() int {
		n := 0
		for _, e := range b.m.st.Outbox {
			if !e.Done {
				n++
			}
		}
		return n
	}
	q0, a0 := open(), len(b.m.st.Audit)
	body := []byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7T000043","text":"` + strings.Repeat("x", 4096) + `","sent_at":"2026-12-28T05:00:00.000Z"}`)
	err := managerHost{b.m}.SendToConnection(c, "message.deliver", body, b.m.now())
	if !IsLimit(err) || !strings.Contains(string(err.(*HandlerError).Body), `"storage"`) {
		t.Fatalf("answered %v, want limit storage", err)
	}
	if open() != q0 || len(b.m.st.Audit) != a0+1 {
		t.Fatalf("queued %d (was %d), audits %d (was %d)", open(), q0, len(b.m.st.Audit), a0)
	}
	b.m.acct.measured.contact[c] = 0
	p.RelayConflict = &RelayConflict{}
	if err := (managerHost{b.m}).SendToConnection(c, "message.deliver", body, b.m.now()); err != ErrNoSession {
		t.Fatalf("a relay conflict answered %v, want its own error", err)
	}
}
