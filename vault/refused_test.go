package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// msgSink stores a connection's message.deliver as the messaging feature
// does, in that connection's part (ConnSizes), and answers it with a
// delivered receipt.
type msgSink struct {
	sizes map[string]int
	ids   map[string]bool
}

func (f *msgSink) Name() string { return "msgsink" }
func (f *msgSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "message.deliver", From: []string{KindConnection}}}
}
func (f *msgSink) Load(json.RawMessage) error     { return nil }
func (f *msgSink) Save() (json.RawMessage, error) { return json.Marshal(f.ids) }
func (f *msgSink) ConnSizes() map[string]int      { return f.sizes }
func (f *msgSink) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return nil, err
	}
	id, _ := o.String("message_id")
	text, _ := o.String("text")
	if f.sizes == nil {
		f.sizes, f.ids = map[string]int{}, map[string]bool{}
	}
	one, _ := json.Marshal(text)
	f.sizes[s.From().ID] += len(one) + len(id) + 8
	f.ids[id] = true
	return nil, s.SendToConnection(s.From().ID, "message.receipt",
		strictjson.NewBuilder().String("message_id", id).String("receipt", "delivered").String("at", envelope.FormatTS(s.Now())).Bytes())
}

// openAt opens each deposit for to with to's sessions: the inners it can
// read.
func openAt(t *testing.T, to *devFixture, deps []srDep) []*envelope.Inner {
	t.Helper()
	to.m.mu.Lock()
	defer to.m.mu.Unlock()
	var out []*envelope.Inner
	for _, d := range deps {
		env, err := envelope.Parse(d.payload)
		if err != nil {
			continue
		}
		for _, kr := range to.m.sessions {
			if in, _, err := kr.Open(env, to.m.now()); err == nil {
				out = append(out, in)
				break
			}
		}
	}
	return out
}

// refusedPair sends n rounds of 10 message.deliver of size text from a to
// b, b's connection's quarter 48 KiB past what it holds, and returns, per
// round, the receipts b sent back, by message_id and kind, and the ids b
// stored.
func refusedPair(t *testing.T, rounds int) (sent []string, got map[string]string, stored map[string]bool, b *devFixture) {
	t.Helper()
	a, b, ss := sbPair(t, 0)
	sink := &msgSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	conn := b.m.size.conn[firstConn0(b.m)]
	b.m.opt.StateLimit = 4 * (conn + 48<<10)
	if used := b.m.size.used; b.m.opt.StateLimit < used+256<<10 {
		b.m.opt.StateLimit = used + 256<<10
	}
	b.m.mu.Unlock()
	ss.max = ss.last() + b.m.opt.StateLimit
	got = map[string]string{}
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	n := 0
	for round := range rounds {
		sbMinute(b, round)
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			for range 10 {
				n++
				id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", n)
				sent = append(sent, id)
				body := strictjson.NewBuilder().String("message_id", id).String("text", strings.Repeat("a", 2000)).String("sent_at", envelope.FormatTS(a.m.now())).Bytes()
				a.m.sendTo(p, "message.deliver", body, a.m.now())
			}
		}
		a.m.mu.Unlock()
		pending := srTake(t, a, b)
		for try := 0; len(pending) > 0; try++ {
			if try > 50 {
				t.Fatalf("%d messages never acked", len(pending))
			}
			var msgs []Message
			for i, d := range pending {
				msgs = append(msgs, Message{MsgID: fmt.Sprintf("r%d-%d-%d", round, try, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
			}
			c := &fakeCollector{}
			if err := b.m.ProcessBatch(context.Background(), c, msgs); err != nil {
				t.Fatal(err)
			}
			acked := map[string]bool{}
			for _, id := range c.acked {
				acked[id] = true
			}
			var left []srDep
			for i, d := range pending {
				if !acked[msgs[i].MsgID] {
					left = append(left, d)
				}
			}
			pending = left
			for _, in := range openAt(t, a, srTake(t, b, a)) {
				if in.Type != "message.receipt" {
					continue
				}
				id, kind := receiptIDKind(in.Body)
				got[id] = kind
			}
		}
	}
	b.m.mu.Lock()
	stored = map[string]bool{}
	for id := range sink.ids {
		stored[id] = true
	}
	b.m.mu.Unlock()
	return sent, got, stored, b
}

// 0.101.4 §8.3 "A message refused for room": each message.deliver the
// gate drops for room past the connection's quarter is answered with a
// refused receipt; each one stored gets its delivered receipt, also once
// the connection is past its quarter (from memory, not queued).
func TestRefusedAndDeliveredPastTheQuarter(t *testing.T) {
	sent, got, stored, b := refusedPair(t, 12)
	dropped := 0
	for _, id := range sent {
		switch {
		case stored[id]:
			if got[id] != "delivered" {
				t.Errorf("stored %s got %q, want delivered", id, got[id])
			}
		default:
			dropped++
			if got[id] != "refused" {
				t.Errorf("dropped %s got %q, want refused", id, got[id])
			}
		}
	}
	if dropped == 0 || dropped == len(sent) || sbAudits(b, "full") != dropped {
		t.Fatalf("%d of %d dropped (%d audited full): the quarter was not reached, or nothing got in", dropped, len(sent), sbAudits(b, "full"))
	}
	if !b.hasActivity("storage.conversation_full") {
		t.Fatal("setup: the drops were not for the connection's quarter")
	}
}

// At most RefusedPerBatch refused receipts go to a connection in a batch;
// a message the member already has is not refused; and none goes to a
// service connection.
func TestRefusedBounds(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	o := newOutFake()
	o.hasIn = map[string]bool{}
	b.m.addFeature(o)
	p := b.m.peer(firstConn0(b.m))
	now := b.m.now()
	n := 0
	deliver := func() *envelope.Inner {
		n++
		id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7S%06d", n)
		return &envelope.Inner{ID: id, Type: "message.deliver", TS: now, Body: strictjson.NewBuilder().String("message_id", id).String("text", "x").Bytes()}
	}
	for range RefusedPerBatch + 5 {
		b.m.sendRefused(p, deliver(), now)
	}
	if b.m.refusedSent[p.ID] != RefusedPerBatch {
		t.Fatalf("%d refused receipts in one batch, want %d", b.m.refusedSent[p.ID], RefusedPerBatch)
	}
	b.m.refusedSent = nil
	in := deliver()
	o.hasIn[p.ID+"/"+in.ID] = true
	b.m.sendRefused(p, in, now)
	if b.m.refusedSent[p.ID] != 0 {
		t.Fatal("a message the member has was refused")
	}
	in.Type = "message.read"
	o.hasIn = map[string]bool{}
	b.m.sendRefused(p, in, now)
	if b.m.refusedSent[p.ID] != 0 {
		t.Fatal("a type other than a delivery was refused")
	}
	kind := p.PeerKind
	p.PeerKind = "service"
	b.m.sendRefused(p, deliver(), now)
	p.PeerKind = kind
	if b.m.refusedSent[p.ID] != 0 {
		t.Fatal("a service connection was sent a refused receipt")
	}
}

var _ = time.Second

// Past a connection's quarter no receipt is queued to it, but a delivered
// receipt goes from memory instead of not at all (0.101.4 §8.3); a read
// receipt does not go.
func TestDeliveredReceiptPastTheQuarter(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	b.m.opt.StateLimit = 4 * b.m.size.conn[id] // the connection is at its quarter
	if !b.m.connPastQuarter(id) {
		b.m.mu.Unlock()
		t.Fatal("setup: not past the quarter")
	}
	p, now := b.m.peer(id), b.m.now()
	msg := "01JB2Z6V9K3M4N5P6Q7T000001"
	rcpt := func(kind string) []byte {
		return strictjson.NewBuilder().String("message_id", msg).String("receipt", kind).String("at", envelope.FormatTS(now)).Bytes()
	}
	queued := len(b.m.st.Outbox)
	read := b.m.sendWith(p, "message.receipt", rcpt("read"), SendOptions{}, now)
	delivered := b.m.sendWith(p, "message.receipt", rcpt("delivered"), SendOptions{}, now)
	b.m.mu.Unlock()
	if read != "" {
		t.Fatal("a read receipt went to a connection past its quarter")
	}
	if delivered == "" {
		t.Fatal("a delivered receipt past the quarter did not go")
	}
	b.m.mu.Lock()
	if len(b.m.st.Outbox) != queued {
		b.m.mu.Unlock()
		t.Fatal("a receipt was queued to a connection past its quarter")
	}
	b.m.mu.Unlock()
	kinds := map[string]bool{}
	for _, in := range openAt(t, a, srTake(t, b, a)) {
		if in.Type == "message.receipt" {
			_, k := receiptIDKind(in.Body)
			kinds[k] = true
		}
	}
	if !kinds["delivered"] || kinds["read"] {
		t.Fatalf("receipts deposited: %v; want delivered only", kinds)
	}
}

// Codex-Test's order case (0.101.4 §8.3): at a batch's end the seen door
// is asked before the computed case, so that a pause it makes ends its
// contact's waiting message (not_delivered) before anything is told
// not_confirmed: the feed and the chat say the same.
func TestBatchOutcomesAfterTheSeenDoor(t *testing.T) {
	f, o := outFx(t)
	f.rotate(1)
	f.settle()
	e, _ := textMsg(f, o, false)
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
	p.Seen = []json.RawMessage{p.Chain[len(p.Chain)-1]}
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1
	q.rotationConflict(p, r, f.clk) // its seen door pauses the contact at the next settle
	q.openedAt = f.clk.Add(-time.Hour)
	const mb = "outcome-order-mailbox"
	mc := &multiCollector{parts: []*collectPart{{mailbox: mb, main: true, short: true}}, from: map[string]*collectPart{},
		now: func() time.Time { return f.clk }, stopped: func(string) bool { return false }, given: func(string, []string) {}}
	old := q.collector
	q.collector = mc
	defer func() { q.collector = old }()
	if q.shortAt == nil {
		q.shortAt = map[string]time.Time{}
	}
	q.shortAt[mb] = f.clk.Add(-10 * time.Second)
	o.calls = nil
	q.batchOutcomes(mc, f.clk)
	if p.Fork == nil || !e.Done {
		t.Fatalf("setup: paused %v, message ended %v", p.Fork != nil, e.Done)
	}
	ended, confirm := slices.Index(o.calls, "ended"), slices.Index(o.calls, "confirm")
	if ended < 0 || confirm >= 0 && confirm < ended {
		t.Fatalf("calls %v: the pause's end did not come before the computed case", o.calls)
	}
}

// noteRetiredCapped: the retired epochs a keyring dropped at its cap are
// counted at the write in one audit row that names no contact (§7.5).
func TestRetiredCappedNoted(t *testing.T) {
	f := newR29Fx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	base := q.sessions[f.id[0]].Current().Export()
	kr := &handshake.Keyring{}
	for i := range handshake.MaxRetired + 3 {
		st := base
		st.ID = append([]byte(nil), base.ID...)
		st.ID[0] ^= byte(i + 1)
		e, err := handshake.ImportEpoch(st)
		if err != nil {
			t.Fatal(err)
		}
		kr.Activate(e, f.clk)
	}
	q.sessions["capped-test"] = kr
	defer delete(q.sessions, "capped-test")
	n := len(q.st.Audit)
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	var rows []AuditEntry
	for _, a := range q.st.Audit[n:] {
		if a.Event == "retired_epoch_capped" {
			rows = append(rows, a)
		}
	}
	if len(rows) != 1 || rows[0].Ref != "2" || rows[0].PeerID != "" {
		t.Fatalf("retired_epoch_capped rows %+v, want one with ref 2 and no contact", rows)
	}
}

// A refused receipt for the member's own photo makes it failed
// (undelivered), treated as unconfirmed: a later stored status still makes
// it delivered (0.101.4 §8.3, §10.5.1). A delivered photo is left alone.
func TestRefusedPhoto(t *testing.T) {
	f, _ := outFx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	msg := "01JB2Z6V9K3M4N5P6Q7R8SPH01"
	e := &AttEntry{ID: "att-refused", Conn: p.ID, Msg: msg, Dir: DirOut, State: AttSending, DeliverAt: f.clk}
	q.st.attach().Entries[e.ID] = e
	body := func(kind string) []byte {
		return strictjson.NewBuilder().String("message_id", msg).String("receipt", kind).String("at", envelope.FormatTS(f.clk)).Bytes()
	}
	q.outcomeReceipt(p, "message.receipt", body("refused"), f.clk)
	if e.State != AttFailed || e.Reason != ReasonUndelivered {
		t.Fatalf("photo %s/%s, want failed/undelivered", e.State, e.Reason)
	}
	q.outcomeReceipt(p, TypeAttStatus, strictjson.NewBuilder().String("message_id", msg).String("status", StatusStored).String("at", envelope.FormatTS(f.clk)).Bytes(), f.clk)
	if e.State != AttDelivered {
		t.Fatalf("a stored status after refused left the photo %s", e.State)
	}
	q.outcomeReceipt(p, "message.receipt", body("refused"), f.clk)
	if e.State != AttDelivered {
		t.Fatal("a refused receipt changed a delivered photo")
	}
}
