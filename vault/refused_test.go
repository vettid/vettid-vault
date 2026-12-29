package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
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
	sent, hist, stored, b, _ := refusedPairEach(t, rounds, nil)
	got = map[string]string{}
	for id, kinds := range hist {
		got[id] = kinds[len(kinds)-1]
	}
	return sent, got, stored, b
}

// refusedPairEach is refusedPair with every receipt of each message, in
// order, and how many deposits b held back (left unacked) on the way;
// before each batch, each(b) runs under b's lock.
func refusedPairEach(t *testing.T, rounds int, each func(b *devFixture)) (sent []string, hist map[string][]string, stored map[string]bool, b *devFixture, heldBack int) {
	t.Helper()
	a, b, ss := sbPair(t, 0)
	sink := &msgSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.addFeature(outOnly{newOutFake()}) // the handler's checks, with no types of its own
	conn := b.m.size.conn[firstConn0(b.m)]
	b.m.opt.StateLimit = 4 * (conn + 48<<10)
	if used := b.m.size.used; b.m.opt.StateLimit < used+256<<10 {
		b.m.opt.StateLimit = used + 256<<10
	}
	b.m.mu.Unlock()
	ss.max = ss.last() + b.m.opt.StateLimit
	hist = map[string][]string{}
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
			if each != nil {
				b.m.mu.Lock()
				each(b)
				b.m.mu.Unlock()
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
			heldBack += len(left)
			pending = left
			for _, in := range openAt(t, a, srTake(t, b, a)) {
				if in.Type != "message.receipt" {
					continue
				}
				id, kind := receiptIDKind(in.Body)
				hist[id] = append(hist[id], kind)
			}
		}
	}
	b.m.mu.Lock()
	stored = map[string]bool{}
	for id := range sink.ids {
		stored[id] = true
	}
	b.m.mu.Unlock()
	return sent, hist, stored, b, heldBack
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
		return &envelope.Inner{ID: id, Type: "message.deliver", TS: now, Body: strictjson.NewBuilder().String("message_id", id).String("text", "x").String("sent_at", envelope.FormatTS(now)).Bytes()}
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
	b.m.dirty = true // the batch's write that stores the message comes first
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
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

// A message that does not read as one the messaging feature would take
// is never answered refused: no sent_at, no text, a text past 16 KiB, a
// type the vault does not take.
func TestRefusedNotForMalformed(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	o := newOutFake()
	b.m.addFeature(o)
	p := b.m.peer(firstConn0(b.m))
	now := b.m.now()
	at := envelope.FormatTS(now)
	ok := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7V000009", Type: "message.deliver", TS: now,
		Body: []byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7W000009","text":"x","sent_at":"` + at + `"}`)}
	b.m.sendRefused(p, ok, now)
	if b.m.refusedSent[p.ID] != 1 {
		t.Fatal("setup: a well-formed delivery was not refused")
	}
	b.m.refusedSent = nil
	for i, c := range []struct{ typ, body string }{
		{"message.deliver", `{"message_id":"01JB2Z6V9K3M4N5P6Q7W000001","text":"x"}`},
		{"message.deliver", `{"message_id":"01JB2Z6V9K3M4N5P6Q7W000002","text":"","sent_at":"` + at + `"}`},
		{"message.deliver", `{"message_id":"01JB2Z6V9K3M4N5P6Q7W000003","text":"` + strings.Repeat("a", 16*1024+1) + `","sent_at":"` + at + `"}`},
		{"message.deliver", `{"message_id":"not-an-id","text":"x","sent_at":"` + at + `"}`},
		{"message.attachment.deliver", `{"message_id":"01JB2Z6V9K3M4N5P6Q7W000005","sent_at":"` + at + `"}`},
		// Well formed, but a type the vault does not take here (nothing
		// registers it in this fixture): unsupported_type, not refused.
		{"message.attachment.deliver", `{"message_id":"01JB2Z6V9K3M4N5P6Q7W000006","sent_at":"` + at + `","attachment":{}}`},
	} {
		b.m.sendRefused(p, &envelope.Inner{ID: fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7V%06d", i), Type: c.typ, TS: now, Body: []byte(c.body)}, now)
		if b.m.refusedSent[p.ID] != 0 {
			t.Fatalf("case %d (%s): a malformed message was refused", i, c.typ)
		}
	}
}

// A refused text message is told once, as message.not_delivered, unless
// it was told already; an end of it noted for the settle goes.
func TestRefusedToldOnce(t *testing.T) {
	f, o := outFx(t)
	_, id := textMsg(f, o, false)
	body := strictjson.NewBuilder().String("message_id", id).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(0, func(m *Manager, p *Peer) {
		m.outcomeEnds = append(m.outcomeEnds, outcomeEnding{peer: p.ID, msg: id})
		o.refuse = true
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		for _, x := range m.outcomeEnds {
			if x.peer == p.ID && x.msg == id {
				t.Fatal("an end noted for the settle stays after refused")
			}
		}
		if !o.told[p.ID+"/"+id] {
			t.Fatal("the refused message is not marked told")
		}
	})
	n := 0
	for _, a := range f.sink[0].got {
		if a.Kind == NoticeNotDelivered && a.Ref == id && a.Feed {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d message.not_delivered items for the refused message, want 1", n)
	}
	_, id2 := textMsg(f, o, false)
	body2 := strictjson.NewBuilder().String("message_id", id2).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(0, func(m *Manager, p *Peer) {
		o.told[p.ID+"/"+id2] = true // told already (not confirmed)
		m.outcomeReceipt(p, "message.receipt", body2, f.clk)
	})
	for _, a := range f.sink[0].got {
		if a.Kind == NoticeNotDelivered && a.Ref == id2 {
			t.Fatal("a message told already was told again")
		}
	}
}

// A message the member deleted since still has its kept copies ended by a
// refused receipt, quietly: nothing of it reaches the contact again.
func TestRefusedEndsADeletedMessagesCopies(t *testing.T) {
	f, o := outFx(t)
	_, id := textMsg(f, o, false)
	body := strictjson.NewBuilder().String("message_id", id).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes()
	f.do(0, func(m *Manager, p *Peer) {
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: "kept-deleted", MessageID: id, Type: "message.deliver", Deleted: true, Mailbox: "old"})
		o.refuse = false // the member deleted it: the feature has none
		m.outcomeReceipt(p, "message.receipt", body, f.clk)
		for _, k := range p.Keep.Entries {
			if k.MessageID == id {
				t.Fatal("a deleted message's kept copy stays after refused")
			}
		}
	})
	for _, a := range f.sink[0].got {
		if a.Kind == NoticeNotDelivered && a.Ref == id {
			t.Fatal("a deleted message was told")
		}
	}
}

// A photo already told failed(unconfirmed) becomes failed(undelivered)
// without a second feed item.
func TestRefusedUnconfirmedPhotoNotToldAgain(t *testing.T) {
	f, _ := outFx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	msg := "01JB2Z6V9K3M4N5P6Q7R8SPH02"
	e := &AttEntry{ID: "att-unconfirmed", Conn: p.ID, Msg: msg, Dir: DirOut, State: AttFailed, Reason: ReasonUnconfirmed, SentAt: f.clk}
	q.st.attach().Entries[e.ID] = e
	n := len(f.sink[0].got)
	q.outcomeReceipt(p, "message.receipt", strictjson.NewBuilder().String("message_id", msg).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes(), f.clk)
	if e.Reason != ReasonUndelivered {
		t.Fatalf("reason %s, want undelivered", e.Reason)
	}
	for _, a := range f.sink[0].got[n:] {
		if a.Kind == "message.attachment_failed" && a.Feed {
			t.Fatal("a second feed item for a photo told already")
		}
	}
}

// A photo whose re-deposit waits for an upload: refused ends the wait
// before the photo fails, so no copy of it is sealed again without its
// blob.
func TestRefusedPhotoRedepositNotSentAgain(t *testing.T) {
	f, _ := outFx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	msg := "01JB2Z6V9K3M4N5P6Q7R8SPH03"
	e := &AttEntry{ID: "att-redeposit", Conn: p.ID, Msg: msg, Dir: DirOut, State: AttSending, SentAt: f.clk, Redeposit: "kept-inner", Owed: true}
	q.st.attach().Entries[e.ID] = e
	n := len(q.st.Outbox)
	q.outcomeReceipt(p, "message.receipt", strictjson.NewBuilder().String("message_id", msg).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes(), f.clk)
	if e.State != AttFailed || e.Reason != ReasonUndelivered || e.Redeposit != "" {
		t.Fatalf("photo %s/%s, redeposit %q", e.State, e.Reason, e.Redeposit)
	}
	for _, o := range q.st.Outbox[n:] {
		if !o.Done && o.PeerID == p.ID {
			t.Fatalf("a copy was queued after refused: %s", o.Type)
		}
	}
}

// While the state's writes fail (a refused write's backoff), a message
// taken in that brings its connection to its quarter gets no delivered
// receipt before a write stored it; after one does, it gets it.
func TestDeliveredFromMemoryWaitsForTheWrite(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	sink := &msgSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	id := firstConn0(b.m)
	b.m.mu.Unlock()
	send := func(n int) (string, []srDep) {
		mid := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7X%06d", n)
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			a.m.sendTo(p, "message.deliver", strictjson.NewBuilder().String("message_id", mid).String("text", strings.Repeat("a", 2000)).String("sent_at", envelope.FormatTS(a.m.now())).Bytes(), a.m.now())
		}
		a.m.mu.Unlock()
		return mid, srTake(t, a, b)
	}
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	run := func(tag string, ds []srDep) (int, error) {
		var msgs []Message
		for i, d := range ds {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("%s-%d", tag, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
		}
		c := &fakeCollector{}
		err := b.m.ProcessBatch(context.Background(), c, msgs)
		return len(c.acked), err
	}
	// The store refuses every write from here on.
	ss.mu.Lock()
	ss.max = 1
	ss.mu.Unlock()
	b.m.mu.Lock()
	b.m.dirty = true // any other change of the member's
	b.m.mu.Unlock()
	if _, err := run("one", nil); err == nil {
		t.Fatal("setup: the write went")
	}
	stored := ss.last()
	// The next message is admitted within the quarter; with it the
	// connection is at its quarter.
	mid, d2 := send(2)
	b.m.mu.Lock()
	b.m.nextWriteTry = b.m.now().Add(time.Hour)
	cost := b.m.stateInCost(d2[0].payload) + b.m.keptCost(strings.Repeat("0", 26), "message.deliver") // the door takes its kept id too
	b.m.opt.StateLimit = 4 * (b.m.size.conn[id] + b.m.size.connGrown[id] + cost)
	b.relay.mu.Lock()
	b.relay.deposits = nil
	b.relay.mu.Unlock()
	b.m.mu.Unlock()
	acked, err := run("two", d2)
	if !errors.Is(err, errUnsavedWait) {
		t.Fatalf("setup: %v", err)
	}
	b.relay.mu.Lock()
	deps := append([]stubDeposit(nil), b.relay.deposits...)
	b.relay.mu.Unlock()
	var ds []srDep
	for _, d := range deps {
		ds = append(ds, srDep{payload: d.payload})
	}
	for _, in := range openAt(t, a, ds) {
		if in.Type == "message.receipt" {
			i, k := receiptIDKind(in.Body)
			if i == mid && k == "delivered" {
				t.Fatal("delivered went out before any write stored the message")
			}
		}
	}
	// Once a write stores the message, its delivered receipt goes.
	ss.mu.Lock()
	ss.max = 0
	ss.mu.Unlock()
	b.m.mu.Lock()
	b.m.nextWriteTry = time.Time{}
	b.m.dirty = true
	b.m.mu.Unlock()
	if _, err := run("three", nil); err != nil {
		t.Fatalf("a write after the backoff: %v", err)
	}
	after := srTake(t, b, a)
	got := false
	for _, in := range openAt(t, a, after) {
		if i, k := receiptIDKind(in.Body); in.Type == "message.receipt" && i == mid && k == "delivered" {
			got = true
		}
	}
	if !got {
		t.Fatalf("the delivered receipt did not go after the write (acked %d, stored %d)", acked, stored)
	}
}

// A photo whose message has a delivered or read receipt does not take
// refused; a repeat of a photo's refusal, after a missing made it sending
// again, changes nothing: the new upload goes on, and the member is not
// told twice.
func TestRefusedPhotoReceiptAndRepeat(t *testing.T) {
	f, o := outFx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	refused := func(msg string) {
		q.outcomeReceipt(p, "message.receipt", strictjson.NewBuilder().String("message_id", msg).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes(), f.clk)
	}
	got := "01JB2Z6V9K3M4N5P6Q7R8SPH05"
	e := &AttEntry{ID: "att-got", Conn: p.ID, Msg: got, Dir: DirOut, State: AttSending, SentAt: f.clk}
	q.st.attach().Entries[e.ID] = e
	o.receipted = map[string]bool{p.ID + "/" + got: true}
	refused(got)
	if e.State != AttSending {
		t.Fatalf("a photo with a delivered receipt took refused: %s/%s", e.State, e.Reason)
	}
	msg := "01JB2Z6V9K3M4N5P6Q7R8SPH06"
	r := &AttEntry{ID: "att-again", Conn: p.ID, Msg: msg, Dir: DirOut, State: AttSending, SentAt: f.clk}
	q.st.attach().Entries[r.ID] = r
	refused(msg)
	if r.State != AttFailed || r.RefusedAt.IsZero() {
		t.Fatalf("setup: %s, refused at %v", r.State, r.RefusedAt)
	}
	r.State, r.Reason, r.Owed = AttSending, "", true // a missing made it sending again, its upload owed
	n := len(f.sink[0].got)
	refused(msg)
	if r.State != AttSending || !r.Owed {
		t.Fatalf("a repeat of the refusal ended the new upload: %s owed %v", r.State, r.Owed)
	}
	for _, a := range f.sink[0].got[n:] {
		if a.Feed {
			t.Fatalf("a repeat told the member again: %s", a.Kind)
		}
	}
}

// The whole limit full, the connection far below its quarter: a delivered
// receipt the door does not take goes from memory after the write, once;
// a read does not.
func TestDeliveredWhenTheVaultIsFull(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	b.m.opt.StateLimit = b.m.stateUsed()
	p, now := b.m.peer(id), b.m.now()
	if b.m.connPastQuarter(id) {
		b.m.mu.Unlock()
		t.Skip("setup: past the quarter too")
	}
	rc := func(k string) []byte {
		return strictjson.NewBuilder().String("message_id", "01JB2Z6V9K3M4N5P6Q7T000009").String("receipt", k).String("at", envelope.FormatTS(now)).Bytes()
	}
	n := len(b.m.st.Outbox)
	d, r := b.m.sendTo(p, "message.receipt", rc("delivered"), now), b.m.sendTo(p, "message.receipt", rc("read"), now)
	queued := len(b.m.st.Outbox) - n
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	kinds := map[string]int{}
	for _, in := range openAt(t, a, srTake(t, b, a)) {
		_, k := receiptIDKind(in.Body)
		kinds[k]++
	}
	if d == "" || r != "" || queued != 0 || kinds["delivered"] != 1 || kinds["read"] != 0 {
		t.Fatalf("delivered %q read %q queued %d kinds %v", d, r, queued, kinds)
	}
}

// outOnly is an outFake that registers no types: the outcomes beside
// another feature that takes the messages.
type outOnly struct{ *outFake }

func (outOnly) Name() string      { return "outonly" }
func (outOnly) Types() []TypeSpec { return nil }

// Only what the handlers would take: a delivery with re set (an answer)
// and an attachment view the handler does not take are not refused; a
// refused receipt whose at does not read is not taken.
func TestRefusedHandlersChecks(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	o := newOutFake()
	b.m.addFeature(o)
	p := b.m.peer(firstConn0(b.m))
	now := b.m.now()
	at := envelope.FormatTS(now)
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7V000101", Type: "message.deliver", TS: now, Re: "01JB2Z6V9K3M4N5P6Q7V000100",
		Body: []byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7W000101","text":"x","sent_at":"` + at + `"}`)}
	b.m.sendRefused(p, in, now)
	if b.m.refusedSent[p.ID] != 0 {
		b.m.mu.Unlock()
		t.Fatal("an answer (re set) was refused")
	}
	b.m.mu.Unlock()

	f, fo := outFx(t)
	_, id := textMsg(f, fo, false)
	f.do(0, func(m *Manager, p *Peer) {
		fo.refuse = true
		m.outcomeReceipt(p, "message.receipt", []byte(`{"message_id":"`+id+`","receipt":"refused","at":"yesterday"}`), f.clk)
		if len(fo.refused) != 0 {
			t.Fatal("a refused receipt whose at does not read was taken")
		}
	})
}

// A receipt from memory is checked again at the deposit: none goes to a
// suspended contact; one waits while a reconnect is pending.
func TestMemoryReceiptCheckedAtDeposit(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	p, now := b.m.peer(id), b.m.now()
	body := strictjson.NewBuilder().String("message_id", "01JB2Z6V9K3M4N5P6Q7T000011").String("receipt", "delivered").String("at", envelope.FormatTS(now)).Bytes()
	if b.m.sendWith(p, "message.receipt", body, SendOptions{MemoryOnly: true}, now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	p.Fork = &ForkSuspension{Reason: "storage", At: now} // suspended before the drain
	b.m.mu.Unlock()
	if n := len(openAt(t, a, srTake(t, b, a))); n != 0 {
		t.Fatalf("%d deposits to a suspended contact", n)
	}
}

// The gate counts a sent message's later outcome bytes at its admission
// (0.101.4 §8.3, §7.5): a message.send costs OutcomeMessageBytes more than
// another request of the same size.
func TestOutcomeBytesCountedAtAdmission(t *testing.T) {
	_, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	dev := b.devPeer
	body := []byte(`{"connection_id":"c","text":"x"}`)
	cost := func(typ string) int {
		in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7V000201", Type: typ, TS: b.m.now(), Body: body}
		b.m.gateCharge = 0
		if v, _, _ := b.m.stateGate(dev, in, body, true, false); v != gateAdmit {
			t.Fatalf("%s not admitted", typ)
		}
		return b.m.gateCharge
	}
	send, other := cost("message.send"), cost("message.list")
	if send-other != OutcomeMessageBytes {
		t.Fatalf("message.send charged %d, another request %d: want %d more", send, other, OutcomeMessageBytes)
	}
}

// A message the gate holds back to come again is never answered refused:
// none that is stored in the end was refused before (Fable's run).
func TestRefusedNeverForAHeldBackMessage(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	sink := &msgSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.addFeature(outOnly{newOutFake()})
	conn := b.m.size.conn[firstConn0(b.m)]
	b.m.opt.StateLimit = 4 * (conn + 48<<10)
	if used := b.m.size.used; b.m.opt.StateLimit < used+256<<10 {
		b.m.opt.StateLimit = used + 256<<10
	}
	b.m.mu.Unlock()
	ss.max = ss.last() + b.m.opt.StateLimit
	hist := map[string][]string{}
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	n, heldBack := 0, 0
	var sent []string
	for round := range 12 {
		sbMinute(b, round)
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			for range 10 {
				n++
				id := "01JB2Z6V9K3M4N5P6Q7R" + strings.Repeat("0", 6-len(strconv.Itoa(n))) + strconv.Itoa(n)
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
				msgs = append(msgs, Message{MsgID: "h" + strconv.Itoa(round) + "-" + strconv.Itoa(try) + "-" + strconv.Itoa(i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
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
			heldBack += len(left)
			pending = left
			for _, in := range openAt(t, a, srTake(t, b, a)) {
				if in.Type == "message.receipt" {
					id, kind := receiptIDKind(in.Body)
					hist[id] = append(hist[id], kind)
				}
			}
		}
	}
	if heldBack == 0 {
		t.Skip("setup: nothing was held back")
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	both := 0
	for _, id := range sent {
		h := strings.Join(hist[id], ",")
		if sink.ids[id] && strings.Contains(h, "refused") {
			both++
		}
	}
	if both > 0 {
		t.Fatalf("%d messages were answered refused and then stored", both)
	}
}

// A photo takes refused only within RefusedLate of its deadline (its
// sent_at plus ConfirmWindow) when no copy of it is open.
func TestRefusedPhotoWindow(t *testing.T) {
	f, _ := outFx(t)
	q := f.m(0)
	q.mu.Lock()
	defer q.mu.Unlock()
	p := q.st.Connections[f.id[0]]
	old := f.clk.Add(-ConfirmWindow - RefusedLate - time.Hour)
	late := &AttEntry{ID: "att-late", Conn: p.ID, Msg: "01JB2Z6V9K3M4N5P6Q7R8SPH07", Dir: DirOut, State: AttSending, SentAt: old}
	recent := &AttEntry{ID: "att-recent", Conn: p.ID, Msg: "01JB2Z6V9K3M4N5P6Q7R8SPH08", Dir: DirOut, State: AttSending, SentAt: old.Add(2 * time.Hour)}
	q.st.attach().Entries[late.ID], q.st.attach().Entries[recent.ID] = late, recent
	for _, e := range []*AttEntry{late, recent} {
		q.outcomeReceipt(p, "message.receipt", strictjson.NewBuilder().String("message_id", e.Msg).String("receipt", "refused").String("at", envelope.FormatTS(f.clk)).Bytes(), f.clk)
	}
	if late.State != AttSending {
		t.Fatal("a photo past its window took refused")
	}
	if recent.State != AttFailed || recent.Reason != ReasonUndelivered {
		t.Fatalf("a photo within its window: %s/%s", recent.State, recent.Reason)
	}
}

// A photo the contact refused while its upload ran is not sent after all
// (attUploadWanted, the check at the upload's return); one still sending,
// or failed unconfirmed, is; a missing after the refusal makes it sending
// again.
func TestRefusedPhotoUploadReturnsNotSent(t *testing.T) {
	for _, c := range []struct {
		state, reason string
		want          bool
	}{
		{AttSending, "", true},
		{AttFailed, ReasonUnconfirmed, true},
		{AttFailed, ReasonUndelivered, false},
		{AttFailed, ReasonRefused, false},
		{AttDelivered, "", false},
	} {
		if got := attUploadWanted(&AttEntry{State: c.state, Reason: c.reason}); got != c.want {
			t.Fatalf("%s/%s: upload wanted %v, want %v", c.state, c.reason, got, c.want)
		}
	}
}

// A receipt from memory made before a write that fails waits for the next
// write that succeeds, and goes then; a refused receipt waits for the write
// as a delivered one does.
func TestMemoryReceiptAcrossAFailedWrite(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	p, now := b.m.peer(id), b.m.now()
	rc := func(msg, kind string) []byte {
		return strictjson.NewBuilder().String("message_id", msg).String("receipt", kind).String("at", envelope.FormatTS(now)).Bytes()
	}
	if b.m.sendWith(p, "message.receipt", rc("01JB2Z6V9K3M4N5P6Q7T000021", "delivered"), SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" ||
		b.m.sendWith(p, "message.receipt", rc("01JB2Z6V9K3M4N5P6Q7T000022", "refused"), SendOptions{MemoryOnly: true, AfterWrite: true}, now) == "" {
		b.m.mu.Unlock()
		t.Fatal("setup: not sent")
	}
	ss.mu.Lock()
	ss.max = 1 // every write refused
	ss.mu.Unlock()
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err == nil {
		b.m.mu.Unlock()
		t.Fatal("setup: the write went")
	}
	b.m.mu.Unlock()
	if n := len(openAt(t, a, srTake(t, b, a))); n != 0 {
		t.Fatalf("%d receipts went before any write stored what they acknowledge", n)
	}
	ss.mu.Lock()
	ss.max = 0
	ss.mu.Unlock()
	b.m.mu.Lock()
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	kinds := map[string]int{}
	for _, in := range openAt(t, a, srTake(t, b, a)) {
		_, k := receiptIDKind(in.Body)
		kinds[k]++
	}
	if kinds["delivered"] != 1 || kinds["refused"] != 1 {
		t.Fatalf("after the write that succeeded: %v, want one delivered and one refused", kinds)
	}
}

// A refusal is History's message.refused, not a drop.
func TestRefusedInHistory(t *testing.T) {
	if k := auditKind("message_refused_for_room"); k != "message.refused" {
		t.Fatalf("auditKind %q", k)
	}
}

// The refused receipt sendRefused makes waits for the write that stores
// the drop, as a delivered one does: it does not go before one.
func TestRefusedReceiptWaitsForTheWrite(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	b.m.addFeature(newOutFake())
	p, now := b.m.peer(firstConn0(b.m)), b.m.now()
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7V000301", Type: "message.deliver", TS: now,
		Body: []byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7W000301","text":"x","sent_at":"` + envelope.FormatTS(now) + `"}`)}
	b.m.sendRefused(p, in, now)
	if b.m.refusedSent[p.ID] != 1 {
		b.m.mu.Unlock()
		t.Fatal("setup: not refused")
	}
	b.m.dirty = false // no write since
	b.m.mu.Unlock()
	if n := len(openAt(t, a, srTake(t, b, a))); n != 0 {
		t.Fatalf("%d deposits before the write that stores the drop", n)
	}
}
