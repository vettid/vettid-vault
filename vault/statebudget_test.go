package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// sbSend has a send b n messages of a type b does not know (each answered
// unsupported_type, its answer kept, §8.2) in one batch, and returns the
// batch's error and its collector.
func sbSend(t *testing.T, a, b *devFixture, n int, tag string) (*fakeCollector, error) {
	t.Helper()
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		for range n {
			a.m.sendTo(p, "x.budget", []byte(`{}`), a.m.now())
		}
	}
	a.m.mu.Unlock()
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	var msgs []Message
	for i, d := range srTake(t, a, b) {
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("%s-%d", tag, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
	}
	c := &fakeCollector{}
	return c, b.m.ProcessBatch(context.Background(), c, msgs)
}

// sbSendAll is sbSend with the relay's redelivery: what the batch left
// unacked (held back on the estimate, §7.5) comes again in the next, until
// every message is acked, handled or dropped.
func sbSendAll(t *testing.T, a, b *devFixture, n int, tag string) error {
	return sbSendText(t, a, b, n, 0, tag)
}

// sbSendText is sbSendAll with stored text: text bytes a message, sent as
// x.deliver to the deliverSink (added on b's first use), or x.budget when
// text is 0.
func sbSendText(t *testing.T, a, b *devFixture, n, text int, tag string) error {
	t.Helper()
	typ, body := "x.budget", []byte(`{}`)
	if text > 0 {
		b.m.mu.Lock()
		if b.m.registry["x.deliver"] == nil {
			b.m.addFeature(&connSink{})
		}
		b.m.mu.Unlock()
		typ = "x.deliver"
		body, _ = json.Marshal(map[string]string{"text": strings.Repeat("a", text)})
	}
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		for range n {
			a.m.sendTo(p, typ, body, a.m.now())
		}
	}
	a.m.mu.Unlock()
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	pending := srTake(t, a, b)
	for round := 0; len(pending) > 0; round++ {
		if round > 50 {
			t.Fatalf("%d messages never acked", len(pending))
		}
		var msgs []Message
		for i, d := range pending {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("%s-%d-%d", tag, round, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
		}
		c := &fakeCollector{}
		if err := b.m.ProcessBatch(context.Background(), c, msgs); err != nil {
			return err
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
	}
	return nil
}

// sbMinute moves b's clock a minute on (round minutes from now), so that
// main's per-peer rate limit (60 a minute) lets each round's messages in.
func sbMinute(b *devFixture, round int) {
	b.m.mu.Lock()
	b.m.now = func() time.Time { return time.Now().Add(time.Duration(round+1) * time.Minute) }
	b.m.mu.Unlock()
}

// sbPair is a connected pair whose b stores through a store that refuses
// a state past max (0: no limit), with b's state limit set to limit.
func sbPair(t *testing.T, limit int) (a, b *devFixture, ss *sizeStore) {
	t.Helper()
	a, b = firstContact(t, connected)
	sinkOf(b) // records the activities from here on
	ss = &sizeStore{Store: b.store}
	b.m.mu.Lock()
	b.m.opt.Store = ss
	b.m.opt.StateLimit = limit
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	return a, b, ss
}

func sbAudits(d *devFixture, event string) int {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	n := 0
	for _, e := range d.m.st.Audit {
		if e.Event == event {
			n++
		}
	}
	return n
}

// §7.5: one connection may hold at most a quarter of the limit. Past it,
// its messages are dropped (drop.full, no dedupe mark), the member is told
// for that connection, and every write is stored.
func TestStateLimitConnectionQuarter(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	conn := b.m.size.conn[firstConn0(b.m)]
	used := b.m.size.used
	b.m.opt.StateLimit = 4 * (conn + 48<<10) // the quarter: 48 KiB more for this connection
	if b.m.opt.StateLimit < used+256<<10 {
		b.m.opt.StateLimit = used + 256<<10 // and the whole limit far off
	}
	b.m.mu.Unlock()
	ss.max = ss.last() + b.m.opt.StateLimit
	handled := 0
	for round := range 40 {
		sbMinute(b, round)
		if err := sbSendText(t, a, b, 10, 2000, fmt.Sprintf("q%d", round)); err != nil {
			t.Fatalf("a write refused: %v", err)
		}
		handled += 10
		srTake(t, b, a)
	}
	full := sbAudits(b, "full")
	if full == 0 || full == handled {
		t.Fatalf("%d of %d dropped past the quarter", full, handled)
	}
	if len(ss.refused) != 0 {
		t.Fatalf("%d writes refused", len(ss.refused))
	}
	if !b.hasActivity("storage.conversation_full") || b.hasActivity("storage.full") {
		t.Fatal("the member was not told of the conversation (or was told the vault is full)")
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	// Its audit rows count in its part too, and are bounded by AuditMax,
	// not by the quarter (a drop writes one): set apart here.
	id := firstConn0(b.m)
	audit := 0
	for _, a := range b.m.st.Audit {
		if a.PeerID == id {
			audit += len(a.Event) + len(a.PeerID) + len(a.Ref) + 80
		}
	}
	if q := b.m.size.conn[id] - audit; q > b.m.opt.StateLimit/4 {
		t.Fatalf("the connection holds %d besides its audit rows, past its quarter %d", q, b.m.opt.StateLimit/4)
	}
	t.Logf("%d of %d messages dropped past the quarter; no write refused", full, handled)
}

// §7.5: past the whole limit, a connection's messages are dropped and the
// member is told the vault is full; the writes are stored.
func TestStateLimitWhole(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	b.m.addFeature(&deliverSink{}) // stored text counted in the whole state, not in a connection's part
	lim := b.m.size.used + 96<<10
	b.m.opt.StateLimit = lim
	b.m.mu.Unlock()
	ss.max = ss.last() + 2*lim
	for round := range 20 {
		sbMinute(b, round)
		if err := sbSendText(t, a, b, 10, 2000, fmt.Sprintf("w%d", round)); err != nil {
			t.Fatalf("a write refused: %v", err)
		}
		srTake(t, b, a)
	}
	if sbAudits(b, "full") == 0 || !b.hasActivity("storage.full") {
		t.Fatal("nothing dropped past the limit, or the member not told")
	}
	if len(ss.refused) != 0 {
		t.Fatalf("%d writes refused", len(ss.refused))
	}
}

func TestStateRemovalForgetsMarks(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	if _, err := sbSend(t, a, b, 3, "r"); err != nil {
		t.Fatal(err)
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	id := firstConn0(b.m)
	marks := func() (n int) {
		for k := range b.m.st.SeenInner {
			if len(k) > len(id) && k[:len(id)+1] == id+"|" {
				n++
			}
		}
		for k := range b.m.st.Responses {
			if len(k) > len(id) && k[:len(id)+1] == id+"|" {
				n++
			}
		}
		return n
	}
	if marks() == 0 {
		t.Fatal("setup: no marks")
	}
	b.m.removePeer(b.m.st.Connections[id], "", b.m.now())
	if n := marks(); n != 0 {
		t.Fatalf("%d marks outlived the connection", n)
	}
}

// §7.5 "At the unlock": past the limit once what expired is gone, the kept
// answers go; the dedupe marks stay.
func TestStateTrimAtUnlock(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	if _, err := sbSend(t, a, b, 5, "u"); err != nil {
		t.Fatal(err)
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	marks, answers := len(b.m.st.SeenInner), len(b.m.st.Responses)
	if answers == 0 {
		t.Fatal("setup: no kept answers")
	}
	b.m.opt.StateLimit = 1 << 20 // far above: nothing goes
	b.m.stateTrimAtUnlock()
	if len(b.m.st.Responses) != answers {
		t.Fatal("answers dropped under the limit")
	}
	b.m.opt.StateLimit = b.m.stateUsed() - b.m.acct.grows - 1 // stored content just past it (the trim judges stored bytes, not growth): dropping the answers is enough
	b.m.stateTrimAtUnlock()
	if len(b.m.st.Responses) != 0 || len(b.m.st.SeenInner) != marks {
		t.Fatalf("past the limit: %d answers kept, marks %d of %d", len(b.m.st.Responses), len(b.m.st.SeenInner), marks)
	}
}

// §7.5: the warning comes each time the state passes 80%: again after it
// has fallen below and risen past it.
func TestStateWarnEachTime(t *testing.T) {
	d := newDevFixture(t)
	sink := sinkOf(d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1000
	count := func() (n int) {
		for _, a := range sink.got {
			if a.Kind == "storage.warning" {
				n++
			}
		}
		return n
	}
	now := d.m.now()
	for i, used := range []int{100, 850, 900, 500, 810, 820} {
		d.m.size, d.m.acct = stateSize{used: used}, acctState{} // content as set
		d.m.stateWarn(now.Add(time.Duration(i) * time.Minute))
	}
	if n := count(); n != 2 {
		t.Fatalf("%d warnings, want 2", n)
	}
}

// §7.5 "A write refused all the same": the host hears at once, the wait
// grows from 1 s to at most 10 minutes, and a stored write ends it.
func TestStateUnsavedWaitAndAlarm(t *testing.T) {
	d := newDevFixture(t)
	var events []string
	d.m.mu.Lock()
	d.m.opt.Lifecycle = func(ev LifecycleEvent) { events = append(events, ev.Event) }
	d.m.mu.Unlock()
	if w := d.m.unsavedWait(); w != 0 {
		t.Fatalf("wait %v before any refusal", w)
	}
	fs := failWrites(d, 1<<20)
	var waits []time.Duration
	for range 12 {
		d.m.mu.Lock()
		_ = d.m.persist(context.Background(), false)
		d.m.mu.Unlock()
		waits = append(waits, d.m.unsavedWait())
	}
	alarms := 0
	for _, e := range events {
		if e == "alarm.state_unsaved" {
			alarms++
		}
	}
	if alarms != 1 || waits[0] != 0 || waits[1] != time.Second || waits[2] != 2*time.Second || waits[11] != 10*time.Minute {
		t.Fatalf("alarms %d, waits %v", alarms, waits)
	}
	fs.mu.Lock()
	fs.failState = 0
	fs.mu.Unlock()
	d.m.mu.Lock()
	err := d.m.persist(context.Background(), false)
	d.m.mu.Unlock()
	if err != nil || d.m.unsavedWait() != 0 {
		t.Fatalf("after a stored write: %v, wait %v", err, d.m.unsavedWait())
	}
}

// §7.5: the measure is the encoder's. After a random series of changes,
// the uncapped total equals the state's encoding less the capped parts,
// encoded apart; and each connection's part counts at least its dedupe
// marks, kept answers and record as encoded.
func TestStateMeasureMatchesEncoder(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	r := rand.New(rand.NewPCG(7, 11))
	for round := range 8 {
		if _, err := sbSend(t, a, b, 1+r.IntN(8), fmt.Sprintf("m%d", round)); err != nil {
			t.Fatal(err)
		}
		b.m.mu.Lock()
		for range r.IntN(20) {
			b.m.audit(b.m.now(), "test_event", "")
		}
		if r.IntN(2) == 0 {
			raw, _ := json.Marshal(map[string]string{"x": strings.Repeat("<", r.IntN(4000))})
			b.m.st.Features["feed"] = raw
		}
		if err := b.m.persist(context.Background(), false); err != nil {
			b.m.mu.Unlock()
			t.Fatal(err)
		}
		pt, _ := json.Marshal(b.m.st)
		if got := b.m.size.used; got != len(pt) {
			t.Fatalf("round %d: measured %d, encoded %d", round, got, len(pt))
		}
		id := firstConn0(b.m)
		real := 0
		for k, v := range b.m.st.SeenInner {
			if len(k) > len(id) && k[:len(id)+1] == id+"|" {
				one, _ := json.Marshal(map[string]time.Time{k: v})
				real += len(one) - 2 + 1
			}
		}
		for k, v := range b.m.st.Responses {
			if len(k) > len(id) && k[:len(id)+1] == id+"|" {
				one, _ := json.Marshal(map[string]CachedResponse{k: v})
				real += len(one) - 2 + 1
			}
		}
		rec, _ := json.Marshal(b.m.st.Connections[id])
		real += len(rec)
		real += keptGrowth(b.m.st.Connections[id], b.m.keptMailboxNames()) // counted as if stored
		if got := b.m.size.conn[id]; got < real || got > real+real/50+64 {
			t.Fatalf("round %d: connection measured %d, encoded %d", round, got, real)
		}
		b.m.mu.Unlock()
		srTake(t, b, a)
	}
}

// firstConn0 is the one connection's id (the caller holds m.mu).
func firstConn0(m *Manager) string {
	for id := range m.st.Connections {
		return id
	}
	return ""
}

// §7.5: the gate, past the limit: a device's request not on the list is
// refused; one on the list passes within the reserve; reads always pass.
func TestStateGateDevice(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1
	raw := make([]byte, 600)
	in := func(typ string) *envelope.Inner { return &envelope.Inner{ID: "x", Type: typ} }
	for typ, want := range map[string]gateVerdict{"message.send": gateRefuse, "item.put": gateRefuse,
		"settings.set": gateAdmit, "message.delete": gateAdmit, "vault.lock": gateAdmit, "feed.list": gateAdmit} {
		if v, _, _ := d.m.stateGate(d.devPeer, in(typ), raw, true, false); v != want {
			t.Errorf("%s past the limit: %v, want %v", typ, v, want)
		}
	}
}

// §7.5: every request type the vault registers is on the list, passing or
// refused, so that none is forgotten (the features' types: features/all).
func TestStateLimitListCovers(t *testing.T) {
	d := newDevFixture(t)
	for typ, te := range d.m.registry {
		if (te.spec.Request || te.spec.DeviceRequest) && !StateLimitListed(typ) && !strings.HasPrefix(typ, "test.") && !strings.HasPrefix(typ, "spend.") {
			t.Errorf("%s is not on the state limit's list", typ)
		}
	}
}

// §7.5: connection.removed passes at the limit, and its connection goes.
func TestStateLimitConnectionRemovedPasses(t *testing.T) {
	a, b, _ := sbPair(t, 1) // nothing fits
	if _, err := sbSend(t, a, b, 1, "x"); err != nil || sbAudits(b, "full") != 1 {
		t.Fatalf("setup: %v, %d dropped", err, sbAudits(b, "full"))
	}
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "connection.removed", []byte(`{}`), a.m.now())
	}
	a.m.mu.Unlock()
	pump(t, a, b)
	b.m.mu.Lock()
	n := len(b.m.st.Connections)
	b.m.mu.Unlock()
	if n != 0 {
		t.Fatal("connection.removed did not get through at the limit")
	}
}

// deliverSink stores what a connection sends it and notifies every
// device of it, as messaging stores a message.deliver and sends
// message.new (§7.5's estimate must bound both).
type deliverSink struct {
	got   []string
	sizes map[string]int // by connection, as stored
}

// connSink is a deliverSink that reports its sizes per connection, so that
// its stored text counts in a connection's quarter (as messaging's does).
type connSink struct{ deliverSink }

func (f *connSink) ConnSizes() map[string]int { return f.sizes }

func (f *deliverSink) Name() string { return "deliversink" }
func (f *deliverSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.deliver", From: []string{KindConnection}}}
}
func (f *deliverSink) Load(json.RawMessage) error { return nil }
func (f *deliverSink) Save() (json.RawMessage, error) {
	return json.Marshal(f.got)
}
func (f *deliverSink) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	var b struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(in.Body, &b); err != nil {
		return nil, err
	}
	f.got = append(f.got, b.Text)
	if f.sizes == nil {
		f.sizes = map[string]int{}
	}
	one, _ := json.Marshal(b.Text)
	f.sizes[s.From().ID] += len(one) + 1
	// The copy to each device is longer than the input (as message.new
	// carries more than message.deliver), so that it can pad to a larger
	// bucket.
	copy, _ := json.Marshal(map[string]string{"connection_id": s.From().ID, "message_id": in.ID, "text": b.Text,
		"sent_at": "2026-12-25T00:00:00.000Z", "direction": "in", "kind": "x.new.with.a.longer.name"})
	s.NotifyDevices("x.new", copy)
	return nil, nil
}

// §7.5: the estimate between two writes is an upper bound. After a batch
// of random inputs (texts with escapes, of random sizes) that are stored
// and sent to each device, the state's real growth, as the next write
// encodes it, never exceeds what the inputs were estimated at.
func TestStateEstimateBoundsGrowth(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	b.m.addFeature(&deliverSink{})
	devices := len(b.m.st.Devices)
	b.m.mu.Unlock()
	if devices == 0 {
		t.Fatal("setup: no device to notify")
	}
	r := rand.New(rand.NewPCG(3, 5))
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	for round := range 12 {
		b.m.mu.Lock()
		before, est0 := b.m.size.used, b.m.size.estimated
		b.m.mu.Unlock()
		ss.mu.Lock()
		writes0 := len(ss.stored)
		ss.mu.Unlock()
		n := 1 + r.IntN(12)
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			for range n {
				text := strings.Repeat(string("<a\x01\u2028"[r.IntN(4)]), r.IntN(17000))
				body, _ := json.Marshal(map[string]string{"text": text})
				a.m.sendTo(p, "x.deliver", body, a.m.now())
			}
		}
		a.m.mu.Unlock()
		var msgs []Message
		for i, d := range srTake(t, a, b) {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("e%d-%d", round, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
		}
		if err := b.m.ProcessBatch(context.Background(), &fakeCollector{}, msgs); err != nil {
			t.Fatal(err)
		}
		b.m.mu.Lock()
		grown := b.m.size.estimated - est0
		b.m.mu.Unlock()
		// The batch's largest write (before its drain sends the outbox):
		// what the estimate must bound. A write's object is the state's
		// encoding, sealed (a fixed overhead, the same before and after).
		ss.mu.Lock()
		largest := 0
		for _, n := range ss.stored[writes0:] {
			largest = max(largest, n)
		}
		last := ss.stored[writes0-1]
		ss.mu.Unlock()
		after := before + largest - last
		if grown == 0 || after-before > grown {
			t.Fatalf("round %d: %d inputs grew the state by %d, estimated %d", round, n, after-before, grown)
		}
		t.Logf("round %d: %d inputs, %d devices: grew %d, estimated %d", round, n, devices, after-before, grown)
		srTake(t, b, a)
	}
}

// §7.5: a state at its limit, with the headroom below the object's limit
// scaled as 8 MiB is to 56 MiB, is locked and unlocked three times in a
// row: every lock's and unlock's write is stored.
func TestStateAtTheLimitUnlocksAgain(t *testing.T) {
	a, b, ss := sbPair(t, 0)
	b.m.mu.Lock()
	lim := b.m.stateUsed() + 96<<10 // content as counted (with the contact's reservation)
	b.m.opt.StateLimit = lim
	b.m.mu.Unlock()
	ss.max = lim + lim/7
	for round := range 40 { // fill to the limit: messages past it are dropped
		sbMinute(b, round)
		if err := sbSendText(t, a, b, 10, 2000, fmt.Sprintf("f%d", round)); err != nil {
			t.Fatalf("a write refused while filling: %v", err)
		}
		srTake(t, b, a)
	}
	if sbAudits(b, "full") == 0 {
		t.Fatal("setup: the limit was not reached")
	}
	m := b.m
	opts := b.opts
	opts.Store = ss
	opts.StateLimit = lim
	for i := range 3 {
		if err := m.Lock(context.Background()); err != nil {
			t.Fatalf("lock %d: %v", i, err)
		}
		var err error
		m, _, err = Unlock(context.Background(), UnlockParams{Options: opts, VaultID: b.vid, PIN: testPIN, UnlockSecret: testSecret})
		if err != nil {
			t.Fatalf("unlock %d: %v", i, err)
		}
		if err := m.Start(context.Background()); err != nil {
			t.Fatalf("unlock %d's write: %v (last stored %d, object limit %d)", i, err, ss.last(), ss.max)
		}
	}
	// Once more with the state past the limit (the limit lowered below it,
	// as an estimate's error could leave it): the unlock drops the kept
	// answers, and its write is stored.
	if err := m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts.StateLimit = ss.last() / 2
	m, _, err := Unlock(context.Background(), UnlockParams{Options: opts, VaultID: b.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	answers := len(m.st.Responses)
	m.mu.Unlock()
	if answers == 0 {
		t.Fatal("setup: no kept answers to drop")
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("the unlock's write past the limit: %v", err)
	}
	m.mu.Lock()
	left := len(m.st.Responses)
	m.mu.Unlock()
	if left != 0 {
		t.Fatalf("past the limit, %d of %d kept answers stayed at the unlock", left, answers)
	}
	if len(ss.refused) != 0 {
		t.Fatalf("%d writes refused", len(ss.refused))
	}
	t.Logf("limit %d, object limit %d, last stored %d", lim, ss.max, ss.last())
}

// §7.5: an answer that does not fit under the limit is not kept for
// copies (nor stored in the outbox): it is sent once from memory.
func TestStateAnswerNotKeptWhenItDoesNotFit(t *testing.T) {
	d := newDevFixture(t)
	_ = d.responses(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 30
	kept0 := len(d.m.st.Responses)
	d.m.mu.Unlock()
	if err := d.send("settings.set", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	if len(d.m.st.Responses) != kept0+1 {
		d.m.mu.Unlock()
		t.Fatal("setup: an answer that fits was not kept")
	}
	// Room for the request (its input cost, and its relay msg_id mark),
	// none for its answer.
	id, _ := envelope.NewULID(time.Now())
	probe, err := d.ep.Seal(&envelope.Inner{ID: id, Type: "settings.set", TS: time.Now(), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.opt.StateLimit = d.m.stateUsed() + d.m.size.grown + stateMarkCost + d.m.stateInCost(probe) + 64
	d.m.mu.Unlock()
	_ = d.responses(t) // takes the first answer
	d.m.mu.Lock()
	keys0 := map[string]bool{}
	for k := range d.m.st.Responses {
		keys0[k] = true
	}
	d.m.mu.Unlock()
	if err := d.send("settings.set", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	for k := range d.m.st.Responses {
		if !keys0[k] {
			d.m.mu.Unlock()
			t.Fatalf("an answer that does not fit was kept (%s)", k)
		}
	}
	d.m.mu.Unlock()
	if got := len(d.responses(t)); got != 1 {
		t.Fatalf("the answer was not sent once: %d answers", got)
	}
}

// §7.5: every outbox entry counts when it is queued.
func TestStateOutboxCounted(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	g0 := d.m.size.grown
	d.m.queue(&OutboxEntry{ID: "x", Op: OpDeposit, PeerID: "nobody", Payload: make([]byte, 30000)})
	if d.m.size.grown-g0 < 40000 {
		t.Fatalf("a 30,000-byte entry counted %d", d.m.size.grown-g0)
	}
}

// §7.5: a connection's warning comes each time its part passes 80% of its
// quarter: again after it has fallen below and risen past it.
func TestStateConversationWarnEachTime(t *testing.T) {
	d := newDevFixture(t)
	sink := sinkOf(d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 4000 // a quarter of 1,000
	d.m.st.Connections["c1"] = &Peer{ID: "c1", Kind: KindConnection}
	now := d.m.now()
	for i, used := range []int{100, 850, 900, 500, 810} {
		d.m.size = stateSize{conn: map[string]int{"c1": used}}
		d.m.stateWarn(now.Add(time.Duration(i) * time.Minute))
	}
	n := 0
	for _, a := range sink.got {
		if a.Kind == "storage.conversation_warning" && a.ConnectionID == "c1" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d warnings for the conversation, want 2", n)
	}
}

// §7.5: an answer sent from memory has its body wiped once sealed. The
// no-holder body is a copy each time, so a later answer still carries it.
func TestNoHolderBodyIsACopy(t *testing.T) {
	a := json.RawMessage(NoHolderBody)
	suite.Wipe(a)
	if b := json.RawMessage(NoHolderBody); string(b) != `{"reason":"no_holder"}` {
		t.Fatalf("the body after a wipe: %q", b)
	}
	var he *HandlerError
	if !errors.As(NoHolderError(), &he) {
		t.Fatal("setup")
	}
	suite.Wipe(he.Body)
	if !errors.As(NoHolderError(), &he) || string(he.Body) != NoHolderBody {
		t.Fatalf("a later no-holder answer: %q", he.Body)
	}
}

// §7.5 "At the unlock", the last resort: still past the limit once the
// kept answers are gone, the dedupe marks go, oldest first, until the
// unlock's own write fits; the drop is audited.
func TestStateTrimAtUnlockDropsMarksLast(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	for i := range 4 {
		if _, err := sbSend(t, a, b, 5, fmt.Sprintf("lr%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	marks := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs)
	b.m.stateTrimAtUnlock()
	answers := 0
	for k, r := range b.m.st.Responses {
		answers += responseEntrySize(k, r)
	}
	b.m.opt.StateLimit = b.m.size.used - answers - 2048 // past it by more than the answers
	b.m.stateTrimAtUnlock()
	left := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs)
	if left >= marks || len(b.m.st.Responses) != 0 {
		t.Fatalf("marks %d of %d left, %d answers", left, marks, len(b.m.st.Responses))
	}
	noted := false
	for _, e := range b.m.st.Audit {
		noted = noted || e.Event == "state_marks_dropped"
	}
	if !noted {
		t.Fatal("the last resort was not audited")
	}
}

// sbFlood sends n requests of type typ from td to d, 32 a batch, with the
// relay's redelivery of what a batch left unacked.
func sbFlood(t *testing.T, d *devFixture, td *tdev, typ string, n int) {
	t.Helper()
	sbFloodBody(t, d, td, typ, `{}`, n)
}

// §7.5: at the limit, 10,000 reads from the member's device and 10,000
// requests of every kind from an agent leave the stored state under the
// limit and a small margin; then a lock and an unlock still commit.
func TestStateFloodAtTheLimit(t *testing.T) {
	heavyState(t)
	floodAtTheLimit(t, 10000, 2500)
}

// The flood at the limit, short, under -race too: the attachments' loop
// runs beside the requests.
func TestStateFloodAtTheLimitShort(t *testing.T) {
	floodAtTheLimit(t, 400, 60)
}

// floodAtTheLimit sends own reads from the member's device and each of
// several kinds n from an agent to a vault at its limit.
func floodAtTheLimit(t *testing.T, own, each int) {
	t.Helper()
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x70)
	ss := &sizeStore{Store: d.store}
	d.m.mu.Lock()
	d.m.opt.Store = ss
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	lim := d.m.size.used
	d.m.opt.StateLimit = lim
	d.m.mu.Unlock()
	// The attachments' loop runs while the requests come in, as in a vault
	// that was started.
	if err := d.m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	const margin = stateConnReserve + 64<<10 // the agent's session and token requests use its reserve
	ss.max = lim + margin
	sbFlood(t, d, d.self(), "vault.status", own)
	for _, typ := range []string{"vault.status", "settings.set", "item.put", "x.unknown", "device.session.request", "device.session.end", "relay.token.refresh"} {
		sbFlood(t, d, ag, typ, each)
	}
	if len(ss.refused) != 0 {
		t.Fatalf("%d writes refused: the state passed the limit by more than %d", len(ss.refused), margin)
	}
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	opts := d.opts
	opts.Store = ss
	opts.StateLimit = lim
	m, _, err := Unlock(context.Background(), UnlockParams{Options: opts, VaultID: d.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("the unlock's write: %v", err)
	}
	t.Logf("limit %d, largest stored %d", lim, ss.last())
}

// §7.5: never drop on the estimate. 32 large messages in one batch from
// one connection to a nearly empty vault: none is dropped; those the
// estimate holds back come again after the batch's write (left unacked).
func TestStateNeverDropsOnTheEstimate(t *testing.T) {
	heavyState(t)
	for _, size := range []int{1000, 16000, 60000, 150000, 230000} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			a, b, _ := sbPair(t, 0)
			b.m.mu.Lock()
			b.m.addFeature(&deliverSink{})
			b.m.opt.StateLimit = 56 << 20
			b.m.mu.Unlock()
			pk := a.m.keys.relay.Public().(ed25519.PublicKey)
			a.m.mu.Lock()
			for _, p := range a.m.st.Connections {
				for range 32 {
					body, _ := json.Marshal(map[string]string{"text": strings.Repeat("a", size)})
					a.m.sendTo(p, "x.deliver", body, a.m.now())
				}
			}
			a.m.mu.Unlock()
			pending := srTake(t, a, b)
			for round := 0; len(pending) > 0 && round < 40; round++ {
				var msgs []Message
				for i, d := range pending {
					msgs = append(msgs, Message{MsgID: fmt.Sprintf("n%d-%d", round, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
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
						left = append(left, d) // the relay delivers it again
					}
				}
				pending = left
				srTake(t, b, a)
			}
			if n := sbAudits(b, "full"); n != 0 || len(pending) != 0 {
				t.Fatalf("%d dropped, %d never taken in", n, len(pending))
			}
		})
	}
}

// §7.5 "A write refused all the same": after a refused write, a batch's
// own write waits for its backoff (one attempt, not one a batch); a lock
// from a device goes at once; once the backoff is over a batch writes.
func TestStateUnsavedBackoffAndLock(t *testing.T) {
	d := newDevFixture(t)
	fs := failWrites(d, 1<<20)
	attempts := func() int { fs.mu.Lock(); defer fs.mu.Unlock(); return 1<<20 - fs.failState }
	_ = d.send("x.none", []byte(`{}`)) // the first refusal
	_ = d.send("x.none", []byte(`{}`)) // the one retry at once, refused
	if a := attempts(); a != 2 {
		t.Fatalf("setup: %d attempts", a)
	}
	for range 5 {
		_ = d.send("x.none", []byte(`{}`)) // not on the list of passing writes
	}
	if a := attempts(); a != 2 {
		t.Fatalf("%d write attempts within the backoff, want 2", a)
	}
	d.m.mu.Lock()
	d.m.nextWriteTry = time.Time{} // the backoff over
	d.m.mu.Unlock()
	_ = d.send("settings.set", []byte(`{}`))
	if a := attempts(); a != 3 {
		t.Fatalf("%d write attempts after the backoff, want 3", a)
	}
	var evs []string
	d.m.mu.Lock()
	d.m.opt.Lifecycle = func(ev LifecycleEvent) { evs = append(evs, ev.Event) }
	d.m.mu.Unlock()
	_ = d.send("vault.lock", []byte(`{}`)) // within the new backoff
	if !slices.Contains(evs, "locked") {
		t.Fatalf("a lock from the device waited for the backoff: %v", evs)
	}
}

// §7.5: at a connection's quarter, its calls, receipts and identity
// rotations still get in, within the reserve; a message does not.
func TestStateReserveForCallsAndReceipts(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	id := firstConn0(b.m)
	q := b.m.size.conn[id]
	b.m.opt.StateLimit = 4 * q // the connection at its quarter
	b.m.mu.Unlock()
	for _, typ := range []string{"call.end", "call.answer", "message.receipt", "identity.rotate", "x.budget"} {
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			a.m.sendTo(p, typ, []byte(`{}`), a.m.now())
		}
		a.m.mu.Unlock()
		before := sbAudits(b, "full")
		pump(t, a, b)
		dropped := sbAudits(b, "full") > before
		if want := typ == "x.budget"; dropped != want {
			t.Errorf("%s at the quarter: dropped %v, want %v", typ, dropped, want)
		}
	}
}

// §7.5: a connection's undelivered outbox entries count in its part; past
// its quarter no receipts are queued to it, and the member's message to
// it is refused limit storage.
func TestStateQuarterHoldsOutboxAndSends(t *testing.T) {
	d := newDevFixture(t)
	p := d.addConnection("c1", 0x40)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.queue(&OutboxEntry{ID: "q1", Op: OpDeposit, PeerID: p.ID, Payload: make([]byte, 30000)})
	pt, _ := json.Marshal(d.m.st)
	d.m.measureState(pt)
	if d.m.size.conn[p.ID] < 40000 {
		t.Fatalf("an undelivered entry not in the connection's part: %d", d.m.size.conn[p.ID])
	}
	d.m.opt.StateLimit = 4 * d.m.size.conn[p.ID] // at its quarter
	before := len(d.m.st.Outbox)
	d.m.sendTo(p, "message.receipt", []byte(`{}`), d.m.now())
	if len(d.m.st.Outbox) != before {
		t.Fatal("a receipt was queued past the quarter")
	}
	if err := (&Session{m: d.m}).ConnectionRoom(p.ID); err == nil {
		t.Fatal("a message to a connection at its quarter was not refused")
	}
}

// §7.5: kept answers go, oldest first, before a connection's message is
// dropped for the whole limit.
func TestStateEvictsAnswersFirst(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	// Stored text outside the connection's part, so that the whole limit,
	// not its quarter, is what binds.
	b.m.mu.Lock()
	pad := &deliverSink{got: []string{strings.Repeat("a", 400_000)}}
	b.m.addFeature(pad)
	b.m.mu.Unlock()
	for i := range 6 {
		sbMinute(b, i)
		if err := sbSendAll(t, a, b, 8, fmt.Sprintf("ev%d", i)); err != nil {
			t.Fatal(err)
		}
		srTake(t, b, a)
	}
	b.m.mu.Lock()
	answers := len(b.m.st.Responses)
	b.m.opt.StateLimit = b.m.stateUsed() + 512 // room only once answers go (content as counted)
	b.m.mu.Unlock()
	if answers == 0 {
		t.Fatal("setup: no kept answers")
	}
	sbMinute(b, 7)
	if err := sbSendAll(t, a, b, 1, "post"); err != nil {
		t.Fatal(err)
	}
	b.m.mu.Lock()
	left := len(b.m.st.Responses)
	b.m.mu.Unlock()
	if sbAudits(b, "full") != 0 || left >= answers {
		t.Fatalf("dropped %d, answers %d of %d left", sbAudits(b, "full"), left, answers)
	}
}

// §7.5: at most 16 apps and desktops: a pairing for a 17th is refused
// limit devices; an agent is not counted.
func TestStateCopyDevicesCapped(t *testing.T) {
	d := newDevFixture(t)
	for i := 0; d.m.copyDevices() < MaxCopyDevices; i++ {
		d.addDevice(t, fmt.Sprintf("desk%d", i), KindDesktop, byte(0x20+i))
	}
	r, _ := d.request(t, "device.pair.create", `{"role":"desktop"}`)
	if r == nil || r.Error == nil || r.Error.Code != "limit" || !strings.Contains(string(r.Body), `"devices"`) {
		t.Fatalf("a 17th device: %+v", r)
	}
}
