package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// Tests that fail without each rule of §7.5 (the review's mutants).

// Through dispatch: past the limit, a device's request not on the list is
// answered limit storage, leaves no mark and no kept answer, and the same
// request (same inner id) runs once there is room.
func TestStateRefusedThroughDispatchThenRuns(t *testing.T) {
	d := newDevFixture(t)
	_ = d.responses(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = d.m.size.used // full
	d.m.mu.Unlock()
	id, _ := envelope.NewULID(time.Now())
	d.sendID(d.self(), id, "device.pair.create", `{"role":"desktop"}`)
	rs := d.responses(t)
	if len(rs) != 1 || rs[0].Error == nil || rs[0].Error.Code != "limit" || !strings.Contains(string(rs[0].Body), `"storage"`) {
		t.Fatalf("past the limit: %+v", rs)
	}
	d.m.mu.Lock()
	key := d.devPeer.ID + "|" + id
	_, marked := d.m.st.SeenInner[key]
	_, kept := d.m.st.Responses[key]
	d.m.opt.StateLimit = 1 << 30
	d.m.mu.Unlock()
	if marked || kept {
		t.Fatalf("a refusal left a mark (%v) or a kept answer (%v)", marked, kept)
	}
	d.sendID(d.self(), id, "device.pair.create", `{"role":"desktop"}`)
	rs = d.responses(t)
	if len(rs) != 1 || rs[0].Error != nil {
		t.Fatalf("the same request once there is room: %d answers, %+v", len(rs), func() any {
			if len(rs) > 0 && rs[0].Error != nil {
				return rs[0].Error.Code
			}
			return nil
		}())
	}
}

// Past the limit a relay message leaves no msg_id mark, and a dropped
// message's mark is taken back.
func TestStateNoMsgIDMarkPastTheLimit(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	b.m.opt.StateLimit = 1
	before := len(b.m.st.SeenMsgIDs)
	b.m.mu.Unlock()
	if _, err := sbSend(t, a, b, 3, "nm"); err != nil {
		t.Fatal(err)
	}
	b.m.mu.Lock()
	after := len(b.m.st.SeenMsgIDs)
	b.m.mu.Unlock()
	if after != before || sbAudits(b, "full") != 3 {
		t.Fatalf("msg_id marks %d → %d, %d dropped", before, after, sbAudits(b, "full"))
	}
}

// The full notices come at most once a day.
func TestStateFullNoticesOnceADay(t *testing.T) {
	d := newDevFixture(t)
	sink := sinkOf(d)
	p := d.addConnection("c1", 0x41)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	for i := range 3 {
		d.m.stateFull(p, fmt.Sprintf("i%d", i), now, false, now.Add(time.Duration(i)*time.Hour))
		d.m.stateFull(p, fmt.Sprintf("j%d", i), now, true, now.Add(time.Duration(i)*time.Hour))
	}
	d.m.stateFull(p, "late", now, true, now.Add(25*time.Hour))
	full, conv := 0, 0
	for _, a := range sink.got {
		switch a.Kind {
		case "storage.full":
			full++
		case "storage.conversation_full":
			conv++
		}
	}
	if full != 1 || conv != 2 {
		t.Fatalf("storage.full %d (want 1), conversation_full %d (want 2)", full, conv)
	}
}

// The input's cost: six bytes a byte (the worst escape), and its marks.
func TestStateInCost(t *testing.T) {
	m := &Manager{}
	if got := m.stateInCostN(1000); got != 6*1000+1024 {
		t.Fatalf("cost %d", got)
	}
}

// An answer sent from memory is not stored in the outbox.
func TestStateAnswerFromMemoryNotInTheOutbox(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = d.m.size.used // full: settings.set passes, its answer from memory
	before := len(d.m.st.Outbox)
	d.m.mu.Unlock()
	_ = d.send("settings.set", []byte(`{}`))
	d.m.mu.Lock()
	after := len(d.m.st.Outbox)
	d.m.mu.Unlock()
	if after > before {
		t.Fatalf("outbox %d → %d", before, after)
	}
	if rs := d.responses(t); len(rs) != 1 {
		t.Fatalf("answers %d", len(rs))
	}
}

// A held request's copy counts when it is held (holdRoom takes its room).
func TestStateHoldCounted(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	g := d.m.size.grown
	in := mustInner(t, "settings.set", strings.Repeat("x", 3000))
	if v := d.m.holdRoom(d.devPeer, in); v != holdOK {
		t.Fatalf("no room to hold: %d", v)
	}
	d.m.hold(d.devPeer, in, d.devPeer.ID+"|"+in.ID, false, Approval{}, d.m.now())
	if d.m.size.grown-g < 6*3000 {
		t.Fatalf("a held copy counted %d", d.m.size.grown-g)
	}
}

func mustInner(t *testing.T, typ, text string) *envelope.Inner {
	t.Helper()
	id, _ := envelope.NewULID(time.Now())
	b, _ := json.Marshal(map[string]string{"x": text})
	return &envelope.Inner{ID: id, Type: typ, TS: time.Now(), Body: b}
}

// Run's wait: while writes are refused, at most 15 s between collects.
func TestStateRunWait(t *testing.T) {
	d := newDevFixture(t)
	if w := d.m.loopWait(0, nil); w > 3*time.Second {
		t.Fatalf("setup: %v", w)
	}
	busy := &relayclient.Error{Status: 429, RetryAfter: 120}
	if w := d.m.loopWait(0, busy); w <= unsavedCollectEvery {
		t.Fatalf("setup: a 429's wait %v", w)
	}
	if w := d.m.loopWait(0, errUnsavedWait); w > unsavedCollectEvery {
		t.Fatalf("while the write waits: %v", w)
	}
	d.m.mu.Lock()
	d.m.unsavedFails = 5
	d.m.mu.Unlock()
	if w := d.m.loopWait(0, busy); w <= unsavedCollectEvery {
		t.Fatalf("while writes are refused, the relay's busy wait was cut: %v", w)
	}
	if w := d.m.loopWait(0, errors.New("x")); w > unsavedCollectEvery {
		t.Fatalf("while writes are refused: %v", w)
	}
}

// At the limit, the member deletes the conversation through dispatch and
// then receives again.
func TestStateDeleteThenReceive(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	b.m.mu.Lock()
	sink := &connSink{}
	b.m.addFeature(sink)
	b.m.mu.Unlock()
	for i := range 4 {
		sbMinute(b, i)
		if err := sbSendText(t, a, b, 10, 2000, fmt.Sprintf("dr%d", i)); err != nil {
			t.Fatal(err)
		}
		srTake(t, b, a)
	}
	b.m.mu.Lock()
	id := firstConn0(b.m)
	b.m.opt.StateLimit = 4 * b.m.size.conn[id] // the conversation at its quarter
	b.m.mu.Unlock()
	sbMinute(b, 5)
	if err := sbSendText(t, a, b, 1, 2000, "atq"); err != nil {
		t.Fatal(err)
	}
	if sbAudits(b, "full") == 0 {
		t.Fatal("setup: not at the quarter")
	}
	// The member deletes the conversation (the sink stands in for
	// messaging: it forgets what it stored for the connection).
	b.m.mu.Lock()
	sink.got, sink.sizes = nil, nil
	b.m.dirty = true
	b.m.mu.Unlock()
	if err := b.send("settings.set", []byte(`{}`)); err != nil { // a batch: write and measure
		t.Fatal(err)
	}
	full := sbAudits(b, "full")
	sbMinute(b, 6)
	if err := sbSendText(t, a, b, 1, 2000, "after"); err != nil {
		t.Fatal(err)
	}
	if sbAudits(b, "full") != full {
		t.Fatal("not received after the conversation was deleted")
	}
}

// ephSink takes a connection's ephemeral x.eph.
type ephSink struct{ n int }

func (f *ephSink) Name() string { return "ephsink" }
func (f *ephSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.eph", Ephemeral: true, From: []string{KindConnection}}}
}
func (f *ephSink) Load(json.RawMessage) error     { return nil }
func (f *ephSink) Save() (json.RawMessage, error) { return nil, nil }
func (f *ephSink) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	f.n++
	return nil, nil
}

// §7.5: a connection's ephemeral message (not call signalling) is checked
// as a durable one is: past the limit it is dropped.
func TestStateEphemeralChecked(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sink := &ephSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.mu.Unlock()
	a.m.mu.Lock()
	a.m.addFeature(&ephSink{}) // so that a knows the type to send
	for _, p := range a.m.st.Connections {
		a.m.sendWith(p, "x.eph", []byte(`{}`), SendOptions{Exp: a.m.now().Add(time.Minute)}, a.m.now())
	}
	a.m.mu.Unlock()
	pump(t, a, b)
	if sink.n != 0 || sbAudits(b, "full") != 1 {
		t.Fatalf("an ephemeral message past the limit: handled %d, dropped %d", sink.n, sbAudits(b, "full"))
	}
}

// countSink counts the requests it handles (non-volatile, answered).
type countSink struct{ n int }

func (f *countSink) Name() string { return "countsink" }
func (f *countSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.count", Request: true, From: []string{KindApp}}}
}
func (f *countSink) Load(json.RawMessage) error     { return nil }
func (f *countSink) Save() (json.RawMessage, error) { return nil, nil }
func (f *countSink) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	f.n++
	return json.RawMessage(`{}`), nil
}

// §7.5: a request whose kept answer the unlock trimmed, sent again, runs
// once: its mark stays, only its answer went.
func TestStateTrimmedAnswerRequestRunsOnce(t *testing.T) {
	d := newDevFixture(t)
	sink := &countSink{}
	d.m.mu.Lock()
	d.m.addFeature(sink)
	d.m.mu.Unlock()
	stateLimitListTest(t, "x.count")
	id, _ := envelope.NewULID(time.Now())
	d.sendID(d.self(), id, "x.count", `{}`)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 // past it: the trim drops the kept answers (and, last, marks)
	d.m.size.used = 1 << 30
	d.m.st.Responses = map[string]CachedResponse{} // as the trim's first step leaves it
	d.m.opt.StateLimit = 1 << 30
	d.m.mu.Unlock()
	d.sendID(d.self(), id, "x.count", `{}`)
	if sink.n != 1 {
		t.Fatalf("handled %d times", sink.n)
	}
}

// stateLimitListTest puts a test type on the list for the test's length.
func stateLimitListTest(t *testing.T, typ string) {
	t.Helper()
	stateLimitList[typ] = false
	t.Cleanup(func() { delete(stateLimitList, typ) })
}

// §7.5: a deleted conversation's copy does not come back after a reopen
// (its marks were stored), and a new message is received.
func TestStateDeletedCopyAfterReopen(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	sink := &connSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"text": "hello"})
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "x.deliver", body, a.m.now())
	}
	a.m.mu.Unlock()
	x := srTake(t, a, b)
	if len(x) != 1 {
		t.Fatal("setup")
	}
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	give := func(id string, d srDep) {
		if err := b.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: id, Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload}}); err != nil {
			t.Fatal(err)
		}
	}
	give("x1", x[0])
	b.m.mu.Lock()
	sink.got, sink.sizes = nil, nil // the conversation deleted
	b.m.dirty = true
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	if err := b.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := Unlock(context.Background(), UnlockParams{Options: b.opts, VaultID: b.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	sink2 := &connSink{}
	m.mu.Lock()
	m.addFeature(sink2)
	m.mu.Unlock()
	b.m = m
	give("x2", x[0]) // the old copy, a new msg_id
	if len(sink2.got) != 0 {
		t.Fatal("a copy of a deleted message came back after a reopen")
	}
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "x.deliver", body, a.m.now())
	}
	a.m.mu.Unlock()
	give("y1", srTake(t, a, b)[0])
	if len(sink2.got) != 1 {
		t.Fatalf("a new message after the reopen: %d", len(sink2.got))
	}
}

// H1: a flood of connection.receiving past the limit stays within the
// reserve: its marks are counted and stop at it.
func TestStateReceivingFloodBounded(t *testing.T) {
	a, b, ss := sbPair(t, 1) // nothing fits
	ss.max = ss.last() + stateConnReserve + 128<<10
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)
	for round := range 60 {
		sbMinute(b, round)
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			for i := range 60 { // alternating, so that none repeats the last (a repeat leaves no mark)
				a.m.sendTo(p, TypeConnReceiving, []byte(fmt.Sprintf(`{"receiving":%v}`, i%2 == 0)), a.m.now())
			}
		}
		a.m.mu.Unlock()
		pending := srTake(t, a, b)
		for r := 0; len(pending) > 0 && r < 20; r++ { // the relay delivers again what was not acked
			var msgs []Message
			for i, d := range pending {
				msgs = append(msgs, Message{MsgID: fmt.Sprintf("rf%d-%d-%d", round, r, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
			}
			c := &fakeCollector{}
			_ = b.m.ProcessBatch(context.Background(), c, msgs)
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
		srTake(t, b, a)
	}
	if len(ss.refused) != 0 {
		t.Fatalf("%d writes refused: the notices grew past the reserve", len(ss.refused))
	}
	b.m.mu.Lock()
	part := b.m.size.conn[firstConn0(b.m)]
	b.m.mu.Unlock()
	if part > stateConnReserve+8<<10 {
		t.Fatalf("the connection's part %d passed its reserve %d", part, stateConnReserve)
	}
}

func TestStateNotHeldBackByItsOwnMark(t *testing.T) {
	d := newDevFixture(t)
	id, _ := envelope.NewULID(time.Now())
	probe, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "device.pair.create", TS: time.Now(), Body: []byte(`{"role":"desktop"}`)})
	d.m.mu.Lock()
	d.m.opt.StateLimit = d.m.size.used + d.m.stateInCost(probe) + 100
	d.m.mu.Unlock()
	for i := range 3 {
		d.sendID(d.self(), id, "device.pair.create", `{"role":"desktop"}`)
		if rs := d.responses(t); len(rs) == 1 {
			return
		}
		_ = i
	}
	t.Fatal("held back three times in the band of its own mark")
}

// limitSink answers limit storage, as messaging does at a contact's
// quarter.
type limitSink struct{}

func (limitSink) Name() string { return "limitsink" }
func (limitSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.limited", Request: true, From: []string{KindApp}}}
}
func (limitSink) Load(json.RawMessage) error     { return nil }
func (limitSink) Save() (json.RawMessage, error) { return nil, nil }
func (limitSink) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, LimitError("storage", 1)
}

// M3: a request its handler refuses for room leaves no mark, so the same
// id runs once there is room.
func TestStateHandlerStorageRefusalUnmarked(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.addFeature(limitSink{})
	d.m.mu.Unlock()
	stateLimitListTest(t, "x.limited")
	id, _ := envelope.NewULID(time.Now())
	d.sendID(d.self(), id, "x.limited", `{}`)
	d.m.mu.Lock()
	_, marked := d.m.st.SeenInner[d.devPeer.ID+"|"+id]
	_, kept := d.m.st.Responses[d.devPeer.ID+"|"+id]
	d.m.mu.Unlock()
	if marked || kept {
		t.Fatalf("marked %v, kept %v", marked, kept)
	}
}

// M5: during the write's backoff, a batch that ran a delete (or another
// write on the passing list) tries its write at once.
func TestStateDeleteTriesTheWrite(t *testing.T) {
	d := newDevFixture(t)
	fs := failWrites(d, 1<<20)
	attempts := func() int { fs.mu.Lock(); defer fs.mu.Unlock(); return 1<<20 - fs.failState }
	_ = d.send("x.none", []byte(`{}`))
	_ = d.send("x.none", []byte(`{}`))
	_ = d.send("x.none", []byte(`{}`)) // within the backoff now
	a := attempts()
	_ = d.send("block.add", []byte(`{}`)) // on the list, and it may free room
	if attempts() != a+1 {
		t.Fatalf("a passing write within the backoff: %d attempts, want %d", attempts(), a+1)
	}
}

// An agent past the limit still asks for its session, within its reserve;
// its writes are refused.
func TestStateAgentKeepsItsSession(t *testing.T) {
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x71)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1
	raw := make([]byte, 600)
	if v, _, _ := d.m.stateGate(ag.peer, &envelope.Inner{ID: "a", Type: "device.session.request"}, raw, true, false); v != gateAdmit {
		t.Fatal("an agent past the limit could not ask for a session")
	}
	if v, _, _ := d.m.stateGate(ag.peer, &envelope.Inner{ID: "b", Type: "agent.request"}, raw, true, false); v == gateAdmit {
		t.Fatal("an agent past the limit made a request")
	}
}

// N4: a connection.receiving that repeats the current value leaves no
// mark and counts nothing.
func TestStateReceivingRepeatUnmarked(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	send := func(v bool) {
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			a.m.sendTo(p, TypeConnReceiving, []byte(fmt.Sprintf(`{"receiving":%v}`, v)), a.m.now())
		}
		a.m.mu.Unlock()
		pump(t, a, b)
	}
	send(false)
	b.m.mu.Lock()
	marks := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs)
	b.m.mu.Unlock()
	for range 20 {
		send(false)
	}
	b.m.mu.Lock()
	after := len(b.m.st.SeenInner) + len(b.m.st.SeenMsgIDs)
	b.m.mu.Unlock()
	if after != marks {
		t.Fatalf("repeats left marks: %d → %d", marks, after)
	}
}

// §7.5: every type the vault registers has a gate entry for every kind of
// sender that may send it (the features' types: features/all).
func TestStateGateCoversTheRegistry(t *testing.T) {
	d := newDevFixture(t)
	for typ, te := range d.m.registry {
		if strings.HasPrefix(typ, "test.") || strings.HasPrefix(typ, "spend.") {
			continue
		}
		for _, kind := range te.spec.From {
			req := te.request(kind)
			if !StateGateHasEntry(kind, typ, req) {
				t.Errorf("%s from a %s has no gate entry", typ, kind)
			}
		}
	}
}

// §7.5: a device's reserve used up by settings.set, then each request that
// keeps the member in charge still goes through, and its marks stay
// bounded per device.
func TestStateKeepPastTheDeviceReserve(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1
	d.m.mu.Unlock()
	sbFlood(t, d, d.self(), "settings.set", 4500) // its reserve used up (about 72 bytes a mark)
	d.m.mu.Lock()
	marks0 := len(d.m.st.SeenInner)
	d.m.mu.Unlock()
	for typ := range gateKeepWhy {
		d.m.mu.Lock()
		v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "k-" + typ, Type: typ}, make([]byte, 600), true, false)
		d.m.mu.Unlock()
		if v != gateAdmit {
			t.Errorf("%s refused with the device's reserve used up", typ)
		}
	}
	_ = marks0
	sbFloodBody(t, d, d.self(), "device.unlink", `{"device_id":"nobody"}`, 200) // a keep type, many times
	d.m.mu.Lock()
	after1 := len(d.m.st.SeenInner)
	d.m.mu.Unlock()
	sbFloodBody(t, d, d.self(), "device.unlink", `{"device_id":"nobody"}`, 200)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if n := len(d.m.st.KeepMarks[d.devPeer.ID]); n > gateKeepMarks {
		t.Fatalf("%d keep marks for the device, past %d", n, gateKeepMarks)
	}
	if after2 := len(d.m.st.SeenInner); after2 > after1 {
		t.Fatalf("keep requests past the reserve kept adding marks: %d → %d", after1, after2)
	}
}

// sbFloodBody is sbFlood with a body.
func sbFloodBody(t *testing.T, d *devFixture, td *tdev, typ, body string, n int) {
	t.Helper()
	var pending [][]byte
	for range n {
		id, _ := envelope.NewULID(testNow())
		raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: testNow(), Body: []byte(body), Features: []string{handshake.CapConfirm}})
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, raw)
	}
	for round := 0; len(pending) > 0 && round < 200; round++ {
		batch := pending[:min(32, len(pending))]
		var msgs []Message
		for _, raw := range batch {
			d.seq++
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("fb%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), Payload: raw})
		}
		c := &fakeCollector{}
		_ = d.m.ProcessBatch(context.Background(), c, msgs)
		_ = d.responses(t)
		acked := map[string]bool{}
		for _, id := range c.acked {
			acked[id] = true
		}
		var left [][]byte
		for i, raw := range batch {
			if !acked[msgs[i].MsgID] {
				left = append(left, raw) // the relay delivers it again
			}
		}
		pending = append(left, pending[len(batch):]...)
	}
}
