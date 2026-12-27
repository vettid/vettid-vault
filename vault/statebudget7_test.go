package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"crypto/ed25519"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// D: the classes the lead decided, as a fixed table: a change to the gate's
// tables that moves one of them fails here.
func TestStateGateDecidedClasses(t *testing.T) {
	for _, c := range []struct {
		kind, typ string
		req       bool
		want      gateClass
	}{
		{KindConnection, "connection.removed", false, gateKeep},
		{KindConnection, "data.revoked", false, gateWithdraw},
		{KindConnection, "location.stopped", false, gateWithdraw},
		{KindConnection, "connection.authenticate.withdraw", false, gateWithdraw},
		{KindConnection, "intro.closed", false, gateWithdraw},
		{KindConnection, "vote.closed", false, gateReserve},
		{KindConnection, "profile.update", false, gateNormal},
		{KindConnection, "message.deliver", false, gateNormal},
		{KindConnection, "message.receipt", false, gateReserve},
		{KindConnection, "presence.ping", false, gateReserve},
		{KindConnection, "call.offer", false, gateReserve},
		{KindApp, "call.start", true, gateReserve},
		{KindApp, "vote.cast", true, gateNormal},
		{KindApp, "settings.set", true, gateReserve},
		{KindApp, "message.send", true, gateNormal},
		{KindApp, "vault.lock", true, gateKeep},
		{KindApp, "credential.utk.get", true, gateKeep},
		{KindApp, "credential.get", true, gateKeep},
		{KindApp, "credential.ack", true, gateKeep},
		{KindApp, "location.share.stop", true, gateKeep},
		{KindApp, "grant.revoke", true, gateKeep},
		{KindApp, "block.add", true, gateKeep},
		{KindApp, "device.session.end", true, gateKeep},
		{KindApp, "device.session.deny", true, gateKeep},
		{KindApp, "connection.decline", true, gateKeep},
		{KindApp, "approval.decide", true, gateKeep},
		{KindApp, "feed.list", true, gateRead},
		{KindAgent, "device.session.end", true, gateKeep},
		{KindAgent, "device.session.request", true, gateReserve},
		{KindAgent, "agent.request", true, gateNormal},
	} {
		if got, _ := gateClassOf(c.kind, c.typ, false, c.req); got != c.want {
			t.Errorf("%s from a %s: class %d, decided %d", c.typ, c.kind, got, c.want)
		}
	}
	if c := gateClassIn(KindConnection, &envelope.Inner{Type: "connection.removed", Re: "x"}, false, false); c != gateNormal {
		t.Errorf("an answer to nothing: class %d, want normal", c)
	}
}

// B1: a new phone without UTKs, the shared reserve used up by others, the
// owner check due: its UTK steps still go through.
func TestStateUTKStepsPastTheSharedReserve(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + stateAppReserve + 1, conn: map[string]int{d.devPeer.ID: (1<<20)/4 + stateConnReserve + 1}}
	for _, typ := range []string{"credential.utk.get", "credential.get", "credential.ack", TypeOwnerCheck, "pin.change", "credential.unlock"} {
		if v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "u-" + typ, Type: typ}, make([]byte, 600), true, false); v != gateAdmit {
			t.Errorf("%s refused with every reserve used up", typ)
		}
	}
}

// B2: a withdrawal of nothing in a later batch still waits behind its
// sender's message held back in an earlier one, through dispatch; once that
// message is in, the wait ends.
func TestStateWithdrawalWaitsAcrossBatches(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x91)
	d.m.mu.Lock()
	d.m.addFeature(&revokeSink{held: map[string]bool{}})
	d.m.opt.StateLimit = 1 << 20
	p := d.m.st.Connections[td.peer.ID]
	held := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9HLD", Type: "x.budget"}
	d.m.heldBackMark(p, held, d.m.now()) // as a batch before would have
	d.m.mu.Unlock()
	c := &fakeCollector{}
	msg := d.connMsg(t, td, "data.revoked", `{"grant_id":"g-new"}`)
	_ = d.m.ProcessBatch(context.Background(), c, []Message{msg})
	for _, a := range c.acked {
		if a == msg.MsgID {
			t.Fatal("a withdrawal of nothing acked while a message held back before it waits")
		}
	}
	d.m.mu.Lock()
	d.m.heldBack[p.ID] = heldBackEntry{id: held.ID, until: d.m.now().Add(-time.Second)} // its lease and margin passed
	d.m.mu.Unlock()
	c = &fakeCollector{}
	_ = d.m.ProcessBatch(context.Background(), c, []Message{msg})
	if len(c.acked) == 0 {
		t.Fatal("the withdrawal still waits after the held-back message's time")
	}
}

// B3: a device's relay marks are kept with it, counted in its part, and go
// at its unlink; a read leaves none.
func TestStateDeviceRelayMarks(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x92)
	d.m.mu.Lock()
	desk.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(time.Hour)}
	d.m.mu.Unlock()
	d.sendFrom(t, desk, &envelope.Inner{Type: "settings.set", Body: []byte(`{}`)})
	d.sendFrom(t, desk, &envelope.Inner{Type: "vault.status", Body: []byte(`{}`)})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	n := 0
	for k, id := range d.m.st.MsgIDPeer {
		if id == desk.peer.ID {
			n++
			if _, ok := d.m.st.SeenMsgIDs[k]; !ok {
				t.Fatal("a sender kept for a relay mark that is gone")
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d relay marks kept with the desktop, want 1 (the read leaves none)", n)
	}
	d.m.measureState([]byte("{}"))
	if d.m.size.conn[desk.peer.ID] == 0 {
		t.Fatal("the desktop's relay mark not in its part")
	}
	d.m.removePeer(desk.peer, "", d.m.now())
	for k, id := range d.m.st.MsgIDPeer {
		if id == desk.peer.ID {
			t.Fatalf("a removed desktop's relay mark %s stayed", k)
		}
	}
}

// A1, A3: from a desktop through dispatch, a request to be held is admitted
// on the reserve at its held size; at 8 held, or without room, it is
// answered limit and leaves no mark; what an approval starts is gated anew
// (the room changed between the hold and the approval: limit).
func TestStateHeldThroughDispatch(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x93)
	d.m.mu.Lock()
	desk.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(24 * time.Hour)}
	d.m.mu.Unlock()
	send := func() string {
		id, _ := envelope.NewULID(time.Now())
		d.sendFrom(t, desk, &envelope.Inner{ID: id, Type: "settings.set", Body: []byte(`{}`)})
		return id
	}
	for i := 0; i < MaxHeldPerDevice; i++ {
		send()
	}
	d.m.mu.Lock()
	if len(d.m.st.Held) != MaxHeldPerDevice {
		d.m.mu.Unlock()
		t.Fatalf("setup: %d held", len(d.m.st.Held))
	}
	d.m.mu.Unlock()
	ninth := send()
	d.m.mu.Lock()
	_, marked := d.m.st.SeenInner[desk.peer.ID+"|"+ninth]
	d.m.mu.Unlock()
	if marked {
		t.Fatal("the ninth, refused, left a mark")
	}
	// The room changes: every reserve used up. The approval runs it anew.
	d.m.mu.Lock()
	var aid string
	for id := range d.m.st.Held {
		aid = id
		break
	}
	d.m.opt.StateLimit = 1
	d.m.size.used = 1 + stateAllReserve + stateAppReserve + 1 // every reserve used up
	d.m.mu.Unlock()
	r := d.appRequest(t, "approval.decide", fmt.Sprintf(`{"approval_id":%q,"approve":true}`, aid))
	if r == nil || r.Error != nil || !jsonHas(r.Body, `"result":"limit"`) {
		t.Fatalf("an approval past every reserve: %+v", r)
	}
	// Without room for a new hold: limit, no mark.
	d.m.mu.Lock()
	for id := range d.m.st.Held {
		delete(d.m.st.Held, id)
	}
	d.m.size.used = 1 + stateAllReserve + stateAppReserve + 1 // measured again by the write: used up again
	d.m.mu.Unlock()
	// block.add is keep (the gate always admits it); from a desktop it is
	// held: the hold's own room refuses it.
	tenth, _ := envelope.NewULID(time.Now())
	d.sendFrom(t, desk, &envelope.Inner{ID: tenth, Type: "block.add", Body: []byte(`{"connection_id":"c9"}`)})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if _, marked := d.m.st.SeenInner[desk.peer.ID+"|"+tenth]; marked || len(d.m.st.Held) != 0 {
		t.Fatal("a hold without room left a mark or a held copy")
	}
}

// appRequest sends a request from the app and returns its answer.
func (d *devFixture) appRequest(t *testing.T, typ, body string) *envelope.Inner {
	t.Helper()
	id, _ := envelope.NewULID(time.Now())
	d.sendID(d.self(), id, typ, body)
	for _, r := range d.responses(t) {
		if r.Re == id {
			return r
		}
	}
	return nil
}

func jsonHas(b json.RawMessage, s string) bool { return strings.Contains(string(b), s) }

// sendStub stands in for messaging's message.send at the gate.
type sendStub struct{}

func (sendStub) Name() string { return "sendstub" }
func (sendStub) Types() []TypeSpec {
	return []TypeSpec{{Type: "message.send", Request: true, From: []string{KindApp}}}
}
func (sendStub) Load(json.RawMessage) error     { return nil }
func (sendStub) Save() (json.RawMessage, error) { return nil, nil }
func (sendStub) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}

// B6: a message.send refused at the gate deletes its uploaded blob; one
// held back (it comes again) keeps it.
func TestStateRefusedSendDeletesItsBlob(t *testing.T) {
	d := newDevFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.m.mu.Lock()
	d.m.addFeature(sendStub{})
	d.m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + stateAppReserve + 1, conn: map[string]int{}}
	d.m.mu.Unlock()
	blob, _ := envelope.NewULID(time.Now())
	body := fmt.Sprintf(`{"connection_id":"c1","attachment":{"blob":{"id":%q}}}`, blob)
	d.sendFrom(t, d.self(), &envelope.Inner{Type: "message.send", Body: []byte(body)})
	d.m.mu.Lock()
	if len(d.m.att.drops) != 1 || d.m.att.drops[0] != blob {
		d.m.mu.Unlock()
		t.Fatalf("the refused send's blob: drops %v", d.m.att.drops)
	}
	// Held back on the estimate only (it comes again): its blob is kept.
	d.m.att.drops = nil
	d.m.size = stateSize{used: 1000, grown: 1 << 20, conn: map[string]int{}}
	d.m.mu.Unlock()
	blob2, _ := envelope.NewULID(time.Now())
	d.sendFrom(t, d.self(), &envelope.Inner{Type: "message.send", Body: []byte(fmt.Sprintf(`{"connection_id":"c1","attachment":{"blob":{"id":%q}}}`, blob2))})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(d.m.att.drops) != 0 {
		t.Fatalf("a send held back deleted its blob: %v", d.m.att.drops)
	}
}

// B8 and the 16 at the approval: a used invitation counts while its
// pairing waits; with 16 paired, the approval is refused limit devices.
func TestStateSixteenAtTheApproval(t *testing.T) {
	d := newDevFixture(t)
	for i := 0; i < MaxCopyDevices-1; i++ {
		d.addDevice(t, fmt.Sprintf("desk%02d", i), KindDesktop, byte(0xa0+i))
	}
	d.m.mu.Lock()
	now := d.m.now()
	d.m.st.Invites["inv-u"] = &Invite{ID: "inv-u", Kind: KindDesktop, Used: true, Exp: now.Add(time.Hour)}
	base := d.m.copyDevices()
	d.m.st.Requests["pr-1"] = &Request{ID: "pr-1", Dir: ReqIn, InviteID: "inv-u", Peer: &Peer{ID: "new", Kind: KindDesktop}, Created: now, Expires: now.Add(time.Hour)}
	if got := d.m.copyDevices(); got != base+1 {
		d.m.mu.Unlock()
		t.Fatalf("a used invitation with its pairing waiting: %d, want %d", got, base+1)
	}
	d.m.mu.Unlock()
	r := d.appRequest(t, "device.pair.approve", `{"pairing_id":"pr-1"}`)
	if r == nil || r.Error == nil || r.Error.Code != "limit" || !jsonHas(r.Body, `"devices"`) {
		t.Fatalf("an approval at 16 paired: %+v", r)
	}
}

// C1: during the backoff a write is tried at once for the member's own
// devices; for others at most every 15 s.
func TestStateTryWriteForOthersThrottled(t *testing.T) {
	d := newDevFixture(t)
	c := d.addConnection("c1", 0x94)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.tryWriteFor(c)
	if !d.m.stateTryWrite {
		t.Fatal("the first try for a contact refused")
	}
	d.m.stateTryWrite = false
	d.m.tryWriteFor(c)
	if d.m.stateTryWrite {
		t.Fatal("a second try for a contact within 15 s")
	}
	d.m.tryWriteFor(d.devPeer)
	if !d.m.stateTryWrite {
		t.Fatal("the app's try held back")
	}
}

// D: during the write's backoff, a read's answer goes out at once (when no
// answer queued before it to that device waits for the write: it never
// overtakes one).
func TestStateReadAnswerDuringBackoff(t *testing.T) {
	d := newDevFixture(t)
	failWrites(d, 1<<20)
	d.m.mu.Lock()
	d.m.unsavedFails, d.m.nextWriteTry = 2, d.m.now().Add(time.Minute) // within the backoff
	d.m.mu.Unlock()
	r := d.appRequest(t, "vault.status", `{}`)
	if r == nil || r.Error != nil {
		t.Fatalf("a read during the backoff: %+v", r)
	}
}

// D, C1: while writes fail, a second ephemeral drop is also acked only
// after a stored write.
func TestStateSecondEphemeralDropWhileBehind(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	b.m.addFeature(&ephSink{})
	b.m.stateBehind = true
	p := b.m.st.Connections[firstConn0(b.m)]
	_ = a
	for i := 0; i < 2; i++ {
		in := &envelope.Inner{ID: fmt.Sprintf("e%d", i), Type: "x.eph", Exp: time.Now().Add(time.Minute)}
		if d, done := b.m.gateIn(p, in, b.m.registry["x.eph"], make([]byte, 300), true, b.m.now()); !done || d != ackAfterFlush {
			t.Fatalf("drop %d while writes fail: %v %v, want ackAfterFlush", i+1, d, done)
		}
	}
}

// D: the warning's latch holds across a real lock and unlock.
func TestStateWarnLatchAfterReopen(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	sinkOf(d)
	d.m.opt.StateLimit = 1000
	d.m.size, d.m.acct = stateSize{used: 850}, acctState{} // content as set
	d.m.stateWarn(d.m.now())
	if !d.m.st.StorageWarned {
		d.m.mu.Unlock()
		t.Fatal("setup: not warned")
	}
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := Unlock(context.Background(), UnlockParams{Options: d.opts, VaultID: d.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := &recSink{}
	m.addFeature(rs)
	m.opt.StateLimit = 1000
	m.size = stateSize{used: 860}
	m.stateWarn(m.now())
	for _, a := range rs.got {
		if a.Kind == "storage.warning" {
			t.Fatal("warned again after a reopen, without falling below 70%")
		}
	}
}

// D: order after a held-back message, through dispatch: a later message of
// the same contact, in a later batch, waits until the held-back one is in.
func TestStateOrderAfterHeldBackThroughDispatch(t *testing.T) {
	a, b, _ := sbPair(t, 1<<20)
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		a.m.sendTo(p, "x.budget", []byte(`{}`), a.m.now())
		a.m.sendTo(p, "x.budget", []byte(`{}`), a.m.now())
	}
	a.m.mu.Unlock()
	deps := srTake(t, a, b)
	if len(deps) != 2 {
		t.Fatalf("setup: %d deposits", len(deps))
	}
	pk := relayauth.EncodeKey(a.m.keys.relay.Public().(ed25519.PublicKey))
	msg := func(i int) Message {
		return Message{MsgID: fmt.Sprintf("ord-%d", i), Sender: pk, JTI: deps[i].jti, Payload: deps[i].payload}
	}
	acked := func(ms ...Message) map[string]bool {
		c := &fakeCollector{}
		_ = b.m.ProcessBatch(context.Background(), c, ms)
		out := map[string]bool{}
		for _, id := range c.acked {
			out[id] = true
		}
		return out
	}
	b.m.mu.Lock()
	b.m.size.grown = 1 << 20 // only the estimate refuses: the first is held back
	b.m.mu.Unlock()
	if got := acked(msg(0)); got["ord-0"] {
		t.Fatal("setup: the first was not held back")
	}
	if got := acked(msg(1)); got["ord-1"] {
		t.Fatal("the second, in a later batch, did not wait behind the first")
	}
	if got := acked(msg(0), msg(1)); !got["ord-0"] || !got["ord-1"] {
		t.Fatalf("once the first is in, both: %v", got)
	}
}

// B5: a sender at its quarter has its own kept answers evicted, oldest
// first, before it is refused.
func TestStateOwnAnswersEvictedAtTheQuarter(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 4 << 20
	big := make([]byte, 600<<10)
	for i := 0; i < 2; i++ {
		k := fmt.Sprintf("%s|old%d", d.devPeer.ID, i)
		d.m.st.Responses[k] = CachedResponse{Inner: append([]byte(nil), big...), Expires: d.m.now().Add(time.Duration(i) * time.Hour)}
	}
	d.m.measureState([]byte(strings.Repeat("x", 1500<<10)))
	if d.m.size.conn[d.devPeer.ID] <= (4<<20)/4 {
		t.Fatalf("setup: part %d not past the quarter", d.m.size.conn[d.devPeer.ID])
	}
	if v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "n", Type: "item.create"}, make([]byte, 600), true, false); v != gateAdmit {
		t.Fatal("refused at the quarter with its own kept answers still there")
	}
	if _, ok := d.m.st.Responses[d.devPeer.ID+"|old0"]; ok {
		t.Fatal("the oldest kept answer not evicted first")
	}
}

// B7: a request refused at the gate keeps no answer, under its key or "".
func TestStateRefusalKeepsNoAnswer(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + stateAppReserve + 1, conn: map[string]int{}}
	d.m.mu.Unlock()
	r := d.appRequest(t, "connection.update", `{}`)
	if r == nil || r.Error == nil || r.Error.Code != "limit" {
		t.Fatalf("setup: %+v", r)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(d.m.st.Responses) != 0 {
		t.Fatalf("a refusal kept an answer: %d", len(d.m.st.Responses))
	}
}
