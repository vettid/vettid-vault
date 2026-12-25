package vault

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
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

// A held request's copy counts when it is held.
func TestStateHoldCounted(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	g := d.m.size.grown
	in := mustInner(t, "settings.set", strings.Repeat("x", 3000))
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
	if w := d.m.loopWait(0, busy); w > unsavedCollectEvery {
		t.Fatalf("while writes are refused, a 429's wait %v", w)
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
