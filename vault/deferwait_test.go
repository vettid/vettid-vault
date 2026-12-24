package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// waitStub is an app request whose handler waits (DeferWait) on the stub's channel, then answers {"n":runs}; it
// keeps the cached form apart (CacheResponseAs) to show the continuation's session forms are kept.
type waitStub struct {
	mu    sync.Mutex
	ch    chan struct{}
	bound time.Duration
	runs  int
	ended int // the waits ended, on every path
}

func (g *waitStub) Name() string                   { return "waitstub" }
func (g *waitStub) Load(json.RawMessage) error     { return nil }
func (g *waitStub) Save() (json.RawMessage, error) { return nil, nil }
func (g *waitStub) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.wait", Request: true, From: []string{KindApp, KindDesktop}}}
}
func (g *waitStub) Handle(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	g.mu.Lock()
	ch, bound := g.ch, g.bound
	g.mu.Unlock()
	if err := s.DeferWait(ch, bound, func(s *Session) (json.RawMessage, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.runs++
		s.CacheResponseAs(json.RawMessage(`{"cached":true}`))
		return json.RawMessage(`{"n":` + string(rune('0'+g.runs)) + `}`), nil
	}, func() {
		g.mu.Lock()
		g.ended++
		g.mu.Unlock()
	}); err != nil {
		return nil, err
	}
	return nil, ErrDeferred
}

func (g *waitStub) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.runs
}

func (g *waitStub) endedCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ended
}

// awaitReply polls td's inbox for the answer to reqID for up to d.
func awaitReply(f *ocFixture, td *tdev, reqID string, d time.Duration) *envelope.Inner {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if r := find(f.inbox(td)[td.peer.ID], reply(reqID)); r != nil {
			return r
		}
	}
	return nil
}

// VAULT-MESSAGING 0.100.29: a request that waits is answered when its channel closes, with the continuation's
// answer and cached form; a second request from the device meanwhile is busy, one from another device waits too.
func TestDeferWaitAnswersWhenTheWaitEnds(t *testing.T) {
	f := newOCFixture(t)
	g := &waitStub{ch: make(chan struct{}), bound: time.Minute}
	f.m.addFeature(g)
	first := f.sendAs(f.app, "test.wait", `{}`)
	if r := awaitReply(f, f.app, first, 100*time.Millisecond); r != nil {
		t.Fatalf("answered before the wait ended: %+v", r)
	}
	if r := f.req(t, f.app, "test.wait", `{}`); errCode(r) != "busy" {
		t.Fatalf("a second request from the device during the wait: %q", errCode(r))
	}
	desk := f.sendAs(f.desk, "test.wait", `{}`)
	close(g.ch)
	var r, rd *envelope.Inner
	for end := time.Now().Add(5 * time.Second); (r == nil || rd == nil) && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		in := f.inbox(f.app, f.desk) // one read: it clears every device's deposits
		if x := find(in[f.app.peer.ID], reply(first)); x != nil {
			r = x
		}
		if x := find(in[f.desk.peer.ID], reply(desk)); x != nil {
			rd = x
		}
	}
	if r == nil || r.Status != envelope.StatusOK || !strings.Contains(string(r.Body), `"n":`) {
		t.Fatalf("answer after the wait: %+v", r)
	}
	if rd == nil || rd.Status != envelope.StatusOK {
		t.Fatalf("the other device's request: %+v", rd)
	}
	f.m.mu.Lock()
	cr, ok := f.m.st.Responses[f.app.peer.ID+"|"+first]
	busy := len(f.m.waitBusy)
	f.m.mu.Unlock()
	if !ok {
		t.Fatal("the answer is not cached for retransmissions")
	}
	if busy != 0 {
		t.Fatalf("waits left marked: %d", busy)
	}
	// The cached copy is the continuation's cached form: a retransmission gets it.
	f.m.mu.Lock()
	in, err := envelope.ParseInner(cr.Inner, envelope.ModeSealed)
	f.m.mu.Unlock()
	if err != nil || !strings.Contains(string(in.Body), `"cached":true`) {
		t.Fatalf("cached form: %v %s", err, in.Body)
	}
	if g.count() != 2 {
		t.Fatalf("%d runs", g.count())
	}
}

// The wait is bounded: a channel that never closes ends it at the bound.
func TestDeferWaitBounded(t *testing.T) {
	f := newOCFixture(t)
	g := &waitStub{ch: make(chan struct{}), bound: 30 * time.Millisecond}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	if r := awaitReply(f, f.app, id, 5*time.Second); r == nil || r.Status != envelope.StatusOK {
		t.Fatalf("not answered at the bound: %+v", r)
	}
}

// After the wait the request is judged again as dispatch judges it: the holder gone is credential_required with the
// no_holder body, the owner check's deadline passed is owner_check_required, the desktop's session ended is
// session_required, and the continuation does not run; the control runs it.
func TestDeferWaitJudgedAgain(t *testing.T) {
	for _, c := range []struct {
		name    string
		desktop bool
		then    func(f *ocFixture)
		code    string
	}{
		{"the holder gone", false, func(f *ocFixture) { f.oc.noHolder = true }, "credential_required"},
		{"the deadline passed", false, func(f *ocFixture) { f.pastDeadline() }, "owner_check_required"},
		{"the session ended", true, func(f *ocFixture) { f.desk.peer.Access.Expires = time.Now().Add(-time.Second) }, "session_required"},
		{"nothing (control)", false, func(*ocFixture) {}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newOCFixture(t)
			ch := make(chan struct{})
			g := &waitStub{ch: ch, bound: time.Minute}
			f.m.addFeature(g)
			td := f.app
			if c.desktop {
				td = f.desk
			}
			id := f.sendAs(td, "test.wait", `{}`)
			f.m.mu.Lock()
			c.then(f)
			f.m.mu.Unlock()
			close(ch)
			r := awaitReply(f, td, id, 5*time.Second)
			if r == nil {
				t.Fatal("not answered")
			}
			if errCode(r) != c.code {
				t.Fatalf("answered %q, want %q (%s)", errCode(r), c.code, r.Body)
			}
			if want := map[bool]int{true: 0, false: 1}[c.code != ""]; g.count() != want {
				t.Fatalf("the continuation ran %d times, want %d", g.count(), want)
			}
			if g.endedCount() != 1 {
				t.Fatalf("the wait's end ran %d times, want 1 (refused or not)", g.endedCount())
			}
		})
	}
}

// A vault locked during the wait answers nothing and runs nothing.
func TestDeferWaitLockedNoAnswer(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	if err := f.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(ch)
	for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	settle(f.m)
	if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
		t.Fatalf("a locked vault answered: %+v", r)
	}
	if g.count() != 0 {
		t.Fatal("the continuation ran after the lock")
	}
	if g.endedCount() != 1 {
		t.Fatalf("the wait's end ran %d times after the lock, want 1", g.endedCount())
	}
}

// waitVolatile is a volatile request whose handler tries to wait and, refused (ErrNoWait), answers at once.
type waitVolatile struct{}

func (waitVolatile) Name() string                   { return "waitvolatile" }
func (waitVolatile) Load(json.RawMessage) error     { return nil }
func (waitVolatile) Save() (json.RawMessage, error) { return nil, nil }
func (waitVolatile) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.waitvol", Request: true, Volatile: true, From: []string{KindApp}}}
}
func (waitVolatile) Handle(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	err := s.DeferWait(make(chan struct{}), time.Minute, func(*Session) (json.RawMessage, error) {
		return json.RawMessage(`{"later":true}`), nil
	}, nil)
	if errors.Is(err, ErrNoWait) {
		return json.RawMessage(`{"now":true}`), nil
	}
	if err != nil {
		return nil, err
	}
	return nil, ErrDeferred
}

// A volatile request does not wait (its answer is never cached under its id): DeferWait refuses it with ErrNoWait.
func TestDeferWaitNotForVolatile(t *testing.T) {
	f := newOCFixture(t)
	f.m.addFeature(waitVolatile{})
	r := f.req(t, f.app, "test.waitvol", `{}`)
	if r.Status != envelope.StatusOK || !strings.Contains(string(r.Body), `"now":true`) {
		t.Fatalf("a volatile request waited: %+v %s", r, r.Body)
	}
}

// resend sends the request id from td again, sealed anew: a device's retransmission.
func resend(f *ocFixture, td *tdev, id, typ, body string) {
	f.seq++
	raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: testNow(), Body: []byte(body), Features: []string{handshake.CapConfirm}})
	if err != nil {
		panic(err)
	}
	msg := Message{MsgID: fmt.Sprintf("r%d", f.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), Payload: raw}
	_ = f.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
}

// A retransmission of the waiting request, during the wait and after its answer, runs nothing more: during the wait
// it is dropped (seen, no answer yet; dispatch's dedupe, before any handler), after it gets the cached answer; the
// continuation runs once.
func TestDeferWaitRetransmittedRunsOnce(t *testing.T) {
	f := newOCFixture(t)
	g := &waitStub{ch: make(chan struct{}), bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	resend(f, f.app, id, "test.wait", `{}`)
	if r := awaitReply(f, f.app, id, 100*time.Millisecond); r != nil {
		t.Fatalf("a retransmission during the wait was answered: %+v", r)
	}
	close(g.ch)
	r := awaitReply(f, f.app, id, 5*time.Second)
	if r == nil || r.Status != envelope.StatusOK {
		t.Fatalf("answer after the wait: %+v", r)
	}
	resend(f, f.app, id, "test.wait", `{}`)
	again := awaitReply(f, f.app, id, 5*time.Second)
	if again == nil || again.Status != envelope.StatusOK || !strings.Contains(string(again.Body), `"cached":true`) {
		t.Fatalf("a retransmission after the answer: %+v", again)
	}
	if g.count() != 1 || g.endedCount() != 1 {
		t.Fatalf("the continuation ran %d times, the wait ended %d times; want 1 and 1", g.count(), g.endedCount())
	}
}

// A device that is no longer active when the wait ends (removed, or stale) is answered nothing, and the
// continuation does not run; the wait's end still runs.
func TestDeferWaitDeviceGoneNoAnswer(t *testing.T) {
	for _, tc := range []struct {
		name string
		gone func(m *Manager, id string)
	}{
		{"removed", func(m *Manager, id string) { delete(m.st.Devices, id) }},
		{"stale", func(m *Manager, id string) { m.st.Devices[id].State = PeerStale }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOCFixture(t)
			g := &waitStub{ch: make(chan struct{}), bound: time.Minute}
			f.m.addFeature(g)
			id := f.sendAs(f.app, "test.wait", `{}`)
			f.m.mu.Lock()
			tc.gone(f.m, f.app.peer.ID)
			f.m.mu.Unlock()
			close(g.ch)
			for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
				time.Sleep(5 * time.Millisecond)
			}
			settle(f.m)
			if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
				t.Fatalf("a device gone during the wait was answered: %+v", r)
			}
			if g.count() != 0 || g.endedCount() != 1 {
				t.Fatalf("continuation ran %d times, the wait ended %d times; want 0 and 1", g.count(), g.endedCount())
			}
		})
	}
}

// DeferWait for the request already waiting reuses its wait (should a handler see it twice): no second wait runs.
func TestDeferWaitSameRequestReusesTheWait(t *testing.T) {
	f := newOCFixture(t)
	g := &waitStub{ch: make(chan struct{}), bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	f.m.mu.Lock()
	p := f.m.st.Devices[f.app.peer.ID]
	s := &Session{m: f.m, peer: p, host: managerHost{f.m}, from: info(p), ctx: context.Background(), now: f.m.now(),
		inner: &envelope.Inner{ID: id, Type: "test.wait", TS: testNow()}}
	err := s.DeferWait(g.ch, time.Minute, func(*Session) (json.RawMessage, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.runs++
		return json.RawMessage(`{}`), nil
	}, nil)
	f.m.mu.Unlock()
	if err != nil {
		t.Fatalf("the same request again: %v", err)
	}
	close(g.ch)
	if r := awaitReply(f, f.app, id, 5*time.Second); r == nil {
		t.Fatal("no answer")
	}
	time.Sleep(100 * time.Millisecond) // a second wait, had one started, would have run by now
	settle(f.m)
	if g.count() != 1 {
		t.Fatalf("the continuation ran %d times, want 1", g.count())
	}
}

// settle takes and releases the vault's lock: the wait's end runs in the same hold of the lock as any answer, so
// past it the answer, if any, is out.
func settle(m *Manager) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_ = m.waitBusy
}
