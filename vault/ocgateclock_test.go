package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// crossFeature moves the vault's clock past the owner check's deadline when it handles test.cross: a long batch's
// handling crossing the deadline.
type crossFeature struct {
	recSink
	cross func()
	then  func(*Session) // what the handler does next, after the crossing
}

func (f *crossFeature) Name() string { return "cross" }
func (f *crossFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.cross", From: []string{KindApp}}}
}
func (f *crossFeature) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	if in.Type == "test.cross" {
		f.cross()
		if f.then != nil {
			f.then(s)
		}
	}
	return nil, nil
}

// sealAs is a message from td for one batch (sendAs without processing it).
func (d *devFixture) sealAs(t *testing.T, td *tdev, typ, body string) (string, Message) {
	t.Helper()
	d.seq++
	id, _ := envelope.NewULID(testNow())
	raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: testNow(), Body: []byte(body), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	return id, Message{MsgID: fmt.Sprintf("g%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), Payload: raw}
}

// §3.6.3: no restricted owner request is served after the deadline. The gate reads the vault's clock when it judges a
// request, not the batch's start: a batch whose handling crosses the deadline serves the restricted request before the
// crossing and refuses the one after it.
func TestTheOwnerCheckGateReadsTheClockAtTheRequest(t *testing.T) {
	f := newOCFixture(t)
	var mu sync.Mutex
	cur := time.Now().UTC()
	f.m.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }
	rec := f.m.st.OwnerCheck
	rec.LastAt, rec.Deadline = cur.Add(-23*time.Hour), cur.Add(time.Minute)
	f.m.addFeature(&crossFeature{cross: func() { mu.Lock(); cur = rec.Deadline.Add(time.Second); mu.Unlock() }})

	before, m1 := f.sealAs(t, f.app, "test.req", `{}`)
	_, m2 := f.sealAs(t, f.app, "test.cross", `{}`)
	after, m3 := f.sealAs(t, f.app, "test.req", `{}`)
	if err := f.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{m1, m2, m3}); err != nil {
		t.Fatal(err)
	}
	in := f.inbox(f.app)[f.app.peer.ID]
	if r := find(in, reply(before)); r == nil || errCode(r) != "" {
		t.Fatalf("the request before the deadline was not served: %v", r)
	}
	if r := find(in, reply(after)); r == nil || errCode(r) != "owner_check_required" {
		t.Fatalf("a restricted request after the deadline, in the same batch, was served: %v", r)
	}
}

// probe reads, in the handler that crossed the deadline, what the owner check says to a feature now; it then
// records an event that would make a feed item and offers the app a feed.event, as a message arriving then would.
type probe struct {
	state   string
	at      time.Time
	handled time.Time // Session.HandledAt, the Manager's clock now
}

func (p *probe) run(s *Session) {
	p.state, p.at, p.handled = s.OwnerCheckState(), s.CheckTime(), s.HandledAt()
	s.Record(Activity{Kind: "message.received", Ref: "probe", Feed: true})
	s.NotifyAllDevices("feed.event", json.RawMessage(`{"kind":"message.received"}`)) // the app sent test.cross: all, so it is offered too
}

// crossingFixture is an owner-check fixture whose clock test.cross moves past the deadline, then probes.
func crossingFixture(t *testing.T) (*ocFixture, *probe, func() time.Time) {
	return crossingFixtureOf(t, true)
}

// crossingFixtureOf is crossingFixture; with cross false test.cross leaves the clock before the deadline (a control).
func crossingFixtureOf(t *testing.T, cross bool) (*ocFixture, *probe, func() time.Time) {
	t.Helper()
	f := newOCFixture(t)
	var mu sync.Mutex
	cur := time.Now().UTC()
	f.m.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }
	rec := f.m.st.OwnerCheck
	rec.LastAt, rec.Deadline = cur.Add(-23*time.Hour), cur.Add(time.Minute)
	crossed := rec.Deadline.Add(time.Second)
	p := &probe{}
	move := func() {
		if cross {
			mu.Lock()
			cur = crossed
			mu.Unlock()
		}
	}
	f.m.addFeature(&crossFeature{cross: move, then: p.run})
	return f, p, func() time.Time { return crossed }
}

// §3.6.3: past a crossing in the middle of a batch, everything the owner check judges reads the clock then, not the
// batch's start: a feature's state and time, vault.status, what reaches the app, and vault.held's counts (an event
// after the crossing is held from the app, so it is counted, and the next tick keeps the count).
func TestAMidBatchCrossingIsSeenByEveryJudgment(t *testing.T) {
	f, probe, crossed := crossingFixture(t)
	_, m1 := f.sealAs(t, f.app, "test.cross", `{}`)
	status, m2 := f.sealAs(t, f.app, "vault.status", `{}`)
	if err := f.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{m1, m2}); err != nil {
		t.Fatal(err)
	}
	if probe.state != OwnerCheckHeld {
		t.Fatalf("a feature read %q after the crossing (Session.OwnerCheckState at the batch's start)", probe.state)
	}
	if !probe.at.Equal(crossed()) {
		t.Fatalf("a feature's CheckTime is %v, not the clock after the crossing %v", probe.at, crossed())
	}
	if !probe.handled.Equal(crossed()) {
		t.Fatalf("a feature's HandledAt is %v, not the vault's clock when it handled the message %v", probe.handled, crossed())
	}
	in := f.inbox(f.app)[f.app.peer.ID]
	r := find(in, reply(status))
	if r == nil {
		t.Fatal("no vault.status answer")
	}
	o, err := strictjson.ParseObject(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	oc, _ := o.Object("owner_check")
	if st, _ := oc.String("state"); st != OwnerCheckHeld {
		t.Fatalf("vault.status after the crossing says %q", st)
	}
	if find(in, ofType("feed.event")) != nil {
		t.Fatal("a feed.event after the crossing reached the app")
	}
	if w := f.m.st.OwnerCheck.Waiting; w.Messages != 1 {
		t.Fatalf("the event after the crossing was not counted: %+v", w)
	}
	// The next batch's tick begins the hold and tells the app, with the count.
	if err := f.m.ProcessBatch(context.Background(), &fakeCollector{}, nil); err != nil {
		t.Fatal(err)
	}
	if w := f.m.st.OwnerCheck.Waiting; w.Messages != 1 {
		t.Fatalf("the tick dropped the count: %+v", w)
	}
	held := find(f.inbox(f.app)[f.app.peer.ID], ofType("vault.held"))
	if held == nil {
		t.Fatal("no vault.held")
	}
	if !strings.Contains(string(held.Body), `"messages":1`) {
		t.Fatalf("vault.held without the count: %s", held.Body)
	}
}

// §3.6.3: a connection request that completes after a crossing in the middle of a batch is not approved
// automatically, even from an in-person invite with auto-approval on: it waits for the member.
func TestAMidBatchCrossingHoldsAnInPersonRequest(t *testing.T) {
	for _, cross := range []bool{true, false} {
		t.Run(fmt.Sprintf("crossed=%v", cross), func(t *testing.T) { inPersonInABatch(t, cross) })
	}
}

// inPersonInABatch completes an in-person request in a batch whose test.cross crosses the deadline or (the
// control) does not: approved automatically only before the deadline.
func inPersonInABatch(t *testing.T, cross bool) {
	f, _, _ := crossingFixtureOf(t, cross)
	f.m.st.Settings.AutoApproveInPerson = true
	inv := f.invite(t, KindConnection, 10*time.Minute)
	n := newNewcomer(t, 0x91)
	n.hsInit(t, f.m, handshake.PurposeConnection, inv.ID, "c2")
	fin := n.finishPayload(t, f.devFixture)
	_, crossMsg := f.sealAs(t, f.app, "test.cross", `{}`)
	if err := f.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{crossMsg, n.message(f.devFixture, fin)}); err != nil {
		t.Fatal(err)
	}
	got := n.received(f.devFixture)
	if !cross {
		if len(got) != 1 || got[0].Type != "connection.approved" {
			t.Fatalf("the control was not approved automatically: %+v", got)
		}
		return
	}
	if len(got) != 0 {
		t.Fatalf("approved automatically after the crossing: %+v", got)
	}
	if len(f.m.st.Requests) != 1 {
		t.Fatalf("the request was not kept pending: %d", len(f.m.st.Requests))
	}
}

// finishPayload is finish without the delivery: n's hs.fin, to go into a batch with other messages.
func (n *newcomer) finishPayload(t testing.TB, d *devFixture) []byte {
	t.Helper()
	var resp []byte
	d.relay.mu.Lock()
	for i, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err == nil && dep.mailbox == n.addr.Mailbox && env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(n.ini.EphKid()) {
			resp = dep.payload
			d.relay.deposits = append(d.relay.deposits[:i:i], d.relay.deposits[i+1:]...)
			break
		}
	}
	d.relay.mu.Unlock()
	if resp == nil {
		t.Fatal("no hs.resp for the newcomer")
	}
	res, err := n.ini.HandleResp(resp, d.m.keys.relay.Public().(ed25519.PublicKey), d.m.now())
	if err != nil {
		t.Fatalf("hs.resp: %v", err)
	}
	n.ep, n.sas, n.tok = res.Epoch, res.SAS, res.Resp.Token
	return res.Fin
}

// message is payload as the relay hands it over from n, as deliver builds it.
func (n *newcomer) message(d *devFixture, payload []byte) Message {
	n.n++
	jti := ""
	if n.tok != "" {
		if c, err := relayauth.ParseToken(n.tok, d.m.keys.relay.Public().(ed25519.PublicKey)); err == nil {
			jti = c.Jti
		}
	}
	return Message{MsgID: fmt.Sprintf("n%x-%d", n.addr.PK[:4], n.n), Sender: relayauth.EncodeKey(n.addr.PK), JTI: jti, Payload: payload}
}

// crossStore moves the clock (cross) when content is read: the 120 s an owner fetch may take crossing the deadline.
type crossStore struct {
	store.Store
	gets   atomic.Int32
	cross  func()
	states atomic.Int32 // writes of the vault's state
}

func (c *crossStore) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	if strings.Contains(key, "state") {
		c.states.Add(1)
	}
	return c.Store.Put(ctx, key, data, ifMatch)
}

func (c *crossStore) Get(ctx context.Context, key string) ([]byte, store.Version, error) {
	c.gets.Add(1)
	if c.cross != nil {
		c.cross()
	}
	return c.Store.Get(ctx, key)
}

// putRelay counts blob uploads, moves the clock during one (cross) and accepts it.
type putRelay struct {
	Relay
	puts  atomic.Int32
	cross func()
	// seen, if set, runs at each deposit after the upload (the answer's among them).
	seen func()
}

func (r *putRelay) Deposit(ctx context.Context, relayURL, mailbox, token string, payload []byte) (string, error) {
	if r.seen != nil && r.puts.Load() > 0 {
		r.seen()
	}
	return r.Relay.Deposit(ctx, relayURL, mailbox, token, payload)
}

func (r *putRelay) PutBlob(context.Context, string, string, string, []byte) (string, time.Time, error) {
	r.puts.Add(1)
	if r.cross != nil {
		r.cross()
	}
	return "01JB2Z6V9K3M4N5P6Q7R8S9T7B", time.Now().Add(time.Hour), nil
}

// §3.6.3, §10.5.1: an owner's message.attachment.get{content} is answered up to 120 s after the gate let it in. The
// owner check is judged again before the content is read, before it is uploaded and with the answer, which carries
// the blob's key: past the deadline the answer is owner_check_required, with no blob, and before the read or the
// upload nothing is uploaded. The control, never past the deadline, is answered with the blob.
func TestAnOwnerFetchIsJudgedAgainBeforeItsReadAndUpload(t *testing.T) {
	for _, c := range []struct {
		name        string
		past        bool // the deadline passed between the request and its turn
		cross, upld bool // it passes during the read, during the upload
		gets, puts  int32
		code        string
		holderGone  bool   // the credential's holder goes during the upload, not the deadline
		body        string // the refusal's body
	}{
		{"before the read", true, false, false, 0, 0, "owner_check_required", false, "{}"},
		{"during the read", false, true, false, 1, 0, "owner_check_required", false, "{}"},
		{"during the upload", false, false, true, 1, 1, "owner_check_required", false, "{}"},
		{"the holder gone during the upload", false, false, true, 1, 1, "credential_required", true, `{"reason":"no_holder"}`},
		{"never (control)", false, false, false, 1, 1, "", false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newOCFixture(t)
			var mu sync.Mutex
			cur := time.Now().UTC()
			rec := f.m.st.OwnerCheck
			rec.LastAt, rec.Deadline = cur.Add(-23*time.Hour), cur.Add(time.Minute)
			if c.past {
				cur = rec.Deadline.Add(time.Second)
			}
			crossNow := func() { mu.Lock(); cur = rec.Deadline.Add(time.Second); mu.Unlock() }
			cs := &crossStore{Store: f.store}
			if c.cross {
				cs.cross = crossNow
			}
			pr := &putRelay{}
			// The upload's crossing: the answer's reading is the first past the deadline, so its latch is new
			// then; the state written at the crossing (mark) and at the first deposit after it (atAnswer).
			var mark, atAnswer atomic.Int32
			atAnswer.Store(-1)
			if c.upld {
				pr.cross = func() { crossNow(); mark.Store(cs.states.Load()) }
				pr.seen = func() { atAnswer.CompareAndSwap(-1, cs.states.Load()) }
			}
			if c.holderGone {
				pr.cross = func() { f.m.mu.Lock(); f.oc.noHolder = true; f.m.mu.Unlock() }
			}
			id, reqID := "01JB2Z6V9K3M4N5P6Q7R8S9T70", "01JB2Z6V9K3M4N5P6Q7R8S9T72"
			f.withLock(func(m *Manager) {
				m.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return cur }
				m.opt.Store = cs
				pr.Relay = m.relay
				m.relay = pr
				key := make([]byte, 32)
				obj, err := attwire.SealObject(key, m.st.VaultID, id, attwire.PartContent, []byte("the photo"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.store.Put(context.Background(), attwire.ContentKey(m.st.VaultID, id), obj, ""); err != nil {
					t.Fatal(err)
				}
				m.st.attach().Entries[id] = &AttEntry{ID: id, Conn: "c1", Dir: DirOut, State: AttSending, CW: true, Stopped: true, Key: key}
				if f.app.peer.Standing.Token == "" {
					f.app.peer.Standing.Token = "v4.public.VEVTVA"
				}
				m.attStart(t.Context())
				m.att.queueFetch(&attFetch{device: f.app.peer.ID, req: envelope.Inner{ID: reqID, Type: "message.attachment.get"}, att: id, at: m.now()})
			})
			var r *envelope.Inner
			for end := time.Now().Add(10 * time.Second); r == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				r = find(f.inbox(f.app)[f.app.peer.ID], reply(reqID))
			}
			if r == nil {
				t.Fatal("the fetch was not answered")
			}
			if errCode(r) != c.code {
				t.Fatalf("answered %q, want %q (%s)", errCode(r), c.code, r.Body)
			}
			if has := strings.Contains(string(r.Body), `"blob"`); has != (c.code == "") {
				t.Fatalf("the answer's blob (with its key): %s", r.Body)
			}
			if c.code != "" && strings.TrimSpace(string(r.Body)) != c.body {
				t.Fatalf("the refusal's body is %q, want %q", r.Body, c.body)
			}
			if n := cs.gets.Load(); n != c.gets {
				t.Fatalf("content read %d times, want %d", n, c.gets)
			}
			if n := pr.puts.Load(); n != c.puts {
				t.Fatalf("content uploaded %d times, want %d", n, c.puts)
			}
			if c.upld && c.code != "" && atAnswer.Load() <= mark.Load() {
				t.Fatalf("the refusal's answer went out with no state written since the crossing (%d, %d): its latch not stored first",
					mark.Load(), atAnswer.Load())
			}
			if c.code != "owner_check_required" {
				return // no refusal, or one that never read the clock (the holder gone): nothing latched
			}
			// The refusal's reading latched the deadline, and it was written before the answer left: after a
			// crash (nothing more written) the stored record still has it.
			f.m.Crash()
			m2, _, err := f.unlock(testPIN, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer m2.Crash()
			m2.mu.Lock()
			reached := m2.st.OwnerCheck.Reached
			m2.mu.Unlock()
			if !reached {
				t.Fatal("the refusal's latch was not written before its answer")
			}
		})
	}
}
