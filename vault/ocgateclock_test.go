package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// crossFeature moves the vault's clock past the owner check's deadline when it handles test.cross: a long batch's
// handling crossing the deadline.
type crossFeature struct {
	recSink
	cross func()
}

func (f *crossFeature) Name() string { return "cross" }
func (f *crossFeature) Types() []TypeSpec {
	return []TypeSpec{{Type: "test.cross", From: []string{KindApp}}}
}
func (f *crossFeature) Handle(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
	if in.Type == "test.cross" {
		f.cross()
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
