package vault

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// updStub registers call.update as the calls feature does (a request from
// devices, a message from connections) and answers each with err, if set.
type updStub struct {
	mu  sync.Mutex
	got []string // the senders' ids
	err error
}

func (u *updStub) Name() string                   { return "updstub" }
func (u *updStub) Load(json.RawMessage) error     { return nil }
func (u *updStub) Save() (json.RawMessage, error) { return nil, nil }
func (u *updStub) Types() []TypeSpec {
	return []TypeSpec{{Type: "call.update", DeviceRequest: true, From: []string{KindApp, KindDesktop, KindConnection}}}
}
func (u *updStub) Handle(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.got = append(u.got, s.From().ID)
	if u.err != nil {
		return nil, u.err
	}
	return json.RawMessage(`{"ok":true}`), nil
}

// (0.98.0) A DeviceRequest type is answered to a device, its error too,
// and never to a connection: from a connection it is a message (§10.10
// "Changing a call": call.update is D→V a request, V↔V not).
func TestDeviceRequestAnsweredToDevicesOnly(t *testing.T) {
	d := newDevFixture(t)
	st := &updStub{}
	d.m.addFeature(st)
	per := d.asConnection(t, "per", 0x74)
	app := d.self()
	for _, err := range []error{nil, NewError("not_found", "")} {
		st.err = err
		id := sendC(d, per, "call.update", `{}`)
		if r := find(d.inbox(per)["per"], reply(id)); r != nil {
			t.Fatalf("a connection was answered: %+v", r)
		}
		id = d.sendAs(app, "call.update", `{}`)
		r := find(d.inbox(app)["dev1"], reply(id))
		if r == nil || err == nil && r.Status != envelope.StatusOK || err != nil && errCode(r) != "not_found" {
			t.Fatalf("the device's answer: %+v", r)
		}
	}
	if len(st.got) != 4 {
		t.Fatalf("handled %v", st.got)
	}
	te := d.m.registry["call.update"]
	if te.request(KindConnection) || !te.request(KindApp) || !te.request(KindDesktop) {
		t.Fatal("request()")
	}
}

// (0.98.0, §8.3) call.update is upkeep, never the member's own message.
func TestCallUpdateIsUpkeep(t *testing.T) {
	if memberMessage(&OutboxEntry{}, "call.update") || !memberMessage(&OutboxEntry{}, "call.offer") {
		t.Fatal("memberMessage")
	}
}
