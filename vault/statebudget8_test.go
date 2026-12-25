package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// referPolicy refers every agent request for approval and counts the
// referrals given back.
type referPolicy struct {
	recSink
	returned int
}

func (*referPolicy) AgentDecision(*Session, string, json.RawMessage) AgentDecision { return AgentAsk }
func (r *referPolicy) ReferralNotHeld(*Session)                                    { r.returned++ }

// H1: a request to be held, at the edge where only its own gate charge
// counted twice would refuse it, is held in one batch (no loop).
func TestStateHoldNotCountedTwice(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x95)
	body := `{"connection_id":"c9"}`
	d.m.mu.Lock()
	desk.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(time.Hour)}
	d.m.opt.StateLimit = 1 << 20
	held := d.m.stateInCostN(len(body)) + stateMarkCost
	// Room for the held copy and the batch's own housekeeping (its token
	// upkeep, about 2.4 KB), not for the gate's charge (about 4.5 KB) again.
	d.m.size = stateSize{used: 1<<20 + stateAllReserve - held - 4196, conn: map[string]int{}}
	d.m.mu.Unlock()
	d.sendFrom(t, desk, &envelope.Inner{Type: "block.add", Body: []byte(body)})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(d.m.st.Held) != 1 {
		t.Fatalf("%d held: a request that fits waited on its own charge counted twice", len(d.m.st.Held))
	}
}

// T1, M4: from an agent through dispatch: held on its reserve; at 8 held,
// the ninth is answered limit, leaves no mark nor relay mark, and its
// referral is given back to the policy.
func TestStateAgentHoldThroughDispatch(t *testing.T) {
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x96)
	pol := &referPolicy{}
	d.m.mu.Lock()
	ag.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(24 * time.Hour)}
	d.m.addFeature(pol)
	d.m.mu.Unlock()
	for i := 0; i < MaxHeldPerDevice; i++ {
		d.sendFrom(t, ag, &envelope.Inner{Type: "settings.set", Body: []byte(`{}`)})
	}
	d.m.mu.Lock()
	n := len(d.m.st.Held)
	d.m.mu.Unlock()
	if n != MaxHeldPerDevice {
		t.Fatalf("setup: %d held", n)
	}
	id, _ := envelope.NewULID(time.Now())
	d.sendFrom(t, ag, &envelope.Inner{ID: id, Type: "settings.set", Body: []byte(`{}`)})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if _, marked := d.m.st.SeenInner[ag.peer.ID+"|"+id]; marked {
		t.Fatal("the ninth left a mark")
	}
	kept := 0
	for _, pid := range d.m.st.MsgIDPeer {
		if pid == ag.peer.ID {
			kept++
		}
	}
	if kept != MaxHeldPerDevice {
		t.Fatalf("%d relay marks kept with the agent, want %d (the held ones; not the ninth)", kept, MaxHeldPerDevice)
	}
	if pol.returned != 1 {
		t.Fatalf("referrals given back: %d, want 1", pol.returned)
	}
}

// M2: a device's messages refused before dispatch's marks (a ts far
// outside the window) leave no relay mark.
func TestStateDeviceRelayMarksOnEarlyReturns(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x97)
	before := 0
	d.m.mu.Lock()
	before = len(d.m.st.SeenMsgIDs)
	d.m.mu.Unlock()
	for i := 0; i < 20; i++ {
		id, _ := envelope.NewULID(time.Now())
		raw, err := desk.ep.Seal(&envelope.Inner{ID: id, Type: "settings.set", TS: time.Now().Add(-60 * 24 * time.Hour), Body: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: fmt.Sprintf("old-%d", i), Sender: relayauth.EncodeKey(desk.peer.Relay.PK), Payload: raw}})
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if got := len(d.m.st.SeenMsgIDs) - before; got != 0 {
		t.Fatalf("%d relay marks left by stale messages from a desktop", got)
	}
}

// N2: past the limit, housekeeping's notices go from memory; its token
// upkeep to a device is still queued.
func TestStateHousekeepingUpkeepStaysQueued(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.hkFromMemory = true
	before := len(d.m.st.Outbox)
	d.m.sendTo(d.devPeer, "relay.token.issued", []byte(`{}`), d.m.now())
	if len(d.m.st.Outbox) != before+1 {
		t.Fatal("a token upkeep past the limit was not queued")
	}
	d.m.sendTo(d.devPeer, "sync.event", []byte(`{}`), d.m.now())
	if len(d.m.st.Outbox) != before+1 {
		t.Fatal("a housekeeping notice past the limit was queued")
	}
	d.m.hkFromMemory = false
}
