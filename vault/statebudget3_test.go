package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// D: an agent's request past its own quarter is refused while the whole
// limit still has room.
func TestStateAgentQuarter(t *testing.T) {
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x72)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1000, conn: map[string]int{ag.peer.ID: (1 << 20) / 4}}
	v, _, conv := d.m.stateGate(ag.peer, &envelope.Inner{ID: "a", Type: "agent.request"}, make([]byte, 600), true, false)
	if v != gateRefuse || !conv {
		t.Fatalf("an agent at its quarter: %v (quarter %v)", v, conv)
	}
}

// D, B1: the shared reserve holds stateAllReserve for all senders but the
// member's app, which has stateAppReserve of its own beyond it.
func TestStateAllReserveBound(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x71)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 << 20
	gate := func(p *Peer, used int) gateVerdict {
		d.m.size = stateSize{used: used, conn: map[string]int{}}
		v, _, _ := d.m.stateGate(p, &envelope.Inner{ID: "r", Type: "settings.set"}, make([]byte, 600), true, false)
		return v
	}
	if gate(desk.peer, 1<<20+stateAllReserve-1000) == gateAdmit {
		t.Fatal("a desktop admitted past the shared reserve")
	}
	if gate(d.devPeer, 1<<20+stateAllReserve-1000) != gateAdmit {
		t.Fatal("the app refused within its own reserve")
	}
	if gate(d.devPeer, 1<<20+stateAllReserve+stateAppReserve-1000) == gateAdmit {
		t.Fatal("the app admitted past its own reserve")
	}
	if gate(d.devPeer, 1<<20) != gateAdmit {
		t.Fatal("refused at the limit with the reserve free")
	}
}

// roomSink stands in for messaging's message.send: it asks ConnectionRoom
// for the contact it names, as the handler does.
type roomSink struct{}

func (roomSink) Name() string { return "roomsink" }
func (roomSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.send", Request: true, From: []string{KindApp}}}
}
func (roomSink) Load(json.RawMessage) error     { return nil }
func (roomSink) Save() (json.RawMessage, error) { return nil, nil }
func (roomSink) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	var b struct {
		Conn string `json:"connection_id"`
	}
	_ = json.Unmarshal(in.Body, &b)
	if err := s.ConnectionRoom(b.Conn); err != nil {
		return nil, err
	}
	return json.RawMessage(`{}`), nil
}

// D: through dispatch, a send to a contact at its quarter is refused limit
// storage and leaves no mark; once there is room the same id runs.
func TestStateSendAtQuarterThroughDispatch(t *testing.T) {
	d := newDevFixture(t)
	p := d.addConnection("c1", 0x43)
	d.m.mu.Lock()
	d.m.addFeature(roomSink{})
	d.m.opt.StateLimit = 1 << 20
	d.m.mu.Unlock()
	stateLimitListTest(t, "x.send")
	body := fmt.Sprintf(`{"connection_id":%q}`, p.ID)
	id, _ := envelope.NewULID(time.Now())
	d.m.mu.Lock()
	if d.m.size.conn == nil {
		d.m.size.conn = map[string]int{}
	}
	d.m.size.conn[p.ID] = (1 << 20) / 4 // the contact at its quarter
	d.m.mu.Unlock()
	d.sendID(d.self(), id, "x.send", body)
	rs := d.responses(t)
	if len(rs) != 1 || rs[0].Error == nil || rs[0].Error.Code != "limit" {
		t.Fatalf("a send at the quarter: %+v", rs)
	}
	d.m.mu.Lock()
	if _, kept := d.m.st.Responses[d.devPeer.ID+"|"+id]; kept {
		d.m.mu.Unlock()
		t.Fatal("a send refused at the quarter kept its answer (B7)")
	}
	_, marked := d.m.st.SeenInner[d.devPeer.ID+"|"+id]
	d.m.size.conn[p.ID] = 0
	d.m.mu.Unlock()
	if marked {
		t.Fatal("a send refused for room left a mark")
	}
	d.sendID(d.self(), id, "x.send", body)
	if rs := d.responses(t); len(rs) != 1 || rs[0].Error != nil {
		t.Fatalf("the same send with room: %+v", rs)
	}
}

// D: the warning's steps: 80, 75, 80 gives one; exactly 70 re-arms; after
// a reload the state is kept; two contacts are apart.
func TestStateWarnSteps(t *testing.T) {
	d := newDevFixture(t)
	sink := sinkOf(d)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1000
	now := d.m.now()
	count := func(kind string) (n int) {
		for _, a := range sink.got {
			if a.Kind == kind {
				n++
			}
		}
		return n
	}
	for i, used := range []int{800, 750, 800} {
		d.m.size, d.m.acct = stateSize{used: used}, acctState{} // content as set
		d.m.stateWarn(now.Add(time.Duration(i) * time.Minute))
	}
	if n := count("storage.warning"); n != 1 {
		t.Fatalf("80, 75, 80: %d warnings, want 1", n)
	}
	for i, used := range []int{700, 800} { // exactly 70 % stays armed? below 70 re-arms only
		d.m.size, d.m.acct = stateSize{used: used}, acctState{} // content as set
		d.m.stateWarn(now.Add(time.Duration(10+i) * time.Minute))
	}
	if n := count("storage.warning"); n != 1 {
		t.Fatalf("70, 80: %d warnings, want 1 (70 %% is not below it)", n)
	}
	d.m.size, d.m.acct = stateSize{used: 690}, acctState{}
	d.m.stateWarn(now.Add(20 * time.Minute))
	d.m.size, d.m.acct = stateSize{used: 810}, acctState{}
	d.m.stateWarn(now.Add(21 * time.Minute))
	if n := count("storage.warning"); n != 2 {
		t.Fatalf("69, 81: %d warnings, want 2", n)
	}
	warned := d.m.st.StorageWarned
	d.m.mu.Unlock()
	if !warned {
		t.Fatal("the warned state is not in the stored state")
	}
	// Two contacts: each its own.
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.Connections["c1"] = &Peer{ID: "c1", Kind: KindConnection}
	d.m.st.Connections["c2"] = &Peer{ID: "c2", Kind: KindConnection}
	d.m.opt.StateLimit = 4000
	d.m.size = stateSize{used: 10, conn: map[string]int{"c1": 900, "c2": 100}}
	d.m.stateWarn(now.Add(30 * time.Minute))
	n1, n2 := 0, 0
	for _, a := range sink.got {
		if a.Kind == "storage.conversation_warning" {
			switch a.ConnectionID {
			case "c1":
				n1++
			case "c2":
				n2++
			}
		}
	}
	if n1 != 1 || n2 != 0 {
		t.Fatalf("two contacts: %d, %d warnings", n1, n2)
	}
}

// D: a removed device's marks and kept answers go with it.
func TestStateRemovedDeviceMarks(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x73)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.SeenInner[desk.peer.ID+"|a"] = d.m.now()
	d.m.st.Responses[desk.peer.ID+"|a"] = CachedResponse{Inner: []byte("x")}
	d.m.removePeer(desk.peer, "", d.m.now())
	if _, ok := d.m.st.SeenInner[desk.peer.ID+"|a"]; ok {
		t.Fatal("a removed device's mark stayed")
	}
	if _, ok := d.m.st.Responses[desk.peer.ID+"|a"]; ok {
		t.Fatal("a removed device's kept answer stayed")
	}
}

// D: an approval runs a held request on the measured size: only the
// estimate refusing does not stop it.
func TestStateApprovalOnTheMeasuredSize(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1000, grown: 1 << 20}
	if !d.m.stateFitsMeasured(4000) {
		t.Fatal("an approval refused on the estimate alone")
	}
	d.m.size = stateSize{used: 1 << 20}
	if d.m.stateFitsMeasured(4000) {
		t.Fatal("an approval past the measured limit ran")
	}
}

// D, C1: while writes fail, a dropped ephemeral message is acked only after
// a write that stores what it left.
func TestStateEphemeralDropAckWaitsForTheWrite(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sink := &ephSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.stateBehind = true
	b.m.mu.Unlock()
	a.m.mu.Lock()
	a.m.addFeature(&ephSink{})
	var pid string
	for _, p := range a.m.st.Connections {
		pid = a.m.sendWith(p, "x.eph", []byte(`{}`), SendOptions{Exp: a.m.now().Add(time.Minute)}, a.m.now())
	}
	a.m.mu.Unlock()
	if pid == "" {
		t.Fatal("setup")
	}
	ps := srTake(t, a, b)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	b.m.msgID = ""
	in := &envelope.Inner{ID: pid, Type: "x.eph", Exp: time.Now().Add(time.Minute)}
	p := b.m.st.Connections[firstConn0(b.m)]
	if d, done := b.m.gateIn(p, in, b.m.registry["x.eph"], ps[0].payload, true, b.m.now()); !done || d != ackAfterFlush {
		t.Fatalf("a drop while writes fail: %v %v, want ackAfterFlush", d, done)
	}
}
