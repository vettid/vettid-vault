package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// revokeSink stands in for features/grants: data.revoked from a connection
// withdraws a grant it holds (§7.5 "withdrawals").
type revokeSink struct {
	held map[string]bool
	ran  int
}

func (*revokeSink) Name() string { return "revokesink" }
func (*revokeSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "data.revoked", From: []string{KindConnection}}}
}
func (*revokeSink) Load(json.RawMessage) error     { return nil }
func (*revokeSink) Save() (json.RawMessage, error) { return json.RawMessage(`{}`), nil }
func (r *revokeSink) id(body []byte) string {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return ""
	}
	id, _ := o.String("grant_id")
	return id
}
func (r *revokeSink) Withdraws(_ *Session, typ string, body []byte) (string, bool, bool) {
	if typ != "data.revoked" {
		return "", false, false
	}
	return "", true, r.held[r.id(body)] // every id known: no take-back mark (takeback_test.go has those)
}
func (r *revokeSink) Handle(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
	r.ran++
	delete(r.held, r.id(in.Body))
	return nil, nil
}

type stateCounts struct{ inner, msgIDs, audit, keep int }

func countsOf(m *Manager) stateCounts {
	n := 0
	for _, ks := range m.st.KeepMarks {
		n += len(ks)
	}
	return stateCounts{len(m.st.SeenInner), len(m.st.SeenMsgIDs), len(m.st.Audit), n}
}

// A contact's withdrawal: one that matches nothing, several hundred times,
// leaves nothing (no mark, no audit row) and runs nothing; one that matches
// runs, also with the vault past its limit and the reserve used up; the
// same withdrawal again matches nothing and leaves nothing.
func TestStateWithdrawalMatchesOrLeavesNothing(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x74)
	rs := &revokeSink{held: map[string]bool{"g-live": true}}
	d.m.mu.Lock()
	d.m.addFeature(rs)
	before := countsOf(d.m)
	d.m.mu.Unlock()
	for i := 0; i < 300; i++ {
		d.m.mu.Lock()
		delete(d.m.buckets, td.peer.ID) // the rate is not what this tests
		d.m.mu.Unlock()
		if err := d.batch([]Message{d.connMsg(t, td, "data.revoked", fmt.Sprintf(`{"grant_id":"g-%d"}`, i))}); err != nil {
			t.Fatal(err)
		}
	}
	d.m.mu.Lock()
	after := countsOf(d.m)
	d.m.mu.Unlock()
	if after != before || rs.ran != 0 {
		t.Fatalf("300 withdrawals of nothing: %+v -> %+v, ran %d", before, after, rs.ran)
	}
	// Past the limit, with the whole reserve and the contact's used up.
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
	d.m.mu.Unlock()
	if err := d.batch([]Message{d.connMsg(t, td, "data.revoked", `{"grant_id":"g-live"}`)}); err != nil {
		t.Fatal(err)
	}
	if rs.ran != 1 || rs.held["g-live"] {
		t.Fatalf("a matching withdrawal past the limit: ran %d", rs.ran)
	}
	d.m.mu.Lock()
	mid := countsOf(d.m)
	d.m.mu.Unlock()
	if err := d.batch([]Message{d.connMsg(t, td, "data.revoked", `{"grant_id":"g-live"}`)}); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	end := countsOf(d.m)
	d.m.mu.Unlock()
	if rs.ran != 1 || end != mid {
		t.Fatalf("the same withdrawal twice: ran %d, %+v -> %+v", rs.ran, mid, end)
	}
}

// Billie's decision 1: with one contact's part and the whole reserve used
// up (as its calls would), the member's seven steps toward that contact,
// and an agent ending its session, still pass; a reserve request does not.
func TestStateKeepStepsPastAUsedReserve(t *testing.T) {
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x75)
	c := d.addConnection("c1", 0x76)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{
		c.ID: (1<<20)/4 + stateConnReserve + 1, d.devPeer.ID: (1<<20)/4 + stateConnReserve + 1}}
	raw := make([]byte, 600)
	for _, typ := range []string{"location.share.stop", "grant.revoke", "block.add", "device.session.end",
		"device.session.deny", "connection.decline", "approval.decide"} {
		if v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "k-" + typ, Type: typ}, raw, true, false); v != gateAdmit {
			t.Errorf("%s refused past a used reserve", typ)
		}
	}
	if v, _, _ := d.m.stateGate(ag.peer, &envelope.Inner{ID: "a", Type: "device.session.end"}, raw, true, false); v != gateAdmit {
		t.Error("an agent's device.session.end refused past a used reserve")
	}
	if v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "s", Type: "settings.set"}, raw, true, false); v == gateAdmit {
		t.Error("a reserve request admitted past a used reserve")
	}
}

// block.add of that contact through dispatch, past a used reserve: it runs,
// the connection goes, and its connection.removed goes as it does with
// room (a contact blocked with room first, for comparison).
func TestStateBlockPastAUsedReserveThroughDispatch(t *testing.T) {
	d := newDevFixture(t)
	free := d.addConnection("c0", 0x78)
	c := d.addConnection("c1", 0x77)
	d.m.mu.Lock()
	sink := sinkOf(d)
	d.m.mu.Unlock()
	notice := func(id string) string {
		for _, a := range sink.got {
			if a.Kind == "connection.removed" && a.ConnectionID == id {
				return a.Ref
			}
		}
		return "none"
	}
	block := func(p *Peer) {
		t.Helper()
		id, _ := envelope.NewULID(testNow())
		d.sendID(d.self(), id, "block.add", fmt.Sprintf(`{"connection_id":%q}`, p.ID))
		var ans *envelope.Inner
		for _, r := range d.responses(t) {
			if r.Re == id {
				ans = r
			}
		}
		if ans == nil || ans.Error != nil {
			t.Fatalf("block.add of %s: %+v", p.ID, ans)
		}
	}
	block(free)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{c.ID: (1<<20)/4 + stateConnReserve + 1}}
	d.m.mu.Unlock()
	block(c)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if _, ok := d.m.st.Connections[c.ID]; ok {
		t.Fatal("the connection stayed")
	}
	if len(d.m.st.Blocks) != 2 {
		t.Fatalf("%d blocks", len(d.m.st.Blocks))
	}
	if got, want := notice(c.ID), notice(free.ID); got != want || got == "none" {
		t.Fatalf("the notice past a used reserve %q, with room %q", got, want)
	}
}

// A3 / M5: every entry of the gate's tables, for its kind of sender, at two
// fills, 300 messages each, against its class's stated bound:
//   - past the sender's quarter, the reserves free: normal none; reserve
//     at most the sender's reserve; keep and read all (keep past it, so its
//     marks are the bounded ones; read never kept);
//   - past the whole reserve: normal and reserve none; keep and read all.
func TestStateGateBoundsEveryEntry(t *testing.T) {
	d := newDevFixture(t)
	ag := d.addDevice(t, "agent1", KindAgent, 0x79)
	conn := d.addConnection("c1", 0x7a)
	type entry struct {
		p   *Peer
		typ string
		req bool
	}
	var es []entry
	for typ := range gateConn {
		es = append(es, entry{conn, typ, false})
	}
	for typ := range gateAgent {
		es = append(es, entry{ag.peer, typ, gateAgent[typ] != gateNormal || typ == "agent.request"})
	}
	for typ := range gateDeviceEvent {
		es = append(es, entry{d.devPeer, typ, false})
	}
	for typ := range stateReadOnly {
		es = append(es, entry{d.devPeer, typ, true})
	}
	for typ := range gateKeepWhy {
		es = append(es, entry{d.devPeer, typ, true})
	}
	for typ := range stateLimitList {
		if !stateReadOnly[typ] && gateKeepWhy[typ] == "" {
			es = append(es, entry{d.devPeer, typ, true})
		}
	}
	if len(es) < 150 {
		t.Fatalf("only %d entries: the tables did not load", len(es))
	}
	const limit, n = 1 << 22, 300
	raw := make([]byte, 600)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = limit
	cost := d.m.stateInCost(raw)
	for _, e := range es {
		class, _ := gateClassOf(e.p.Kind, e.typ, false, e.req)
		if class == gateWithdraw {
			class = gateKeep // a match; one that matches nothing: TestStateWithdrawalMatchesOrLeavesNothing
		}
		for fill := 0; fill < 2; fill++ {
			d.m.size = stateSize{used: 1000, conn: map[string]int{e.p.ID: limit/4 + 1}}
			if fill == 1 {
				d.m.size = stateSize{used: limit + stateAllReserve + 1, conn: map[string]int{e.p.ID: limit/4 + stateConnReserve + 1}}
			}
			admitted, past, unmarked := 0, 0, 0
			for i := 0; i < n; i++ {
				d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.stateNoCache = false, false, false
				v, _, _ := d.m.stateGate(e.p, &envelope.Inner{ID: fmt.Sprintf("b%d", i), Type: e.typ}, raw, e.req, false)
				if v == gateAdmit {
					admitted++
					if d.m.gateKeepPast {
						past++
					}
					if d.m.gateKeepNoMark {
						unmarked++
					}
				}
			}
			bad := false
			switch {
			case class == gateNormal:
				bad = admitted != 0
			case class == gateReserve && fill == 0:
				bad = admitted == 0 || admitted*cost > stateConnReserve+cost
			case class == gateReserve:
				bad = admitted != 0
			case class == gateKeep && fill == 0:
				// past its quarter: marked in its reserve while it has room,
				// then run without a mark
				bad = admitted != n || past == 0 || past+unmarked != n || past*cost > stateConnReserve+cost
			case class == gateKeep:
				bad = admitted != n || past != 0 || unmarked != n // past the reserves too: never a mark
			case class == gateRead:
				bad = admitted != n
			}
			if bad {
				t.Errorf("%s from a %s (class %d), fill %d: %d of %d admitted, %d past", e.typ, e.p.Kind, class, fill, admitted, n, past)
			}
		}
	}
	d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.stateNoCache = false, false, false
}

// A keep request taken in the reserve is charged in its sender's part as
// well as the whole, and the gate says so (not grown only), so a hold
// judged after it does not count it twice; one past the reserves is
// charged in the whole only.
func TestKeepReserveChargeIsInThePart(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	const limit = 1 << 22
	d.m.opt.StateLimit = limit
	raw := make([]byte, 600)
	for _, tc := range []struct {
		name      string
		size      stateSize
		part      bool
		grownOnly bool
	}{
		{"in the reserve", stateSize{used: 1000, conn: map[string]int{d.devPeer.ID: limit/4 + 1}}, true, false},
		{"past the reserves", stateSize{used: limit + stateAllReserve + stateAppReserve + 1, conn: map[string]int{d.devPeer.ID: limit/4 + stateConnReserve + 1}}, false, true},
	} {
		d.m.size = tc.size
		d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.gateChargeGrownOnly, d.m.stateNoCache = false, false, false, false
		if v, _, _ := d.m.stateGate(d.devPeer, &envelope.Inner{ID: "k1", Type: "device.unlink"}, raw, true, false); v != gateAdmit {
			t.Fatalf("%s: refused", tc.name)
		}
		if inPart := d.m.size.connGrown[d.devPeer.ID] > 0; inPart != tc.part || d.m.gateChargeGrownOnly != tc.grownOnly {
			t.Fatalf("%s: charged in its part %v, grown only %v; want %v, %v", tc.name, inPart, d.m.gateChargeGrownOnly, tc.part, tc.grownOnly)
		}
	}
	d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.gateChargeGrownOnly, d.m.stateNoCache = false, false, false, false
}
