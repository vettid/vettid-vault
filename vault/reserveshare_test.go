package vault

import (
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// shareFix is a vault with two contacts at content's limit (L = 1 MiB),
// each far below its quarter.
func shareFix(t *testing.T) (*devFixture, *Peer, *Peer) {
	t.Helper()
	d := newDevFixture(t)
	c1, c2 := d.addConnection("c1", 0x43), d.addConnection("c2", 0x45)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1 << 20, conn: map[string]int{c1.ID: 10_000, c2.ID: 10_000}}
	d.m.st.ReserveMarks = nil
	d.m.mu.Unlock()
	return d, c1, c2
}

// gateAs runs the state gate for one message of typ, n bytes, from p.
func gateAs(d *devFixture, p *Peer, typ string, n int) gateVerdict {
	v, _, _ := d.m.stateGate(p, &envelope.Inner{ID: fmt.Sprintf("%s-%d", typ, d.seq), Type: typ}, make([]byte, n), false, false)
	d.seq++
	return v
}

// In a full vault (§7.5, 0.101.15) a contact that sends calls without pause
// is stopped at its share of the shared reserve (256 KiB), and another
// contact's call.offer still gets through; the member's app and desktops
// are not limited by it.
func TestAContactIsStoppedAtItsShare(t *testing.T) {
	d, c1, c2 := shareFix(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x71)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for range 5000 {
		if gateAs(d, c1, "call.offer", 1000) != gateAdmit {
			break
		}
	}
	// What it took, as the gate counts it (each call's estimated cost).
	if took := d.m.size.connGrown[c1.ID]; took > stateShareReserve || took < stateShareReserve-16<<10 {
		t.Fatalf("one contact took %d of the shared reserve, its share is %d", took, stateShareReserve)
	}
	if gateAs(d, c2, "call.offer", 1000) != gateAdmit {
		t.Fatal("another contact's call refused while the shared reserve has room")
	}
	before := d.m.size.grown
	for i := range 50 {
		v, _, _ := d.m.stateGate(desk.peer, &envelope.Inner{ID: fmt.Sprintf("s%d", i), Type: "settings.set"}, make([]byte, 1000), true, false)
		if v != gateAdmit {
			t.Fatalf("a desktop refused within the shared reserve at %d: %v, grown %d of %d", i, v, d.m.size.grown-before, stateAllReserve)
		}
	}
	if d.m.size.grown-before <= stateShareReserve {
		t.Fatalf("setup: the desktop took %d, not past a share", d.m.size.grown-before)
	}
}

// The share counts from the mark (the part at the sender's first message
// past the limit), kept in the state: after a restart, its measured part
// already holds what it took, and it is still stopped. What the part loses
// (expiry, deletions) gives room back; the mark goes with the sender and
// once the state is under the limit again.
func TestTheShareMarkKeepsTheCount(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for gateAs(d, c1, "call.offer", 1000) == gateAdmit {
	}
	mark, ok := d.m.st.ReserveMarks[c1.ID]
	if !ok || mark != 10_000 {
		t.Fatalf("mark %d %v, want its part at its first message past the limit", mark, ok)
	}
	// A restart: the state as written, measured again (what it took is in
	// its part now), the mark kept.
	took := d.m.size.connGrown[c1.ID]
	d.m.size = stateSize{used: 1<<20 + took, conn: map[string]int{c1.ID: 10_000 + took}}
	if gateAs(d, c1, "call.offer", 1000) == gateAdmit {
		t.Fatal("admitted again after a restart")
	}
	// Its part loses 100 KB (expiry): room for about 100 more.
	d.m.size = stateSize{used: 1<<20 + took - 100_000, conn: map[string]int{c1.ID: 10_000 + took - 100_000}}
	if gateAs(d, c1, "call.offer", 1000) != gateAdmit {
		t.Fatal("no room back after its part lost 100 KB")
	}
	// Under the limit again, at a measure: every mark goes.
	d.m.size = stateSize{used: 1<<20 - 1, conn: map[string]int{c1.ID: 10_000}}
	d.m.dropReserveMarks()
	if len(d.m.st.ReserveMarks) != 0 {
		t.Fatalf("marks kept under the limit: %v", d.m.st.ReserveMarks)
	}
	d.m.st.ReserveMarks = map[string]int{c1.ID: 1}
	d.m.forgetPeerMarks(c1.ID)
	if _, ok := d.m.st.ReserveMarks[c1.ID]; ok {
		t.Fatal("a removed contact's mark kept")
	}
}

// A contact past its share changes its address: the update is dropped, as
// past the reserve. Once the member has made room (the state under the
// limit, its mark gone), its resend (§3.4 (b)) gets through.
func TestAnAddressChangePastTheShareGetsThroughOnceThereIsRoom(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for gateAs(d, c1, "message.receipt", 1000) == gateAdmit {
	}
	if gateAs(d, c1, "relay.address.update", 2000) == gateAdmit {
		t.Fatal("an address change admitted past the share")
	}
	took := d.m.size.connGrown[c1.ID]
	d.m.size = stateSize{used: 1<<20 - 500_000, conn: map[string]int{c1.ID: 10_000 + took}} // the member deleted 500 KB elsewhere
	d.m.dropReserveMarks()
	if gateAs(d, c1, "relay.address.update", 2000) != gateAdmit {
		t.Fatal("the resent address change refused once there was room")
	}
}

// Random senders and sizes at the limit: at every admission past it, no
// contact or agent has grown more than its share over its mark, and no
// admission takes the state past the shared reserve.
func TestNoSenderPassesItsShare(t *testing.T) {
	for seed := range uint64(20) {
		rng := mrand.New(mrand.NewPCG(seed, 3))
		d := newDevFixture(t)
		var ps []*Peer
		for i := range 10 {
			ps = append(ps, d.addConnection(fmt.Sprintf("c%d", i), byte(0x50+2*i)))
		}
		ag := d.addDevice(t, "agent1", KindAgent, 0x72)
		ps = append(ps, ag.peer)
		d.m.mu.Lock()
		d.m.opt.StateLimit = 1 << 20
		conn := map[string]int{}
		for _, p := range ps {
			conn[p.ID] = rng.IntN(100_000)
		}
		d.m.size = stateSize{used: 1<<20 - rng.IntN(50_000), conn: conn}
		start := map[string]int{}
		for _, p := range ps {
			start[p.ID] = conn[p.ID]
		}
		typ := map[bool]string{true: "relay.token.refresh", false: "call.offer"}
		for range 4000 {
			p := ps[rng.IntN(len(ps))]
			n := 200 + rng.IntN(3000)
			past := d.m.pastLimit(n)
			if gateAs(d, p, typ[p.Kind == KindAgent], n) != gateAdmit || !past {
				continue
			}
			mark, ok := d.m.st.ReserveMarks[p.ID]
			if !ok {
				t.Fatalf("seed %d: %s admitted past the limit with no mark", seed, p.ID)
			}
			if got := d.m.size.conn[p.ID] + d.m.size.connGrown[p.ID] - mark; got > stateShareReserve {
				t.Fatalf("seed %d: %s grew %d past the limit, its share is %d", seed, p.ID, got, stateShareReserve)
			}
		}
		d.m.mu.Unlock()
	}
}

// A sender's first message past the limit is admitted within the shared
// reserve whatever its size, though its estimate alone passes the share;
// the next is held to the share.
func TestTheFirstMessagePastTheLimitGetsIn(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if gateAs(d, c1, "call.offer", 60_000) != gateAdmit {
		t.Fatal("a large first message past the limit refused")
	}
	if gateAs(d, c1, "call.offer", 60_000) == gateAdmit {
		t.Fatal("a second one past the share admitted")
	}
}

// The mark is the sender's part as measured, not with this batch's
// estimates: what it took under the limit earlier in the batch counts in
// its share.
func TestTheMarkIsTheMeasuredPart(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.size.used = 1<<20 - 100_000 // under the limit at the measure
	for gateAs(d, c1, "message.receipt", 2000) == gateAdmit && !d.m.pastLimit(0) {
	}
	if mark := d.m.st.ReserveMarks[c1.ID]; mark != 10_000 {
		t.Fatalf("mark %d, want the measured part 10000", mark)
	}
}

// Through a write: the marks are kept in the state as encoded (a restart
// reads them back), and a measure under the limit drops them.
func TestTheMarksGoThroughAWrite(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if gateAs(d, c1, "call.offer", 1000) != gateAdmit {
		t.Fatal("setup")
	}
	pt, err := json.Marshal(d.m.st)
	if err != nil {
		t.Fatal(err)
	}
	var back State
	if err := json.Unmarshal(pt, &back); err != nil || back.ReserveMarks[c1.ID] != 10_000 {
		t.Fatalf("marks read back %v (%v)", back.ReserveMarks, err)
	}
	d.m.measureState(pt) // a small state: under the limit
	if len(d.m.st.ReserveMarks) != 0 {
		t.Fatalf("marks kept at a measure under the limit: %v", d.m.st.ReserveMarks)
	}
}
