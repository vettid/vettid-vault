package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/vettid/vettid-relay/relayauth"
	mrand "math/rand/v2"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// shareL is the tests' content limit: large enough that a contact's
// quarter (L/4) never refuses before its share does.
const shareL = 16 << 20

// shareFix is a vault with two contacts at content's limit (shareL), each
// far below its quarter.
func shareFix(t *testing.T) (*devFixture, *Peer, *Peer) {
	t.Helper()
	d := newDevFixture(t)
	c1, c2 := d.addConnection("c1", 0x43), d.addConnection("c2", 0x45)
	d.m.mu.Lock()
	d.m.opt.StateLimit = shareL
	d.m.size = stateSize{used: shareL, conn: map[string]int{c1.ID: 10_000, c2.ID: 10_000}}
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
	d.m.size = stateSize{used: shareL + took, conn: map[string]int{c1.ID: 10_000 + took}}
	// Nothing taken since the write and its measured growth below the
	// share: one more gets in (it passes the share by one message at
	// most), the next does not.
	if gateAs(d, c1, "call.offer", 1000) != gateAdmit || gateAs(d, c1, "call.offer", 1000) == gateAdmit {
		t.Fatal("after a restart: not one message more, then none")
	}
	// Its part loses 100 KB (expiry): room for about 100 more.
	d.m.size = stateSize{used: shareL + took - 100_000, conn: map[string]int{c1.ID: 10_000 + took - 100_000}}
	if gateAs(d, c1, "call.offer", 1000) != gateAdmit {
		t.Fatal("no room back after its part lost 100 KB")
	}
	// Under the limit again, at a measure: every mark goes.
	d.m.size = stateSize{used: shareL - 1, conn: map[string]int{c1.ID: 10_000}}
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
	d.m.size = stateSize{used: shareL - 500_000, conn: map[string]int{c1.ID: 10_000 + took}} // the member deleted 500 KB elsewhere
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
		d.m.opt.StateLimit = shareL
		conn := map[string]int{}
		for _, p := range ps {
			conn[p.ID] = rng.IntN(100_000)
		}
		d.m.size = stateSize{used: shareL - rng.IntN(50_000), conn: conn}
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
	d.m.size.used = shareL - 100_000 // under the limit at the measure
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

// The third result of a share refusal (later: it may fit once measured):
// true while the sender's measured growth is below its share, so the
// message held back for the estimate gets in after the write; false once
// the measured growth is at its share.
func TestAShareRefusalsLater(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.ReserveMarks = map[string]int{c1.ID: 10_000}
	d.m.size.connGrown = map[string]int{c1.ID: stateShareReserve} // taken since the write, by its estimates
	if ok, _, later := d.m.stateRoomReservePeek(c1.ID, 1000); ok || !later {
		t.Fatalf("estimates past the share, measured growth none: ok %v later %v, want refused, later", ok, later)
	}
	d.m.size.connGrown = nil
	d.m.size.conn[c1.ID] = 10_000 + stateShareReserve // measured at its share
	if ok, _, later := d.m.stateRoomReservePeek(c1.ID, 1000); ok || later {
		t.Fatalf("measured at its share: ok %v later %v, want refused for good", ok, later)
	}
}

// A large call.offer (its estimate alone past what is left of the share)
// gets in while nothing of the sender's was taken since the last write and
// its measured growth is below the share; the next is held back.
func TestALargeOfferGetsInOnItsOwn(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.ReserveMarks = map[string]int{c1.ID: 10_000}
	d.m.size.conn[c1.ID] = 10_000 + 200_000 // 200 KB of its share used, as measured
	if gateAs(d, c1, "call.offer", 49_000) != gateAdmit {
		t.Fatal("a large offer refused on its own estimate")
	}
	if gateAs(d, c1, "call.offer", 49_000) == gateAdmit {
		t.Fatal("a second one admitted in the same batch")
	}
}

// The share counts content only (§7.5, 0.101.15): a contact's audit rows,
// the vault's own work on its way to it and the part of its record its
// reservation covers count in its part (the quarter) but not in its share.
func TestTheShareCountsContentOnly(t *testing.T) {
	d, c1, _ := shareFix(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	measure := func() (part, share int) {
		pt, err := json.Marshal(d.m.st)
		if err != nil {
			t.Fatal(err)
		}
		d.m.measureState(pt)
		return d.m.size.conn[c1.ID], d.m.size.share[c1.ID]
	}
	// Its record alone, within its reservation: in its part; of its share
	// only what it supplies (its name).
	part0, share0 := measure()
	if part0 == 0 || share0 > 100 {
		t.Fatalf("its record alone: part %d, share %d, want a part and next to no share", part0, share0)
	}
	// Its kept ids are content outside its reservation: they count in full.
	d.m.st.Connections[c1.ID].DedupeKept = map[string]*KeptID{}
	for i := range 300 {
		d.m.st.Connections[c1.ID].DedupeKept[fmt.Sprintf("01KEPTID%018d", i)] = &KeptID{At: d.m.now()}
	}
	part1, share1 := measure()
	if grew, counted := part1-part0, share1-share0; grew < 10_000 || counted < grew-100 {
		t.Fatalf("300 kept ids: part grew %d, share %d: want them counted in full", grew, counted)
	}
	d.m.st.Connections[c1.ID].DedupeKept = nil
	// A queued answer (an hs.resp) or hs.confirm is in its reservation: not
	// its share.
	d.m.st.Outbox = append(d.m.st.Outbox, &OutboxEntry{ID: "ans", Op: OpDeposit, PeerID: c1.ID, Payload: make([]byte, 4000), Acct: AcctContent, Handshake: true})
	if _, share := measure(); share > share0 {
		t.Fatalf("a queued answer counted for its share: %d", share)
	}
	d.m.st.Outbox = nil
	// Its audit rows: in its part, not its share.
	for i := range 1000 {
		d.m.st.Audit = append(d.m.st.Audit, AuditEntry{At: d.m.now(), Event: "drop.full", PeerID: c1.ID, Ref: fmt.Sprintf("01REFUSED%016d", i)})
	}
	if part, share := measure(); part < 100_000 || share != share0 {
		t.Fatalf("with 1,000 audit rows: part %d, share %d, want no more share", part, share)
	}
	// The vault's own work on its way to it: not its share; content is.
	d.m.st.Outbox = append(d.m.st.Outbox, &OutboxEntry{ID: "own1", Op: OpDeposit, PeerID: c1.ID, Payload: make([]byte, 20_000), Acct: AcctOwn})
	if _, share := measure(); share != share0 {
		t.Fatalf("own work counted for its share: %d", share)
	}
	d.m.st.Outbox = append(d.m.st.Outbox, &OutboxEntry{ID: "c1", Op: OpDeposit, PeerID: c1.ID, Payload: make([]byte, 20_000), Acct: AcctContent})
	_, share := measure()
	if share < 20_000 {
		t.Fatalf("content on its way not counted for its share: %d", share)
	}
	// Its mark is its share's part, not its whole part.
	d.m.opt.StateLimit = d.m.stateUsed() - 1
	if gateAs(d, c1, "call.offer", 500) != gateAdmit {
		t.Fatal("setup: not admitted past the limit")
	}
	if mark := d.m.st.ReserveMarks[c1.ID]; mark != share {
		t.Fatalf("mark %d, want its share's part %d", mark, share)
	}
}

// Through the inbound path and real writes past the limit: a contact that
// sends reserve messages batch after batch is marked at its first one,
// its share as measured stays within 256 KiB (and one message) over its
// mark, and another contact's message still gets in and is marked. (Its
// refreshes leave little that grows, so the share itself is reached in
// the tests above, through the gate; a type that keeps growing content
// is a feature's, which this package's tests cannot load.)
func TestTheShareThroughRealBatches(t *testing.T) {
	d := newDevFixture(t)
	c1, c2 := d.asConnection(t, "c1", 0x70), d.asConnection(t, "c2", 0x72)
	batch := func(td *tdev, n int) {
		var msgs []Message
		for range n {
			d.seq++
			id, _ := envelope.NewULID(time.Now())
			raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: "relay.token.refresh", TS: time.Now(), Body: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("rb%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK),
				JTI: "standing-" + td.peer.ID, Payload: raw})
		}
		if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, msgs); err != nil {
			t.Fatal(err)
		}
	}
	batch(c1, 1) // a first write: the state measured
	d.m.mu.Lock()
	d.m.opt.StateLimit = d.m.stateUsed() - 1 // just past the limit
	d.m.mu.Unlock()
	for range 40 {
		batch(c1, 50)
	}
	d.m.mu.Lock()
	mark, marked := d.m.st.ReserveMarks[c1.peer.ID]
	grew := d.m.sharePart(c1.peer.ID) - mark
	d.m.mu.Unlock()
	if !marked || grew > stateShareReserve+64<<10 {
		t.Fatalf("marked %v, its share grew %d as measured, the share is %d", marked, grew, stateShareReserve)
	}
	before := len(d.m.Audit())
	batch(c2, 1)
	for _, a := range d.m.Audit()[before:] {
		if a.PeerID == c2.peer.ID && a.Event == "drop.full" {
			t.Fatal("another contact's message refused while the shared reserve has room")
		}
	}
	d.m.mu.Lock()
	_, c2marked := d.m.st.ReserveMarks[c2.peer.ID]
	d.m.mu.Unlock()
	if !c2marked {
		t.Fatal("another contact's message past the limit not admitted (no mark)")
	}
}
