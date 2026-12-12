package vault

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// 0.100.7 §12.2 "Handled", for the drain (the rekey fallback waits on it):
// a message deposited by t and left for redelivery by a rule that still
// applies holds nothing; once its rule no longer applies it holds the
// drain until processed or until its retention (deposited_at plus the
// relay's message_ttl_seconds plus 90 s) has passed.
func TestDrainHandledThenRetention(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	m.mu.Lock()
	u := m.openedAt
	m.limits.MessageTTLSeconds = 3 * 24 * 3600 // the relay's own retention
	if m.st.Awaiting == nil {
		m.st.Awaiting = map[string]*AwaitingHS{}
	}
	m.st.Awaiting["aw-1"] = &AwaitingHS{}
	m.msgID = "left-1"
	if !m.leaveForRedelivery(leftRule{answer: "aw-1"}, "p", true, m.now()) {
		t.Fatal("refused under the cap")
	}
	m.msgID = ""
	m.drainNote(Message{MsgID: "left-1", DepositedAt: u.Format(time.RFC3339Nano)}, m.st.Relay.Mailbox, false)
	held := m.drainHeld()
	delete(m.st.Awaiting, "aw-1") // hs.fin established the epoch: its rule no longer applies
	heldAgain := m.drainHeld()
	m.mu.Unlock()
	if held || !heldAgain {
		t.Fatalf("held while its rule applies %v, once it does not %v", held, heldAgain)
	}
	short := &pollFake{start: u.Add(DrainPointAfter), short: true}
	if f.rf1Batch(m, short) {
		t.Fatal("judged while it held the drain")
	}
	expiry := u.Add(3*24*time.Hour + DrainSkew) // deposited_at + message_ttl_seconds + 90 s
	f.off += expiry.Add(-time.Second).Sub(f.now())
	if f.rf1Batch(m, short) {
		t.Fatal("judged before its retention passed")
	}
	f.off += time.Second
	if !f.rf1Batch(m, short) {
		t.Fatal("not judged once its retention passed")
	}
}

// An obligation whose bytes the vault no longer has (a dropped
// collector's held message), from a mailbox that has left the live
// collector's set, is retired (0.100.7 §12.2 "A mailbox that leaves the
// set"); one from a mailbox still in the set holds.
func TestDrainRetiresWhatALeftMailboxOwed(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	m.mu.Lock()
	u, cur := m.openedAt, m.st.Relay.Mailbox
	dep := u.Format(time.RFC3339Nano)
	m.drainNote(Message{MsgID: "from-gone", DepositedAt: dep}, "gone-mailbox", false)
	m.drainNote(Message{MsgID: "from-cur", DepositedAt: dep}, cur, false)
	m.mu.Unlock()
	short := &pollFake{start: u.Add(DrainPointAfter), short: true}
	if f.rf1Batch(m, short) {
		t.Fatal("judged while the current mailbox's message was owed")
	}
	m.mu.Lock()
	_, gone := m.obls["from-gone"]
	_, kept := m.obls["from-cur"]
	m.drainNote(Message{MsgID: "from-cur"}, cur, true)
	m.mu.Unlock()
	if gone || !kept {
		t.Fatalf("retired: the left mailbox's %v, the current one's %v", !gone, !kept)
	}
	if !f.rf1Batch(m, short) {
		t.Fatal("not judged once the current mailbox's message was processed")
	}
}

// The cap on the handshake answer's rule (§6.3; 0.100.7 §12.2): messages
// under the new epoch that arrive before the hs.fin are left unacked, at
// most LeftUnackedCap distinct IDs; the rest are acked, dropped and
// audited drop.unacked_cap for the peer at the first drop and each time
// the unlock's count reaches a power of two (an entry appended each time).
func TestLeftUnackedCapBeforeTheFin(t *testing.T) {
	d := newDevFixture(t)
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x61)
	n.hsInit(t, d.m, handshake.PurposeConnection, inv.ID, "c1")
	var resp []byte
	d.relay.mu.Lock()
	for _, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err == nil && dep.mailbox == n.addr.Mailbox && env.Mode() == envelope.ModeSealed && env.RecipientKid().Equal(n.ini.EphKid()) {
			resp = dep.payload
		}
	}
	d.relay.mu.Unlock()
	if resp == nil {
		t.Fatal("setup: no hs.resp")
	}
	res, err := n.ini.HandleResp(resp, d.m.keys.relay.Public().(ed25519.PublicKey), d.m.now())
	if err != nil {
		t.Fatal(err)
	}
	n.ep, n.tok = res.Epoch, res.Resp.Token // no hs.fin yet
	var batch []Message
	for i := 0; i < LeftUnackedCap+2; i++ {
		id, _ := envelope.NewULID(time.Now())
		raw, err := n.ep.Seal(&envelope.Inner{ID: id, Type: "message.deliver", TS: time.Now(), Body: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, Message{MsgID: fmt.Sprintf("pre-fin-%02d", i), Sender: relayauth.EncodeKey(n.addr.PK), Payload: raw})
	}
	sink := &recSink{}
	d.m.addFeature(sink)
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, batch)
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, batch[:1]) // a repeat takes no new slot
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	var aid, peer string
	for id, aw := range d.m.st.Awaiting {
		aid, peer = id, aw.PeerID
	}
	if aid == "" {
		t.Fatal("setup: no open answer")
	}
	if got := len(d.m.leftIDs[leftRule{answer: aid}]); got != LeftUnackedCap {
		t.Fatalf("left unacked: %d, want %d", got, LeftUnackedCap)
	}
	if !d.m.leftIDs[leftRule{answer: aid}]["pre-fin-00"] || d.m.leftIDs[leftRule{answer: aid}][fmt.Sprintf("pre-fin-%02d", LeftUnackedCap)] {
		t.Fatal("the wrong IDs were left unacked")
	}
	// Left unacked: seen again on redelivery; past the cap: acked (seen).
	for i := 0; i < LeftUnackedCap+2; i++ {
		_, seen := d.m.st.SeenMsgIDs[fmt.Sprintf("pre-fin-%02d", i)]
		if seen != (i >= LeftUnackedCap) {
			t.Fatalf("pre-fin-%02d: acked %v", i, seen)
		}
	}
	var refs []string
	for _, e := range d.m.st.Audit {
		if e.Event == "unacked_cap" {
			if e.PeerID != peer {
				t.Fatalf("drop.unacked_cap: peer %q (want %q)", e.PeerID, peer)
			}
			refs = append(refs, e.Ref)
		}
	}
	if strings.Join(refs, ",") != "1,2" {
		t.Fatalf("drop.unacked_cap counts %v, want 1 then 2", refs)
	}
	// The new peer is a connection: filed under it, not as a device.
	filed := 0
	for _, a := range sink.got {
		if a.Kind == "drop.unacked_cap" {
			filed++
			if a.ConnectionID != peer || a.DeviceID != "" {
				t.Fatalf("drop.unacked_cap filed under connection %q, device %q", a.ConnectionID, a.DeviceID)
			}
		}
	}
	if filed != 2 {
		t.Fatalf("drop.unacked_cap activities %d, want 2", filed)
	}
}

// What a dropped collector of several mailboxes held is processed, its
// mailbox gone or not (0.100.7 §12.2: a message already returned to the
// vault is processed whatever happens to its mailbox): the collector waits
// in handoffs, closed only after; meanwhile the message is not retired
// with its mailbox, so a live batch neither completes the drain (dropped
// while it is open) nor starts S9's wait (dropped after it completed);
// once handed off and processed, it holds neither.
func TestDroppedCollectorsHeldProcessed(t *testing.T) {
	heldIn := func(id, dep string) *multiCollector {
		part := &collectPart{mailbox: "old-gone", c: &fakeCollector{}}
		return &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{},
			held: []heldMsg{{msg: Message{MsgID: id, DepositedAt: dep}, part: part}}}
	}
	processed := func(t *testing.T, m *Manager, id string) {
		t.Helper()
		if err := m.handOff(context.Background()); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if _, seen := m.st.SeenMsgIDs[id]; !seen || len(m.handoffs) != 0 {
			t.Fatalf("handed off: processed %v, still waiting %d", seen, len(m.handoffs))
		}
	}
	t.Run("drain open", func(t *testing.T) {
		f := newIKL(t, "")
		m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
		m.mu.Lock()
		m.collector = heldIn("held-1", m.openedAt.Format(time.RFC3339Nano))
		m.dropCollector()
		owed, waits := m.drainOwed["held-1"], len(m.handoffs)
		m.mu.Unlock()
		if !owed || waits != 1 {
			t.Fatalf("setup: the held message owed %v, handed off %d", owed, waits)
		}
		if f.rf1Batch(m, &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}) {
			t.Fatal("the drain completed while a dropped collector still held a message deposited by t")
		}
		processed(t, m, "held-1")
		if !f.rf1Batch(m, &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}) {
			t.Fatal("the message processed still holds the drain")
		}
	})
	t.Run("drain complete", func(t *testing.T) {
		fx, c := s9Fx(t, 5*time.Minute)
		var r time.Time
		fx.do(func(m *Manager) {
			r, m.unlockDrain = m.st.Relay.Recipients[c].S9At, true
			m.collector = heldIn("held-1", r.Format(time.RFC3339Nano))
			m.dropCollector()
			if !m.s9OwedBy(r.Add(DrainSkew)) {
				t.Fatal("setup: the held message does not hold S9's boundary")
			}
		})
		if fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
			t.Fatal("S9's wait started while a dropped collector still held a message deposited by r + 90 s")
		}
		processed(t, fx.m, "held-1")
		if !fx.s9Batch(c, &pollFake{start: r.Add(DrainPointAfter), short: true}) {
			t.Fatal("the message processed still holds S9's boundary")
		}
	})
}
