package vault

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// §3.4.1 "Kept back" (0.101.12), in the vault: the app's message under a
// relay key the vault knows for no one yet (its device moved its relay key
// and the update waits in a mailbox whose collects fail), released by the
// hold's limit before its proof, is kept back: neither handled, refused nor
// acked, and held again with no limit of its own. It ends when its key
// becomes known (handled as the device's) or when the proof comes (judged
// as usual: refused, acked).
func TestKeptBackUntilItsKeyOrTheProof(t *testing.T) {
	for _, end := range []string{"key known", "proof"} {
		t.Run(end, func(t *testing.T) {
			fx := newLiveFx(t)
			fx.wait(&relayclient.Error{Status: 503, Code: "unavailable"}) // the old mailbox's collects fail
			fx.run(30*time.Second, 5*time.Second, false)
			_, before := fx.live.state()
			// The app's next relay key, which the vault does not know yet.
			newPK, _, _ := ed25519.GenerateKey(nil)
			id, _ := envelope.NewULID(fx.clk)
			raw, err := fx.ep.Seal(&envelope.Inner{ID: id, Type: "test.ka", TS: fx.clk, Exp: fx.clk.Add(time.Hour), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
			if err != nil {
				t.Fatal(err)
			}
			fx.n++
			msgID := fmt.Sprintf("01KB%08d", fx.n)
			fx.w.mu.Lock()
			fx.w.queue[fx.cur] = append(fx.w.queue[fx.cur], Message{MsgID: msgID, Sender: relayauth.EncodeKey(newPK),
				DepositedAt: fx.clk.UTC().Format(time.RFC3339Nano), Payload: raw})
			fx.w.mu.Unlock()
			fx.run(HoldForOrderMax+time.Minute, 5*time.Second, false) // past its limit
			kept := false
			fx.do(func(m *Manager) {
				if mc, ok := m.collector.(*multiCollector); ok {
					mc.mu.Lock()
					for _, h := range mc.held {
						kept = kept || h.msg.MsgID == msgID && h.kept
					}
					mc.mu.Unlock()
				}
			})
			_, acks := fx.worldLog()
			if _, handled := fx.live.state(); !kept || handled != before || slices.Contains(acks, fx.cur+"/"+msgID) {
				t.Fatalf("past its limit: kept back %v, handled %d, acked %v", kept, handled-before, slices.Contains(acks, fx.cur+"/"+msgID))
			}
			switch end {
			case "key known":
				fx.do(func(m *Manager) {
					d := m.st.Devices["dev1"]
					d.Relay.PK = newPK // the device's update processed
				})
				fx.run(30*time.Second, 5*time.Second, false)
				if _, handled := fx.live.state(); handled != before+1 {
					t.Fatalf("its key known: %d handled, want it", handled-before)
				}
			case "proof":
				fx.wait(nil)
				fx.run(3*time.Minute, 5*time.Second, false)
				if _, handled := fx.live.state(); handled != before {
					t.Fatalf("at the proof, under a key known for no one: %d handled", handled-before)
				}
			}
			if _, acks := fx.worldLog(); !slices.Contains(acks, fx.cur+"/"+msgID) {
				t.Fatalf("%s: not acked at its end", end)
			}
		})
	}
}

// sealedUnknown seals a keep-alive from the app under its epoch and gives
// it a relay key the vault knows for no one.
func (fx *liveFx) sealedUnknown(t *testing.T, id string) Message {
	t.Helper()
	pk, _, _ := ed25519.GenerateKey(nil)
	inner, _ := envelope.NewULID(fx.clk)
	raw, err := fx.ep.Seal(&envelope.Inner{ID: inner, Type: "test.ka", TS: fx.clk, Exp: fx.clk.Add(time.Hour), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	return Message{MsgID: id, Sender: relayauth.EncodeKey(pk), DepositedAt: fx.clk.UTC().Format(time.RFC3339Nano), Payload: raw}
}

// A message kept back in a dropped collector, with no collector of several
// mailboxes to adopt it (the rotation's set down to its own mailbox): the
// hand-off's exception does not release it (§3.4.1 "Kept back"), so
// handOff ends, and it stays held, kept back, not processed.
func TestHandOffKeepsAKeptBackMessage(t *testing.T) {
	fx := newLiveFx(t)
	msg := fx.sealedUnknown(t, "01KEPT00000000000000000000")
	var mc *multiCollector
	fx.do(func(m *Manager) {
		m.st.Relay.Collect.Stopped = m.now() // the current mailbox's collects ended: the set is the old one alone
		p := &collectPart{mailbox: fx.old, c: &fakeCollector{}}
		mc = &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{msg.MsgID: p}, now: m.now,
			held: []heldMsg{{msg: msg, part: p, at: m.now(), got: m.now(), kept: true}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	done := make(chan error, 1)
	go func() { done <- fx.m.handOff(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handOff does not end: the kept-back message goes round")
	}
	if seen(fx.rotFx, msg.MsgID) || !mc.holdsID(msg.MsgID) {
		t.Fatal("the kept-back message left the hold")
	}
}

// A collector dropped while its batch is processed (a handler in it drops
// it) is handed off, not closed: the batch may still keep a message back
// into it. A message kept back into a collector that is no longer the
// vault's puts it in handoffs, to be adopted or to release it at its proof.
func TestKeptBackIntoADroppedCollectorStaysHeld(t *testing.T) {
	fx := newLiveFx(t)
	msg := fx.sealedUnknown(t, "01KEPT00000000000000000001")
	fx.do(func(m *Manager) {
		cc := &closeCount{}
		p := &collectPart{mailbox: fx.old, c: cc}
		mc := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: m.now}
		m.collector, m.handoffs, m.batchC = mc, nil, mc
		m.dropCollector()
		m.batchC = nil
		if cc.closed != 0 || !m.handedOff(mc) {
			t.Fatalf("dropped during its batch: closed %d, handed off %v", cc.closed, m.handedOff(mc))
		}
		m.handoffs = nil
		mc.lastHeld = map[string]heldMsg{msg.MsgID: {msg: msg, part: p, at: m.now(), got: m.now()}}
		m.keepBackIn(mc, msg.MsgID)
		if !m.handedOff(mc) || !mc.isHeld(msg.MsgID) {
			t.Fatal("a message kept back into a dropped collector left the hold")
		}
	})
}

// keptBefore: a later message under the same key as one kept back waits
// behind it; one under another key, or an earlier one, does not.
func TestKeptBeforeIsPerKey(t *testing.T) {
	t0 := testNow().UTC()
	p := &collectPart{mailbox: "a", c: &fakeCollector{}}
	c := &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{}, now: func() time.Time { return t0 },
		held: []heldMsg{{msg: Message{MsgID: "01B", Sender: "kx"}, part: p, at: t0.Add(2 * time.Second), kept: true}}}
	c.lastHeld = map[string]heldMsg{
		"01A": {msg: Message{MsgID: "01A", Sender: "kx"}, part: p, at: t0.Add(time.Second)},
		"01C": {msg: Message{MsgID: "01C", Sender: "kx"}, part: p, at: t0.Add(3 * time.Second)},
		"01D": {msg: Message{MsgID: "01D", Sender: "ky"}, part: p, at: t0.Add(3 * time.Second)},
	}
	if c.keptBefore("01A") || !c.keptBefore("01C") || c.keptBefore("01D") {
		t.Fatal("keptBefore: want only the later message under the same key")
	}
}

// A dropped collector with no collector of several to adopt it holds a
// message kept back under K1, which has since become a device's earlier
// key, and more than a batch of that device's later messages under its
// current key, with no limit due: the hand-off lets the kept one go first
// (its key is known, §3.4.1 "Kept back"), then the rest in batches, and
// ends; it does not hold the later ones again behind it round after round.
func TestHandOffLetsAKeptMessageWhoseKeyIsKnownGoFirst(t *testing.T) {
	fx := newLiveFx(t)
	kept := fx.sealedUnknown(t, "01KEPT00000000000000000002")
	var mc *multiCollector
	fx.do(func(m *Manager) {
		m.st.Relay.Collect.Stopped = m.now() // the set is the old mailbox alone
		pk, _ := relayauth.DecodeKey(kept.Sender)
		d := m.st.Devices["dev1"]
		d.EarlierRelays = append(d.EarlierRelays, EarlierRelay{Relay: PeerRelay{PK: pk}})
		// A token it can still deposit with keeps the earlier key on record.
		m.st.Issued = append(m.st.Issued, IssuedToken{Sub: kept.Sender, JTI: "earlier-k1", Kind: TokReconnect, PeerID: "dev1", Exp: m.now().Add(time.Hour)})
		cur := relayauth.EncodeKey(d.Relay.PK)
		p := &collectPart{mailbox: fx.old, c: &fakeCollector{}}
		mc = &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{kept.MsgID: p}, now: m.now,
			senderOf: func(k string) (string, bool) { m.mu.Lock(); defer m.mu.Unlock(); return m.holdSenderOf(k) },
			halted:   func() bool { m.mu.Lock(); defer m.mu.Unlock(); return m.locked || m.st == nil }}
		now := m.now()
		mc.held = []heldMsg{{msg: kept, part: p, at: now, got: now, kept: true}}
		for i := range MaxBatch + 1 {
			msg := kept
			msg.MsgID = fmt.Sprintf("01LATE%020d", i)
			msg.Sender = cur
			at := now.Add(time.Duration(i+1) * time.Millisecond)
			msg.DepositedAt = at.UTC().Format(time.RFC3339Nano)
			mc.from[msg.MsgID] = p
			mc.held = append(mc.held, heldMsg{msg: msg, part: p, at: at, got: now})
		}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	done := make(chan error, 1)
	go func() { done <- fx.m.handOff(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handOff does not end: the later messages are held again behind the kept one")
	}
	if mc.holdsID(kept.MsgID) {
		t.Fatal("the kept message whose key is known is still held")
	}
}

// A message not yet kept back, under a key known for no one, in a dropped
// collector with no collector of several to adopt it: the hand-off's
// exception lets it go to the batch, but its proof (every mailbox, its own
// included, no exception) has not come, so it is kept back there, not
// refused (§3.4.1 "Kept back": provenFor counts no exception).
func TestHandOffKeepsBackAnUnknownKeysMessage(t *testing.T) {
	fx := newLiveFx(t)
	msg := fx.sealedUnknown(t, "01KEPT00000000000000000003")
	var mc *multiCollector
	fx.do(func(m *Manager) {
		m.st.Relay.Collect.Stopped = m.now() // the set is the old mailbox alone
		p := &collectPart{mailbox: fx.old, c: &fakeCollector{}}
		mc = &multiCollector{parts: []*collectPart{p}, from: map[string]*collectPart{msg.MsgID: p}, now: m.now,
			held: []heldMsg{{msg: msg, part: p, at: m.now(), got: m.now()}}}
		m.collector, m.handoffs = nil, []*multiCollector{mc}
	})
	done := make(chan error, 1)
	go func() { done <- fx.m.handOff(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("handOff does not end")
	}
	kept := false
	mc.mu.Lock()
	for _, h := range mc.held {
		kept = kept || h.msg.MsgID == msg.MsgID && h.kept
	}
	mc.mu.Unlock()
	if seen(fx.rotFx, msg.MsgID) || !kept {
		t.Fatalf("refused %v, kept back %v", seen(fx.rotFx, msg.MsgID), kept)
	}
}

// A later message under the same unknown key as one kept back waits behind
// it in ProcessBatch, whatever it is (§3.4.1 "Kept back"): here one whose
// own proof has come, so that its handling would not keep it back.
func TestALaterMessageWaitsBehindAKeptOne(t *testing.T) {
	fx, pk, _ := keptBackHeld(t)
	var mc *multiCollector
	later := fx.sealedUnknown(t, "01KLATER000000000000000000")
	later.Sender = relayauth.EncodeKey(pk)
	fx.do(func(m *Manager) {
		mc = m.collector.(*multiCollector)
		mc.mu.Lock()
		at := m.now().Add(time.Second)
		later.DepositedAt = at.UTC().Format(time.RFC3339Nano)
		var part *collectPart
		for _, p := range mc.parts {
			p.to = at.Add(time.Hour) // every mailbox collected past it: its proof has come
			if p.main {
				part = p
			}
		}
		mc.from[later.MsgID] = part
		if mc.lastHeld == nil {
			mc.lastHeld = map[string]heldMsg{}
		}
		mc.lastHeld[later.MsgID] = heldMsg{msg: later, part: part, at: at, got: m.now()}
		mc.mu.Unlock()
	})
	if err := fx.m.ProcessBatch(context.Background(), mc, []Message{later}); err != nil {
		t.Fatal(err)
	}
	_, acks := fx.worldLog()
	if seen(fx.rotFx, later.MsgID) || slices.Contains(acks, fx.cur+"/"+later.MsgID) || !mc.isHeld(later.MsgID) {
		t.Fatalf("not held behind the kept one: refused %v, held %v", seen(fx.rotFx, later.MsgID), mc.isHeld(later.MsgID))
	}
}
