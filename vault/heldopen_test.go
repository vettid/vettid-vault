package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// The mailbox's open time counts only while something of it is open and
// the vault runs: a gap longer than a round (a lock, a restart, a clock
// that jumped ahead) and a clock that went back count nothing. It is
// stored with the mailbox, and a settled collect zeroes it.
func TestHeldOpenClock(t *testing.T) {
	const gap = 100 * time.Second
	t0 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	r := &MailboxCollect{}
	r.openTick(t0, gap)
	r.openTick(t0.Add(time.Minute), gap)
	if r.OpenFor != 0 || !r.OpenSeen.IsZero() {
		t.Fatalf("nothing open, yet counted %v", r.OpenFor)
	}
	r.Unprocessed = []string{"g1"}
	at := t0
	for i := range 10 {
		r.openTick(at, gap)
		at = at.Add(time.Duration(25+i) * time.Second)
	}
	want := r.OpenFor
	if want <= 0 {
		t.Fatal("open rounds not counted")
	}
	r.openTick(at.Add(20*24*time.Hour), gap) // a 20-day lock, or a clock that jumped ahead
	r.openTick(at.Add(20*24*time.Hour-time.Hour), gap)
	if r.OpenFor != want {
		t.Fatalf("a lock or a jump counted: %v, want %v", r.OpenFor, want)
	}
	b, err := json.Marshal(r) // a restart keeps it
	if err != nil {
		t.Fatal(err)
	}
	var back MailboxCollect
	if err := json.Unmarshal(b, &back); err != nil || back.OpenFor != want || !back.OpenSeen.Equal(r.OpenSeen) {
		t.Fatalf("across a restart: %v %v (%v)", back.OpenFor, back.OpenSeen, err)
	}
	r.Unprocessed = nil
	r.LastMsgID, r.SettleAt, r.SettleTop = "g9", t0, "g9"
	r.trySettle()
	if r.Settled.IsZero() || r.OpenFor != 0 || !r.OpenSeen.IsZero() {
		t.Fatalf("a settled collect left %v open", r.OpenFor)
	}
}

// A contact that never sends hs.fin: with the mailbox held open past
// OpenLimit without settling, its messages under the new epoch are acked
// and dropped (drop.held_open), not left open, and the mailbox can
// settle; the handshake still finishes when its hs.fin comes.
func TestHeldOpenDropsWhatWouldBeLeft(t *testing.T) {
	d := newDevFixture(t)
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x62)
	n.hsInit(t, d.m, "connection", inv.ID, "c1")
	fin := n.finishPayload(t, d) // the epoch, but its hs.fin held back
	d.m.mu.Lock()
	d.m.st.Relay.Collect.OpenFor = OpenLimit
	d.m.mu.Unlock()
	var batch []Message
	for i := range 3 {
		id, _ := envelope.NewULID(time.Now())
		raw, err := n.ep.Seal(&envelope.Inner{ID: id, Type: "message.deliver", TS: time.Now(), Body: []byte(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, Message{MsgID: fmt.Sprintf("held-%d", i), Sender: relayauth.EncodeKey(n.addr.PK), Payload: raw})
	}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, batch)
	d.m.mu.Lock()
	left := 0
	for _, ids := range d.m.leftIDs {
		left += len(ids)
	}
	drops := 0
	for _, a := range d.m.st.Audit {
		if a.Event == "drop.held_open" {
			drops++
		}
	}
	acked := 0
	for i := range 3 {
		if _, ok := d.m.st.SeenMsgIDs[fmt.Sprintf("held-%d", i)]; ok {
			acked++
		}
	}
	d.m.mu.Unlock()
	if left != 0 || drops != 3 || acked != 3 {
		t.Fatalf("left open %d, dropped %d, acked %d; want 0, 3, 3", left, drops, acked)
	}
	n.deliver(t, d, fin)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(d.m.st.Awaiting) != 0 {
		t.Fatal("the handshake did not finish after the drops")
	}
}

// The clock is the mailbox's, not a contact's: contacts that take turns
// holding it open all count toward the same OpenLimit, and past it none
// of them gets a message left open.
func TestHeldOpenTurnsShareTheClock(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	r := &d.m.st.Relay.Collect
	at := d.m.now()
	for turn := 0; r.OpenFor < OpenLimit; turn++ { // A1, A2, A3 in turns: each holds it open for a day
		r.Unprocessed = []string{fmt.Sprintf("a%d", turn%3)}
		for range 24 * time.Hour / (90 * time.Second) {
			r.openTick(at, 100*time.Second)
			at = at.Add(90 * time.Second)
		}
	}
	for i, peer := range []string{"a1", "a2", "a3"} {
		d.m.msgID = fmt.Sprintf("turn-%d", i)
		if d.m.leaveForRedelivery(leftRule{answer: "x" + peer}, peer, true, at) {
			t.Fatalf("%s: left open past OpenLimit (open %v)", peer, r.OpenFor)
		}
	}
	d.m.msgID = ""
}

// A long lock: the time locked does not count, so honest messages that
// arrive at the unlock are not dropped for it.
func TestHeldOpenNotAcrossALock(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	r := &d.m.st.Relay.Collect
	r.Unprocessed = []string{"g1"}
	now := d.m.now()
	d.m.keptTicks(now)
	d.m.keptTicks(now.Add(25 * time.Second)) // rounds while it runs count
	if r.OpenFor != 25*time.Second {
		t.Fatalf("a round counted %v, want 25s", r.OpenFor)
	}
	r.OpenFor = 0
	d.m.keptTicks(now.Add(20 * 24 * time.Hour)) // the first round after a 20-day lock
	if r.OpenFor != 0 || d.m.openTooLong(d.m.st.Relay.Mailbox) {
		t.Fatalf("a lock counted %v", r.OpenFor)
	}
	d.m.msgID = "after-unlock"
	if !d.m.leaveForRedelivery(leftRule{answer: "aw"}, "c1", true, now.Add(20*24*time.Hour)) {
		t.Fatal("an honest message left open at the unlock was dropped")
	}
	d.m.msgID = ""
}

// Only what would be left open is dropped: past OpenLimit, with the
// mailbox still held open, an established contact's ordinary messages are
// processed at once as always; none is dropped or left open.
func TestHeldOpenOrdinaryMessagesGoThrough(t *testing.T) {
	d := newDevFixture(t)
	c := &counterFeature{}
	d.m.addFeature(c)
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x63)
	n.hsInit(t, d.m, "connection", inv.ID, "c1")
	n.finish(t, d)
	var pid string
	for id := range d.m.st.Requests {
		pid = id
	}
	d.sendAs(d.self(), "connection.approve", `{"pending_id":"`+pid+`"}`)
	got := n.received(d)
	if len(got) != 1 || got[0].Type != "connection.approved" {
		t.Fatalf("connection.approved: %+v", got)
	}
	vaultPK := d.m.keys.relay.Public().(ed25519.PublicKey)
	mint := func(q int64) string {
		tok, err := relayclient.New(n.addr.URL, n.relay).MintToken(relayauth.EncodeKey(vaultPK), n.addr.URL,
			relayclient.TokenOptions{TTL: 24 * time.Hour, Quota: &relayauth.Quota{Msgs: &q}})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	n.send(t, d, "connection.approved", []byte(`{"token":"`+mint(PeerQuotaMsgs)+`","reconnect_token":"`+mint(4)+`"}`))
	if len(d.m.st.Connections) != 1 {
		t.Fatal("not active after both approvals")
	}
	n.tok = bodyStr(t, got[0], "token") // the vault's standing token from here on
	d.m.mu.Lock()
	r := &d.m.st.Relay.Collect
	r.Unprocessed = []string{"someone-else"} // still held open by another
	r.OpenFor = OpenLimit
	held := d.m.openTooLong(d.m.collectedFrom())
	d.m.mu.Unlock()
	if !held {
		t.Fatal("the mailbox is not past OpenLimit")
	}
	for range 3 {
		n.send(t, d, "test.ring", []byte(`{}`))
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	left := 0
	for _, ids := range d.m.leftIDs {
		left += len(ids)
	}
	drops := 0
	for _, a := range d.m.st.Audit {
		if a.Event == "drop.held_open" {
			drops++
		}
	}
	if c.n != 3 || left != 0 || drops != 0 {
		t.Fatalf("processed %d of 3, left open %d, dropped %d", c.n, left, drops)
	}
}

// A message held back for room is not one the rule drops: past OpenLimit
// it waits for the next write as always, and then ends as any member
// message does at a full quarter, stored and delivered, or refused and
// its sender told (never dropped silently, never both).
func TestHeldOpenRoomHoldBackEndsRefused(t *testing.T) {
	sent, hist, stored, b, heldBack := refusedPairEach(t, 12, func(b *devFixture) {
		b.m.st.Relay.Collect.OpenFor = OpenLimit // held open throughout
	})
	if heldBack == 0 {
		t.Fatal("setup: nothing was held back for room")
	}
	refused := 0
	for _, id := range sent {
		want := "delivered"
		if !stored[id] {
			want = "refused"
			refused++
		}
		if len(hist[id]) != 1 || hist[id][0] != want {
			t.Errorf("%s (stored %v): receipts %v, want [%s]", id, stored[id], hist[id], want)
		}
	}
	if refused == 0 {
		t.Fatal("setup: the quarter was not reached")
	}
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for _, a := range b.m.st.Audit {
		if a.Event == "drop.held_open" {
			t.Fatal("a message held back for room was dropped by the held-open rule")
		}
	}
}

// A rekey or a reconnect between two vaults that is under way when the
// rule starts leaves nothing open at the peer: a rekey's messages travel
// under the current epoch until the hs.confirm, and a reconnect's wait at
// their sender until it. So past OpenLimit both finish, every message sent
// during them is handled once, and nothing is dropped for the rule. (Only
// a peer that sends under the new epoch before its hs.fin arrives loses
// those: TestHeldOpenDropsWhatWouldBeLeft.)
func TestHeldOpenRekeyAndReconnectComplete(t *testing.T) {
	for _, reconnect := range []bool{false, true} {
		f := newR29Fx(t)
		f.longTokens()
		hold := func() { f.do(1, func(m *Manager, _ *Peer) { m.st.Relay.Collect.OpenFor = OpenLimit }) }
		to1 := func(k int) {
			hold()
			f.deliver(0, 1, k)
		}
		e0 := append([]byte(nil), f.cur(0)...)
		if reconnect {
			f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
		} else {
			f.rekey(0)
		}
		f.note(0, "during-1")
		to1(kAny)
		f.deliver(1, 0, kAny)
		f.note(0, "during-2")
		to1(kAny)
		f.deliver(1, 0, kAny)
		f.note(0, "during-3")
		for range 6 {
			to1(kAny)
			f.deliver(1, 0, kAny)
		}
		if bytes.Equal(f.cur(0), e0) || !f.sameEpoch() {
			f.dump()
			t.Fatalf("reconnect %v: no new epoch on both sides", reconnect)
		}
		f.note(0, "after")
		to1(kAny)
		for id, n := range f.handledIDs(1) {
			if n != 1 {
				t.Errorf("reconnect %v: note %s handled %d times", reconnect, id, n)
			}
		}
		if got := len(f.handledIDs(1)); got != 4 {
			t.Errorf("reconnect %v: %d notes handled, want 4 (%v)", reconnect, got, f.got[1])
		}
		if f.audited(1, "drop.held_open") {
			t.Errorf("reconnect %v: the rule dropped a message of a rekey between vaults", reconnect)
		}
	}
}

// A new contact that sends early, with the mailbox past OpenLimit: what
// it sends under the new epoch before its hs.fin, and while its approved
// request awaits its connection.approved, is acked and dropped
// (drop.held_open), never processed; the handshake and the activation
// still complete, and the next message is processed. (A dropped
// message.deliver had its 201 and gets no receipt, so its sender shows it
// "Not confirmed", never delivered.)
func TestHeldOpenNewcomerLosesOnlyTheEarlyOnes(t *testing.T) {
	d := newDevFixture(t)
	c := &counterFeature{}
	d.m.addFeature(c)
	hold := func() {
		d.m.mu.Lock()
		d.m.st.Relay.Collect.OpenFor = OpenLimit
		d.m.mu.Unlock()
	}
	drops := func() int {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		n := 0
		for _, a := range d.m.st.Audit {
			if a.Event == "drop.held_open" {
				n++
			}
		}
		return n
	}
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x64)
	n.hsInit(t, d.m, "connection", inv.ID, "c1")
	fin := n.finishPayload(t, d)
	hold()
	n.send(t, d, "test.ring", []byte(`{}`)) // before its hs.fin
	n.send(t, d, "test.ring", []byte(`{}`))
	n.deliver(t, d, fin)
	var pid string
	d.m.mu.Lock()
	for id := range d.m.st.Requests {
		pid = id
	}
	d.m.mu.Unlock()
	if pid == "" {
		t.Fatal("the handshake did not finish after the drops")
	}
	d.sendAs(d.self(), "connection.approve", `{"pending_id":"`+pid+`"}`)
	got := n.received(d)
	if len(got) != 1 || got[0].Type != "connection.approved" {
		t.Fatalf("connection.approved: %+v", got)
	}
	hold()
	n.send(t, d, "test.ring", []byte(`{}`)) // the approved request awaits its connection.approved
	vaultPK := d.m.keys.relay.Public().(ed25519.PublicKey)
	mint := func(q int64) string {
		tok, err := relayclient.New(n.addr.URL, n.relay).MintToken(relayauth.EncodeKey(vaultPK), n.addr.URL,
			relayclient.TokenOptions{TTL: 24 * time.Hour, Quota: &relayauth.Quota{Msgs: &q}})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	n.send(t, d, "connection.approved", []byte(`{"token":"`+mint(PeerQuotaMsgs)+`","reconnect_token":"`+mint(4)+`"}`))
	if len(d.m.st.Connections) != 1 {
		t.Fatal("not active after both approvals")
	}
	if c.n != 0 || drops() != 3 {
		t.Fatalf("before activation: processed %d, dropped %d; want 0, 3", c.n, drops())
	}
	n.tok = bodyStr(t, got[0], "token")
	hold()
	n.send(t, d, "test.ring", []byte(`{}`))
	if c.n != 1 || drops() != 3 {
		t.Fatalf("after activation: processed %d, dropped %d; want 1, 3", c.n, drops())
	}
}
