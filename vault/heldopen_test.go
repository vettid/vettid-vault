package vault

import (
	"bytes"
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
	r.openTick(t0, gap, false)
	r.openTick(t0.Add(time.Minute), gap, false)
	if r.OpenFor != 0 || !r.OpenSeen.IsZero() {
		t.Fatalf("nothing open, yet counted %v", r.OpenFor)
	}
	at := t0
	for i := range 10 {
		r.openTick(at, gap, true)
		at = at.Add(time.Duration(25+i) * time.Second)
	}
	want := r.OpenFor
	if want <= 0 {
		t.Fatal("open rounds not counted")
	}
	r.openTick(at.Add(20*24*time.Hour), gap, true) // a 20-day lock, or a clock that jumped ahead
	r.openTick(at.Add(20*24*time.Hour-time.Hour), gap, true)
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

// A contact that sends under its rekey's new epoch before its hs.fin (an
// honest one never does, §6.3.1) with the mailbox past OpenLimit: those
// messages are acked and dropped (drop.held_open), not left open; the
// rekey still finishes when its hs.fin comes, and the next message is
// handled.
func TestHeldOpenDropsWhatWouldBeLeft(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rekey(0)
	f.deliver(0, 1, kHSInit)
	f.deliver(1, 0, kHSResp)
	d0 := f.d[0]
	d0.relay.mu.Lock()
	var fin []stubDeposit
	kept := d0.relay.deposits[:0]
	for _, dep := range d0.relay.deposits {
		if dep.mailbox == f.m(1).st.Relay.Mailbox {
			fin = append(fin, dep)
			continue
		}
		kept = append(kept, dep)
	}
	d0.relay.deposits = kept
	d0.relay.mu.Unlock()
	if len(fin) != 1 {
		t.Fatalf("setup: %d deposits after the hs.resp, want the hs.fin", len(fin))
	}
	f.do(1, func(m *Manager, _ *Peer) { m.st.Relay.Collect.OpenFor = OpenLimit })
	f.do(0, func(m *Manager, p *Peer) {
		ep := m.sessions[p.ID].Pending()
		if ep == nil {
			t.Fatal("setup: no pending epoch")
		}
		for i := range 3 {
			id, _ := envelope.NewULID(f.clk)
			raw, err := ep.Seal(&envelope.Inner{ID: id, Type: "test.note", TS: f.clk, Body: []byte(fmt.Sprintf(`{"n":"early-%d"}`, i))})
			if err != nil {
				t.Fatal(err)
			}
			early := fin[0]
			early.payload = raw
			d0.relay.mu.Lock()
			d0.relay.deposits = append(d0.relay.deposits, early)
			d0.relay.mu.Unlock()
		}
	})
	f.deliver(0, 1, kAny)
	drops := heldOpenDrops(f.m(1))
	left := 0
	for _, ids := range f.m(1).leftIDs {
		left += len(ids)
	}
	if drops != 3 || left != 0 || len(f.got[1]) != 0 {
		t.Fatalf("dropped %d, left open %d, handled %d; want 3, 0, 0", drops, left, len(f.got[1]))
	}
	d0.relay.mu.Lock()
	d0.relay.deposits = append(d0.relay.deposits, fin...)
	d0.relay.mu.Unlock()
	f.settle()
	if !f.sameEpoch() || f.p(0).Pending != nil {
		f.dump()
		t.Fatal("the rekey did not finish after the drops")
	}
	f.talks()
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
		for range 24 * time.Hour / (90 * time.Second) {
			r.openTick(at, 100*time.Second, true)
			at = at.Add(90 * time.Second)
		}
	}
	for i, peer := range []string{"a1", "a2", "a3"} {
		d.m.msgID = fmt.Sprintf("turn-%d", i)
		if d.m.leaveForRedelivery(leftRule{answer: "x" + peer, epoch: true}, peer, true, at) {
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
	now := d.m.now()
	leftOpenEpoch(d.m, "g1", now)
	d.m.keptTicks(now)
	d.m.dirty = false
	d.m.keptTicks(now.Add(25 * time.Second)) // rounds while it runs count
	if r.OpenFor != 25*time.Second {
		t.Fatalf("a round counted %v, want 25s", r.OpenFor)
	}
	if d.m.dirty {
		t.Fatal("a round's 25 s of the count written: every round would write")
	}
	for i := 2; i <= 24; i++ { // 25 s rounds to 10 minutes, the relay giving it again
		at := now.Add(time.Duration(i) * 25 * time.Second)
		o := d.m.obls["g1"]
		o.last = at
		d.m.obls["g1"] = o
		d.m.keptTicks(at)
	}
	if r.OpenFor != openWriteStep || !d.m.dirty {
		t.Fatalf("10 minutes of the count (%v) not written (lost at a lock or a restart)", r.OpenFor)
	}
	r.OpenFor = 0
	d.m.keptTicks(now.Add(20 * 24 * time.Hour)) // the first round after a 20-day lock
	if r.OpenFor != 0 || d.m.openTooLong(d.m.st.Relay.Mailbox) {
		t.Fatalf("a lock counted %v", r.OpenFor)
	}
	d.m.msgID = "after-unlock"
	if !d.m.leaveForRedelivery(leftRule{answer: "aw", epoch: true}, "c1", true, now.Add(20*24*time.Hour)) {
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
		if a.Event == "held_open" {
			drops++
		}
	}
	if c.n != 3 || left != 0 || drops != 0 {
		t.Fatalf("processed %d of 3, left open %d, dropped %d", c.n, left, drops)
	}
}

// Past OpenLimit no message is held back for room (§8.2 "Why a message
// is left open", rows 4 and 6): one with no room in this write is refused
// at once and its sender told, as at a full quarter; each still ends once,
// stored and delivered, or refused (never dropped silently, never both).
func TestHeldOpenRoomPastTheLimitRefusedAtOnce(t *testing.T) {
	sent, hist, stored, b, heldBack := refusedPairEach(t, 12, func(b *devFixture) {
		b.m.st.Relay.Collect.OpenFor = OpenLimit // held open throughout
	})
	if heldBack != 0 {
		t.Fatalf("past the limit %d held back for room, want 0", heldBack)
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
		if a.Event == "held_open" {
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
		if f.audited(1, "held_open") {
			t.Errorf("reconnect %v: the rule dropped a message of a rekey between vaults", reconnect)
		}
	}
}

// A new contact that sends early, with the mailbox past OpenLimit: what
// it sends under its new epoch before its hs.fin, and while its approved
// request awaits its connection.approved, is left open as on main, not
// dropped (each is bounded on its own: the handshake's 16 days, the
// request's ApprovedRetention and the member's approval); once active,
// what it sent while approved is handled.
func TestHeldOpenNewContactAsBefore(t *testing.T) {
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
			if a.Event == "held_open" {
				n++
			}
		}
		return n
	}
	left := func() int {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		n := 0
		for _, ids := range d.m.leftIDs {
			n += len(ids)
		}
		return n
	}
	inv := d.invite(t, KindConnection, time.Hour)
	n := newNewcomer(t, 0x64)
	n.hsInit(t, d.m, "connection", inv.ID, "c1")
	fin := n.finishPayload(t, d)
	hold()
	n.send(t, d, "test.ring", []byte(`{}`)) // before its hs.fin
	if drops() != 0 || left() != 1 {
		t.Fatalf("before its hs.fin: dropped %d, left open %d; want 0, 1", drops(), left())
	}
	n.deliver(t, d, fin)
	var pid string
	d.m.mu.Lock()
	for id := range d.m.st.Requests {
		pid = id
	}
	d.m.mu.Unlock()
	if pid == "" {
		t.Fatal("the handshake did not finish")
	}
	d.sendAs(d.self(), "connection.approve", `{"pending_id":"`+pid+`"}`)
	got := n.received(d)
	if len(got) != 1 || got[0].Type != "connection.approved" {
		t.Fatalf("connection.approved: %+v", got)
	}
	hold()
	id, _ := envelope.NewULID(time.Now())
	early, err := n.ep.Seal(&envelope.Inner{ID: id, Type: "test.ring", TS: time.Now(), Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	n.deliver(t, d, early) // the approved request awaits its connection.approved
	if drops() != 0 {
		t.Fatalf("an approved request's message dropped (%d)", drops())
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
	n.tok = bodyStr(t, got[0], "token")
	hold()
	n.deliver(t, d, early) // its redelivery, once active
	n.send(t, d, "test.ring", []byte(`{}`))
	if c.n != 2 || drops() != 0 {
		t.Fatalf("after activation: processed %d, dropped %d; want 2, 0", c.n, drops())
	}
}

// leftOpenEpoch records relay message id as left open by an existing
// connection's answer awaiting its hs.fin, from m's current mailbox, as
// leaveForRedelivery and noteObl do. With m.mu held.
func leftOpenEpoch(m *Manager, id string, now time.Time) {
	if m.obls == nil {
		m.obls = map[string]obligation{}
	}
	m.obls[id] = obligation{dep: now, seen: now, mailbox: m.st.Relay.Mailbox}
	m.msgID = id
	if m.leaveForRedelivery(leftRule{answer: "aw-" + id, epoch: true}, "c1", true, now) {
		m.noteWhy(id, openNewEpoch) // as ProcessBatch records it
	}
	m.msgID = ""
}

// heldOpenDrops is m's drops by "A mailbox held open" in this unlock.
func heldOpenDrops(m *Manager) int {
	n := 0
	for _, c := range m.heldOpenDrops {
		n += c
	}
	return n
}

// The clock counts only the time an existing connection's messages under
// a new epoch are left open: an approved request that holds the mailbox
// open for 15 days uses none of it, so a rekey that begins then has its
// early message left open the next day, not dropped.
func TestHeldOpenClockCountsOnlyItsKind(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	r := &d.m.st.Relay.Collect
	at := d.m.now()
	if d.m.obls == nil {
		d.m.obls = map[string]obligation{}
	}
	tick := func(days int) {
		for range time.Duration(days) * 24 * time.Hour / (90 * time.Second) {
			at = at.Add(90 * time.Second)
			for id, o := range d.m.obls { // the relay gives each left message again: never expired
				o.dep, o.seen = at, at
				d.m.obls[id] = o
			}
			d.m.keptTicks(at)
		}
	}
	d.m.obls["req-1"] = obligation{dep: at, seen: at, mailbox: d.m.st.Relay.Mailbox}
	d.m.msgID = "req-1"
	if !d.m.leaveForRedelivery(leftRule{request: "r1"}, "c2", true, at) {
		t.Fatal("setup: the request's message not left open")
	}
	d.m.noteWhy("req-1", openApproved)
	d.m.msgID = ""
	r.Unprocessed = []string{"req-1"}
	tick(15)
	if r.OpenFor != 0 {
		t.Fatalf("an approved request's 15 days counted %v", r.OpenFor)
	}
	leftOpenEpoch(d.m, "rekey-1", at)
	tick(1)
	if r.OpenFor <= 0 || r.OpenFor > 25*time.Hour {
		t.Fatalf("a day of a rekey's message left open counted %v", r.OpenFor)
	}
	d.m.msgID = "rekey-2"
	d.m.obls["rekey-2"] = obligation{dep: at, seen: at, mailbox: d.m.st.Relay.Mailbox}
	if !d.m.leaveForRedelivery(leftRule{answer: "aw-rekey-1", epoch: true}, "c1", true, at) {
		t.Fatal("the rekey's next early message was dropped a day in")
	}
	d.m.msgID = ""
	tick(16)
	d.m.msgID = "rekey-3"
	if d.m.leaveForRedelivery(leftRule{answer: "aw-rekey-1", epoch: true}, "c1", true, at) {
		t.Fatalf("left open past OpenLimit of its own kind (%v)", r.OpenFor)
	}
	d.m.msgID = ""
}

// What another mailbox leaves open, and a message whose retention has run
// out (the relay keeps it no more), count nothing toward a mailbox's clock.
func TestHeldOpenClockOnlyItsMailboxAndLive(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	at := d.m.now()
	leftOpenEpoch(d.m, "other-mb", at)
	o := d.m.obls["other-mb"]
	o.mailbox = "another-mailbox"
	d.m.obls["other-mb"] = o
	if d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, at, 100*time.Second) {
		t.Fatal("another mailbox's message counted for this one")
	}
	leftOpenEpoch(d.m, "old", at.Add(-30*24*time.Hour))
	if d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, at, 100*time.Second) {
		t.Fatal("a message past its retention counted")
	}
	leftOpenEpoch(d.m, "live", at)
	if !d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, at, 100*time.Second) {
		t.Fatal("a live message of this mailbox not counted")
	}
	// The relay refuses the collects for a day: rounds go on, the message
	// is not given again, and the day counts nothing.
	r := &d.m.st.Relay.Collect
	for i := range 24 * time.Hour / (90 * time.Second) {
		d.m.keptTicks(at.Add(time.Duration(i) * 90 * time.Second))
	}
	if r.OpenFor > 100*time.Second {
		t.Fatalf("a day without collects counted %v", r.OpenFor)
	}
	later := at.Add(24 * time.Hour)
	d.m.now = func() time.Time { return later }
	d.m.noteObl(Message{MsgID: "live"}, d.m.st.Relay.Mailbox, true) // given again, a day on
	if !d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, later, 100*time.Second) {
		t.Fatal("given again, not counted")
	}
}

// A message left open comes again only once its lease ends: with a long
// visibility timeout the clock still counts it, from one redelivery to
// the next; one a dropped collector held, not given again, does not
// count as given.
func TestHeldOpenClockFollowsTheLease(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.limits.VisibilityTimeoutSeconds = 300
	at := d.m.now()
	leftOpenEpoch(d.m, "slow", at)
	r := &d.m.st.Relay.Collect
	for i := range 3600 / 25 { // an hour of rounds, the message given again each 300 s
		now := at.Add(time.Duration(i) * 25 * time.Second)
		d.m.now = func() time.Time { return now }
		if i%12 == 0 {
			d.m.noteObl(Message{MsgID: "slow"}, d.m.st.Relay.Mailbox, true)
		}
		d.m.keptTicks(now)
	}
	if r.OpenFor < 55*time.Minute {
		t.Fatalf("an hour of a 300 s lease counted %v", r.OpenFor)
	}
	o := d.m.obls["slow"]
	d.m.now = func() time.Time { return at.Add(2 * time.Hour) }
	d.m.noteObl(Message{MsgID: "slow"}, d.m.st.Relay.Mailbox, false) // a dropped collector held it
	if !d.m.obls["slow"].last.Equal(o.last) {
		t.Fatal("a held message counted as given again")
	}
}
