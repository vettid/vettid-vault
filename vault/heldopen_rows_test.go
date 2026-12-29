package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// §8.2 "Why a message is left open", rows 4 and 6, driven through
// ProcessBatch to the limit: a contact keeps one of its messages held back
// for room at every round (the member frees the room each time, and each
// batch brings the one held before and two new ones), so the mailbox never
// goes without one open. "A mailbox held open"'s clock reaches OpenLimit
// from those rounds alone. Past it nothing is held back: a message with no
// room in the write is refused at once and its sender told; one with room
// is stored and delivered as always.
func TestHeldOpenRoomRowsDrivenToTheLimit(t *testing.T) {
	// One new message a round: row 4 alone holds it open (the one held
	// before is decided as the new one is held); two: rows 4 and 6.
	for _, per := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d a round", per), func(t *testing.T) { heldOpenRoomRows(t, per) })
	}
}

func heldOpenRoomRows(t *testing.T, per int) {
	a, b, _ := sbPair(t, 0)
	sink := &msgSink{}
	b.m.mu.Lock()
	b.m.addFeature(sink)
	b.m.addFeature(outOnly{newOutFake()})
	id := firstConn0(b.m)
	// Rounds 3 h apart: with a long-poll wait of an hour, the clock's gap
	// (four of them) and the relay's giving again (its lease and one)
	// span them, so 16 days take some 130 rounds.
	b.m.opt.PollWait = time.Hour
	t0 := b.m.now()
	clk := t0
	b.m.now = func() time.Time { return clk }
	b.m.mu.Unlock()
	a.m.mu.Lock()
	a.m.now = func() time.Time { return clk }
	a.m.mu.Unlock()
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)

	n := 0
	send := func() string {
		a.m.mu.Lock()
		defer a.m.mu.Unlock()
		n++
		mid := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", n)
		body := strictjson.NewBuilder().String("message_id", mid).String("text", strings.Repeat("a", 2000)).String("sent_at", envelope.FormatTS(clk)).Bytes()
		for _, p := range a.m.st.Connections {
			a.m.sendTo(p, "message.deliver", body, clk)
		}
		return mid
	}
	// Room for one such message after the member's deletions, not two.
	var pending []srDep
	b.m.mu.Lock()
	b.m.opt.StateLimit = 1 << 30
	b.m.mu.Unlock()
	one := func() int { // what one message.deliver takes at the gate
		send()
		deps := srTake(t, a, b)
		b.m.mu.Lock()
		defer b.m.mu.Unlock()
		return b.m.stateInCost(deps[0].payload) + b.m.keptCost(strings.Repeat("0", 26), "message.deliver")
	}()
	b.m.mu.Lock()
	b.m.opt.StateLimit = 4 * (b.m.size.conn[id] + one + one/2)
	b.m.mu.Unlock()

	receipts := map[string][]string{}
	try, heldPast, refusedPast, deliveredPast := 0, 0, 0, 0
	sawWhy := map[disposition]bool{}
	past := false
	for {
		try++
		if try > 400 {
			t.Fatal("the clock never reached OpenLimit")
		}
		clk = clk.Add(3 * time.Hour)
		b.m.mu.Lock()
		sink.sizes, sink.ids = nil, nil // the member deletes what was stored: room again
		b.m.dirty = true
		if err := b.m.persist(context.Background(), false); err != nil {
			b.m.mu.Unlock()
			t.Fatal(err)
		}
		// The contact's marks and kept ids grow every round: room for one
		// message past them, not two (the limit follows them).
		b.m.opt.StateLimit = 4 * (b.m.size.conn[id] + one + one/2)
		past = b.m.openTooLong(b.m.st.Relay.Mailbox)
		b.m.mu.Unlock()
		n := per
		if try == 1 {
			n = 2 // the first round starts the chain: one in, one held
		}
		for range n {
			send()
		}
		pending = append(pending, srTake(t, a, b)...)
		var msgs []Message
		for i, d := range pending {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("t%06d-%d", try, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
		}
		c := &fakeCollector{}
		if err := b.m.ProcessBatch(context.Background(), c, msgs); err != nil {
			t.Fatal(err)
		}
		acked := map[string]bool{}
		for _, x := range c.acked {
			acked[x] = true
		}
		var left []srDep
		for i, d := range pending {
			if !acked[msgs[i].MsgID] {
				left = append(left, d)
			}
		}
		b.m.mu.Lock()
		for _, o := range b.m.obls {
			sawWhy[o.why] = true
		}
		pastNow := b.m.openTooLong(b.m.st.Relay.Mailbox) // the batch's housekeeping may have reached it
		b.m.mu.Unlock()
		pending = left
		for _, in := range openAt(t, a, srTake(t, b, a)) {
			if in.Type == "message.receipt" {
				rid, kind := receiptIDKind(in.Body)
				receipts[rid] = append(receipts[rid], kind)
				if past || pastNow {
					switch kind {
					case "refused":
						refusedPast++
					case "delivered":
						deliveredPast++
					}
				}
			}
		}
		if past {
			heldPast += len(left)
			if try%8 == 0 { // some rounds past the limit
				break
			}
		} else if len(left) == 0 && !pastNow {
			t.Fatalf("round %d: nothing held back before the limit", try)
		}
	}
	if !sawWhy[openForRoom] || sawWhy[openBehindHeld] != (per > 1) {
		t.Fatalf("%d a round: rows seen %v", per, sawWhy)
	}
	if heldPast != 0 || refusedPast == 0 || deliveredPast == 0 {
		t.Fatalf("past the limit: %d held back, %d refused, %d delivered; want 0, some, some", heldPast, refusedPast, deliveredPast)
	}
	for rid, ks := range receipts {
		if len(ks) != 1 {
			t.Fatalf("%s: receipts %v, want exactly one", rid, ks)
		}
	}
	t.Logf("%d rounds (%v of the clock) to the limit", try, clk.Sub(t0))
}

// §8.2 "Why a message is left open", row 7, driven through ProcessBatch to
// the limit: a desktop's requests to be held, two a round, with room for
// one hold (the member decides the held ones each round), so the second
// finds no room in that write and is left open, every round. They are
// block.add, which the gate always admits (keep): otherwise the gate,
// which takes more than the hold, holds a request back first (row 4). The clock
// reaches OpenLimit; past it a request with no room to be held is
// answered limit at once (holdFull), never left open.
func TestHeldOpenHoldRoomDrivenToTheLimit(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x94)
	clk := d.m.now()
	t0 := clk
	d.m.mu.Lock()
	d.m.now = func() time.Time { return clk }
	d.m.opt.PollWait = time.Hour // rounds 3 h apart (as TestHeldOpenRoomRowsDrivenToTheLimit)
	desk.peer.Access = &AccessSession{ID: "s", Expires: clk.Add(60 * 24 * time.Hour)}
	d.m.mu.Unlock()
	body := []byte(`{"connection_id":"c9","note":"` + strings.Repeat("a", 3000) + `"}`)
	seq := 0
	seal := func() Message {
		seq++
		id, _ := envelope.NewULID(clk)
		raw, err := desk.ep.Seal(&envelope.Inner{ID: id, Type: "block.add", TS: clk, Body: body})
		if err != nil {
			t.Fatal(err)
		}
		return Message{MsgID: fmt.Sprintf("h%06d", seq), Sender: relayauth.EncodeKey(desk.peer.Relay.PK), Payload: raw}
	}
	var pending []Message
	limited, sawHold := 0, false
	for try := 1; ; try++ {
		if try > 400 {
			t.Fatal("the clock never reached OpenLimit")
		}
		clk = clk.Add(3 * time.Hour)
		d.m.mu.Lock()
		for id := range d.m.st.Held {
			delete(d.m.st.Held, id) // the member decided the held ones: room again
		}
		d.m.dirty = true
		if err := d.m.persist(context.Background(), false); err != nil {
			d.m.mu.Unlock()
			t.Fatal(err)
		}
		held := d.m.stateInCostN(len(body)+200) + stateMarkCost
		d.m.opt.StateLimit = 1 << 20
		d.m.size.used = d.m.opt.StateLimit + stateAllReserve - held - held/2 // the reserve with room for one hold, not two
		past := d.m.openTooLong(d.m.st.Relay.Mailbox)
		d.m.mu.Unlock()
		pending = append(pending, seal(), seal())
		c := &fakeCollector{}
		if err := d.m.ProcessBatch(context.Background(), c, pending); err != nil {
			t.Fatal(err)
		}
		acked := map[string]bool{}
		for _, x := range c.acked {
			acked[x] = true
		}
		var left []Message
		for _, m := range pending {
			if !acked[m.MsgID] {
				left = append(left, m)
			}
		}
		d.m.mu.Lock()
		for _, o := range d.m.obls {
			sawHold = sawHold || o.why == openHoldRoom
		}
		pastNow := d.m.openTooLong(d.m.st.Relay.Mailbox)
		d.m.mu.Unlock()
		pending = left
		if past {
			if len(left) != 0 {
				t.Fatalf("round %d, past the limit: %d left open", try, len(left))
			}
			for _, r := range d.responsesOf(desk) {
				if r.Error != nil && r.Error.Code == "limit" {
					limited++
				}
			}
			if try%4 == 0 {
				break
			}
			continue
		}
		if len(left) == 0 && !pastNow {
			t.Fatalf("round %d: nothing left open for its hold's room before the limit", try)
		}
	}
	if !sawHold || limited == 0 {
		t.Fatalf("row 7 seen %v; past the limit %d answered limit", sawHold, limited)
	}
	t.Logf("%v of the clock to the limit", clk.Sub(t0))
}

// responsesOf is responses for device td: the deposits its epoch opens.
func (d *devFixture) responsesOf(td *tdev) []*envelope.Inner {
	var out []*envelope.Inner
	d.relay.mu.Lock()
	defer d.relay.mu.Unlock()
	for _, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err != nil || env.Mode() != envelope.ModeSession {
			continue
		}
		var kr handshake.Keyring
		kr.Activate(td.ep, time.Now())
		if in, _, err := kr.Open(env, time.Now()); err == nil {
			out = append(out, in)
		}
	}
	d.relay.deposits = nil
	return out
}

// §8.2 "Why a message is left open", row 1, driven through ProcessBatch to
// the limit: a contact that keeps a rekey going whose hs.fin it holds back
// (another when the last one's answer ends), sending a new message under
// the new epoch every round; each is left open and given
// again by the relay until it is processed. The clock reaches OpenLimit
// from those rounds alone; past it every such message is dropped
// (drop.held_open), those left open before included when they come again
// (point 5: before a restart and after it alike); the hs.fin then
// finishes the rekey, and the next message is handled.
func TestHeldOpenEpochRowDrivenToTheLimit(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.do(1, func(m *Manager, _ *Peer) { m.opt.PollWait = time.Hour }) // rounds 3 h apart
	d0 := f.d[0]
	var fin []stubDeposit
	// rekey starts one and holds its hs.fin back; its answer at side 1
	// lasts about 16 days, so a contact that keeps the mailbox held open
	// starts another when it ends.
	first := true
	rekey := func() {
		if !first {
			// Side 1, whose answer ended, starts a handshake of its own
			// (an abandoned pending epoch restarts): let it finish, so
			// that side 0's next rekey does not cross it.
			for range 3 {
				f.deliver(1, 0, kAny)
				f.deliver(0, 1, kAny)
			}
		}
		first = false
		// Side 0 plays the contact: it lets its last rekey go (as a vault
		// whose answer ended does, crossing) and starts another.
		f.do(0, func(m *Manager, p *Peer) {
			for id, og := range m.st.Outgoing {
				if og.PeerID == p.ID {
					m.abandonOutgoing(id, f.clk)
				}
			}
			m.abandonPending(p, "test", false, f.clk)
		})
		f.rekey(0)
		f.deliver(0, 1, kHSInit)
		f.deliver(1, 0, kHSResp)
		d0.relay.mu.Lock()
		kept := d0.relay.deposits[:0]
		fin = nil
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
	}
	rekey()
	pk0 := relayauth.EncodeKey(f.m(0).keys.relay.Public().(ed25519.PublicKey))
	jti := ""
	if c, err := relayauth.ParseToken(fin[0].token, f.m(1).keys.relay.Public().(ed25519.PublicKey)); err == nil {
		jti = c.Jti
	}
	var open []Message // given and not yet acked: the relay gives them again
	t0 := f.clk
	restarted := false
	for round := 1; ; round++ {
		if round > 400 {
			t.Fatal("the clock never reached OpenLimit")
		}
		f.clk = f.clk.Add(3 * time.Hour)
		answered := false
		f.do(1, func(m *Manager, _ *Peer) { answered = len(m.st.Awaiting) > 0 })
		if !answered {
			rekey() // the last one's answer ended: another
		}
		f.do(0, func(m *Manager, p *Peer) {
			ep := m.sessions[p.ID].Pending()
			if ep == nil {
				t.Fatal("setup: no pending epoch")
			}
			id, _ := envelope.NewULID(f.clk)
			raw, err := ep.Seal(&envelope.Inner{ID: id, Type: "test.note", TS: f.clk, Body: []byte(fmt.Sprintf(`{"n":"early-%d"}`, round))})
			if err != nil {
				t.Fatal(err)
			}
			open = append(open, Message{MsgID: fmt.Sprintf("early%04d", round), Sender: pk0, JTI: jti, Payload: raw})
		})
		if err := f.d[1].batch(open); err != nil {
			t.Fatal(err)
		}
		var still []Message
		past := false
		f.do(1, func(m *Manager, _ *Peer) {
			for _, msg := range open {
				if _, ok := m.leftFor[msg.MsgID]; ok {
					still = append(still, msg)
				}
			}
			past = m.openTooLong(m.st.Relay.Mailbox)
		})
		if !past && len(still) == 0 {
			answered := false
			f.do(1, func(m *Manager, _ *Peer) { answered = len(m.st.Awaiting) > 0 })
			if answered {
				t.Fatalf("round %d: nothing left open before the limit", round)
			}
			f.clk = f.clk.Add(time.Minute)
			rekey() // its answer ended in this round's housekeeping: another
			continue
		}
		open = still
		if past {
			if !restarted {
				f.restart(1) // what was left open before comes again after a restart: the same answer
				f.do(1, func(m *Manager, _ *Peer) { m.opt.PollWait = time.Hour })
				restarted = true
				continue
			}
			if len(open) != 0 {
				t.Fatalf("round %d, past the limit: %d still left open", round, len(open))
			}
			break
		}
	}
	if heldOpenDrops(f.m(1)) == 0 {
		t.Fatal("nothing dropped past the limit")
	}
	t.Logf("%v of the clock to the limit", f.clk.Sub(t0))
	d0.relay.mu.Lock()
	d0.relay.deposits = append(d0.relay.deposits, fin...)
	d0.relay.mu.Unlock()
	f.deliver(0, 1, kAny)
	f.deliver(1, 0, kAny)
	if !f.sameEpoch() || f.p(0).Pending != nil {
		f.dump()
		t.Fatal("the rekey did not finish after the drops")
	}
	f.talks()
}

// §8.2: a withdrawal is processed past "A mailbox held open"'s limit too,
// with no room at all: it frees room (gateKeep), and nothing makes it
// wait (no message of its sender is held back past the limit).
func TestHeldOpenWithdrawalPastTheLimit(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x95)
	rs := &revokeSink{held: map[string]bool{"g-old": true}}
	d.m.mu.Lock()
	d.m.addFeature(rs)
	d.m.opt.StateLimit = 1 // no room at all
	d.m.st.Relay.Collect.OpenFor = OpenLimit
	d.m.mu.Unlock()
	c := &fakeCollector{}
	msg := d.connMsg(t, td, "data.revoked", `{"grant_id":"g-old"}`)
	if err := d.m.ProcessBatch(context.Background(), c, []Message{msg}); err != nil {
		t.Fatal(err)
	}
	if len(c.acked) != 1 || rs.ran != 1 {
		t.Fatalf("past the limit with no room: the withdrawal acked %v, run %d times; want acked, run once", c.acked, rs.ran)
	}
}

// §8.2 "Why a message is left open": every reason a return can leave a
// message open with is a disposition of its own (the compiler makes each
// such return name one), each named in openReasons; with the pinned spec
// (VAULT_MESSAGING_SPEC), each name is a row of §8.2's table, and the
// table has no row the code does not.
func TestOpenReasonsAreTheTable(t *testing.T) {
	var names []string
	for d := openNewEpoch; d < openEnd; d++ {
		n, ok := openReasons[d]
		if !ok || !d.leftOpen() {
			t.Fatalf("reason %d: named %q, left open %v", d, n, d.leftOpen())
		}
		names = append(names, n)
	}
	if len(openReasons) != len(names) || ackAfterFlush.leftOpen() || ackNow.leftOpen() {
		t.Fatalf("%d names for %d reasons, or an ack left open", len(openReasons), len(names))
	}
	// One declared past openEnd is left open too, unnamed: it panics.
	for _, d := range []disposition{openEnd, openEnd + 1} {
		if !d.leftOpen() {
			t.Fatalf("disposition %d past the reasons is not left open", d)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("disposition %d past the reasons left open without a panic", d)
				}
			}()
			(&Manager{}).noteWhy("x", d)
		}()
	}
	path := os.Getenv("VAULT_MESSAGING_SPEC")
	if path == "" {
		t.Skip("VAULT_MESSAGING_SPEC not set: the table is checked with the spec")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	spec := string(b)
	i := strings.Index(spec, "**Why a message is left open.**")
	if i < 0 {
		t.Fatal("§8.2 has no table \"Why a message is left open\"")
	}
	table := spec[i:]
	if j := strings.Index(table, "\n\n"); j > 0 {
		if k := strings.Index(table[j+2:], "\n\n"); k > 0 { // the paragraph, then the table
			table = table[:j+2+k]
		}
	}
	rows := regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\|").FindAllStringSubmatch(table, -1)
	got := map[string]bool{}
	for _, r := range rows {
		got[r[1]] = true
	}
	for _, n := range names {
		if !got[n] {
			t.Errorf("reason %q is not a row of §8.2's table", n)
		}
		delete(got, n)
	}
	for n := range got {
		t.Errorf("§8.2's table has a row %q the code does not", n)
	}
}

// Past the limit, a new_epoch message left open before is dropped when it
// comes again (point 5, without a restart), and History files it as
// drop.held_open (the activity's kind, not only the audit event).
func TestHeldOpenLeftBeforeDroppedAndFiled(t *testing.T) {
	d := newDevFixture(t)
	sink := sinkOf(d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	leftOpenEpoch(d.m, "g1", now)
	if _, ok := d.m.leftFor["g1"]; !ok {
		t.Fatal("setup: not left open")
	}
	d.m.st.Relay.Collect.OpenFor = OpenLimit
	d.m.msgID = "g1"
	again := d.m.leaveForRedelivery(leftRule{answer: "aw-g1", epoch: true}, "c1", true, now)
	d.m.msgID = ""
	if again {
		t.Fatal("past the limit, a message left open before was left open again")
	}
	for i := 2; i <= 4; i++ { // three more drops: History at the 1st, 2nd and 4th
		d.m.msgID = fmt.Sprintf("g%d", i)
		d.m.leaveForRedelivery(leftRule{answer: "aw-g1", epoch: true}, "c1", true, now)
	}
	d.m.msgID = ""
	kinds := map[string]int{}
	for _, a := range sink.got {
		kinds[a.Kind]++
	}
	if kinds["drop.held_open"] != 3 || kinds["drop.drop.held_open"] != 0 || heldOpenDrops(d.m) != 4 {
		t.Fatalf("History kinds %v for %d drops, want drop.held_open at the 1st, 2nd and 4th", kinds, heldOpenDrops(d.m))
	}
}

// §8.2, row 5: an ephemeral message that finds no room in this write is
// acked and dropped, never left open; a durable one in the same state is
// held back for room (left open to the next write).
func TestEphemeralNeverHeldBackForRoom(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x96)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections[td.peer.ID]
	now := d.m.now()
	d.m.opt.StateLimit = 1 << 20
	for _, eph := range []bool{true, false} {
		d.m.size.grown = d.m.stateLimit() // all of it taken since the last write: only the estimate says no
		delete(d.m.heldBack, p.ID)
		in := &envelope.Inner{ID: ulidAt(t, now), Type: "x.budget", TS: now, Body: []byte(`{}`)}
		disp, done := d.m.gateIn(p, in, nil, make([]byte, 400), eph, now)
		switch {
		case !done:
			t.Fatalf("ephemeral %v: admitted with no room", eph)
		case eph && disp.leftOpen():
			t.Fatalf("an ephemeral message left open (%s) for room", openReasons[disp])
		case !eph && disp != openForRoom:
			t.Fatalf("a durable message %v, want held back for room", disp)
		}
	}
}

// holdsOpen is §8.2's five reasons and no other: a message left open for
// one of them holds its mailbox open for the clock, for any other not.
func TestHeldOpenClockReasons(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	want := map[disposition]bool{openNewEpoch: true, openForRoom: true, openBehindHeld: true, openHoldRoom: true, openRuleT: true}
	for r := openNewEpoch; r < openEnd; r++ {
		d.m.obls = map[string]obligation{"x": {dep: now, seen: now, mailbox: d.m.st.Relay.Mailbox, why: r}}
		if got := d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, now, time.Minute); got != want[r] {
			t.Errorf("%s: holds the mailbox open %v, want %v", openReasons[r], got, want[r])
		}
	}
}

// §3.4.2 RK14 step 2 (0.101.8): the door takes a contact's content
// message with its kept id at its largest: with room for the message but
// not for its id too, it is not admitted.
func TestKeptIDTakenAtTheDoor(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x97)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections[td.peer.ID]
	now := d.m.now()
	in := &envelope.Inner{ID: ulidAt(t, now), Type: "message.deliver", TS: now, Body: []byte(`{}`)}
	raw := make([]byte, 400)
	n, kept := d.m.stateInCost(raw), d.m.keptCost(in.ID, in.Type)
	d.m.size.grown, d.m.size.connGrown = 0, nil
	d.m.opt.StateLimit = 4 * (d.m.size.conn[p.ID] + n + kept/2) // the quarter: the message fits, its id with it not
	if v, _, _ := d.m.stateGate(p, in, raw, false, false); v == gateAdmit {
		t.Fatalf("admitted without room for its kept id (message %d, id %d)", n, kept)
	}
	d.m.size.grown, d.m.size.connGrown = 0, nil
	d.m.opt.StateLimit = 4 * (d.m.size.conn[p.ID] + n + kept + 64)
	if v, _, _ := d.m.stateGate(p, in, raw, false, false); v != gateAdmit {
		t.Fatalf("refused with room for both: %v", v)
	}
}

// §8.2, rule_t, through ProcessBatch (Opus's sequence): a contact sends a
// relay.token.issued for a mailbox the vault does not know every 100 s.
// Each is deferred for two visibility timeouts, so one is always open; the
// 8 bound the deferrals kept at one time, not one after another. A day of
// such rounds from zero counts a day on the clock. Sixteen days of them
// take too long for a test (every processed one leaves a mark, and the
// timeouts fix the rounds' pace), so the count is then set an hour short
// of OpenLimit: the rounds take it past, and past it such a message is
// processed at once.
func TestHeldOpenRuleTDrivenToTheLimit(t *testing.T) {
	d, td, p, _ := rkConnU(t)
	clk := testNow()
	d.m.mu.Lock()
	d.m.now = func() time.Time { return clk }
	d.m.mu.Unlock()
	k9 := rkKey(0x69)
	var open []Message
	n := 0
	round := func() (still []Message, past bool) {
		n++
		clk = clk.Add(100 * time.Second)
		body := string(peerwire.TokenIssuedBody(TokStanding, rkTok(t, k9, rkOwn(d), clk.Add(20*24*time.Hour), fmt.Sprintf("nx%d", n))))
		id, _ := envelope.NewULID(clk)
		raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: tokenIssuedType, TS: clk, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, Message{MsgID: fmt.Sprintf("rt%06d", n), Sender: relayauth.EncodeKey(p.Relay.PK), JTI: "standing-per", Payload: raw})
		c := &fakeCollector{}
		if err := d.m.ProcessBatch(context.Background(), c, open); err != nil {
			t.Fatal(err)
		}
		acked := map[string]bool{}
		for _, x := range c.acked {
			acked[x] = true
		}
		for _, m := range open {
			if !acked[m.MsgID] {
				still = append(still, m)
			}
		}
		d.m.mu.Lock()
		past = d.m.openTooLong(d.m.st.Relay.Mailbox)
		d.m.mu.Unlock()
		return still, past
	}
	for range 24 * 36 { // a day of rounds
		still, _ := round()
		if len(still) == 0 {
			t.Fatalf("round %d: nothing deferred", n)
		}
		open = still
	}
	d.m.mu.Lock()
	counted := d.m.st.Relay.Collect.OpenFor
	d.m.st.Relay.Collect.OpenFor = OpenLimit - time.Hour // by hand: an hour short of the limit
	d.m.mu.Unlock()
	if counted < 23*time.Hour {
		t.Fatalf("a day of rule-T deferrals counted %v", counted)
	}
	for k := 0; ; k++ {
		if k > 72 {
			t.Fatal("the rounds did not take the clock past OpenLimit")
		}
		still, past := round()
		if past {
			if len(still) != 0 {
				t.Fatalf("past the limit, %d rule-T messages still deferred", len(still))
			}
			break
		}
		open = still
	}
}

// A message refused on the estimate alone (past the held-open limit, or an
// ephemeral one with no room in this write) leaves no "full" notice and no
// feed item: the measured part has room. Its relay mark is taken back, and
// its drop.full rows are thinned: the 1st, 4th, 8th ... (§7.5).
func TestRefusedOnTheEstimateNoFullNotice(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x98)
	sink := sinkOf(d)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections[td.peer.ID]
	now := d.m.now()
	d.m.opt.StateLimit = 1 << 20
	d.m.st.Relay.Collect.OpenFor = OpenLimit
	audits := func() (n int) {
		for _, a := range d.m.st.Audit {
			if a.Event == "full" {
				n++
			}
		}
		return n
	}
	for i := range 9 {
		eph := i == 0
		d.m.size.grown = d.m.stateLimit() // only the estimate says no
		d.m.msgID = fmt.Sprintf("M%d", i)
		d.m.st.SeenMsgIDs[d.m.msgID] = now
		in := &envelope.Inner{ID: ulidAt(t, now.Add(time.Duration(i)*time.Millisecond)), Type: "x.budget", TS: now, Body: []byte(`{}`)}
		if disp, done := d.m.gateIn(p, in, nil, make([]byte, 400), eph, now); !done || disp.leftOpen() {
			t.Fatalf("message %d (ephemeral %v): %v %v, want refused", i, eph, disp, done)
		}
		if _, ok := d.m.st.SeenMsgIDs[d.m.msgID]; ok {
			t.Fatalf("message %d: its relay mark stayed", i)
		}
	}
	d.m.msgID = ""
	if n := audits(); n != 3 { // the 1st, 4th and 8th of 9
		t.Fatalf("%d drop.full rows for 9 refusals on the estimate, want 3", n)
	}
	for _, a := range sink.got {
		if a.Feed {
			t.Fatalf("a refusal on the estimate alone made a feed item: %+v", a)
		}
	}
}

func init() { strictOpenReasons = true } // tests: a message left open with no named reason panics

// A message whose relay retention has run out counts no more on the clock,
// whatever its reason.
func TestHeldOpenClockNotAnExpiredMessage(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	old := now.Add(-DedupeRetention - 2*DrainSkew - time.Hour) // deposited past the relay's retention
	d.m.obls = map[string]obligation{"x": {dep: old, seen: now, last: now, mailbox: d.m.st.Relay.Mailbox, why: openNewEpoch}}
	if !d.m.oblExpired(d.m.obls["x"], now) {
		t.Fatal("setup: not expired")
	}
	if d.m.mailboxHeldOpen(d.m.st.Relay.Mailbox, now, time.Minute) {
		t.Fatal("an expired message holds the mailbox open")
	}
}

// (0.101.8) A receipt's kept id is its time and class only: it gains
// nothing, and the door takes that much for it, less than for a content id.
func TestKeptReceiptIDIsBare(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	at := keptAt(d.m.now())
	p := &Peer{ID: "c1", Kind: KindConnection, DedupeKept: map[string]*KeptID{"01JB2Z6V9K3M4N5P6Q7R8S9T0V": {At: at, Class: keptReceipt}}}
	if g := keptGrowth(p, []string{d.m.st.Relay.Mailbox}); g != 0 {
		t.Fatalf("a receipt's id can still grow by %d", g)
	}
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T0V"
	b, _ := json.Marshal(KeptID{At: at, Class: keptReceipt})
	if got, want := d.m.keptCost(id, "message.receipt"), len(b)+len(id)+len(`"":,`); got != want {
		t.Fatalf("the door takes %d for a receipt's id, want %d", got, want)
	}
	if d.m.keptCost(id, "message.receipt") >= d.m.keptCost(id, "message.deliver") {
		t.Fatal("a receipt's id costs as much as a content id")
	}
}

// The door takes a reserve-class message's kept id too (§3.4.2 RK14 step
// 2): with room in the reserve for the message but not for its id as
// well, it is not admitted.
func TestKeptIDTakenAtTheReserveDoor(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x99)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections[td.peer.ID]
	now := d.m.now()
	d.m.opt.StateLimit = 4 << 20
	q := d.m.stateLimit()/4 + stateConnReserve
	raw := make([]byte, 400)
	n := d.m.stateInCost(raw)
	// A receipt's id, bare, takes less than a content id's: room for the
	// receipt and its own id is enough.
	for _, typ := range []string{"relay.token.refresh", "message.receipt"} {
		in := &envelope.Inner{ID: ulidAt(t, now), Type: typ, TS: now, Body: []byte(`{}`)}
		kept := d.m.keptCost(in.ID, typ)
		for _, tc := range []struct {
			room int
			ok   bool
		}{{n + kept/2, false}, {n + kept, true}} {
			d.m.size.grown = 0
			d.m.size.connGrown = map[string]int{p.ID: q - d.m.size.conn[p.ID] - tc.room} // the reserve's room left
			if v, _, _ := d.m.stateGate(p, in, raw, false, false); (v == gateAdmit) != tc.ok {
				t.Fatalf("%s, room %d (message %d, id %d): %v, want admitted %v", typ, tc.room, n, kept, v, tc.ok)
			}
		}
	}
}
