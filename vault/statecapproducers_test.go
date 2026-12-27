package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// §7.5 "The state's limit": every producer asks the door, and when the
// door says no it refuses, owes (tries again later) or tells; nothing is
// dropped without a word. TestNoIgnoredDoorAnswer checks that no answer
// is ignored; these check what each producer does with a no.

// An unopened deposit's one resend (§8.3 "Told when it cannot be opened")
// that the queue does not take ends: audited drop.resend_not_taken and
// the member told delivery_unconfirmed once, as any other end of it.
func TestStateProducerResendNotTaken(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		qEligible(m, c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...") // sealed now, not held
		m.opt.StateLimit = 1                                             // content full: the resend is not taken
		qNotice(m, c, k.Mailbox, k.MsgID)
		m.opt.StateLimit = 0
		if rs := qResends(m, c); len(rs) != 0 {
			t.Fatalf("a resend stored past the door: %+v", rs)
		}
		if !auditedIn(m, "resend_not_taken") || auditedIn(m, "unopened_resend") {
			t.Fatalf("not ended resend_not_taken; audits %v", auditEvents(m))
		}
		if p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatal("the deposit stayed in the keep")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 || len(fx.acts(NoticeNotDelivered)) != 0 {
		t.Fatalf("told unconfirmed %d times, want once", n)
	}
}

// A relay.deposit.unopened notice the queue does not take leaves its ids
// owed (no slot of the window used, nothing told); at housekeeping, with
// room, it is queued.
func TestStateProducerUnopenedNoticeOwed(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	m := f.d.m
	m.mu.Lock()
	u := f.p.Unopened
	if u == nil || !slices.Equal(msgIDsOf(u.Owed), []string{id}) {
		m.mu.Unlock()
		t.Fatalf("setup: not owed: %+v", u)
	}
	u.Evid, u.EvidDrops = m.currentEpochID(f.p), u.Drops // eligible
	n := len(m.st.Outbox)
	m.opt.StateLimit = 1 // content full
	m.judgeUnopened(f.p, f.now())
	m.opt.StateLimit = 0
	if !slices.Equal(msgIDsOf(u.Owed), []string{id}) || len(u.Told) != 0 || len(u.Window) != 0 || len(m.st.Outbox) != n ||
		rf1Audits(m, "unopened_told") != 0 {
		m.mu.Unlock()
		t.Fatalf("a notice not taken changed the owed ids: %+v", *u)
	}
	m.unopenedTicks(f.now()) // housekeeping's part, with room
	got := *u
	m.mu.Unlock()
	if len(got.Owed) != 0 || !slices.Equal(msgIDsOf(got.Told), []string{id}) || len(got.Window) != 1 {
		t.Fatalf("not queued once there was room: %+v", got)
	}
	f.d.m.mu.Lock()
	f.d.m.flushThenDrain(context.Background())
	f.d.m.mu.Unlock()
	if ns := f.notices(); len(ns) != 1 || !slices.Equal(ns[0].ids, []string{id}) {
		t.Fatalf("notices: %+v", ns)
	}
}

// A held neutral answer (§10.4.1) the queue does not take goes back to
// the held answers and is sent at a later housekeeping, with room.
func TestStateProducerHeldAnswerPutBack(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := ps[0]
	now := d.m.now()
	h := HeldAnswer{Due: now.Add(-time.Minute), Exp: now.Add(time.Hour), Type: "data.decided", Ref: "r1",
		Body: json.RawMessage(`{"request_id":"r1","decision":"denied"}`)}
	p.Asks = &AskState{Held: []HeldAnswer{h}}
	queued := func() int {
		n := 0
		for _, e := range d.m.st.Outbox {
			if e.PeerID == p.ID && e.Type == "data.decided" && !e.Done {
				n++
			}
		}
		return n
	}
	d.m.opt.StateLimit = 1 // content full
	d.m.sendHeldAnswers(now)
	d.m.opt.StateLimit = 0
	if queued() != 0 {
		t.Fatal("an answer stored past the door")
	}
	if len(p.Asks.Held) != 1 || p.Asks.Held[0].Ref != "r1" {
		t.Fatalf("an answer not taken was not put back: %+v", p.Asks.Held)
	}
	d.m.sendHeldAnswers(now.Add(time.Minute))
	if queued() != 1 || len(p.Asks.Held) != 0 {
		t.Fatalf("not sent later with room: %d queued, %d held", queued(), len(p.Asks.Held))
	}
}

// A message to a contact whose current epoch is demoted is held unsealed
// (§3.4.1); one the queue does not take is not held (holdDemoted's no),
// and its caller learns so: sendTo refuses it as any message not taken;
// a telling's re-deposit (redeposit, which reads sealAndQueueWake's
// answer itself) is told delivery_unconfirmed now, never audited as
// re-deposited with nothing queued. With room each is held.
func TestStateProducerDemotedHoldNotTaken(t *testing.T) {
	demote := func(m *Manager, p *Peer) {
		cur := m.sessions[p.ID].Current().ID()
		if e := p.epochMeta(cur[:]); e != nil {
			e.Demoted = true
		} else {
			p.Epochs = append(p.Epochs, EpochMeta{ID: slices.Clone(cur[:]), Demoted: true})
		}
	}
	held := func(m *Manager, p *Peer, id string) bool {
		for _, e := range m.st.Outbox {
			if e.PeerID == p.ID && e.Held != nil && !e.Done && (id == "" || e.InnerID == id) {
				return true
			}
		}
		return false
	}
	t.Run("sendTo", func(t *testing.T) {
		d, ps := capFix(t, 1, 1<<20)
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		p := ps[0]
		now := d.m.now()
		demote(d.m, p)
		d.m.opt.StateLimit = 1 // content full
		id := d.m.sendTo(p, "profile.update", []byte(`{}`), now)
		d.m.opt.StateLimit = 0
		if id != "" || !d.m.notTaken {
			t.Fatalf("a message not held was reported sent: %q (not taken %v)", id, d.m.notTaken)
		}
		if held(d.m, p, "") {
			t.Fatal("held past the door")
		}
		if !auditedIn(d.m, "state_send_refused") {
			t.Fatalf("not refused; audits %v", auditEvents(d.m))
		}
		id = d.m.sendTo(p, "profile.update", []byte(`{}`), now)
		if id == "" || !held(d.m, p, id) {
			t.Fatalf("not held with room: %q", id)
		}
	})
	t.Run("redeposit", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.do(func(m *Manager) {
			p := m.peer(c)
			demote(m, p)
			e := &p.Keep.Entries[0]
			e.Cutoff = m.now().Add(time.Hour)
			m.opt.StateLimit = 1 // content full
			m.redeposit(p, e, m.now())
			m.opt.StateLimit = 0
			if held(m, p, "") || auditedIn(m, "redeposit") {
				t.Fatal("re-deposited past the door")
			}
			if !auditedIn(m, "undelivered_cutoff") {
				t.Fatalf("not ended at once; audits %v", auditEvents(m))
			}
		})
		if n := len(fx.acts(NoticeUnconfirmed)); n != 1 {
			t.Fatalf("told unconfirmed %d times, want once", n)
		}
		fx.do(func(m *Manager) {
			p := m.peer(c)
			p.Keep.Entries[0].Inner = k.Inner // as kept (the first call read it back and wiped its copy)
			m.redeposit(p, &p.Keep.Entries[0], m.now())
			if !held(m, p, k.InnerID) || !auditedIn(m, "redeposit") {
				t.Fatal("not held with room")
			}
		})
	})
}

// The old app's held unlink notice (§11.14.10) that the queue does not
// take stays pending, unqueued, and is queued at the next call with room.
func TestStateProducerUnlinkNotTaken(t *testing.T) {
	d := newDevFixture(t)
	t0 := time.Now().UTC()
	pu := heldUnlink(t, d, t0, 30*24*time.Hour)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	unlinks := func() int {
		n := 0
		for _, e := range d.m.st.Outbox {
			if e.Unlink != "" && !e.Done {
				n++
			}
		}
		return n
	}
	d.m.opt.StateLimit = 1 // content full
	d.m.sendPendingUnlink(t0)
	d.m.opt.StateLimit = 0
	if d.m.st.PendingUnlink != pu || pu.Queued != "" || unlinks() != 0 {
		t.Fatalf("not left pending and unqueued: %+v, %d queued", d.m.st.PendingUnlink, unlinks())
	}
	d.m.sendPendingUnlink(t0.Add(time.Minute))
	if d.m.st.PendingUnlink == nil || pu.Queued == "" || unlinks() != 1 || !d.m.outboxQueued(pu.Queued) {
		t.Fatalf("not queued with room: %+v, %d queued", d.m.st.PendingUnlink, unlinks())
	}
}

// hs.fin is taken without a door (in its record's room); it fails only
// when the relay is blocked (§3.4.1 rule C, a device with two relay
// successors). Then the vault's rekey makes no pending epoch and sends
// nothing: audited hs_fin_not_queued.
func TestStateProducerFinNotQueued(t *testing.T) {
	g := newGapF(t)
	p := g.td.peer
	g.d.withLock(func(m *Manager) { m.startRekey(p, g.clk) })
	g.drain()
	deps := g.take()
	before := len(g.d.m.st.Outbox)
	g.d.withLock(func(m *Manager) { p.RelayConflict = &RelayConflict{} })
	g.answerRekey(deps, g.e0)
	g.d.withLock(func(m *Manager) {
		if p.Pending != nil {
			t.Fatal("a pending epoch with no hs.fin queued")
		}
		if !auditedIn(m, "hs_fin_not_queued") {
			t.Fatalf("not audited; audits %v", auditEvents(m))
		}
		for _, e := range m.st.Outbox[before:] {
			if e.PeerID == p.ID && len(e.FinEpoch) != 0 {
				t.Fatal("an hs.fin queued to a blocked relay")
			}
		}
	})
}

// A first contact whose answer finds no room in the requests' term
// (respondFirst): the awaiting record goes, the tokens minted for it are
// denied, audited connection_refused_storage and the member told
// (feed storage.connection_refused).
func TestStateProducerFirstContactRefused(t *testing.T) {
	a, b := newVaultPair(t)
	sink := sinkOf(a)
	_, link := a.linkFor(t, time.Hour)
	if r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`); r.Status != envelope.StatusOK {
		t.Fatalf("accept: %+v", r)
	}
	fillRequests(a)
	a.m.mu.Lock()
	issued := len(a.m.st.Issued)
	a.m.mu.Unlock()
	pump(t, b, a) // hs.init
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	if len(a.m.st.Awaiting) != 0 || len(a.m.awaiting) != 0 {
		t.Fatal("an answer awaits that was never queued")
	}
	if !auditedIn(a.m, "connection_refused_storage") {
		t.Fatalf("not audited; audits %v", auditEvents(a.m))
	}
	minted := a.m.st.Issued[issued:]
	if len(minted) == 0 {
		t.Fatal("setup: no token minted for the answer")
	}
	for _, it := range minted {
		if it.Kind != TokOpen && !it.Denied {
			t.Fatalf("the answer's %s token %s not denied", it.Kind, it.JTI)
		}
	}
	told := false
	for _, it := range sink.got {
		told = told || it.Kind == "storage.connection_refused" && it.Feed
	}
	if !told {
		t.Fatal("the member was not told")
	}
}

// Owed marks (admit said no) are served at housekeeping once there is
// room; with none, the kind that did not fit and those after it stay
// owed. A new epoch serves the rekey and reconnect marks only: any other
// stays owed.
func TestStateProducerOwedServed(t *testing.T) {
	t.Run("housekeeping", func(t *testing.T) {
		d, ps := capFix(t, 1, 0) // own work full
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		p := ps[0]
		now := d.m.now()
		d.m.oweWork(p, owedRekey|owedTokens, now)
		d.m.serveOwed(now) // housekeeping's part (alone: the rest of it may owe tokens again by itself)
		if p.Owed != owedRekey|owedTokens || p.OwedAt.IsZero() {
			t.Fatalf("owed %b after serving with no room, want %b", p.Owed, owedRekey|owedTokens)
		}
		if d.m.hasOutgoing(p.ID, handshake.PurposeRekey) {
			t.Fatal("a rekey stored with no room")
		}
		d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + 10*costRekey // room
		d.m.housekeeping(now)
		if p.Owed != 0 || !p.OwedAt.IsZero() || !d.m.hasOutgoing(p.ID, handshake.PurposeRekey) {
			t.Fatalf("owed %b after housekeeping with room", p.Owed)
		}
	})
	t.Run("activation", func(t *testing.T) {
		f := newR29Fx(t)
		f.longTokens()
		f.do(1, func(m *Manager, p *Peer) {
			m.opt.StateBand = m.acctUsed(AcctOwn) // Q's own work full: nothing is served
			p.Owed |= owedRekey | owedIdentity
			p.OwedAt = f.clk
		})
		f.rekey(0)
		f.settle()
		f.do(1, func(m *Manager, p *Peer) {
			if !bytes.Equal(f.cur(0), f.cur(1)) {
				t.Fatal("setup: the rekey did not complete")
			}
			if p.Owed&owedRekey != 0 {
				t.Fatal("the rekey mark stayed after the new epoch")
			}
			if p.Owed&owedIdentity == 0 || p.OwedAt.IsZero() {
				t.Fatalf("the new epoch cleared a mark it does not serve: owed %b", p.Owed)
			}
		})
	})
}

// startRekey: its record taken, its hs.init not (own work's real bytes):
// nothing half-started is kept (no record, no hs.init), the rekey is owed,
// and served once there is room.
func TestStateProducerRekeyInitNotTaken(t *testing.T) {
	d, ps := capFix(t, 2, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	rekeyOf := func(p *Peer) *OutgoingHS {
		for _, og := range d.m.st.Outgoing {
			if og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey {
				return og
			}
		}
		return nil
	}
	initsTo := func(p *Peer) int {
		n := 0
		for _, e := range d.m.st.Outbox {
			if e.PeerID == p.ID && e.Handshake && !e.Done {
				n++
			}
		}
		return n
	}
	// Measure a rekey's record and hs.init on the first contact.
	before := d.m.acctUsed(AcctOwn)
	d.m.startRekey(ps[0], now)
	og := rekeyOf(ps[0])
	if og == nil {
		t.Fatal("setup: no rekey with room")
	}
	var initCost int
	for _, e := range d.m.st.Outbox {
		if e.ID == og.InitOutbox {
			initCost = d.m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL))
		}
	}
	recordCost := d.m.acctUsed(AcctOwn) - before - initCost
	if initCost == 0 || recordCost <= 0 {
		t.Fatalf("setup: record %d, hs.init %d", recordCost, initCost)
	}
	// Room for the second contact's record, not for its hs.init. admit's
	// estimate (costRekey) is passed by hand: the door judges real bytes.
	p := ps[1]
	n := initsTo(p)
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + recordCost + initCost/2
	func() {
		defer d.m.admitted(p)()
		d.m.startRekey(p, now)
	}()
	if rekeyOf(p) != nil || initsTo(p) != n {
		t.Fatal("a rekey half-started: its record or hs.init kept")
	}
	if p.Owed&owedRekey == 0 {
		t.Fatal("the rekey not owed")
	}
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + 10*costRekey
	d.m.serveOwed(now)
	if rekeyOf(p) == nil || initsTo(p) != n+1 || p.Owed != 0 {
		t.Fatalf("not served with room: owed %b", p.Owed)
	}
}

// Identity links held in the link term (content full when they were
// followed) go back to content at housekeeping once there is room, and
// the term is freed; with no room they stay.
func TestStateProducerLinkTermReleased(t *testing.T) {
	d := newDevFixture(t)
	a := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	var rots []*handshake.Rotation
	for range 2 + reserveCompactLinks + 2 { // the newest and reserveCompactLinks in the reservation, two in the term
		if err := d.m.rotateIdentity(now); err != nil {
			t.Fatal(err)
		}
		r, err := handshake.ParseRotation(d.m.st.Rotations[len(d.m.st.Rotations)-1])
		if err != nil {
			t.Fatal(err)
		}
		rots = append(rots, r)
	}
	persist := func() {
		d.m.dirty = true
		if err := d.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	persist()
	d.m.opt.StateLimit = d.m.stateUsed() // content full
	for _, r := range rots {
		d.m.followLinks(a, []*handshake.Rotation{r}, nil, now)
		persist()
	}
	if a.Fork != nil || a.LinkTerm == 0 {
		t.Fatalf("setup: %d links in the term (suspended %+v)", a.LinkTerm, a.Fork)
	}
	held, term := a.LinkTerm, d.m.acctUsed(AcctLinks)
	if term == 0 {
		t.Fatal("setup: the link term holds nothing")
	}
	d.m.housekeeping(now)
	if a.LinkTerm != held {
		t.Fatal("the term's links moved with content full")
	}
	d.m.opt.StateLimit = d.m.stateUsed() + 64<<10 // room
	d.m.housekeeping(now)
	if a.LinkTerm != 0 || a.SeenTerm != 0 {
		t.Fatalf("%d links still in the term at housekeeping with room", a.LinkTerm)
	}
	if got := d.m.acctUsed(AcctLinks); got >= term {
		t.Fatalf("the term not freed: %d, was %d", got, term)
	}
	persist()
	if a.LinkTerm != 0 || d.m.acctUsed(AcctLinks) != 0 {
		t.Fatalf("after the write: %d links in the term, the term at %d", a.LinkTerm, d.m.acctUsed(AcctLinks))
	}
}
