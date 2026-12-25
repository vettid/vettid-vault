package vault

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// rcvFlag is a's record of its one connection (b): not receiving since,
// and the ended periods.
func rcvFlag(a *devFixture) (*time.Time, []NotReceivedSpan) {
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	for _, p := range a.m.st.Connections {
		return p.NotReceiving, append([]NotReceivedSpan(nil), p.NotReceived...)
	}
	return nil, nil
}

// rcvState is b's notice to its one connection (nil: none).
func rcvState(b *devFixture) *ReceivingState {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for _, rs := range b.m.st.Receiving {
		c := *rs
		return &c
	}
	return nil
}

// rcvAt sets both vaults' clocks to now+d.
func rcvAt(d time.Duration, fs ...*devFixture) {
	for _, f := range fs {
		f.m.mu.Lock()
		f.m.now = func() time.Time { return time.Now().Add(d) }
		f.m.mu.Unlock()
	}
}

// rcvRoom gives b room (or none) and runs its housekeeping.
func rcvRoom(b *devFixture, limit int) {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	b.m.opt.StateLimit = limit
	b.m.size.grown = 0
	b.m.stateWarn(b.m.now())
}

// rcvQueued counts b's queued notices not yet sent.
func rcvQueued(b *devFixture) int {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	n := 0
	for _, e := range b.m.st.Outbox {
		if !e.Done && e.Type == TypeConnReceiving {
			n++
		}
	}
	return n
}

// §7.5: b, full, drops a's message and tells a; a marks the connection not
// receiving from the dropped message's ts and answers; the answer confirms
// n at b. Both full at once: the notice and its answer still get in.
func TestReceivingBothFull(t *testing.T) {
	a, b, _ := sbPair(t, 1) // b: nothing fits
	a.m.mu.Lock()
	a.m.opt.StateLimit = 1 // a full too
	a.m.mu.Unlock()
	sent := time.Now()
	if _, err := sbSend(t, a, b, 1, "x"); err != nil {
		t.Fatal(err)
	}
	pump(t, b, a)
	since, _ := rcvFlag(a)
	if since == nil || since.After(time.Now()) || since.Before(sent.Add(-time.Second)) {
		t.Fatalf("a not told, or told a wrong start: %v (sent %v)", since, sent)
	}
	pump(t, a, b) // the answer
	if rs := rcvState(b); rs == nil || !rs.Full || rs.Confirmed != rs.N {
		t.Fatalf("b's notice not confirmed: %+v", rs)
	}
	a.m.mu.Lock()
	full := 0
	for _, e := range a.m.st.Audit {
		if e.Event == "full" {
			full++
		}
	}
	a.m.mu.Unlock()
	if full != 0 {
		t.Fatal("the notice was dropped at the sender's own limit")
	}
}

// A lost "full" is sent again a day on, not before; then confirmed.
func TestReceivingLostFull(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "l1")
	if n := len(srTake(t, b, a)); n != 1 { // the notice, lost
		t.Fatalf("setup: %d deposits", n)
	}
	sbSend(t, a, b, 1, "l2")
	rcvRoom(b, 1)
	if n := len(srTake(t, b, a)); n != 0 {
		t.Fatalf("sent again within the day: %d", n)
	}
	rcvAt(25*time.Hour, a, b)
	rcvRoom(b, 1)
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("the lost notice was not sent again a day on")
	}
	pump(t, a, b)
	if rs := rcvState(b); rs == nil || rs.Confirmed != rs.N {
		t.Fatalf("not confirmed: %+v", rs)
	}
	rcvAt(50*time.Hour, a, b)
	rcvRoom(b, 1)
	if n := rcvQueued(b); n != 0 {
		t.Fatalf("a confirmed notice sent again: %d", n)
	}
}

// A lost all-clear is sent again a day on; then the period ends at a, and
// b forgets its notice once the all-clear is confirmed.
func TestReceivingLostAllClear(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "c1")
	pump(t, b, a)
	pump(t, a, b)
	rcvRoom(b, 1<<30)
	sbSend(t, a, b, 1, "c2") // taken in: the all-clear goes
	if rs := rcvState(b); rs == nil || rs.Full || rs.N != 2 {
		t.Fatalf("no all-clear after a message taken in: %+v", rs)
	}
	srTake(t, b, a) // lost (with c2's receipt)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("setup: a cleared without the all-clear")
	}
	rcvAt(25*time.Hour, a, b)
	rcvRoom(b, 1<<30)
	pump(t, b, a)
	if since, spans := rcvFlag(a); since != nil || len(spans) != 1 {
		t.Fatalf("after the all-clear sent again: %v, %d periods", since, len(spans))
	}
	pump(t, a, b)
	rcvRoom(b, 1<<30)
	if rs := rcvState(b); rs != nil {
		t.Fatalf("a confirmed all-clear kept: %+v", rs)
	}
}

// Out of order: the highest n wins at a; an older all-clear within the
// open period changes nothing; the answer carries the highest n taken.
func TestReceivingOutOfOrder(t *testing.T) {
	a, _, _ := sbPair(t, 1<<30)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	var p *Peer
	for _, c := range a.m.st.Connections {
		p = c
	}
	base := a.m.now().Add(time.Hour)
	a.m.now = func() time.Time { return base.Add(10 * time.Hour) }
	ts := func(h int) string { return envelope.FormatTS(base.Add(time.Duration(h) * time.Hour)) }
	call := func(body string) string {
		s := &Session{m: a.m, peer: p, now: a.m.now()}
		out, err := a.m.hConnReceiving(context.Background(), s, &envelope.Inner{ID: "r", Type: TypeConnReceiving, Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return string(out)
	}
	call(`{"n":1,"full":true,"since":"` + ts(0) + `"}`)
	call(`{"n":3,"full":true,"since":"` + ts(4) + `"}`) // n=2 (the all-clear) still on its way
	if p.NotReceiving == nil {
		t.Fatal("not marked")
	}
	if got := call(`{"n":2,"full":false,"since":"` + ts(0) + `","until":"` + ts(1) + `"}`); !strings.Contains(got, `"n":3`) {
		t.Fatalf("an older state not answered with the highest n: %s", got)
	}
	// The open period (from n=1's since) covers it: nothing more to keep.
	if p.NotReceiving == nil || p.NotReceiving.Sub(base).Abs() > time.Second || len(p.NotReceived) != 0 {
		t.Fatalf("an older all-clear: open %v, periods %+v", p.NotReceiving, p.NotReceived)
	}
	call(`{"n":4,"full":false,"since":"` + ts(4) + `","until":"` + ts(5) + `"}`)
	call(`{"n":3,"full":true,"since":"` + ts(4) + `"}`) // the "full" again, late
	if p.NotReceiving != nil || len(p.NotReceived) != 1 {
		t.Fatalf("a late full reopened the period: %v %+v", p.NotReceiving, p.NotReceived)
	}
}

// Five days at 85% of a's quarter: once a's message is taken in the all-clear goes at
// once (85% is room for it), and once confirmed nothing more is sent.
func TestReceivingFiveDaysAt85(t *testing.T) {
	a, b, _ := sbPair(t, 1<<30)
	for i := 0; i < 5; i++ { // a's part at b: a few hundred messages taken in
		b.m.mu.Lock()
		delete(b.m.rates, firstConn0(b.m))
		b.m.mu.Unlock()
		sbSend(t, a, b, 50, fmt.Sprintf("pad%d", i))
	}
	srTake(t, b, a) // what b sent back for the padding
	for _, f := range []*devFixture{a, b} {
		f.m.mu.Lock()
		f.m.rates = map[string]*rateWindow{} // the padding is not what this tests
		f.m.mu.Unlock()
	}
	rcvRoom(b, 1)
	sbSend(t, a, b, 1, "f1")
	pump(t, b, a)
	pump(t, a, b)
	// a's part at b at 85% of its quarter: room again, though past the
	// 80% the warning counts from.
	lim := rcvPart(b) * 4 * 100 / 85
	rcvRoom(b, lim)
	sbSend(t, a, b, 1, "f2")
	pump(t, b, a)
	if since, _ := rcvFlag(a); since != nil {
		b.m.mu.Lock()
		t.Logf("lim %d part %d grown %d used %d", lim, b.m.size.conn[firstConn0(b.m)], b.m.size.connGrown[firstConn0(b.m)], b.m.size.used)
		for _, e := range b.m.st.Audit {
			t.Logf("audit %s", e.Event)
		}
		b.m.mu.Unlock()
		t.Fatalf("no all-clear at 85%%: %+v", rcvState(b))
	}
	pump(t, a, b)
	for day := 1; day <= 5; day++ {
		rcvAt(time.Duration(day)*25*time.Hour, a, b)
		rcvRoom(b, lim)
		if n := rcvQueued(b); n != 0 {
			t.Fatalf("day %d: %d sent again: %+v", day, n, rcvState(b))
		}
	}
	if rs := rcvState(b); rs != nil {
		t.Fatalf("kept after five days: %+v", rs)
	}
}

// The sender's vault away 20 days: one notice queued at a time (each day's
// replaces the last), and the one that gets through is the latest.
func TestReceivingSenderOffline20Days(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "o1")
	srTake(t, b, a) // a away: lost
	for day := 1; day <= 20; day++ {
		rcvAt(time.Duration(day)*25*time.Hour, b)
		rcvRoom(b, 1)
		if q := rcvQueued(b); q > 1 {
			t.Fatalf("day %d: %d notices queued", day, q)
		}
		if day < 20 {
			srTake(t, b, a) // expired at the relay
		}
	}
	rcvAt(20*25*time.Hour, a)
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("not told after 20 days away")
	}
	pump(t, a, b)
	if rs := rcvState(b); rs == nil || rs.Confirmed != rs.N {
		t.Fatalf("not confirmed: %+v", rs)
	}
}

// A delivery receipt for a message sent after the period's start ends it;
// one for an older message does not.
func TestReceivingClearedByReceipt(t *testing.T) {
	a, _, _ := sbPair(t, 1<<30)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	var p *Peer
	for _, c := range a.m.st.Connections {
		p = c
	}
	since := a.m.now().Add(-time.Hour).UTC()
	p.NotReceiving = &since
	s := a.m.session(a.m.now())
	s.PeerReceived(p.ID, since.Add(-time.Minute))
	if p.NotReceiving == nil {
		t.Fatal("a receipt for an older message ended the period")
	}
	s.PeerReceived(p.ID, since.Add(time.Minute))
	if p.NotReceiving != nil || len(p.NotReceived) != 1 {
		t.Fatal("a receipt for a newer message did not end the period")
	}
}

// A service connection is not told.
func TestReceivingServiceNotTold(t *testing.T) {
	_, b, _ := sbPair(t, 1)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for _, p := range b.m.st.Connections {
		p.PeerKind = "service"
		if b.m.receivingFull(p, b.m.now(), b.m.now()) || len(b.m.st.Receiving) != 0 {
			t.Fatal("a service connection told")
		}
	}
}

// After the all-clear, the period stays on the connection, through a
// reload: a message lost in it still shows not confirmed.
func TestReceivingPeriodSurvivesAReload(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sent := time.Now()
	sbSend(t, a, b, 1, "p1")
	pump(t, b, a)
	pump(t, a, b)
	rcvRoom(b, 1<<30)
	sbSend(t, a, b, 1, "p2")
	pump(t, b, a)
	a.m.mu.Lock()
	if err := a.m.persist(context.Background(), false); err != nil {
		a.m.mu.Unlock()
		t.Fatal(err)
	}
	a.m.mu.Unlock()
	if err := a.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := Unlock(context.Background(), UnlockParams{Options: a.opts, VaultID: a.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.st.Connections {
		if len(p.NotReceived) != 1 || p.NotReceived[0].From.After(sent) {
			t.Fatalf("after a reload: %+v", p.NotReceived)
		}
		if j := string(peerJSON(p, m.now())); !strings.Contains(j, `"not_received":[{"from":`) {
			t.Fatalf("connection.list: %s", j)
		}
		return
	}
	t.Fatal("no connection")
}

func rcvPart(b *devFixture) int {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for id := range b.m.st.Connections {
		return b.m.size.conn[id]
	}
	return 0
}

// One notice queued per connection: a newer state replaces one not yet
// deposited (its relay unreachable, say).
func TestReceivingOneQueued(t *testing.T) {
	_, b, _ := sbPair(t, 1)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	var p *Peer
	for _, c := range b.m.st.Connections {
		p = c
	}
	now := b.m.now()
	b.m.receivingFull(p, now, now)
	b.m.receivingTaken(p, now)
	b.m.st.Receiving[p.ID].SentAt = now.Add(-25 * time.Hour)
	b.m.receivingTick(now)
	n := 0
	for _, e := range b.m.st.Outbox {
		if !e.Done && e.Type == TypeConnReceiving {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d notices queued, want 1", n)
	}
}

// A second period after a confirmed all-clear is told and marked (n keeps
// growing across periods).
func TestReceivingSecondPeriod(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	for round := 0; round < 2; round++ {
		rcvAt(time.Duration(round)*3*time.Hour, a, b) // apart by more than the merge
		rcvRoom(b, 1)
		sbSend(t, a, b, 1, fmt.Sprintf("s%d-full", round))
		pump(t, b, a)
		if since, _ := rcvFlag(a); since == nil {
			t.Fatalf("period %d not told", round+1)
		}
		pump(t, a, b)
		rcvRoom(b, 1<<30)
		sbSend(t, a, b, 1, fmt.Sprintf("s%d-clear", round))
		pump(t, b, a)
		pump(t, a, b)
		if since, spans := rcvFlag(a); since != nil || len(spans) != round+1 {
			t.Fatalf("period %d: open %v, %d periods", round+1, since, len(spans))
		}
		rcvRoom(b, 1<<30) // the confirmed all-clear forgotten
	}
}

// The "full" lost (replaced before it went out), then the all-clear: a
// still keeps the period.
func TestReceivingFullReplacedThenClear(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "r1")
	srTake(t, b, a) // the full, lost
	rcvRoom(b, 1<<30)
	pump(t, b, a) // the all-clear (from the housekeeping: room again)
	if since, spans := rcvFlag(a); since != nil || len(spans) != 1 {
		t.Fatalf("the period after a lost full: open %v, %d periods", since, len(spans))
	}
}

// Room again with nothing more from the contact: the all-clear goes from
// the housekeeping.
func TestReceivingClearWithoutAMessage(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "w1")
	pump(t, b, a)
	pump(t, a, b)
	rcvRoom(b, 1<<30)
	pump(t, b, a)
	if since, _ := rcvFlag(a); since != nil {
		t.Fatal("the flag stayed with room again")
	}
}

// Flapping states close and reopen short periods; periods this close are
// kept as one, so a long one is not pushed out.
func TestReceivingFlapsMerge(t *testing.T) {
	a, _, _ := sbPair(t, 1<<30)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	var p *Peer
	for _, c := range a.m.st.Connections {
		p = c
	}
	base := a.m.now().Add(time.Hour)
	a.m.receivingAddSpan(p, NotReceivedSpan{From: base, To: base.Add(48 * time.Hour)}) // the long one
	for i := 0; i < 20; i++ {
		at := base.Add(48*time.Hour + time.Duration(i)*10*time.Minute)
		a.m.receivingAddSpan(p, NotReceivedSpan{From: at, To: at.Add(5 * time.Minute)})
	}
	if len(p.NotReceived) != 1 || !p.NotReceived[0].From.Equal(base) {
		t.Fatalf("flaps pushed the long period out: %+v", p.NotReceived)
	}
}

// The peer has taken a higher n (this vault restored from an older copy):
// its answer makes this vault number above it and send again, and that
// settles in one round.
func TestReceivingRenumber(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	a.m.mu.Lock()
	for _, p := range a.m.st.Connections {
		p.ReceivingN = 10
	}
	a.m.mu.Unlock()
	sbSend(t, a, b, 1, "n1")
	pump(t, b, a) // n=1: older than 10, answered 10
	if since, _ := rcvFlag(a); since != nil {
		t.Fatal("setup: an older n marked")
	}
	pump(t, a, b) // b numbers 11 and sends again
	if rs := rcvState(b); rs == nil || rs.N != 11 {
		t.Fatalf("not renumbered: %+v", rs)
	}
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("the renumbered state not taken")
	}
	pump(t, a, b)
	if rs := rcvState(b); rs == nil || rs.Confirmed != 11 {
		t.Fatalf("not confirmed after the renumber: %+v", rs)
	}
}

// Upkeep dropped past the reserve, or an answer to nothing, tells nothing.
func TestReceivingNotForUpkeep(t *testing.T) {
	_, b, _ := sbPair(t, 1)
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	for _, p := range b.m.st.Connections {
		b.m.stateFull(p, "u1", b.m.now(), false, false, b.m.now())
	}
	if len(b.m.st.Receiving) != 0 {
		t.Fatal("an upkeep drop told the sender")
	}
}
