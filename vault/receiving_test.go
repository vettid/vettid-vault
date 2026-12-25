package vault

import (
	"context"
	"strings"
	"testing"
	"time"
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

// rcvRoom gives b room again (or none) and runs its housekeeping's clear
// at now.
func rcvRoom(b *devFixture, limit int, now time.Time) {
	b.m.mu.Lock()
	defer b.m.mu.Unlock()
	b.m.opt.StateLimit = limit
	b.m.size.grown = 0
	b.m.stateWarn(now)
}

// §7.5 "The sender is told": b, full, drops a's message and tells a once;
// a marks the connection not receiving from the dropped message's ts, and
// gets the "all clear" once b has room. Both full at once: the notice
// still gets in.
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

// The swing within one day: full, room, full again. The second "not
// receiving" goes at once (a was last told "all clear"); the second "all
// clear" waits a day; a never shows "Sent" for a dropped message.
func TestReceivingSwingWithinADay(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	now := time.Now()
	sbSend(t, a, b, 1, "s1")
	pump(t, b, a)
	rcvRoom(b, 1<<30, now.Add(time.Minute))
	pump(t, b, a)
	if since, spans := rcvFlag(a); since != nil || len(spans) != 1 {
		t.Fatalf("after the all clear: %v, %d periods", since, len(spans))
	}
	rcvRoom(b, 1, now.Add(2*time.Minute))
	sbSend(t, a, b, 1, "s2")
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("the second full within the day was not told")
	}
	rcvRoom(b, 1<<30, now.Add(3*time.Minute))
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("a second all clear within the day")
	}
	// A day on (the receiver's clock, and so the sender's: its notice's
	// ts must not be in the future at a).
	later := func() time.Time { return time.Now().Add(25 * time.Hour) }
	a.m.mu.Lock()
	a.m.now = later
	a.m.mu.Unlock()
	rcvRoom(b, 1<<30, now.Add(25*time.Hour))
	pump(t, b, a)
	if since, spans := rcvFlag(a); since != nil || len(spans) != 2 {
		t.Fatalf("a day on: %v, %d periods", since, len(spans))
	}
}

// A lost notice is sent again by a drop a day after it, not before.
func TestReceivingLostNoticeSentAgain(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sbSend(t, a, b, 1, "l1")
	if n := len(srTake(t, b, a)); n != 1 { // the notice, lost
		t.Fatalf("setup: %d deposits", n)
	}
	sbSend(t, a, b, 1, "l2")
	if n := len(srTake(t, b, a)); n != 0 {
		t.Fatalf("sent again within the day: %d", n)
	}
	b.m.mu.Lock()
	b.m.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	b.m.mu.Unlock()
	a.m.mu.Lock()
	a.m.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	a.m.mu.Unlock()
	sbSend(t, a, b, 1, "l3")
	pump(t, b, a)
	if since, _ := rcvFlag(a); since == nil {
		t.Fatal("the lost notice was not sent again a day on")
	}
}

// After the all clear, the period stays on the connection, through a
// reload: a message lost in it still shows not confirmed.
func TestReceivingPeriodSurvivesAReload(t *testing.T) {
	a, b, _ := sbPair(t, 1)
	sent := time.Now()
	sbSend(t, a, b, 1, "p1")
	pump(t, b, a)
	rcvRoom(b, 1<<30, time.Now().Add(time.Minute))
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
