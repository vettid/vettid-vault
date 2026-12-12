package vault

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// The answer to a duplicate relay.address.update (rule U) is limited to one
// an hour, for a device as for a connection (§7.2's near-end limit; lead's
// ruling, GC #20657).
func TestRuleUDuplicateAnswerHourlyForADevice(t *testing.T) {
	fx := newRotFx(t)
	issued := func() int {
		n := 0
		fx.do(func(m *Manager) {
			for _, it := range m.st.Issued {
				if it.PeerID == "dev1" && it.Kind == TokStanding {
					n++ // the registry keeps every token issued, whatever the outbox did
				}
			}
		})
		return n
	}
	before := issued()
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now()) })
	first := issued()
	if first == before {
		t.Fatal("setup: the first duplicate was not answered")
	}
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now().Add(30*time.Minute)) })
	if issued() != first {
		t.Fatal("a device's second answer inside the hour was not limited")
	}
	fx.do(func(m *Manager) { m.ruleUDuplicate(m.peer("dev1"), m.now().Add(RenewEvery+time.Minute)) })
	if issued() == first {
		t.Fatal("no answer once the hour had passed")
	}
}

// s1Rec is the recipient record of id after a rotation (its S1 clock from
// the second write at t0).
func s1Rec(t *testing.T, fx *rotFx, id string) (t0 time.Time) {
	t.Helper()
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[id]
		if rec == nil {
			t.Fatalf("setup: no record for %s", id)
		}
		t0 = rec.S1Since
		rec.LastAuth = time.Time{}                                   // nothing heard before the second write
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true // the mailbox collected to its end since the unlock
	})
	return t0
}

// RK13's paused clock between two vaults: a message from Q stops it for 16
// days; once that message falls out of the window it resumes from where it
// stopped, not from zero; at 30 days of running Q is stale.
func TestS1ClockPausesAndResumes(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	t0 := s1Rec(t, fx, c)
	day := 24 * time.Hour
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.s1Heard(p, t0.Add(29*day)) // the clock ran 29 days, then stops
		m.s1Tick(t0.Add(45 * day))   // still within 16 days of the message: 29 days
		if !m.inS1(c) || p.State == PeerStale {
			t.Fatal("stale while its clock was paused")
		}
		if run := m.st.Relay.Recipients[c].S1Run; run != 29*day {
			t.Fatalf("the clock ran %v, want 29 days", run)
		}
		m.s1Tick(t0.Add(45*day + 23*time.Hour)) // 29 days and 23 hours
		m.s1Tick(t0.Add(45*day + 23*time.Hour + 30*time.Minute))
		if run := m.st.Relay.Recipients[c].S1Run; run != 29*day+23*time.Hour+30*time.Minute || p.State == PeerStale {
			t.Fatalf("after two ticks the clock ran %v: an interval was counted twice", run)
		}
		m.s1Tick(t0.Add(46*day + time.Minute)) // resumed from 29 days, not from zero
		if p.State != PeerStale || !m.st.Relay.Recipients[c].Stale {
			t.Fatal("not stale after 30 days of running (resumed from where it stopped)")
		}
	})
}

// RK13's cap: a Q that keeps answering is stale 60 days after the second
// write in any case.
func TestS1ClockCap(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	t0 := s1Rec(t, fx, c)
	day := 24 * time.Hour
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for d := 0; d < 60; d++ {
			m.s1Heard(p, t0.Add(time.Duration(d)*day))
			m.s1Tick(t0.Add(time.Duration(d)*day + time.Hour))
		}
		if p.State == PeerStale {
			t.Fatal("stale before the cap while it kept answering")
		}
		m.s1Tick(t0.Add(60*day + time.Minute))
		if p.State != PeerStale {
			t.Fatal("not stale at the 60-day cap")
		}
	})
}

// time_scale divides the 30 days and the cap, not the 16-day window.
func TestS1ClockTimeScale(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	t0 := s1Rec(t, fx, c)
	fx.do(func(m *Manager) {
		m.opt.TimeScale = 24 // 30 days run in 30 hours, the cap in 60
		p := m.peer(c)
		m.s1Heard(p, t0.Add(10*time.Hour)) // ran 10 hours, then a 16-day (real) pause
		m.s1Tick(t0.Add(35 * time.Hour))   // a scaled window (16 h) would have run 9 more
		if run := m.st.Relay.Recipients[c].S1Run; run != 10*time.Hour || p.State == PeerStale {
			t.Fatalf("the clock ran %v: the 16-day window was scaled", run)
		}
		m.s1Tick(t0.Add(60*time.Hour + time.Minute)) // the cap, scaled
		if p.State != PeerStale {
			t.Fatal("the scaled cap did not end S1")
		}
	})
}

// A device's S1 is 30 days from the second write, not paused (RK13 is
// between two vaults); it becomes stale and keeps no key.
func TestS1DeviceThirtyDays(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	day := 24 * time.Hour
	fx.do(func(m *Manager) {
		p := m.peer("dev1")
		m.st.Relay.Recipients["dev1"].LastAuth = t0.Add(20 * day) // heard: a device's clock does not pause
		m.s1Tick(t0.Add(30*day - time.Minute))
		if p.State == PeerStale {
			t.Fatal("a device stale before 30 days")
		}
		m.s1Tick(t0.Add(30 * day))
		if p.State != PeerStale || !m.st.Relay.Recipients["dev1"].Stale {
			t.Fatal("a device not stale at 30 days")
		}
	})
}

// The old key is deleted once nothing keeps it: every recipient
// acknowledged, no deposit would be signed with it, its mailbox's collects
// ended and, toward a peer vault, relay.mailbox.closed queued. Each of
// those keeps it while it holds.
func TestOldKeyDeletion(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	old := func() (n int) {
		fx.do(func(m *Manager) { n = len(m.st.Relay.Old) + len(m.keys.oldRelay) })
		return n
	}
	tick := func() {
		fx.do(func(m *Manager) {
			m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
			m.s1Tick(m.now())
		})
	}
	if old() != 2 {
		t.Fatal("setup: no old key")
	}
	tick()
	if old() != 2 {
		t.Fatal("deleted while recipients hold it")
	}
	fx.ackAll()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			e.Done = true // nothing left to deposit
		}
		m.st.Relay.Old[0].Collect.Stopped, m.st.Relay.Old[0].Collect.TellingDue = time.Time{}, false
	})
	tick()
	if old() != 2 {
		t.Fatal("deleted while its mailbox is still collected")
	}
	fx.do(func(m *Manager) {
		m.st.Relay.Old[0].Collect.Stopped, m.st.Relay.Old[0].Collect.TellingDue = m.now(), true
	})
	tick()
	if old() != 2 {
		t.Fatal("deleted toward a peer vault before relay.mailbox.closed was queued")
	}
	var sub string
	fx.do(func(m *Manager) {
		m.st.Relay.Old[0].Collect.TellingDue = false // the telling queued
		sub = encodeRelayKey(pubOf(m.keys.oldRelay[0]))
		e := &OutboxEntry{ID: "kept-dep", Op: OpDeposit, PeerID: "gone", Token: rkTok(t, rkKey(0x6d), pubOf(m.keys.oldRelay[0]), m.now().Add(time.Hour), "keep")}
		m.st.Outbox = append(m.st.Outbox, e) // a notice to a removed device on a token for the old key
	})
	tick()
	if old() != 2 {
		t.Fatal("deleted while a deposit would be signed with it")
	}
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == "kept-dep" {
				e.Done = true
			}
		}
		m.st.PendingUnlink = &PendingUnlink{Token: rkTok(t, rkKey(0x6d), pubOf(m.keys.oldRelay[0]), m.now().Add(time.Hour), "unlink"), TokenExp: m.now().Add(time.Hour), At: m.now()}
	})
	tick()
	if old() != 2 {
		t.Fatal("deleted while the transfer's notice to the old app names it")
	}
	fx.do(func(m *Manager) { m.st.PendingUnlink.TokenExp = m.now().Add(-time.Minute) }) // its token expired
	var seed, key []byte
	var client Relay
	fx.do(func(m *Manager) {
		// A stale connection's deposit on a token for the old key keeps
		// nothing (a stale recipient keeps no key).
		p := m.peer(fx.connID())
		p.State = PeerStale
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "stale-dep", Op: OpDeposit, PeerID: p.ID,
			Token: rkTok(t, rkKey(0x6d), pubOf(m.keys.oldRelay[0]), m.now().Add(time.Hour), "stale")})
		seed, key = m.st.Relay.Old[0].Seed, m.keys.oldRelay[0]
		client = m.oldRelayClient(0)
	})
	tick()
	if old() != 0 {
		t.Fatal("the old key no one keeps was not deleted (an expired unlink token, a stale peer's deposit)")
	}
	for _, b := range [][]byte{seed, key} {
		for _, x := range b {
			if x != 0 {
				t.Fatal("the deleted key's seed or key was not wiped")
			}
		}
	}
	fx.do(func(m *Manager) {
		if len(m.rk.old) != 0 {
			t.Fatal("the deleted key's relay client is still kept")
		}
		for _, r := range m.relays {
			if client != nil && r == client {
				t.Fatal("the deleted key's relay client was not released")
			}
		}
	})
	fx.do(func(m *Manager) {
		if m.ownKeyRank(sub) >= 0 {
			t.Fatal("the deleted key is still held")
		}
		found := false
		for _, a := range m.st.Audit {
			found = found || a.Event == "relay_old_key_deleted"
		}
		if !found {
			t.Fatal("the deletion was not audited")
		}
	})
}

// RK13's counted messages: one from Q under an epoch, past dedupe and the
// ts window, stops the clock; one outside the ts window does not; the
// record starts from Q's last activity before the second write.
func TestS1ClockHeard(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.do(func(m *Manager) { m.peer(c).LastActiveAt = m.now().Add(-time.Hour).Truncate(time.Minute) })
	var active time.Time
	fx.do(func(m *Manager) { active = m.peer(c).LastActiveAt })
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if got := m.st.Relay.Recipients[c].LastAuth; !got.Equal(active) {
			t.Fatalf("the record's last message %v, want the peer's last activity %v", got, active)
		}
		m.st.Relay.Recipients[c].LastAuth = time.Time{}
	})
	// Outside the ts window: not counted.
	id, _ := envelope.NewULID(testNow())
	raw, err := fx.conn.ep.Seal(&envelope.Inner{ID: id, Type: "test.note", TS: testNow().Add(-30 * 24 * time.Hour), Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	_ = fx.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: "old1", Sender: relayauth.EncodeKey(fx.conn.peer.Relay.PK), JTI: "standing-" + c, Payload: raw}})
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].LastAuth.IsZero() {
			t.Fatal("a message outside the ts window was counted")
		}
	})
	fx.sendRaw(t, fx.conn, "test.note", "")
	fx.do(func(m *Manager) {
		if m.st.Relay.Recipients[c].LastAuth.IsZero() {
			t.Fatal("a message from the connection under its epoch did not stop the clock")
		}
	})
}

// S1's clock runs at a batch's end and at an unlock.
func TestS1ClockTicks(t *testing.T) {
	for _, at := range []string{"batch", "unlock"} {
		t.Run(at, func(t *testing.T) {
			fx := newRotFx(t)
			if err := fx.credRotate(); err != nil {
				t.Fatal(err)
			}
			fx.do(func(m *Manager) {
				rec := m.st.Relay.Recipients["dev1"]
				rec.S1Since, rec.S1At = m.now().Add(-31*24*time.Hour), time.Time{}
			})
			if at == "unlock" {
				fx.restart() // the clock runs at the batches after it, once the mailbox was collected to its end
			}
			fx.batch() // no drain yet: S1's end waits for it (0.100.6 §12.2)
			fx.do(func(m *Manager) {
				if rec := m.st.Relay.Recipients["dev1"]; at == "unlock" && (rec == nil || rec.Stale) {
					t.Fatal("S1's end judged before the unlock's drain")
				}
			})
			fx.drainBatch()
			fx.do(func(m *Manager) {
				if rec := m.st.Relay.Recipients["dev1"]; rec == nil || !rec.Stale {
					t.Fatalf("S1's clock did not run after the %s", at)
				}
			})
		})
	}
}

// S1 does not end before the mailbox has been collected to its end since
// the unlock: an acknowledgement waiting there would come too late.
func TestS1NotBeforeTheMailboxIsCollected(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) {
		m.s1Drained = false
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		if m.st.Relay.Recipients["dev1"].Stale {
			t.Fatal("stale before the mailbox was collected to its end")
		}
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(t0.Add(31 * 24 * time.Hour))
		if !m.st.Relay.Recipients["dev1"].Stale {
			t.Fatal("not stale once the mailbox was collected")
		}
	})
}

// A recipient that acknowledged the previous key starts S1 again at the
// next rotation's second write; one still in S1 keeps its clock.
func TestS1RestartsAfterAnAcknowledgedRotation(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	var first time.Time
	fx.do(func(m *Manager) { first = m.st.Relay.Recipients["dev1"].S1Since })
	fx.ackKey("dev1")                          // the app acknowledges the first rotation
	fx.setClk(fx.clk.Add(40 * 24 * time.Hour)) // well past its first S1's 30 days
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients["dev1"]
		if !rec.S1Since.After(first) || rec.S1Run != 0 {
			t.Fatalf("the app's S1 did not start again at the second rotation: since %v run %v", rec.S1Since, rec.S1Run)
		}
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(m.now())
		if rec.Stale || m.peer("dev1").State == PeerStale {
			t.Fatal("the app went stale at the second rotation")
		}
		// The connection never acknowledged: it keeps its first clock.
		if c := m.st.Relay.Recipients[fx.connID()]; c.S1Since.After(first) {
			t.Fatal("a recipient still in S1 got a new clock")
		}
	})
}

// When S1 ends the record stays, marked stale: what S1 held for the
// recipient is not sent, and its token for the current key brings it back.
func TestS1EndedKeepsHolding(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	t0 := s1Rec(t, fx, "dev1")
	fx.do(func(m *Manager) { m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now()) })
	fx.drain()
	fx.do(func(m *Manager) {
		m.s1Tick(t0.Add(30 * 24 * time.Hour))
		if !m.st.Relay.Recipients["dev1"].Stale {
			t.Fatal("setup: not stale")
		}
	})
	got := fx.typesTo("dev1", fx.drain)
	if containsStr(got, "test.note") || fx.waitingTo("dev1", "test.note") != 1 {
		t.Fatal("what S1 held was sent once S1 ended")
	}
	fx.ackKey("dev1")
	fx.do(func(m *Manager) {
		if m.st.Relay.Recipients["dev1"].Stale || m.inS1("dev1") {
			t.Fatal("its token for the current key did not bring it back")
		}
	})
}

// A removed peer's record goes at the next tick: it keeps no key.
func TestS1RemovedRecipientGoes(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		delete(m.st.Devices, "dev1")
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(m.now())
		if m.st.Relay.Recipients["dev1"] != nil {
			t.Fatal("a removed peer's record stays")
		}
	})
}

// At a restart of S1 the quiet window starts from the later of the record's
// last counted message and the peer's last activity.
func TestS1RestartKeepsTheLaterMessage(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.ackKey("dev1")
	var active time.Time
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients["dev1"].LastAuth = m.now().Add(-48 * time.Hour)
		active = m.now().Add(-time.Hour).Truncate(time.Minute)
		m.peer("dev1").LastActiveAt = active
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if got := m.st.Relay.Recipients["dev1"].LastAuth; !got.Equal(active) {
			t.Fatalf("the restarted S1's last message %v, want the later activity %v", got, active)
		}
	})
}

// A recipient whose S1 ended keeps no key: its record does not hold the old
// key back from deletion.
func TestS1StaleRecordKeepsNoKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.ackKey(fx.connID())
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients["dev1"].Stale = true // its S1 ended; still naming the old key
		m.peer("dev1").State = PeerStale
		for _, e := range m.st.Outbox {
			e.Done = true
		}
		m.st.Relay.Old[0].Collect.Stopped, m.st.Relay.Old[0].Collect.TellingDue = m.now(), false
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(m.now())
		if len(m.st.Relay.Old) != 0 {
			t.Fatal("a stale recipient's record kept the old key")
		}
	})
}

// A suspended connection at S1's end stays suspended, not stale and not
// replaceable: its record ends, so nothing is held for it (the lead,
// GC #20719).
func TestS1EndKeepsASuspension(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	t0 := s1Rec(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Conflict = &RotationConflict{At: m.now()}
		m.s1Tick(t0.Add(61 * 24 * time.Hour))
		if p.State == PeerStale || p.replaceable() {
			t.Fatal("S1's end made a suspended connection stale or replaceable")
		}
		if !p.suspended() {
			t.Fatal("the suspension did not stand")
		}
		if m.st.Relay.Recipients[c] != nil || m.inS1(c) || m.s1Waits(c, nil) {
			t.Fatal("its record did not end: something is still held for it")
		}
	})
}

// A recipient whose S1 ended keeps no key through its deposits, whatever
// its state since: back active by a reconnect through the old mailbox, its
// undone deposits on its standing token for the old key keep nothing.
func TestS1StaleRecordActiveAgainKeepsNoKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.ackKey(fx.connID())
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients["dev1"].Stale = true // its S1 ended; the peer came back
		p := m.peer("dev1")
		p.State = PeerActive
		p.Standing = fx.peerTok(m, "dev1", pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-old")
		for _, e := range m.st.Outbox {
			e.Done = true
		}
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "held-to-dev1", Op: OpDeposit, PeerID: "dev1"})
		m.st.Relay.Old[0].Collect.Stopped, m.st.Relay.Old[0].Collect.TellingDue = m.now(), false
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(m.now())
		if len(m.st.Relay.Old) != 0 {
			t.Fatal("a stale record's deposit kept the old key")
		}
	})
}

// An acknowledged recipient's record started again at the next rotation
// keeps a restart still owed: its old reconnect is restarted then, or the
// restart stays owed.
func TestS1RestartKeepsAnOwedRestart(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients[c].RestartOwed = true
		setKeyFor(m.st.Relay.Recipients[c], encodeRelayKey(pubOf(m.keys.relay))) // acknowledged: the reset applies at the next write
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		if m.st.Outgoing[before.ID] != nil && (rec == nil || !rec.RestartOwed) {
			t.Fatal("the old reconnect is still open and its restart is no longer owed")
		}
	})
}

// S1's tick waits for every mailbox still collected, the current one too,
// to have been collected to its end, with nothing held back: a failed one
// holds the batch back, which reads as drained, and so does a full
// batch's rest or a message within the collected-to window.
func TestS1DrainedNeedsTheOldMailboxes(t *testing.T) {
	main := &collectPart{mailbox: "cur", main: true}
	old := &collectPart{mailbox: "old"}
	mc := &multiCollector{parts: []*collectPart{main, old}}
	if partsDrained(mc) {
		t.Fatal("no mailbox collected to its end counts as drained")
	}
	main.to = time.Now()
	if partsDrained(mc) {
		t.Fatal("an old mailbox never collected to its end counts as drained")
	}
	old.to, main.to = time.Now(), time.Time{}
	if partsDrained(mc) {
		t.Fatal("the current mailbox never collected to its end counts as drained")
	}
	main.to = time.Now()
	if !partsDrained(mc) {
		t.Fatal("collected to its end, not drained")
	}
	mc.held = []heldMsg{{msg: Message{MsgID: "m1"}, part: main}}
	if partsDrained(mc) {
		t.Fatal("a message still held back counts as drained")
	}
	mc.held = nil
	old.to, old.gone = time.Time{}, true
	if !partsDrained(mc) {
		t.Fatal("a mailbox that left the set holds the tick back")
	}
	if !partsDrained(idleCollector{}) {
		t.Fatal("a collector of one mailbox holds the tick back")
	}
}

// A batch that comes back short while a mailbox has not been collected to
// its end yet (it failed, or its turn has not come) does not let S1's
// tick run; once each has, it does.
func TestS1DrainedAtTheBatch(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.s1Drained = false })
	cur := &collectPart{mailbox: "cur", main: true, to: time.Now()}
	old := &collectPart{mailbox: "old"}
	mc := &multiCollector{parts: []*collectPart{cur, old}, from: map[string]*collectPart{}}
	if err := fx.m.ProcessBatch(context.Background(), mc, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if m.s1Drained {
			t.Fatal("drained for S1 with an old mailbox not collected to its end")
		}
	})
	old.to = time.Now()
	if err := fx.m.ProcessBatch(context.Background(), mc, nil); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if !m.s1Drained {
			t.Fatal("not drained once every mailbox was collected to its end")
		}
	})
}

// A suspended connection whose record ended keeps no key through its held
// deposits either.
func TestS1SuspendedKeepsNoKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	c := fx.connID()
	fx.ackKey("dev1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Conflict = &RotationConflict{At: m.now()}
		delete(m.st.Relay.Recipients, c) // its S1 ended with the suspension standing
		p.Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "st-susp")
		for _, e := range m.st.Outbox {
			e.Done = true
		}
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "held-to-conn", Op: OpDeposit, PeerID: c})
		m.st.Relay.Old[0].Collect.Stopped, m.st.Relay.Old[0].Collect.TellingDue = m.now(), false
		m.drainedOnce, m.s1Drained, m.unlockDrain = true, true, true
		m.s1Tick(m.now())
		if len(m.st.Relay.Old) != 0 {
			t.Fatal("a suspended connection's held deposit kept the old key")
		}
	})
}

// queueCollector gives its batches in turn, then nothing.
type queueCollector struct{ batches [][]Message }

func (c *queueCollector) Next(context.Context) ([]Message, error) {
	if len(c.batches) == 0 {
		return nil, nil
	}
	b := c.batches[0]
	c.batches = c.batches[1:]
	return b, nil
}
func (*queueCollector) Ack(context.Context, string) error { return nil }
func (*queueCollector) Close() error                      { return nil }

// s1DrainedAfter runs one collect of mc and its batch, and reports
// whether S1's tick may run after it.
func s1DrainedAfter(t *testing.T, fx *rotFx, mc *multiCollector) bool {
	t.Helper()
	msgs, err := mc.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.m.ProcessBatch(context.Background(), mc, msgs); err != nil {
		t.Fatal(err)
	}
	var d bool
	fx.do(func(m *Manager) { d = m.s1Drained })
	return d
}

func waiting(n int, at time.Time, tag string) []Message {
	out := make([]Message, n)
	for i := range out {
		out[i] = Message{MsgID: fmt.Sprintf("%s-%02d", tag, i), DepositedAt: at.UTC().Format(time.RFC3339Nano)}
	}
	return out
}

// A full batch waiting in the current mailbox: the old one drained, the
// collector releases nothing yet, and the empty batch it hands on is not
// a drain (the reviewer's 40-message case).
func TestS1NotDrainedWithAFullBatchWaiting(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.s1Drained = false })
	at := fx.m.now().Add(-time.Hour)
	mc := &multiCollector{
		parts: []*collectPart{
			{mailbox: "old", c: &queueCollector{batches: [][]Message{nil}}},
			{mailbox: "cur", main: true, c: &queueCollector{batches: [][]Message{waiting(MaxBatch, at, "cur"), waiting(8, at, "cur2")}}},
		},
		from: map[string]*collectPart{}, now: fx.m.now, idle: time.Millisecond,
		stopped: func(string) bool { return false }, given: func(string, []string) {},
	}
	if s1DrainedAfter(t, fx, mc) {
		t.Fatal("drained for S1 with a full batch still waiting in the current mailbox")
	}
}

// A message within the collected-to window is held back: the short, empty
// batch handed on is not a drain either (the reviewer's freshness case).
func TestS1NotDrainedWithAFreshMessageHeld(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.s1Drained = false })
	mc := &multiCollector{
		parts: []*collectPart{
			{mailbox: "old", c: &queueCollector{}},
			{mailbox: "cur", main: true, c: &queueCollector{batches: [][]Message{waiting(1, fx.m.now(), "fresh")}}},
		},
		from: map[string]*collectPart{}, now: fx.m.now, idle: time.Millisecond,
		stopped: func(string) bool { return false }, given: func(string, []string) {},
	}
	if s1DrainedAfter(t, fx, mc) {
		t.Fatal("drained for S1 with a message still held back")
	}
}

// A new set of mailboxes starts the drain again.
func TestS1DrainedStartsAgainWithANewCollector(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.s1Drained = true
		_ = m.rotationCollector(context.Background(), &fakeCollector{})
		if m.s1Drained {
			t.Fatal("still drained for a new set of mailboxes")
		}
	})
}
