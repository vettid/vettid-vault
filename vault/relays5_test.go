package vault

import (
	"context"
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
		rec.LastAuth = time.Time{} // nothing heard before the second write
	})
	return t0
}

func (fx *rotFx) inS1At(id string) (in bool) {
	fx.do(func(m *Manager) { in = m.inS1(id) })
	return in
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
		if p.State != PeerStale || m.st.Relay.Recipients[c] != nil {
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
		if p.State != PeerStale || m.st.Relay.Recipients["dev1"] != nil {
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
	tick := func() { fx.do(func(m *Manager) { m.s1Tick(m.now()) }) }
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
		m.st.PendingUnlink = &PendingUnlink{Token: rkTok(t, rkKey(0x6d), pubOf(m.keys.oldRelay[0]), m.now().Add(time.Hour), "unlink"), TokenExp: m.now().Add(time.Hour)}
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
			if at == "batch" {
				fx.batch()
			} else {
				fx.restart()
			}
			fx.do(func(m *Manager) {
				if m.st.Relay.Recipients["dev1"] != nil {
					t.Fatalf("S1's clock did not run at the %s", at)
				}
			})
		})
	}
}
