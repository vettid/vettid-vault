package vault

import (
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// qFollow moves c to a new mailbox (key seed) and P tells the old one
// closed: every kept entry at the old mailbox gets a telling re-deposit,
// queued (not drained).
func qFollow(m *Manager, c string, seed byte) {
	p := m.peer(c)
	old := p.Relay.Mailbox
	k := rkKey(seed)
	p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
	m.keepPin(p, []string{old}, m.now())
	m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
}

// qRedeposits are c's waiting re-deposits (a telling's or a resend's).
func qRedeposits(m *Manager, c string) []*OutboxEntry {
	var out []*OutboxEntry
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == c && redepositEntry(o) {
			out = append(out, o)
		}
	}
	return out
}

// qTwoMailboxes keeps m-1 with deposits in two of P's mailboxes: the
// first, and a telling's re-deposit at the second.
func qTwoMailboxes(t *testing.T, fx *rotFx, c string) KeptEntry {
	t.Helper()
	qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) { qFollow(m, c, 0x61) })
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 || len(keptDeposits(&ks[0])) != 2 || ks[0].Deposits[0].Mailbox == ks[0].Deposits[1].Mailbox {
		t.Fatalf("setup: not kept with deposits in two mailboxes: %+v", ks)
	}
	return ks[0]
}

// One inner id is told delivery_unconfirmed once, whichever of its copies
// ends first: the notice's resend or the kept entry's other deposit.
func TestUnopenedToldOnceAcrossCopies(t *testing.T) {
	for _, resendFirst := range []bool{true, false} {
		t.Run(fmt.Sprint("resendFirst=", resendFirst), func(t *testing.T) {
			fx, c := keepFx(t)
			k := qTwoMailboxes(t, fx, c)
			d := k.Deposits[0]
			fx.do(func(m *Manager) {
				p := m.peer(c)
				qNotice(m, c, d.Mailbox, d.MsgID) // no eligible epoch: the resend is held
				rs := qResends(m, c)
				if len(rs) != 1 || len(p.Keep.Entries) != 1 {
					t.Fatalf("setup: resend %d, kept %d", len(rs), len(p.Keep.Entries))
				}
				endKeep := func() {
					e := p.Keep.Entries[0]
					m.keepUnconfirmed(p, &e, m.now()) // step 6: the other deposit is told
					m.keepRemoveAt(p, 0)
				}
				if resendFirst {
					m.notDelivered(rs[0], "undelivered_mailbox_gone", m.now())
					endKeep()
				} else {
					endKeep()
					m.notDelivered(rs[0], "undelivered_mailbox_gone", m.now())
				}
			})
			if n := len(fx.acts(NoticeUnconfirmed)); n != 1 || len(fx.acts(NoticeNotDelivered)) != 0 {
				t.Fatalf("told unconfirmed %d times", n)
			}
		})
	}
}

// The one resend stays reserved across a telling's re-deposit that took
// no part in it: the re-deposit's 201 keeps the entry again, and a notice
// naming that deposit sends nothing back a second time.
func TestUnopenedResendReservedAcrossARedeposit(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qFollow(m, c, 0x62) // the telling's re-deposit waits
		qNotice(m, c, k.Mailbox, k.MsgID)
		if len(qResends(m, c)) != 1 {
			t.Fatal("setup: no resend")
		}
		if p := m.peer(c); p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatal("setup: the last deposit did not take the entry")
		}
	})
	fx.drain() // the re-deposit goes (201); the resend stays held
	ks := kept(fx, c)
	if len(ks) != 1 {
		t.Fatalf("setup: kept %d", len(ks))
	}
	if !ks[0].ResendUsed {
		t.Fatal("the re-deposit's 201 lost the reservation")
	}
	d := keptDeposits(&ks[0])
	fx.do(func(m *Manager) {
		qNotice(m, c, d[len(d)-1].Mailbox, d[len(d)-1].MsgID)
		if n := len(qResends(m, c)); n != 1 {
			t.Fatalf("%d resends for one inner id", n)
		}
	})
}

// Case 10 ends the resend's queued work in the same write: a waiting
// telling's re-deposit of the resend does not bring the entry back.
func TestUnopenedCase10EndsTheQueuedRedeposit(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
	})
	fx.drain() // the resend goes and is kept
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].Deposits[len(ks[0].Deposits)-1].Resend {
		t.Fatalf("setup: the resend is not kept: %+v", ks)
	}
	d := ks[0].Deposits[len(ks[0].Deposits)-1]
	fx.do(func(m *Manager) {
		qFollow(m, c, 0x63) // a telling's re-deposit of the resend waits
		if len(qRedeposits(m, c)) != 1 {
			t.Fatal("setup: no waiting re-deposit")
		}
		qNotice(m, c, d.Mailbox, d.MsgID) // case 10
		if n := len(qRedeposits(m, c)); n != 0 {
			t.Fatalf("case 10 left %d re-deposits queued", n)
		}
	})
	fx.drain()
	if ks := kept(fx, c); len(ks) != 0 {
		t.Fatalf("the ended entry is kept again: %+v", ks)
	}
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 {
		t.Fatalf("told unconfirmed %d times", n)
	}
}

// qWithExp gives c's first kept entry an exp.
func qWithExp(t *testing.T, m *Manager, c string, exp time.Time) {
	t.Helper()
	e := &m.peer(c).Keep.Entries[0]
	in, err := envelope.ParseInner(e.Inner, envelope.ModeSealed)
	if err != nil {
		t.Fatal(err)
	}
	in.Exp = exp
	j, err := marshalHeld(in)
	if err != nil {
		t.Fatal(err)
	}
	e.Inner, e.Exp = j, exp
}

// A resend keeps its exp once sealed: released from its hold and past the
// exp it ends at housekeeping, and is never deposited, audited
// held_expired and not told.
func TestUnopenedSealedResendExpires(t *testing.T) {
	for _, at := range []string{"housekeeping", "deposit"} {
		t.Run(at, func(t *testing.T) {
			fx, c := keepFx(t)
			k := qKept(t, fx, c, "m-1")
			exp := fx.clk.Add(time.Hour)
			fx.do(func(m *Manager) {
				qWithExp(t, m, c, exp)
				qNotice(m, c, k.Mailbox, k.MsgID) // no eligible epoch: held
				p := m.peer(c)
				p.Unopened = &Unopened{Evid: m.currentEpochID(p)}
				rs := qResends(m, c)
				if len(rs) != 1 || !rs[0].ResendHeld {
					t.Fatalf("setup: not held: %+v", rs)
				}
				rs[0].ResendEpoch = []byte("another epoch...")
				m.releaseHeldResends(p, m.now())
				if rs[0].ResendHeld || len(rs[0].Payload) == 0 {
					t.Fatal("setup: not released")
				}
				rs[0].AwaitToken, rs[0].NotBefore = true, m.now().Add(48*time.Hour) // it waits
			})
			fx.setClk(exp.Add(time.Minute))
			fx.do(func(m *Manager) {
				if at == "housekeeping" {
					m.resendTicks(m.now())
				} else {
					for _, o := range qResends(m, c) {
						o.AwaitToken, o.NotBefore = false, time.Time{}
					}
				}
			})
			fx.drain()
			fx.do(func(m *Manager) {
				if len(qResends(m, c)) != 0 || !auditedIn(m, "held_expired") {
					t.Fatal("a sealed resend past its exp did not end held_expired")
				}
			})
			if ks := kept(fx, c); len(ks) != 0 {
				t.Fatal("a resend past its exp was deposited")
			}
			if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
				t.Fatalf("an expired resend was told %d times", n)
			}
		})
	}
}

// (0.100.32, RK14 "Deposits sent again") A resend is tried, so a follow's
// re-address seals it again with its kept ts, and case 2 is judged from
// that ts: it ends 16 days after it, not after the re-address.
func TestUnopenedReaddressedResendTS(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	var rs *OutboxEntry
	var ts time.Time
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
		rs = qResends(m, c)[0]
		ts = rs.ResendTS
	})
	fx.setClk(fx.clk.Add(10 * 24 * time.Hour))
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.readdress(p, rs, true, m.now())
		m.sealHeld(p)
		if !rs.Tried || !rs.ResendTS.Equal(ts) || rs.Held != nil {
			t.Fatalf("tried %v, ResendTS %v (kept %v), sealed %v", rs.Tried, rs.ResendTS, ts, rs.Held == nil)
		}
		rs.AwaitToken = true
		m.resendTicks(ts.Add(envelope.MaxDurableAge - time.Second))
		if rs.Done {
			t.Fatal("ended before 16 days of its kept ts")
		}
		m.resendTicks(ts.Add(envelope.MaxDurableAge + time.Second))
		if !rs.Done {
			t.Fatal("not ended 16 days after its kept ts")
		}
	})
}

// A held resend holds the deposits to P queued after it: in a real split
// they could not be opened either ("held as after a demotion"). Released,
// they go in order.
func TestUnopenedHeldResendHoldsLaterDeposits(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) { qNotice(m, c, k.Mailbox, k.MsgID) }) // held
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-2"}`)
	for _, e := range kept(fx, c) {
		if e.MessageID == "m-2" {
			t.Fatal("a deposit queued behind a held resend went")
		}
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		qEligible(m, c)
		for _, o := range qResends(m, c) {
			o.ResendEpoch = []byte("another epoch...")
		}
		m.releaseHeldResends(p, m.now())
	})
	fx.drain()
	got := map[string]bool{}
	for _, e := range kept(fx, c) {
		got[e.MessageID] = true
	}
	if !got["m-1"] || !got["m-2"] {
		t.Fatalf("not both deposited once released: %v", got)
	}
}

// A held resend is not released under an eligible current epoch that is
// demoted: it stays held, sealed under nothing.
func TestUnopenedResendNotReleasedUnderADemotedEpoch(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qNotice(m, c, k.Mailbox, k.MsgID) // held
		p := m.peer(c)
		rs := qResends(m, c)
		if len(rs) != 1 || !rs[0].ResendHeld {
			t.Fatalf("setup: not held: %+v", rs)
		}
		rs[0].ResendEpoch = []byte("another epoch...")
		cur := m.currentEpochID(p)
		if e := p.epochMeta(cur); e != nil {
			e.Demoted = true
		} else {
			p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), cur...), Demoted: true})
		}
		qEligible(m, c)
		m.releaseHeldResends(p, m.now())
		if !rs[0].ResendHeld || rs[0].Held == nil || len(rs[0].Payload) != 0 {
			t.Fatal("released under a demoted epoch")
		}
	})
}

// --- P ---

// The notice names the mailbox the deposit was polled from: a lone
// collector made before the vault moved polls the old one.
func TestUnopenedOwedAtThePolledMailbox(t *testing.T) {
	f := newRF2(t, "")
	f.d.m.mu.Lock()
	f.d.m.collectorMailbox = "mb-polled" // the current mailbox moved since the collector was made
	f.d.m.mu.Unlock()
	id := f.drop(f.now(), "")
	u := f.unopened()
	if len(u.Owed) != 1 || u.Owed[0].MsgID != id || u.Owed[0].Mailbox != "mb-polled" {
		t.Fatalf("owed: %+v", u.Owed)
	}
}

// A notice dropped unsent gives its ids back within the bounds: one past
// 58 days from its deposited_at is dropped untold, and the owed list stays
// at 2,000, the oldest dropped, each audited.
func TestUnopenedUnsentWithinTheBounds(t *testing.T) {
	if UnopenedOwedMax != 2000 || UnopenedOwedFor != 58*24*time.Hour || UnopenedToldFor != 16*24*time.Hour {
		t.Fatal("the spec's bounds changed")
	}
	f := newRF2(t, "")
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	p, now := f.p, f.now()
	u := &Unopened{}
	p.Unopened = u
	for i := 0; i < UnopenedOwedMax; i++ {
		u.Drops++
		u.Owed = append(u.Owed, UnopenedID{Mailbox: "mb", MsgID: fmt.Sprintf("x-%04d", i), At: now, Drop: u.Drops})
	}
	back := []UnopenedID{
		{Mailbox: "mb", MsgID: "old", At: now.Add(-UnopenedOwedFor), Drop: 0},
		{Mailbox: "mb", MsgID: "back", At: now, Drop: 0},
	}
	u.Told = append(u.Told, back...)
	e := &OutboxEntry{PeerID: p.ID, Unopened: &UnopenedNotice{Mailbox: "mb", IDs: back, Epoch: []byte("another epoch...")}}
	before := rf1Audits(m, "unopened_untold")
	if !m.unopenedUnsent(p, e, now) {
		t.Fatal("setup: not dropped unsent")
	}
	if len(u.Owed) != UnopenedOwedMax {
		t.Fatalf("owed %d past the cap", len(u.Owed))
	}
	for _, o := range u.Owed {
		if o.MsgID == "old" {
			t.Fatal("an id past 58 days went back to owed")
		}
	}
	if u.Owed[len(u.Owed)-1].MsgID != "x-1999" {
		t.Fatal("the newest owed id was dropped")
	}
	if n := rf1Audits(m, "unopened_untold") - before; n != 2 {
		t.Fatalf("audited %d evictions, want 2 (the old id and one past the cap)", n)
	}
}

// Under the cap, an id given back past 58 days is still dropped, untold.
func TestUnopenedUnsentDropsAnOldID(t *testing.T) {
	f := newRF2(t, "")
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	p, now := f.p, f.now()
	back := []UnopenedID{
		{Mailbox: "mb", MsgID: "old", At: now.Add(-UnopenedOwedFor), Drop: 1},
		{Mailbox: "mb", MsgID: "back", At: now.Add(-UnopenedOwedFor + time.Minute), Drop: 2},
	}
	p.Unopened = &Unopened{Drops: 2, Told: append([]UnopenedID(nil), back...)}
	e := &OutboxEntry{PeerID: p.ID, Unopened: &UnopenedNotice{Mailbox: "mb", IDs: back, Epoch: []byte("another epoch...")}}
	before := rf1Audits(m, "unopened_untold")
	if !m.unopenedUnsent(p, e, now) {
		t.Fatal("setup: not dropped unsent")
	}
	if u := p.Unopened; len(u.Owed) != 1 || u.Owed[0].MsgID != "back" {
		t.Fatalf("owed %+v, want only the id within 58 days", u.Owed)
	}
	if n := rf1Audits(m, "unopened_untold") - before; n != 1 {
		t.Fatalf("audited %d, want 1", n)
	}
}

// A notice queued while the connection was active is dropped at its
// deposit once the connection went stale: its ids go back to owed.
func TestUnopenedUnsentWhenStale(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	f.d.m.mu.Lock()
	f.p.Unopened.Evid, f.p.Unopened.EvidDrops = f.d.m.currentEpochID(f.p), f.p.Unopened.Drops
	if !f.d.m.queueUnopened(f.p, f.now()) {
		t.Fatal("setup: not queued")
	}
	f.p.State = PeerStale
	f.d.m.mu.Unlock()
	f.evidence() // a batch: the outbox is drained
	if n := f.notices(); len(n) != 0 {
		t.Fatal("a notice deposited to a stale connection")
	}
	u := f.unopened()
	if len(u.Owed) != 1 || u.Owed[0].MsgID != id || rf1Audits(f.d.m, "unopened_unsent") != 1 {
		t.Fatalf("after the drop: %+v", u)
	}
}

// A marker (an entry whose inner could not be read back) named by a
// notice cannot be sealed again: drop.held_unsealable (case 3), told once.
func TestUnopenedMarkerHeldUnsealable(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		e := &m.peer(c).Keep.Entries[0]
		wipeBytes(e.Inner)
		e.Inner = nil
		qNotice(m, c, k.Mailbox, k.MsgID)
		if !auditedIn(m, "held_unsealable") || auditedIn(m, "undelivered_unopened") || len(qResends(m, c)) != 0 {
			t.Fatal("a marker's notice is not held_unsealable")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 {
		t.Fatalf("told unconfirmed %d times", n)
	}
}

// The deposits' record counts toward keep_bytes.
func TestKeptSizeCountsTheDeposits(t *testing.T) {
	e := KeptEntry{Inner: make([]byte, 10), Deposits: []KeptDeposit{{MsgID: "abc", Mailbox: "mbox", Epoch: make([]byte, 32)}}}
	if n := keptSize(&e); n != 10+3+4+32 {
		t.Fatalf("size %d", n)
	}
}

// qKeptResend keeps m-1's resend (case 4 with an eligible epoch, then its
// 201) and returns the kept entry.
func qKeptResend(t *testing.T, fx *rotFx, c string) KeptEntry {
	t.Helper()
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
	})
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].Deposits[len(ks[0].Deposits)-1].Resend {
		t.Fatalf("setup: the resend is not kept: %+v", ks)
	}
	return ks[0]
}

// Case 10 also ends an upload still owed for the resend's re-deposit,
// audited, in the same write.
func TestUnopenedCase10EndsAnOwedUpload(t *testing.T) {
	fx, c := keepFx(t)
	k := qKeptResend(t, fx, c)
	d := k.Deposits[len(k.Deposits)-1]
	fx.do(func(m *Manager) {
		if m.st.Attach == nil {
			m.st.Attach = &AttachState{Entries: map[string]*AttEntry{}}
		}
		m.st.Attach.Entries["att-1"] = &AttEntry{ID: "att-1", Conn: c, Owed: true, Redeposit: k.InnerID,
			RedepositCutoff: m.now().Add(time.Hour)}
		qNotice(m, c, d.Mailbox, d.MsgID) // case 10
		a := m.st.Attach.Entries["att-1"]
		if a.Redeposit != "" || !a.RedepositCutoff.IsZero() || !auditedIn(m, "redeposit_upload_ended") {
			t.Fatalf("the owed upload was not ended: %+v", a)
		}
	})
}

// A telling's re-deposit of the resend carries the fresh ts case 2 is
// judged from.
func TestUnopenedResendRedepositRestamped(t *testing.T) {
	fx, c := keepFx(t)
	qKeptResend(t, fx, c)
	fx.setClk(fx.clk.Add(time.Hour))
	fx.do(func(m *Manager) {
		qFollow(m, c, 0x64)
		rs := qRedeposits(m, c)
		if len(rs) != 1 || !rs[0].Resend {
			t.Fatalf("setup: %d re-deposits", len(rs))
		}
		if !rs[0].ResendTS.Equal(m.now()) {
			t.Fatalf("resend ts %v, want %v", rs[0].ResendTS, m.now())
		}
	})
}

// An inner id's record goes at housekeeping once no copy is left, and
// stays while one is.
func TestUnopenedResentRecordGoesWithItsLastCopy(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Resent = map[string]ResentMark{"gone": {At: m.now()}, k.InnerID: {At: m.now()}}
		m.housekeeping(m.now())
		if _, ok := p.Resent["gone"]; ok {
			t.Fatal("a record with no copy left stayed")
		}
		if _, ok := p.Resent[k.InnerID]; !ok {
			t.Fatal("the kept entry's record went")
		}
	})
}
