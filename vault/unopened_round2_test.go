package vault

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// qReleasedResend keeps m-1 with an exp, has P's notice hold its resend,
// and releases it sealed: the resend waits in the outbox, deposited at the
// next drain. It returns the resend's entry.
func qReleasedResend(t *testing.T, fx *rotFx, c string, exp time.Time) *OutboxEntry {
	t.Helper()
	k := qKept(t, fx, c, "m-1")
	var rs *OutboxEntry
	fx.do(func(m *Manager) {
		qWithExp(t, m, c, exp)
		qNotice(m, c, k.Mailbox, k.MsgID) // no eligible epoch: held
		p := m.peer(c)
		p.Unopened = &Unopened{Evid: m.currentEpochID(p)}
		l := qResends(m, c)
		if len(l) != 1 || !l[0].ResendHeld {
			t.Fatalf("setup: not held: %+v", l)
		}
		l[0].ResendEpoch = []byte("another epoch...")
		m.releaseHeldResends(p, m.now())
		if l[0].ResendHeld || len(l[0].Payload) == 0 {
			t.Fatal("setup: not released")
		}
		rs = l[0]
	})
	return rs
}

// A tried resend past its exp ends held_expired, untold: the age rule's
// "may not have been delivered" never runs first.
func TestUnopenedExpiredResendNotToldLate(t *testing.T) {
	fx, c := keepFx(t)
	exp := fx.clk.Add(RestampAfter + 24*time.Hour)
	rs := qReleasedResend(t, fx, c, exp)
	fx.do(func(m *Manager) { rs.Tried = true }) // it may have reached the relay once
	fx.setClk(exp.Add(time.Minute))
	fx.drain()
	fx.do(func(m *Manager) {
		if !rs.Done || !auditedIn(m, "held_expired") {
			t.Fatal("a tried resend past its exp did not end held_expired")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
		t.Fatalf("an expired resend was told %d times", n)
	}
}

// A resend whose exp passes while an earlier deposit of the same drain is
// made is not deposited: its exp is judged at its own turn.
func TestUnopenedResendExpiringMidDrain(t *testing.T) {
	fx, c := keepFx(t)
	exp := fx.clk.Add(time.Hour)
	rs := qReleasedResend(t, fx, c, exp)
	var first string
	fx.do(func(m *Manager) {
		first = m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-2"}`), m.now())
		// The other deposit goes first, the resend after it.
		out := m.st.Outbox[:0]
		for _, o := range m.st.Outbox {
			if o != rs {
				out = append(out, o)
			}
		}
		m.st.Outbox = append(out, rs)
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if e.ID == first || e.InnerID == first {
				fx.setClk(exp.Add(time.Minute)) // the earlier deposit took the resend past its exp
			}
			return false
		}
	})
	fx.drain()
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = nil
		if !rs.Done || !auditedIn(m, "held_expired") {
			t.Fatal("the resend was not ended at its turn")
		}
	})
	for _, k := range kept(fx, c) {
		for _, d := range keptDeposits(&k) {
			if d.Resend {
				t.Fatal("a resend past its exp was deposited")
			}
		}
	}
}

// A drop record's batch is told once per message, its ref naming the
// record: a resent record under the same id does not hold the others back.
func TestUnopenedDropRecordToldWhole(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Resent = map[string]ResentMark{"rec-ref": {At: t0}}
		m.keepRecordUnconfirmed(p, &KeepDropRecord{Mailbox: p.Relay.Mailbox, Count: 3, Ref: "rec-ref", Until: t0}, t0)
	})
	n := 0
	for _, a := range fx.acts(NoticeUnconfirmed) {
		if a.Ref == "rec-ref" {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("a drop record of 3 told %d times", n)
	}
}

// An attachment's re-deposit of a resend carries its fresh ts and its exp,
// as a message's does.
func TestUnopenedAttachmentRedepositOfAResend(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.setClk(fx.clk.Add(time.Hour))
	exp := fx.clk.Add(48 * time.Hour)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		a := m.st.Attach.Entries[att9bID]
		if a.Redeposit == "" {
			a.Redeposit = p.Keep.Entries[0].InnerID
		}
		var k *KeptEntry
		for i := range p.Keep.Entries {
			if p.Keep.Entries[i].InnerID == a.Redeposit {
				k = &p.Keep.Entries[i]
			}
		}
		if k == nil {
			t.Fatal("setup: no kept entry for the re-deposit")
		}
		if len(k.Deposits) == 0 {
			k.Deposits = keptDeposits(k)
		}
		k.Deposits[len(k.Deposits)-1].Resend = true
		for i := range p.Keep.Entries {
			if &p.Keep.Entries[i] == k {
				p.Keep.Entries[0], p.Keep.Entries[i] = p.Keep.Entries[i], p.Keep.Entries[0]
			}
		}
		qWithExp(t, m, c, exp)
		for _, o := range m.st.Outbox {
			if !o.Done && o.PeerID == c {
				o.Done = true // only the new re-deposit is looked at below
			}
		}
		m.redepositWithoutUpload(a, m.now())
		var got []*OutboxEntry
		for _, o := range m.st.Outbox {
			if !o.Done && o.PeerID == c && o.Resend {
				got = append(got, o)
			}
		}
		if len(got) != 1 {
			t.Fatalf("setup: %d resend re-deposits", len(got))
		}
		if !got[0].ResendTS.Equal(m.now()) || !got[0].ResendExp.Equal(exp.Truncate(time.Millisecond)) {
			t.Fatalf("ts %v exp %v, want %v and %v", got[0].ResendTS, got[0].ResendExp, m.now(), exp)
		}
	})
}

// The age rule's fresh seal of a resend's untried re-deposit (a telling's)
// gives it its new ts.
func TestUnopenedAgeRestampOfAResend(t *testing.T) {
	fx, c := keepFx(t)
	qKeptResend(t, fx, c)
	var rs *OutboxEntry
	fx.do(func(m *Manager) {
		qFollow(m, c, 0x65)
		l := qRedeposits(m, c)
		if len(l) != 1 || !l[0].Resend || l[0].Tried {
			t.Fatalf("setup: %+v", l)
		}
		rs = l[0]
	})
	fx.setClk(fx.clk.Add(RestampAfter + time.Hour))
	fx.do(func(m *Manager) {
		if !m.ageCheck(rs, m.now()) || rs.Done {
			t.Fatal("setup: not sealed again")
		}
		if !rs.ResendTS.Equal(m.now()) {
			t.Fatalf("resend ts %v, sealed at %v", rs.ResendTS, m.now())
		}
	})
}

// §3.4.1 Table A across the vault's rotation: a message polled from the
// old mailbox by a collector made before the move is judged against the
// cut-off in that mailbox, by msg_id, as the notice names it; not as if
// collected from the current one.
func TestUnopenedTableAAtThePolledMailbox(t *testing.T) {
	fx, old, cur := rotated(t)
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		k0 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x71}, 32))
		k1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x91}, 32))
		cut := fx.clk.Add(-time.Hour)
		m.relayAt, m.msgID, m.msgPolled = cut, "05", old
		if err := m.followRelayLinks(p, []*handshake.RelayLink{rkLink(t, k0, k1)}, rkAddr(k1)); err != nil {
			t.Fatal(err)
		}
		// Polled from the old mailbox, whatever is current: by msg_id.
		m.relayAt, m.msgID, m.msgMailbox, m.msgPolled = cut.Add(time.Minute), "01", cur, old
		if s := m.relayStateOf(p, pubOf(k0)); s != relayEarlierBefore {
			t.Fatalf("state at the polled mailbox %v", s)
		}
		m.relayAt, m.msgID, m.msgMailbox, m.msgPolled = time.Time{}, "", "", ""
	})
}

// A copy that is not the resend, ending not delivered under a resent
// record not yet told, is told only unconfirmed (the resend may have gone).
func TestUnopenedOtherCopyToldUnconfirmed(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Resent = map[string]ResentMark{"m-x": {At: m.now()}}
		m.notice(&OutboxEntry{PeerID: c, Type: "message.deliver"}, "message.deliver", NoticeNotDelivered, "m-x", m.now())
	})
	if len(fx.acts(NoticeNotDelivered)) != 0 || len(fx.acts(NoticeUnconfirmed)) != 1 {
		t.Fatalf("told %d not delivered, %d unconfirmed", len(fx.acts(NoticeNotDelivered)), len(fx.acts(NoticeUnconfirmed)))
	}
}

// The record stays for a waiting outbox copy and for an attachment's
// re-deposit, with nothing kept.
func TestUnopenedResentRecordKeptForEveryCopy(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep = nil
		p.Resent = map[string]ResentMark{"w": {At: m.now()}, "a": {At: m.now()}}
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "o-w", Op: OpDeposit, PeerID: c, InnerID: "w"})
		m.st.attach().Entries["att-r"] = &AttEntry{ID: "att-r", Conn: c, Redeposit: "a"}
		m.resentTicks()
		if _, ok := p.Resent["w"]; !ok {
			t.Fatal("the record of a waiting outbox copy went")
		}
		if _, ok := p.Resent["a"]; !ok {
			t.Fatal("the record of an attachment's re-deposit went")
		}
	})
}

// TestUnopenedReservedEvictedToldByTheRecord: a message dropped at the cap
// whose resend then ends untold (held_expired: an audit, no member notice)
// is told by its mailbox's drop record, once.
func TestUnopenedReservedEvictedToldByTheRecord(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Resent = map[string]ResentMark{"m-b": {At: now}}
		resend := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", Type: "message.deliver"}
		m.st.Outbox = append(m.st.Outbox, resend)
		e := KeptEntry{InnerID: "m-b", MsgID: "002", At: now, First: now, Mailbox: p.Relay.Mailbox, Type: "message.deliver"}
		m.keepDrop(p, &e, now)
		resend.Done = true // ended held_expired: no member notice
		m.resentTicks()
		m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
	})
	n := 0
	for _, a := range fx.acts(NoticeUnconfirmed) {
		if a.Ref == "m-b" {
			n++
		}
	}
	if n != 1 || len(fx.acts(NoticeUnconfirmed)) != 1 {
		t.Fatalf("told %d times (%d notices)", n, len(fx.acts(NoticeUnconfirmed)))
	}
}

// TestUnopenedReservedEvictedToldOnce: two messages dropped at the cap into
// one mailbox's record, the second with its resend reserved. Whichever of
// the record and the resend settles first, each message is told
// delivery_unconfirmed exactly once, also when housekeeping runs between
// the two (0.100.4 §8.3 "once per inner id").
func TestUnopenedReservedEvictedToldOnce(t *testing.T) {
	for _, recordFirst := range []bool{true, false} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			now := m.now()
			if p.Keep == nil {
				p.Keep = &RelayKeep{}
			}
			p.Resent = map[string]ResentMark{"m-b": {At: now}}
			resend := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", Type: "message.deliver"}
			m.st.Outbox = append(m.st.Outbox, resend)
			for i, id := range []string{"m-a", "m-b"} {
				e := KeptEntry{InnerID: id, MsgID: fmt.Sprintf("00%d", i+1), At: now, First: now, Mailbox: p.Relay.Mailbox, Type: "message.deliver"}
				m.keepDrop(p, &e, now)
			}
			if len(p.Keep.Dropped) != 1 || p.Keep.Dropped[0].Count != 1 || !slices.Equal(p.Keep.Dropped[0].Reserved, []string{"m-b"}) {
				t.Fatalf("the record: %+v", p.Keep.Dropped)
			}
			settleRecord := func() { m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now) }
			settleResend := func() {
				m.notice(resend, "message.deliver", NoticeUnconfirmed, "m-b", now)
				resend.Done = true
				m.resentTicks()
			}
			if recordFirst {
				settleRecord()
				settleResend()
			} else {
				settleResend()
				if _, ok := p.Resent["m-b"]; !ok {
					t.Fatal("the drop record's reserved message lost its Resent record")
				}
				settleRecord()
			}
		})
		refs := map[string]int{}
		for _, a := range fx.acts(NoticeUnconfirmed) {
			refs[a.Ref]++
		}
		if len(refs) != 2 || refs["m-a"] != 1 || refs["m-b"] != 1 {
			t.Fatalf("record first %v: told %v, want m-a and m-b once each", recordFirst, refs)
		}
	}
}
