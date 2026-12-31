package vault

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"maps"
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
		if err := m.followRelayLinks(p, []*handshake.RelayLink{rkLink(t, k0, k1)}, rkAddr(k1), nil); err != nil {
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

// A dropped message with its resend reserved, the resend ended at the cap
// with no notice and still untold: the record tells it, once.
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
		resend.Done = true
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

// TestUnopenedReservedSettledUntold: a dropped message whose resend ends in
// a way §8.3 never tells (a delivered or read receipt, its exp, the member's
// delete) is not told by the drop record either, whether the record settles
// before or after housekeeping folds it.
func TestUnopenedReservedSettledUntold(t *testing.T) {
	ends := map[string]func(m *Manager, p *Peer, resend *OutboxEntry, now time.Time){
		"delivered receipt": func(m *Manager, p *Peer, _ *OutboxEntry, _ time.Time) {
			m.keepReceipt(p, []byte(`{"message_id":"msg-b","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`))
		},
		"read receipt": func(m *Manager, p *Peer, _ *OutboxEntry, _ time.Time) {
			m.keepReceipt(p, []byte(`{"message_id":"msg-b","receipt":"read","at":"2026-11-30T00:00:00Z"}`))
		},
		"its exp": func(m *Manager, _ *Peer, resend *OutboxEntry, now time.Time) {
			resend.ResendExp = now.Add(-time.Second)
			if !m.resendExpired(resend, now) {
				t.Fatal("the resend did not expire")
			}
		},
		"the member's delete": func(m *Manager, p *Peer, resend *OutboxEntry, now time.Time) {
			p.Keep.Deleted = map[string]time.Time{"msg-b": now}
			m.notDelivered(resend, "undelivered_window", now) // its telling end, kept out by the delete
		},
	}
	for name, end := range ends {
		for _, fold := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, folded %v", name, fold), func(t *testing.T) {
				fx, c := keepFx(t)
				fx.do(func(m *Manager) {
					p := m.peer(c)
					now := m.now()
					if p.Keep == nil {
						p.Keep = &RelayKeep{}
					}
					p.Resent = map[string]ResentMark{"m-b": {At: now}}
					resend := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b",
						Type: "message.deliver", Resend: true}
					m.st.Outbox = append(m.st.Outbox, resend)
					e := KeptEntry{InnerID: "m-b", MessageID: "msg-b", MsgID: "002", At: now, First: now, Mailbox: p.Relay.Mailbox,
						Type: "message.deliver"}
					m.keepDrop(p, &e, now)
					end(m, p, resend, now)
					if !resend.Done {
						t.Fatal("the resend did not end")
					}
					if !p.Resent["m-b"].Settled {
						t.Fatalf("not settled: %+v", p.Resent["m-b"])
					}
					if fold {
						m.resentTicks()
						if r := p.Keep.Dropped[0]; r.Count != 0 || len(r.Reserved) != 0 {
							t.Fatalf("folded into %+v", r)
						}
					}
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
					if auditedIn(m, "keep_unconfirmed") {
						t.Fatal("audited keep_unconfirmed with nothing told")
					}
				})
				if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
					t.Fatalf("told %d times", n)
				}
			})
		}
	}
}

// TestUnopenedReservedInTwoRecords: a message whose original and resend were
// dropped into two mailboxes' records, its resend then gone untold. Both
// records reporting tell it once (housekeeping between them or not), and a
// record that ends silently first leaves the other its one notice.
func TestUnopenedReservedInTwoRecords(t *testing.T) {
	for _, c := range []string{"both report", "both report, housekeeping between", "the first ends silently"} {
		t.Run(c, func(t *testing.T) {
			fx, conn := keepFx(t)
			fx.do(func(m *Manager) {
				p := m.peer(conn)
				now := m.now()
				if p.Keep == nil {
					p.Keep = &RelayKeep{}
				}
				p.Resent = map[string]ResentMark{"m-b": {At: now}}
				resend := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: conn, InnerID: "m-b", Type: "message.deliver"}
				m.st.Outbox = append(m.st.Outbox, resend)
				for i, mb := range []string{p.Relay.Mailbox, "mb-other"} {
					e := KeptEntry{InnerID: "m-b", MsgID: fmt.Sprintf("00%d", i+1), At: now, First: now, Mailbox: mb, Type: "message.deliver"}
					m.keepDrop(p, &e, now)
				}
				resend.Done = true
				m.resentTicks()
				if len(p.Keep.Dropped) != 2 || p.Keep.Dropped[0].Count+p.Keep.Dropped[1].Count != 0 {
					t.Fatalf("folded while two records hold it: %+v", p.Keep.Dropped)
				}
				switch c {
				case "both report":
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[1], now)
				case "both report, housekeeping between":
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
					p.Keep.Dropped = p.Keep.Dropped[1:]
					m.resentTicks()
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
				case "the first ends silently":
					p.Keep.Dropped = p.Keep.Dropped[1:]
					m.resentTicks()
					if r := p.Keep.Dropped[0]; r.Count != 1 || len(r.Reserved) != 0 {
						t.Fatalf("the one record left: %+v", r)
					}
					m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
				}
			})
			if n := len(fx.acts(NoticeUnconfirmed)); n != 1 {
				t.Fatalf("told %d times", n)
			}
		})
	}
}

// A record whose only messages are reserved and untold is audited
// keep_unconfirmed when it tells them.
func TestUnopenedDropRecordOnlyReservedAudited(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Resent = map[string]ResentMark{"m-u": {At: now}}
		p.Keep.Dropped = []KeepDropRecord{{Mailbox: p.Relay.Mailbox, Ref: "m-u", Reserved: []string{"m-u"}, Until: now.Add(KeepWindow)}}
		m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
		if !auditedIn(m, "keep_unconfirmed") {
			t.Fatal("a record telling its reserved messages is not audited keep_unconfirmed")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 {
		t.Fatalf("told %d times", n)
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
				// m-b was told by its resend: the record forgets it, and keeps only the count.
				if r := p.Keep.Dropped[0]; len(r.Reserved) != 0 || r.Count != 1 {
					t.Fatalf("after the resend was told: %+v", r)
				}
				settleRecord()
			}
		})
		// Two messages, each told once: the record's notices under its ref (m-a, its first drop), the resend's under m-b.
		refs := map[string]int{}
		for _, a := range fx.acts(NoticeUnconfirmed) {
			refs[a.Ref]++
		}
		want := map[string]int{"m-a": 1, "m-b": 1}
		if recordFirst {
			want = map[string]int{"m-a": 2}
		}
		if !maps.Equal(refs, want) {
			t.Fatalf("record first %v: told %v, want %v", recordFirst, refs, want)
		}
	}
}

// TestUnopenedReservedStateIsReclaimed: a connection held at the cap, whose
// one drop record is extended by every eviction and never ends, while each
// reserved message's resend settles (told, or ended without a notice). The
// record keeps no id whose other copies are gone and the Resent records go
// with them, so per-id state stays bounded by the live copies; an untold
// one is taken into the count, a told one is not counted again.
func TestUnopenedReservedStateIsReclaimed(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		const rounds = 200
		for i := 0; i < rounds; i++ {
			id := fmt.Sprintf("m-%03d", i)
			at := now.Add(time.Duration(i) * time.Minute)
			m.reserveMark(p, id, at)
			resend := &OutboxEntry{ID: "o-" + id, Op: OpDeposit, PeerID: c, InnerID: id, Type: "message.deliver"}
			m.st.Outbox = append(m.st.Outbox, resend)
			e := KeptEntry{InnerID: id, MsgID: fmt.Sprintf("%04d", i), At: at, First: at, Mailbox: p.Relay.Mailbox, Type: "message.deliver"}
			m.keepDrop(p, &e, at)
			if i%2 == 0 {
				m.notice(resend, "message.deliver", NoticeUnconfirmed, id, at) // told by the resend
			}
			resend.Done = true
			m.resentTicks()
			r := p.Keep.Dropped[0]
			if len(r.Reserved) != 0 || len(p.Resent) != 0 {
				t.Fatalf("round %d: %d reserved ids and %d Resent records kept", i, len(r.Reserved), len(p.Resent))
			}
			if r.Ref != "m-000" {
				t.Fatalf("round %d: the record's ref %q, want its first drop", i, r.Ref)
			}
		}
		if got := p.Keep.Dropped[0].Count; got != rounds/2 {
			t.Fatalf("count %d, want the %d untold ones", got, rounds/2)
		}
		// While a resend waits, its id stays reserved (and its Resent record with it).
		m.reserveMark(p, "m-live", now)
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "o-live", Op: OpDeposit, PeerID: c, InnerID: "m-live", Type: "message.deliver"})
		e := KeptEntry{InnerID: "m-live", MsgID: "9999", At: now, First: now, Mailbox: p.Relay.Mailbox, Type: "message.deliver"}
		m.keepDrop(p, &e, now)
		m.resentTicks()
		if r := p.Keep.Dropped[0]; !slices.Equal(r.Reserved, []string{"m-live"}) || r.Count != rounds/2 {
			t.Fatalf("a live resend's id: %+v", r)
		}
		if _, ok := p.Resent["m-live"]; !ok {
			t.Fatal("a live resend lost its Resent record")
		}
	})
}

// TestUnopenedDropRecordRefIsItsFirstDrop: a record whose first drop was
// reserved and whose second was not. Both notices carry the record's ref,
// its first dropped message (§3.4.2 RK14 step 3), and each is told once.
func TestUnopenedDropRecordRefIsItsFirstDrop(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Resent = map[string]ResentMark{"m-r": {At: now}}
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "o-r", Op: OpDeposit, PeerID: c, InnerID: "m-r", Type: "message.deliver"})
		for i, id := range []string{"m-r", "m-o"} {
			e := KeptEntry{InnerID: id, MsgID: fmt.Sprintf("00%d", i+1), At: now, First: now, Mailbox: p.Relay.Mailbox, Type: "message.deliver"}
			m.keepDrop(p, &e, now)
		}
		r := p.Keep.Dropped[0]
		if r.Ref != "m-r" || r.Count != 1 || !slices.Equal(r.Reserved, []string{"m-r"}) {
			t.Fatalf("the record: %+v", r)
		}
		m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
		if !p.Resent["m-r"].Told {
			t.Fatal("the reserved message is not marked told")
		}
	})
	acts := fx.acts(NoticeUnconfirmed)
	if len(acts) != 2 || acts[0].Ref != "m-r" || acts[1].Ref != "m-r" {
		t.Fatalf("notices %+v, want two under m-r", acts)
	}
}

// TestUnopenedDropRecordNothingToTellNoAudit: a record whose only message was
// reserved and already told by its resend tells nothing and is not audited
// as keep_unconfirmed.
func TestUnopenedDropRecordNothingToTellNoAudit(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Resent = map[string]ResentMark{"m-t": {At: now, Told: true}}
		p.Keep.Dropped = []KeepDropRecord{{Mailbox: p.Relay.Mailbox, Ref: "m-t", Reserved: []string{"m-t"}, Until: now.Add(KeepWindow)}}
		m.keepRecordUnconfirmed(p, &p.Keep.Dropped[0], now)
		if auditedIn(m, "keep_unconfirmed") {
			t.Fatal("a record with nothing to tell is audited keep_unconfirmed")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told %d times", n)
	}
}
