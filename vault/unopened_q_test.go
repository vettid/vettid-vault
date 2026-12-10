package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// Q's side of 0.100.4 §8.3 "Told when it cannot be opened": the vault made
// the deposits, the peer (P) tells it with relay.deposit.unopened.

// qKept sends a member message to c, drained (the relay keeps it), and
// returns its kept entry.
func qKept(t *testing.T, fx *rotFx, c, mid string) KeptEntry {
	t.Helper()
	sendBody(t, fx, c, "message.deliver", `{"message_id":"`+mid+`"}`)
	for _, k := range kept(fx, c) {
		if k.MessageID == mid {
			return k
		}
	}
	t.Fatalf("%s not kept", mid)
	return KeptEntry{}
}

// qEligible makes c's current epoch eligible at the vault (the peer sent
// under it while current).
func qEligible(m *Manager, c string) {
	p := m.peer(c)
	p.Unopened = &Unopened{Evid: m.currentEpochID(p)}
}

// qNotice dispatches P's notice naming ids in mailbox mb.
func qNotice(m *Manager, c, mb string, ids ...string) {
	l, _ := json.Marshal(ids)
	body := []byte(`{"mailbox":` + string(mustJSON(mb)) + `,"msg_ids":` + string(l) + `}`)
	in := &envelope.Inner{ID: m.newID(m.now()), Type: unopenedType, TS: m.now(), Body: body}
	m.dispatch(context.Background(), m.peer(c), in, nil, nil, nil, m.now())
}

func mustJSON(s string) []byte {
	b, _ := json.Marshal(s)
	return b
}

func qResends(m *Manager, c string) []*OutboxEntry {
	var out []*OutboxEntry
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == c && e.Resend {
			out = append(out, e)
		}
	}
	return out
}

// A notice naming a kept deposit sends it back once: the same inner id and
// ts, tried, sealed under the current epoch (eligible, and not the one the
// deposit was sealed under); a replayed notice finds nothing; the resend
// is kept again with its marks, and a notice naming the resend itself ends
// the entry, case 10, told delivery_unconfirmed once.
func TestUnopenedResendOnce(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	if len(k.Deposits) != 1 || k.Deposits[0].MsgID != k.MsgID || k.Deposits[0].Mailbox != k.Mailbox || len(k.Deposits[0].Epoch) == 0 || k.Deposits[0].Resend {
		t.Fatalf("the deposit's record: %+v", k.Deposits)
	}
	var ts time.Time
	fx.do(func(m *Manager) {
		in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		ts = in.TS
		p := m.peer(c)
		qEligible(m, c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...") // sealed under an earlier epoch
		qNotice(m, c, k.Mailbox, k.MsgID)
		if p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatal("the deposit did not leave the keep")
		}
		rs := qResends(m, c)
		if len(rs) != 1 || rs[0].InnerID != k.InnerID || !rs[0].Tried || rs[0].Held != nil || len(rs[0].Payload) == 0 || !auditedIn(m, "unopened_resend") {
			t.Fatalf("no resend sealed now: %+v", rs)
		}
		env, _ := envelope.Parse(rs[0].Payload)
		in2, err := m.sessions[c].Current().OpenSent(env)
		if err != nil || in2.ID != k.InnerID || !in2.TS.Equal(ts) {
			t.Fatalf("not the same inner id and ts: %v", err)
		}
		qNotice(m, c, k.Mailbox, k.MsgID) // replayed
		if len(qResends(m, c)) != 1 {
			t.Fatal("a replayed notice sent it back again")
		}
	})
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].ResendUsed || len(ks[0].Deposits) != 1 || !ks[0].Deposits[0].Resend || ks[0].MsgID == k.MsgID {
		t.Fatalf("the resend's keep: %+v", ks)
	}
	fx.do(func(m *Manager) {
		qNotice(m, c, ks[0].Mailbox, ks[0].MsgID)
		if !auditedIn(m, "undelivered_unopened") || len(qResends(m, c)) != 0 {
			t.Fatal("the resend's own failure did not end the entry (case 10)")
		}
		if p := m.peer(c); p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatal("case 10 left the entry kept")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 || len(fx.acts(NoticeNotDelivered)) != 0 {
		t.Fatalf("told %d times unconfirmed", n)
	}
}

// Held when the vault has no eligible current epoch, or when its current
// epoch is the one the deposit was sealed under; never sealed at an
// ordinary key change (sealHeld); released when an epoch other than that
// one becomes eligible.
func TestUnopenedResendHeld(t *testing.T) {
	for _, eligible := range []bool{true, false} {
		t.Run(fmt.Sprint("eligible=", eligible), func(t *testing.T) {
			fx, c := keepFx(t)
			k := qKept(t, fx, c, "m-1")
			fx.do(func(m *Manager) {
				p := m.peer(c)
				if eligible {
					qEligible(m, c) // the current epoch is the deposit's: held
				} else {
					p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
				}
				qNotice(m, c, k.Mailbox, k.MsgID)
				rs := qResends(m, c)
				if len(rs) != 1 || !rs[0].ResendHeld || rs[0].Held == nil || len(rs[0].Payload) != 0 {
					t.Fatalf("not held: %+v", rs)
				}
				m.sealHeld(p)
				if !rs[0].ResendHeld || rs[0].Held == nil {
					t.Fatal("an ordinary key change sealed a held resend")
				}
				m.releaseHeldResends(p, m.now())
				if eligible && !rs[0].ResendHeld {
					t.Fatal("released under the epoch the deposit was sealed under")
				}
				if !eligible && !rs[0].ResendHeld {
					t.Fatal("released under an ineligible epoch")
				}
				rs[0].ResendEpoch = []byte("another epoch...")
				qEligible(m, c)
				m.releaseHeldResends(p, m.now())
				if rs[0].ResendHeld || rs[0].Held != nil || len(rs[0].Payload) == 0 {
					t.Fatal("not released when another epoch is eligible")
				}
			})
		})
	}
}

// What a notice names that the vault does not keep, for that mailbox, is
// ignored; a malformed notice is audited and changes nothing.
func TestUnopenedIgnoredAndMalformed(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qEligible(m, c)
		qNotice(m, c, "another-mailbox", k.MsgID)
		qNotice(m, c, k.Mailbox, "01JNOTKEPT0000000000000000")
		if len(qResends(m, c)) != 0 || len(m.peer(c).Keep.Entries) != 1 {
			t.Fatal("a deposit not kept for that mailbox was acted on")
		}
		var many []string
		for i := 0; i < UnopenedNoticeIDs+1; i++ {
			many = append(many, fmt.Sprintf("x-%d", i))
		}
		for _, body := range []string{
			`{"msg_ids":["` + k.MsgID + `"]}`,
			`{"mailbox":"` + k.Mailbox + `"}`,
			`{"mailbox":"` + k.Mailbox + `","msg_ids":[]}`,
			`{"mailbox":"` + k.Mailbox + `","msg_ids":["` + k.MsgID + `","` + k.MsgID + `"]}`,
			`{"mailbox":"` + k.Mailbox + `","msg_ids":` + string(must(json.Marshal(append(many, k.MsgID)))) + `}`,
		} {
			n := 0
			for _, a := range m.st.Audit {
				if a.Event == "unopened_malformed" {
					n++
				}
			}
			in := &envelope.Inner{ID: m.newID(m.now()), Type: unopenedType, TS: m.now(), Body: []byte(body)}
			m.dispatch(context.Background(), m.peer(c), in, nil, nil, nil, m.now())
			after := 0
			for _, a := range m.st.Audit {
				if a.Event == "unopened_malformed" {
					after++
				}
			}
			if after != n+1 || len(qResends(m, c)) != 0 {
				t.Fatalf("%s: not refused as malformed", body)
			}
		}
	})
}

func must(b []byte, _ error) []byte { return b }

// A held resend past 16 days is not delivered (case 2), told
// delivery_unconfirmed; a delivered receipt ends one untold; any other end
// of a resend is told delivery_unconfirmed, never not_delivered.
func TestUnopenedResendEnds(t *testing.T) {
	t.Run("case 2", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.do(func(m *Manager) { qNotice(m, c, k.Mailbox, k.MsgID) }) // no eligible epoch: held
		fx.setClk(fx.clk.Add(envelope.MaxDurableAge + time.Hour))
		fx.do(func(m *Manager) {
			m.resendTicks(m.now())
			if len(qResends(m, c)) != 0 || !auditedIn(m, "undelivered_window") {
				t.Fatal("a held resend past 16 days was not ended")
			}
		})
		if len(fx.acts(NoticeUnconfirmed)) != 1 {
			t.Fatal("not told delivery_unconfirmed")
		}
	})
	t.Run("receipt", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.do(func(m *Manager) {
			qNotice(m, c, k.Mailbox, k.MsgID)
			m.keepReceipt(m.peer(c), []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`))
			if len(qResends(m, c)) != 0 {
				t.Fatal("a receipt did not end the waiting resend")
			}
		})
		if len(fx.acts(NoticeUnconfirmed))+len(fx.acts(NoticeNotDelivered)) != 0 {
			t.Fatal("a resend ended by a receipt was told")
		}
	})
	t.Run("removed", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.do(func(m *Manager) {
			qNotice(m, c, k.Mailbox, k.MsgID)
			m.notDelivered(qResends(m, c)[0], "undelivered_mailbox_gone", m.now())
		})
		if len(fx.acts(NoticeUnconfirmed)) != 1 || len(fx.acts(NoticeNotDelivered)) != 0 {
			t.Fatal("a resend's end was told not_delivered")
		}
	})
}

// A held resend is released in the write in which the current epoch
// becomes eligible: the peer's message under it (unopenedEvidence).
func TestUnopenedResendReleasedByEvidence(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID) // no eligible epoch: held
		rs := qResends(m, c)
		if len(rs) != 1 || !rs[0].ResendHeld {
			t.Fatal("not held")
		}
		m.unopenedEvidence(p, m.currentEpochID(p), m.now())
		if rs[0].ResendHeld || len(rs[0].Payload) == 0 {
			t.Fatal("not released when the current epoch became eligible")
		}
	})
}

// A message told delivery_unconfirmed at its late deposit is not told
// again, whatever ends its resend: the mark is the entry's, recorded from
// any deposit (not only a resend's).
func TestUnopenedResendAfterALateTell(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), m.now())
		e := m.st.Outbox[len(m.st.Outbox)-1]
		e.Unconfirmed = true // told at a late deposit (unconfirmedLate)
	})
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].UnoTold {
		t.Fatalf("the late tell is not the kept entry's: %+v", ks)
	}
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, ks[0].Mailbox, ks[0].MsgID)
		if rs := qResends(m, c); len(rs) != 1 || !rs[0].Unconfirmed {
			t.Fatalf("the resend lost the late tell: %+v", rs)
		}
	})
	fx.drain()
	k2 := kept(fx, c)
	fx.do(func(m *Manager) { qNotice(m, c, k2[0].Mailbox, k2[0].MsgID) }) // case 10
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told unconfirmed %d more times", n)
	}
}

// A cutoff ending an entry already told late does not tell it again.
func TestCutoffAfterALateTell(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, InnerID: "i-1", Type: "message.deliver", MessageID: "m-1", Unconfirmed: true}
		m.cutoffEnded(e, m.now())
		if !auditedIn(m, "undelivered_cutoff") {
			t.Fatal("not audited")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told unconfirmed %d times", n)
	}
}

// A telling's re-deposit of the resend is the resend too: a notice naming
// it ends the entry (case 10), and the late tell travels with it.
func TestUnopenedRedepositOfTheResend(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
	})
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].UnoTold = true // told late, say
		old := p.Relay.Mailbox
		k1 := rkKey(0x6b)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var rd *OutboxEntry
		for _, o := range m.st.Outbox {
			if !o.Done && o.PeerID == c && redepositEntry(o) {
				rd = o
			}
		}
		if rd == nil || !rd.Resend || !rd.Unconfirmed {
			t.Fatalf("the re-deposit lost the resend's marks: %+v", rd)
		}
	})
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 {
		t.Fatalf("kept %d", len(ks))
	}
	d := keptDeposits(&ks[0])
	if len(d) == 0 || !d[len(d)-1].Resend {
		t.Fatalf("the re-deposit is not kept as the resend: %+v", d)
	}
	fx.do(func(m *Manager) {
		qNotice(m, c, d[len(d)-1].Mailbox, d[len(d)-1].MsgID)
		if !auditedIn(m, "undelivered_unopened") {
			t.Fatal("a notice naming the resend's re-deposit did not end the entry (case 10)")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told unconfirmed %d times after the late tell", n)
	}
}

// A sealed resend re-addressed fresh at a follow (not a key change) is
// sealed again as any held entry, not held for an epoch to become
// eligible.
func TestUnopenedResendReaddressed(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		qEligible(m, c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
		rs := qResends(m, c)
		if len(rs) != 1 || rs[0].ResendHeld || len(rs[0].Payload) == 0 {
			t.Fatalf("not sealed: %+v", rs)
		}
		m.readdress(p, rs[0], true, m.now())
		m.sealHeld(p)
		if rs[0].ResendHeld || len(rs[0].Payload) == 0 {
			t.Fatal("a resend re-addressed at a follow stayed held")
		}
	})
}

// Rotation off: a local delete leaves a waiting resend to go on until 60
// days after its first 201, untold, as any re-deposit; and a follow pins
// nothing (no telling would end the pin).
func TestUnopenedRotationOff(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.gateShut = true
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		p := m.peer(c)
		qEligible(m, c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		p.Relay.Mailbox = "elsewhere" // waits: not deposited in this write
		qNotice(m, c, k.Mailbox, k.MsgID)
		if len(qResends(m, c)) != 1 {
			t.Fatal("no resend")
		}
		m.keepDeleted(c, "m-1")
		if len(qResends(m, c)) != 1 {
			t.Fatal("a local delete ended a waiting resend at once")
		}
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: "x", Type: "message.deliver", Mailbox: "old-mailbox", First: m.now(), At: m.now()})
		m.keepPin(p, []string{"old-mailbox"}, m.now())
		if len(p.Keep.Pins) != 0 {
			t.Fatalf("pinned with rotation off: %v", p.Keep.Pins)
		}
	})
}

// A sealed resend reheld at a key change stays held (not sealed under the
// new epoch until an epoch becomes eligible).
func TestUnopenedResendHeldAtAKeyChange(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		qEligible(m, c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
		rs := qResends(m, c)
		if len(rs) != 1 || rs[0].ResendHeld {
			t.Fatal("not sealed")
		}
		m.resealAtKeyChange(p, m.sessions[c])
		m.sealHeld(p)
		if !rs[0].ResendHeld || len(rs[0].Payload) != 0 {
			t.Fatal("a resend was sealed again at a key change")
		}
	})
}

// A kept entry already told unconfirmed is only audited, not told again,
// when step 6 ends it.
func TestKeepToldOnce(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.keepUnconfirmed(p, &KeptEntry{InnerID: "i-1", Type: "message.deliver", UnoTold: true}, m.now())
		if !auditedIn(m, "keep_unconfirmed") {
			t.Fatal("not audited")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told again %d times", n)
	}
}

// Case 2 is judged at housekeeping while a resend waits for a token: past
// 16 days from its ts it ends, told delivery_unconfirmed.
func TestUnopenedResendWaitingForAToken(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qEligible(m, c)
		m.peer(c).Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qNotice(m, c, k.Mailbox, k.MsgID)
		rs := qResends(m, c)
		if len(rs) != 1 || rs[0].ResendTS.IsZero() {
			t.Fatalf("no resend with its ts: %+v", rs)
		}
		rs[0].AwaitToken = true
		m.resendTicks(rs[0].ResendTS.Add(envelope.MaxDurableAge))
		if rs[0].Done {
			t.Fatal("ended at 16 days")
		}
		m.resendTicks(rs[0].ResendTS.Add(envelope.MaxDurableAge + time.Second))
		if !rs[0].Done || !auditedIn(m, "undelivered_window") {
			t.Fatal("a resend waiting for a token past 16 days did not end (case 2)")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 1 || len(fx.acts(NoticeNotDelivered)) != 0 {
		t.Fatalf("told unconfirmed %d times", n)
	}
}

// qReceipt dispatches the peer's delivered receipt for mid.
func qReceipt(m *Manager, c, mid string) {
	body := []byte(`{"message_id":"` + mid + `","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)
	in := &envelope.Inner{ID: m.newID(m.now()), Type: "message.receipt", TS: m.now(), Body: body}
	m.dispatch(context.Background(), m.peer(c), in, nil, nil, nil, m.now())
}

// A receipt ends a waiting resend also once the keep is gone: the notice
// took its last entry, and housekeeping dropped the empty keep.
func TestUnopenedReceiptEndsAResendWithNoKeep(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		qNotice(m, c, k.Mailbox, k.MsgID) // no eligible epoch: held
		p := m.peer(c)
		p.Keep = nil // as housekeeping leaves an empty keep without rotation
		qReceipt(m, c, "m-1")
		if len(qResends(m, c)) != 0 {
			t.Fatal("a receipt did not end the waiting resend with no keep left")
		}
	})
	fx.setClk(fx.clk.Add(envelope.MaxDurableAge + time.Hour))
	fx.do(func(m *Manager) { m.resendTicks(m.now()) })
	if len(fx.acts(NoticeUnconfirmed))+len(fx.acts(NoticeNotDelivered)) != 0 {
		t.Fatal("a message the peer confirmed was told")
	}
}

// A receipt sent back by a notice, however it ends, is audited only,
// never told (§8.3, §3.4.2 RK14 step 3 "Told or audited").
func TestUnopenedResendOfAReceiptNotTold(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.receipt", `{"message_id":"theirs-1","receipt":"read","at":"2026-11-30T00:00:00Z"}`)
	var k KeptEntry
	for _, e := range kept(fx, c) {
		if e.Type == "message.receipt" {
			k = e
		}
	}
	if k.MsgID == "" {
		t.Fatal("setup: the receipt was not kept")
	}
	fx.do(func(m *Manager) {
		qNotice(m, c, k.Mailbox, k.MsgID)
		if len(qResends(m, c)) != 1 {
			t.Fatal("setup: the receipt was not sent back")
		}
	})
	fx.setClk(fx.clk.Add(envelope.MaxDurableAge + time.Hour))
	fx.do(func(m *Manager) {
		m.resendTicks(m.now())
		if len(qResends(m, c)) != 0 {
			t.Fatal("setup: the resend did not end")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
		t.Fatalf("a receipt's resend was told %d times", n)
	}
}

// A resend reheld by a demotion (or a resolve) keeps its hold: the next
// epoch made current seals it only once that epoch is eligible.
func TestUnopenedResendHeldAcrossADemotion(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Deposits[0].Epoch = []byte("another epoch...")
		qEligible(m, c)
		qNotice(m, c, k.Mailbox, k.MsgID)
		rs := qResends(m, c)
		if len(rs) != 1 || rs[0].ResendHeld || len(rs[0].Payload) == 0 {
			t.Fatalf("setup: not sealed at once: %+v", rs)
		}
		p.Unopened.Evid = nil // the evidence is gone with the epoch
		m.rehold(p, m.sessions[c].Current(), m.now())
		if !rs[0].ResendHeld {
			t.Fatal("a demotion's rehold dropped the resend's hold")
		}
		m.sealHeld(p)
		if rs[0].Held == nil || len(rs[0].Payload) != 0 {
			t.Fatal("sealed under an epoch not yet eligible")
		}
	})
}

// A notice naming, in lower case, a ULID msg_id the vault keeps (upper
// case, as the relay gave it) finds it.
func TestUnopenedULIDCase(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		u, err := envelope.NewULID(m.now())
		if err != nil {
			t.Fatal(err)
		}
		id := strings.ToUpper(u) // as keepDeposit records a ULID msg_id
		if !envelope.ValidULID(id) || strings.ToLower(id) == id {
			t.Fatalf("setup: %q", id)
		}
		e := &m.peer(c).Keep.Entries[0]
		e.MsgID, e.Deposits[0].MsgID = id, id
		qNotice(m, c, k.Mailbox, strings.ToLower(id))
		if len(qResends(m, c)) != 1 {
			t.Fatal("a lower-case ULID did not find the kept deposit")
		}
	})
}

// A service connection's notice is ignored (§6.4: neither sends it).
func TestUnopenedIgnoredFromAService(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		m.peer(c).PeerKind = "service"
		qNotice(m, c, k.Mailbox, k.MsgID)
		if len(qResends(m, c)) != 0 {
			t.Fatal("a service's notice sent a deposit back")
		}
	})
}

// A notice naming an earlier deposit of an entry whose resend is already
// reserved (not the resend itself) is ignored: no case 10, nothing told.
func TestUnopenedEarlierDepositAfterTheResend(t *testing.T) {
	fx, c := keepFx(t)
	k := qKept(t, fx, c, "m-1")
	fx.do(func(m *Manager) {
		e := &m.peer(c).Keep.Entries[0]
		first := keptDeposits(e)[0]
		e.Deposits = []KeptDeposit{first, {MsgID: "dep-later", Mailbox: k.Mailbox, Epoch: first.Epoch}}
		qNotice(m, c, k.Mailbox, "dep-later") // the resend is reserved
		if len(qResends(m, c)) != 1 {
			t.Fatal("setup: no resend")
		}
		qNotice(m, c, k.Mailbox, first.MsgID) // an earlier deposit: ignored
		if auditedIn(m, "undelivered_unopened") || len(qResends(m, c)) != 1 {
			t.Fatal("a notice naming an earlier deposit ended the entry")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("told %d times", n)
	}
}

// When the notice comes, a deposit past the 16-day window ends at once,
// told delivery_unconfirmed (case 2); one whose exp has passed ends
// silently (held_expired).
func TestUnopenedOldOrExpiredWhenTheNoticeComes(t *testing.T) {
	t.Run("window", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.setClk(fx.clk.Add(envelope.MaxDurableAge + time.Hour))
		fx.do(func(m *Manager) {
			qNotice(m, c, k.Mailbox, k.MsgID)
			if len(qResends(m, c)) != 0 || !auditedIn(m, "undelivered_window") {
				t.Fatal("a deposit past the window was sent back")
			}
		})
		if len(fx.acts(NoticeUnconfirmed)) != 1 {
			t.Fatal("not told delivery_unconfirmed")
		}
	})
	t.Run("exp", func(t *testing.T) {
		fx, c := keepFx(t)
		k := qKept(t, fx, c, "m-1")
		fx.do(func(m *Manager) {
			e := &m.peer(c).Keep.Entries[0]
			in, err := envelope.ParseInner(e.Inner, envelope.ModeSealed)
			if err != nil {
				t.Fatal(err)
			}
			in.Exp = m.now().Add(-time.Second)
			if e.Inner, err = in.Marshal(envelope.ModeSealed); err != nil {
				t.Fatal(err)
			}
			qNotice(m, c, k.Mailbox, k.MsgID)
			if len(qResends(m, c)) != 0 || !auditedIn(m, "held_expired") {
				t.Fatal("an expired deposit was sent back")
			}
		})
		if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
			t.Fatalf("an expired deposit was told %d times", n)
		}
	})
}

// A re-deposit's 201 keeps the entry's marks: its resend reserved, its
// told mark ("each entry sent back at most once").
func TestKeepReplacingKeepsTheMarks(t *testing.T) {
	got := keepReplacing(KeptEntry{InnerID: "i", ResendUsed: true, UnoTold: true}, KeptEntry{InnerID: "i"})
	if !got.ResendUsed || !got.UnoTold {
		t.Fatalf("marks lost: %+v", got)
	}
}
