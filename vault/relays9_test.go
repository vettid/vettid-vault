package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// RK14 steps 2, 4, 5 and 6: the telling, both sides (VAULT-MESSAGING
// §3.4.2 RK14 "The telling").

func ulidAt(t testing.TB, at time.Time) string {
	t.Helper()
	id, err := envelope.NewULID(at)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ToUpper(id)
}

// oldMailbox adds an old relay key whose collects stopped, with
// last_msg_id last (empty: none), its telling due (the last of Old: the
// fixture has old keys of its own).
func oldMailbox(m *Manager, last string) string {
	mb := relayauth.MailboxID(rkPub(rkKey(0x71)))
	m.st.Relay.Old = append(m.st.Relay.Old, OldRelayKey{Seed: make([]byte, 32), Mailbox: mb, MadeOld: m.now(),
		Collect: MailboxCollect{LastMsgID: last, Stopped: m.now(), TellingDue: true}})
	return mb
}

func lastOld(m *Manager) *OldRelayKey { return &m.st.Relay.Old[len(m.st.Relay.Old)-1] }

// sentTellings reads back the relay.mailbox.closed entries queued to c.
func sentTellings(t *testing.T, m *Manager, c string) []*peerwire.MailboxClosed {
	t.Helper()
	var out []*peerwire.MailboxClosed
	kr := m.sessions[c]
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != c || e.Type != peerwire.TypeRelayMailboxClosed {
			continue
		}
		env, err := envelope.Parse(e.Payload)
		if err != nil {
			t.Fatal(err)
		}
		in, err := kr.Current().OpenSent(env)
		if err != nil {
			t.Fatal(err)
		}
		mc, err := peerwire.ParseMailboxClosed(in.Body)
		if err != nil {
			t.Fatalf("a telling that does not read: %v (%s)", err, in.Body)
		}
		out = append(out, mc)
	}
	return out
}

// --- P: step 2 ---

// The telling goes to each connection, as a durable relay.mailbox.closed
// {mailbox, last_msg_id} (null when none), in the run that records the
// stop; it is then no longer due, so the old key may go.
func TestTellQueuedToEachConnection(t *testing.T) {
	for _, last := range []string{"", "x"} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			l := last
			if l != "" {
				l = ulidAt(t, m.now().Add(-time.Hour))
			}
			mb := oldMailbox(m, l)
			m.stopOldCollects(m.now())
			got := sentTellings(t, m, c)
			if len(got) != 1 || got[0].Mailbox != mb || got[0].LastMsgID != l {
				t.Fatalf("last %q: tellings %+v", l, got)
			}
			if lastOld(m).Collect.TellingDue {
				t.Fatal("still due after it was queued")
			}
			m.queueTellings(m.now())
			if n := len(sentTellings(t, m, c)); n != 1 {
				t.Fatalf("queued %d times", n)
			}
		})
	}
}

// With the switch off nothing is queued (and nothing is due).
func TestTellNotWithTheSwitchOff(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		oldMailbox(m, "")
		m.queueTellings(m.now())
		if len(sentTellings(t, m, c)) != 0 || !lastOld(m).Collect.TellingDue {
			t.Fatal("queued with the switch off")
		}
	})
}

// keptProcessed records inner id id from p as processed now, collected
// from mailbox as msgID.
func keptProcessed(m *Manager, p *Peer, id, mailbox, msgID string) {
	m.msgID, m.msgMailbox = msgID, mailbox
	m.markSeen(p, p.ID+"|"+id, id, "message.deliver", m.now())
	m.msgID, m.msgMailbox = "", ""
}

// settledAll gives the current mailbox and every old one not told a
// settled collect at at, with last_msg_id last: from then on none keeps an
// id past its 16 days unless it is above last.
func settledAll(m *Manager, at time.Time, last string) {
	rs := []*MailboxCollect{&m.st.Relay.Collect}
	for i := range m.st.Relay.Old {
		if !m.st.Relay.Old[i].Collect.Told {
			rs = append(rs, &m.st.Relay.Old[i].Collect)
		}
	}
	for _, r := range rs {
		r.Settled, r.LastMsgID = at, last
	}
}

// The ids processed are recorded with their msg_id above last_msg_id;
// past §8.2's 16 days, a settled collect that began after them drops one
// last_msg_id has passed, and keeps one above it.
func TestKeptAboveRecorded(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		r := &m.st.Relay.Collect
		mb := m.st.Relay.Mailbox
		a, b := ulidAt(t, m.now().Add(-2*time.Minute)), ulidAt(t, m.now().Add(-time.Minute))
		r.LastMsgID = ""
		keptProcessed(m, p, "inner-a", mb, a)
		keptProcessed(m, p, "inner-b", mb, b)
		if len(p.DedupeKept) != 2 || len(p.DedupeKept["inner-a"].In) != 1 || p.DedupeKept["inner-b"].In[0].MsgID != b {
			t.Fatalf("recorded %+v", p.DedupeKept)
		}
		later := m.now().Add(SeenInnerRetention + time.Hour)
		settledAll(m, later.Add(-time.Minute), a)
		m.keptTicks(later)
		if _, ok := p.DedupeKept["inner-a"]; ok {
			t.Fatal("last_msg_id passed it and a settled collect began after its 16 days: still kept")
		}
		if k := p.DedupeKept["inner-b"]; k == nil || len(k.In) != 1 {
			t.Fatal("above last_msg_id: dropped")
		}
	})
}

// (Review 1) A message processed after the telling was queued (a batch
// already collected at the stop, or held back by the order of processing)
// is kept by the sending connection's hold past §8.2's 16 days, until the
// hold ends.
func TestTellLateBatchJoinsTheHold(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		told := ulidAt(t, m.now().Add(-time.Hour))
		mb := oldMailbox(m, told)
		lastOld(m).Collect.Settled = m.now().Add(-2 * time.Hour)
		m.queueTellings(m.now())
		p := m.peer(c)
		if len(p.TellDedupe) != 1 || p.TellDedupe[0].LastMsgID != told || !p.TellDedupe[0].Settled.Equal(lastOld(m).Collect.Settled) {
			t.Fatalf("a hold for every connection, with the mailbox's settled collect: %+v", p.TellDedupe)
		}
		keptProcessed(m, p, "late-1", mb, ulidAt(t, m.now()))
		// The other mailboxes keep it no longer.
		settledAll(m, m.now().Add(SeenInnerRetention+24*time.Hour), ulidAt(t, m.now().Add(SeenInnerRetention+24*time.Hour)))
		p.TellDedupe[0].Until = m.now().Add(30 * 24 * time.Hour)
		m.keptTicks(m.now().Add(20 * 24 * time.Hour))
		if !m.keptDup(p, "late-1", m.now()) {
			t.Fatal("not deduped past §8.2's window while its hold lasts")
		}
		m.tellTick(p, p.TellDedupe[0].Until)
		m.keptTicks(m.now().Add(30 * 24 * time.Hour))
		if m.keptDup(p, "late-1", m.now()) {
			t.Fatal("still deduped after its hold ended")
		}
	})
}

// (Review 2) A service connection is told too.
func TestTellToAService(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		m.peer(c).PeerKind = "service"
		oldMailbox(m, "")
		m.queueTellings(m.now())
		if len(sentTellings(t, m, c)) != 1 {
			t.Fatal("a service connection was not told")
		}
	})
}

// (Review 3) A telling that cannot be queued now is owed, deduped
// meanwhile, and queued once it can be; still owed 76 days after it was
// due, it ends.
func TestTellOwedUntilItCanGo(t *testing.T) {
	for _, recovers := range []bool{true, false} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			mb := oldMailbox(m, "01J00000000000000000000009")
			keptProcessed(m, p, "mine", mb, "01J0000000000000000000000A")
			p.Fork = &ForkSuspension{} // suspended: nothing can be queued
			m.queueTellings(m.now())
			if len(sentTellings(t, m, c)) != 0 || len(p.TellDedupe) != 1 || p.TellDedupe[0].Telling != "" || p.TellDedupe[0].Owed.IsZero() {
				t.Fatalf("not owed: %+v", p.TellDedupe)
			}
			settledAll(m, m.now().Add(SeenInnerRetention+time.Hour), "01J0000000000000000000000Z") // the others keep it no longer
			m.keptTicks(m.now().Add(SeenInnerRetention + 2*time.Hour))
			if !m.keptDup(p, "mine", m.now()) {
				t.Fatal("not deduped while owed")
			}
			if recovers {
				p.Fork = nil
				lastOld(m).Collect.LastMsgID = "01J0000000000000000000000Z" // later collects move nothing told
				m.tellTick(p, m.now().Add(time.Hour))
				got := sentTellings(t, m, c)
				if len(got) != 1 || p.TellDedupe[0].Telling == "" {
					t.Fatalf("the owed telling was not queued: %+v", p.TellDedupe)
				}
				// (GC #21857 item 4) The last_msg_id frozen at the stop, not null and not a later one.
				if got[0].LastMsgID != "01J00000000000000000000009" {
					t.Fatalf("the owed telling's last_msg_id %q", got[0].LastMsgID)
				}
				return
			}
			// (GC #21801) Kept 76 days from the stop: Q's pin runs from its own, later follow.
			m.tellTick(p, m.now().Add(KeepWindow))
			if len(p.TellDedupe) != 1 || p.TellDedupe[0].Telling != "" {
				t.Fatal("an owed telling ended at 60 days")
			}
			m.tellTick(p, m.now().Add(TellDedupeWindow))
			if p.TellDedupe != nil || !auditedIn(m, "telling_owed_ended") {
				t.Fatal("an owed telling outlived its 76 days")
			}
		})
	}
}

// (Review 4) A message deleted after its kept entry left the keep is not
// told at its re-deposit's cutoff; and (review 5) the delete itself ends
// that re-deposit at once.
func TestTellDeletedAfterTheKeepLeft(t *testing.T) {
	for _, how := range []string{"cutoff", "delete"} {
		fx, c := keepFx(t)
		sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			old := p.Relay.Mailbox
			k1 := rkKey(0x6a)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
			m.keepPin(p, []string{old}, m.now())
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
			var re *OutboxEntry
			for _, e := range m.st.Outbox {
				if !e.Done && !e.Cutoff.IsZero() {
					re = e
				}
			}
			if re == nil || re.MessageID != "m-1" {
				t.Fatalf("the re-deposit: %+v", re)
			}
			p.Keep.Entries = nil // left the keep (the cap)
			if how == "delete" {
				// (GC #21857 item 5) It goes on until 60 days after its first 201, as its entry would have.
				m.keepDeleted(c, "m-1")
				if re.Done || re.KeepFirst.IsZero() {
					t.Fatalf("the delete ended its re-deposit before its 60 days: %+v", re)
				}
				re.Cutoff = re.KeepFirst.Add(KeepWindow + time.Hour) // told later than its first 201
				m.deletedRedepositTicks(re.KeepFirst.Add(KeepWindow - time.Second))
				if re.Done {
					t.Fatal("ended before its 60 days")
				}
				m.housekeeping(re.KeepFirst.Add(KeepWindow))
				if !re.Done || !auditedIn(m, "keep_deleted_ended") {
					t.Fatal("the deleted message's re-deposit outlived its 60 days")
				}
				return
			}
			p.Keep.Deleted = map[string]time.Time{"m-1": m.now()}
			m.cutoffEnded(re, re.Cutoff)
		})
		fx.do(func(m *Manager) {
			for _, a := range fx.sink.got {
				if a.Kind == NoticeUnconfirmed {
					t.Fatalf("%s: a deleted message was told", how)
				}
			}
		})
	}
}

// (Review 5) A deleted entry dropped at the cap takes its re-deposit with it.
func TestTellDeletedDroppedAtTheCap(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{ID: "re", Op: OpDeposit, PeerID: c, InnerID: "gone", Cutoff: m.now().Add(time.Hour), Payload: []byte("x")}
		m.st.Outbox = append(m.st.Outbox, e)
		p.Keep = &RelayKeep{}
		m.keepDrop(p, &KeptEntry{InnerID: "gone", Type: "message.deliver", Deleted: true}, m.now())
		if !e.Done {
			t.Fatal("the re-deposit outlived its deleted entry")
		}
	})
}

// (Review 6) A 201 still to come at a mailbox P has told is judged against
// its last_msg_id, never pinned again: above it, deposited again with the
// telling's cutoff; at or below it, dropped.
func TestTellLate201AtAToldMailbox(t *testing.T) {
	for _, above := range []bool{true, false} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			old := p.Relay.Mailbox
			k1 := rkKey(0x6b)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
			m.keepPin(p, []string{old}, m.now())
			last := "01J0000000000000000000000M"
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old, LastMsgID: last}, m.now(), m.now())
			msgID := "01J0000000000000000000000A"
			if above {
				msgID = "01J0000000000000000000000Z"
			}
			id := ulidAt(t, m.now())
			in, err := marshalHeld(&envelope.Inner{ID: id, Type: "message.deliver", TS: m.now(), Body: []byte(`{"message_id":"m-9"}`)})
			if err != nil {
				t.Fatal(err)
			}
			m.keepAdd(p, KeptEntry{InnerID: id, MsgID: msgID, Mailbox: old, Type: "message.deliver", Inner: in, At: m.now(), First: m.now()},
				&OutboxEntry{Mailbox: old}, m.now())
			if _, pinned := p.Keep.Pins[old]; pinned {
				t.Fatal("pinned again after its telling")
			}
			n := 0
			for _, e := range m.st.Outbox {
				if !e.Done && !e.Cutoff.IsZero() && e.InnerID == id {
					n++
				}
			}
			if above && n != 1 || !above && n != 0 {
				t.Fatalf("above %v: %d re-deposits", above, n)
			}
		})
	}
}

// Each connection's kept ids are judged by its hold once the telling is
// queued: deduped while the telling waits, for 76 days after its 201 (past
// §8.2's own 16), and no longer after.
func TestTellDedupeRunsSeventySixDaysFromThe201(t *testing.T) {
	fx, c := keepFx(t)
	var t201 time.Time
	fx.do(func(m *Manager) {
		mb := oldMailbox(m, "")
		p := m.peer(c)
		keptProcessed(m, p, "mine", mb, "01J0000000000000000000000A")
		m.queueTellings(m.now())
		if len(p.TellDedupe) != 1 || p.TellDedupe[0].Mailbox != mb || !p.TellDedupe[0].Until.IsZero() {
			t.Fatalf("the hold: %+v", p.TellDedupe)
		}
		if !m.keptDup(p, "mine", m.now()) || m.keptDup(p, "theirs", m.now()) {
			t.Fatal("not deduped while the telling waits, or an id never processed")
		}
	})
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if len(p.TellDedupe) != 1 || p.TellDedupe[0].Until.IsZero() {
			t.Fatalf("no 201 recorded: %+v", p.TellDedupe)
		}
		t201 = p.TellDedupe[0].Until.Add(-TellDedupeWindow)
		if d := m.now().Sub(t201); d < 0 || d > time.Minute {
			t.Fatalf("the 76 days run from %v, not the 201", t201)
		}
		// The current mailbox's settled collect past its 16 days: only the hold keeps it.
		settledAll(m, t201.Add(SeenInnerRetention+time.Hour), "01J0000000000000000000000Z")
		m.keptTicks(t201.Add(75 * 24 * time.Hour))
		if !m.keptDup(p, "mine", t201.Add(75*24*time.Hour)) {
			t.Fatal("not deduped at 75 days")
		}
		m.tellTick(p, t201.Add(TellDedupeWindow))
		m.keptTicks(t201.Add(TellDedupeWindow))
		if p.TellDedupe != nil || m.keptDup(p, "mine", t201.Add(TellDedupeWindow)) {
			t.Fatal("still deduped at 76 days")
		}
	})
}

// A telling that ends with no attempt that may have reached the relay ends
// its dedupe; one tried without an answer runs 76 days from that attempt.
func TestTellDedupeWithoutA201(t *testing.T) {
	for _, tried := range []bool{false, true} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			mb := oldMailbox(m, "")
			p := m.peer(c)
			keptProcessed(m, p, "mine", mb, "01J0000000000000000000000A")
			m.queueTellings(m.now())
			at := m.now().Add(time.Hour)
			if tried {
				for _, e := range m.st.Outbox {
					if e.Type == peerwire.TypeRelayMailboxClosed {
						m.tellingAttempt(p, e, false, true, at)
					}
				}
			}
			for _, e := range m.st.Outbox {
				if e.Type == peerwire.TypeRelayMailboxClosed {
					e.Done = true // ended unsent (removed from the outbox)
				}
			}
			m.tellTick(p, m.now().Add(2*time.Hour))
			switch {
			case !tried && p.TellDedupe != nil:
				t.Fatal("an untried telling's dedupe stayed")
			case tried && (len(p.TellDedupe) != 1 || !p.TellDedupe[0].Until.Equal(at.UTC().Add(TellDedupeWindow))):
				t.Fatalf("a tried telling's dedupe: %+v", p.TellDedupe)
			}
		})
	}
}

// Through dispatch: a copy Q deposited again of a message P processed is
// acked and dropped by the dedupe after the telling, after §8.2 forgot it:
// one kept, and one in an earlier release's hold.
func TestTellDedupeThroughDispatch(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			calls := 0
			old := m.registry["message.receipt"]
			defer func() { m.registry["message.receipt"] = old }()
			m.registry["message.receipt"] = &typeEntry{spec: TypeSpec{Type: "message.receipt", From: []string{KindConnection}},
				handler: HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { calls++; return nil, nil })}
			p := m.peer(c)
			id := "01JAAAAAAAAAAAAAAAAAAAAAAB"
			if legacy {
				p.TellDedupe = []TellHold{{Mailbox: "m", Telling: "-", IDs: []string{id}, Until: m.now().Add(time.Hour)}}
			} else {
				p.DedupeKept = map[string]*KeptID{id: {At: m.now().Add(-20 * 24 * time.Hour)}}
			}
			in := &envelope.Inner{ID: id, Type: "message.receipt", TS: m.now(), Body: []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)}
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, m.now())
			if calls != 0 {
				t.Fatalf("legacy %v: a re-deposit P had processed was handled again", legacy)
			}
			if !legacy && p.DedupeKept[id].Copy.IsZero() {
				t.Fatal("the copy's time not recorded")
			}
			in.ID = "01JAAAAAAAAAAAAAAAAAAAAAAC"
			m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, m.now())
			if calls != 1 {
				t.Fatal("another id was dropped")
			}
			if _, ok := p.DedupeKept[in.ID]; !ok {
				t.Fatal("a processed id not recorded")
			}
		})
	}
}

// --- Q: steps 4 to 6 ---

// keepThree keeps three member messages to c's current mailbox and
// follows c away from it, returning the passed mailbox and the kept
// entries in msg_id order.
func keepThree(t *testing.T, fx *rotFx, c string) (string, []KeptEntry) {
	t.Helper()
	for i := range 3 {
		sendBody(t, fx, c, "message.deliver", fmt.Sprintf(`{"message_id":"m-%d","text":"hi"}`, i))
	}
	var old string
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old = p.Relay.Mailbox
		k1 := rkKey(0x62)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
	})
	ks := kept(fx, c)
	slices.SortFunc(ks, func(a, b KeptEntry) int { // relay order (GC #21857 item 3: m8 < m10)
		switch {
		case msgIDBefore(a.MsgID, b.MsgID):
			return -1
		case msgIDBefore(b.MsgID, a.MsgID):
			return 1
		}
		return 0
	})
	if len(ks) != 3 {
		t.Fatalf("%d kept", len(ks))
	}
	return old, ks
}

// Step 5: the entries above last_msg_id are deposited again to P's current
// mailbox (same inner id, a fresh ts, the cutoff 60 days from the
// telling's deposited_at), the rest dropped; the pin ends; at the
// re-deposit's 201 each is kept again, keeping its first 201 and its
// cutoff.
func TestTellReDepositsAboveLastMsgID(t *testing.T) {
	fx, c := keepFx(t)
	old, ks := keepThree(t, fx, c)
	var tell time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		tell = m.now().Add(-time.Hour)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old, LastMsgID: ks[0].MsgID}, tell, m.now())
		if _, pinned := p.Keep.Pins[old]; pinned {
			t.Fatal("the pin stayed")
		}
		var re []*OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && e.PeerID == c && !e.Cutoff.IsZero() {
				re = append(re, e)
			}
		}
		if len(re) != 2 || re[0].Mailbox != p.Relay.Mailbox || !re[0].Cutoff.Equal(tell.UTC().Add(KeepWindow)) {
			t.Fatalf("re-deposits %+v", re)
		}
		got := []string{re[0].InnerID, re[1].InnerID}
		slices.Sort(got)
		want := []string{ks[1].InnerID, ks[2].InnerID}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("re-deposited %v, want %v", got, want)
		}
		if len(p.Keep.Entries) != 2 {
			t.Fatalf("%d kept, the one P processed should be dropped", len(p.Keep.Entries))
		}
	})
	fx.drain()
	for _, k := range kept(fx, c) {
		var first time.Time
		for _, o := range ks {
			if o.InnerID == k.InnerID {
				first = o.First
			}
		}
		if k.Mailbox == old || k.Mailbox == "" || !k.First.Equal(first) || !k.Cutoff.Equal(tell.UTC().Add(KeepWindow)) {
			t.Fatalf("kept again: %+v", k)
		}
	}
}

// A null last_msg_id deposits every pinned entry again.
func TestTellNullLastMsgIDReDepositsAll(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	fx.do(func(m *Manager) {
		m.tellingReceived(m.peer(c), &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		n := 0
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				n++
			}
		}
		if n != 3 {
			t.Fatalf("%d re-deposited, want 3", n)
		}
	})
}

// Step 4: a telling for P's current mailbox, or for a mailbox Q has not
// followed P away from, is acked and ignored (audited); so is one with the
// switch off, and one that does not read.
func TestTellIgnored(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for _, mb := range []string{p.Relay.Mailbox, relayauth.MailboxID(rkPub(rkKey(0x63)))} {
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: mb}, m.now(), m.now())
		}
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				t.Fatal("deposited again for a mailbox not pinned")
			}
		}
		if _, ok := p.Keep.Pins[old]; !ok || !auditedIn(m, "telling_ignored") {
			t.Fatal("the pin went, or the ignored telling was not audited")
		}
		s := &Session{m: m, peer: p, now: m.now()}
		m.opt.RelayKeyRotation = false
		in := &envelope.Inner{ID: "01JAAAAAAAAAAAAAAAAAAAAAAD", Type: peerwire.TypeRelayMailboxClosed, Body: []byte(`{"mailbox":"` + old + `","last_msg_id":null}`)}
		_, _ = m.hMailboxClosed(context.Background(), s, in)
		if _, ok := p.Keep.Pins[old]; !ok {
			t.Fatal("acted on with the switch off")
		}
		m.opt.RelayKeyRotation = true
		in.Body = []byte(`{"mailbox":"` + old + `"}`)
		_, _ = m.hMailboxClosed(context.Background(), s, in)
		if _, ok := p.Keep.Pins[old]; !ok || !auditedIn(m, "telling_malformed") {
			t.Fatal("acted on a telling that does not read, or did not audit it")
		}
		in.Body = []byte(`{"mailbox":"` + old + `","last_msg_id":null}`)
		_, _ = m.hMailboxClosed(context.Background(), s, in)
		if _, ok := p.Keep.Pins[old]; ok {
			t.Fatal("a good telling through the handler did not end the pin")
		}
	})
}

// (#21296 item 4) A marker (no inner) above last_msg_id is told, never
// deposited; a deleted one is audited only.
func TestTellMarkerToldNeverDeposited(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := p.Relay.Mailbox
		t0 := m.now()
		p.Keep = &RelayKeep{Entries: []KeptEntry{
			{InnerID: "marker", MsgID: "01J0000000000000000000000Z", Mailbox: old, Type: "message.deliver", At: t0, First: t0},
			{InnerID: "deleted-marker", MsgID: "01J0000000000000000000000Y", Mailbox: old, Type: "message.deliver", At: t0, First: t0, Deleted: true},
		}}
		k1 := rkKey(0x64)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, t0)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, t0, t0)
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				t.Fatal("a marker was deposited")
			}
		}
	})
	told := 0
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed {
				told++
				if a.Ref != "marker" {
					t.Fatalf("told %q", a.Ref)
				}
			}
		}
	})
	if told != 1 {
		t.Fatalf("told %d, want the marker alone", told)
	}
}

// Step 5's cutoff binds every attempt: at it a re-deposit still waiting
// ends, told (a member message) or audited (a receipt; a deleted one), and
// a deposit attempt after it is never made.
func TestTellCutoffBindsEveryAttempt(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	sendBody(t, fx, c, "message.receipt", `{"message_id":"x","receipt":"read","at":"2026-11-30T00:00:00Z"}`)
	var cutoff time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := p.Relay.Mailbox
		k1 := rkKey(0x65)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		cutoff = m.now().UTC().Add(KeepWindow)
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				e.AwaitToken, e.NotBefore = true, m.now().Add(365*24*time.Hour) // waiting for a token
			}
		}
		m.cutoffTicks(cutoff.Add(-time.Second))
		for _, e := range m.st.Outbox {
			if !e.Cutoff.IsZero() && e.Done {
				t.Fatal("ended before its cutoff")
			}
		}
		m.cutoffTicks(cutoff)
		for _, e := range m.st.Outbox {
			if !e.Cutoff.IsZero() && !e.Done {
				t.Fatal("still waiting past its cutoff")
			}
		}
	})
	told := 0
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed {
				told++
			}
		}
		if !auditedIn(m, "undelivered_cutoff") {
			t.Fatal("not audited")
		}
	})
	if told != 1 {
		t.Fatalf("told %d, want the message alone (not the receipt)", told)
	}
	// An attempt at the cutoff itself is never made.
	fx.do(func(m *Manager) {
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, Payload: []byte("x"), Cutoff: m.now()}
		if err := m.depositPayload(context.Background(), e, e.Payload, m.now()); err != nil || !e.Done {
			t.Fatalf("an attempt after the cutoff: %v %+v", err, e)
		}
	})
}

// The cutoff is the first telling's: a later telling covering the entry
// again does not move it, and a relay's deposited_at later than the
// vault's clock is taken as now.
func TestTellCutoffNeverMoves(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	var first time.Time
	fx.do(func(m *Manager) {
		first = m.now().UTC().Add(KeepWindow)
		m.tellingReceived(m.peer(c), &peerwire.MailboxClosed{Mailbox: old}, m.now().Add(400*24*time.Hour), m.now())
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() && !e.Cutoff.Equal(first) {
				t.Fatalf("a far-future deposited_at moved the cutoff: %v", e.Cutoff)
			}
		}
	})
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		mb := p.Relay.Mailbox
		k2 := rkKey(0x66)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k2)), PK: rkPub(k2)}
		m.keepPin(p, []string{mb}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: mb}, m.now().Add(10*24*time.Hour), m.now().Add(10*24*time.Hour))
		n := 0
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				n++
				if !e.Cutoff.Equal(first) {
					t.Fatalf("a later telling moved the cutoff to %v", e.Cutoff)
				}
			}
		}
		if n != 3 {
			t.Fatalf("%d re-deposited by the second telling", n)
		}
	})
}

// The drop record of the mailbox is told when last_msg_id is below its
// highest msg_id, and not otherwise; either way it ends.
func TestTellDropRecord(t *testing.T) {
	for _, below := range []bool{true, false} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			old := p.Relay.Mailbox
			p.Keep = &RelayKeep{Dropped: []KeepDropRecord{{Mailbox: old, Count: 2, MaxMsgID: "01J0000000000000000000000M", Ref: "r", Until: m.now().Add(KeepWindow)}}}
			k1 := rkKey(0x67)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
			m.keepPin(p, []string{old}, m.now())
			last := "01J0000000000000000000000Z"
			if below {
				last = "01J0000000000000000000000A"
			}
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old, LastMsgID: last}, m.now(), m.now())
			if p.Keep != nil && len(p.Keep.Dropped) != 0 {
				t.Fatal("the record stayed")
			}
		})
		told := 0
		fx.do(func(m *Manager) {
			for _, a := range fx.sink.got {
				if a.Kind == NoticeUnconfirmed {
					told++
				}
			}
		})
		if below && told != 2 || !below && told != 0 {
			t.Fatalf("below %v: told %d", below, told)
		}
	}
}

// A message.attachment.deliver goes again without blob and expires_at (P's
// missing is answered by attMissing; the fresh upload first is PR 9b).
func TestTellAttachmentWithoutBlob(t *testing.T) {
	fx, c := keepFx(t)
	view := attwire.PeerViewJSON(&attwire.Blob{ID: "b-1", Key: make([]byte, 32), Size: 10, Mime: attwire.MimeJPEG},
		time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), "photo", 10, 4, 4, []byte{1})
	sendBody(t, fx, c, TypeAttDeliver, `{"message_id":"m-1","sent_at":"2026-12-01T00:00:00Z","attachment":`+string(view)+`}`)
	var old string
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old = p.Relay.Mailbox
		k1 := rkKey(0x68)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
	})
	fx.drain()
	ks := kept(fx, c)
	if len(ks) != 1 {
		t.Fatalf("%d kept", len(ks))
	}
	in, err := envelope.ParseInner(ks[0].Inner, envelope.ModeSealed)
	if err != nil {
		t.Fatal(err)
	}
	if b := string(in.Body); strings.Contains(b, "blob") || strings.Contains(b, "expires_at") || !strings.Contains(b, `"message_id":"m-1"`) ||
		!strings.Contains(b, `"kind":"photo"`) || !strings.Contains(b, `"sent_at"`) {
		t.Fatalf("re-deposited body %s", b)
	}
}

// A deleted message leaving the keep (60 days after its first 201) takes
// its re-deposit still waiting with it, audited only.
func TestTellDeletedLeavingEndsTheReDeposit(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := p.Relay.Mailbox
		k1 := rkKey(0x69)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.keepDeleted(c, "m-1")
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		if re == nil {
			t.Fatal("a deleted message is deposited again if needed")
		}
		m.keepTick(p, p.Keep.Entries[0].First.Add(KeepWindow))
		if !re.Done || !auditedIn(m, "keep_deleted_ended") {
			t.Fatal("the re-deposit stayed after the deleted message left the keep")
		}
	})
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed || a.Kind == NoticeNotDelivered {
				t.Fatal("a deleted message was told")
			}
		}
	})
}

// An entry whose exp passed is dropped at the telling, audited, never
// deposited again.
func TestTellExpiredDropped(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for i := range p.Keep.Entries {
			p.Keep.Entries[i].Exp = m.now().Add(-time.Second)
		}
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				t.Fatal("an expired entry was deposited again")
			}
		}
		if !auditedIn(m, "held_expired") {
			t.Fatal("not audited")
		}
	})
}

// --- the carry list (#21296) ---

// sendCFromAt is sendCFrom with the relay's deposited_at.
func sendCFromAt(d *devFixture, td *tdev, k []byte, typ, body string, at time.Time) {
	d.seq++
	id, _ := envelope.NewULID(time.Now())
	raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: time.Now(), Body: []byte(body)})
	if err != nil {
		panic(err)
	}
	msg := Message{MsgID: fmt.Sprintf("g%03d", d.seq), Sender: relayauth.EncodeKey(k), JTI: "standing-" + td.peer.ID, Payload: raw,
		DepositedAt: at.UTC().Format(time.RFC3339Nano)}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
}

// Item 1: a pin made by rule U takes the vault's clock, never the update's
// relay time.
func TestKeepPinThroughRuleUTakesTheVaultsClock(t *testing.T) {
	d, td, p, k := rkConnU(t)
	p.PeerFeatures = append(p.PeerFeatures, capRelayFollow)
	old := p.Relay.Mailbox
	k1 := rkKey(0x61)
	relayAt := time.Now().Add(-20 * 24 * time.Hour)
	sendCFromAt(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))), relayAt)
	var now time.Time
	d.withLock(func(m *Manager) { now = m.now() })
	at, ok := p.Keep.Pins[old]
	if !ok {
		t.Fatal("not pinned")
	}
	if d := now.Sub(at); d < 0 || d > time.Minute {
		t.Fatalf("the pin at %v, the vault's clock %v (the relay's %v)", at, now, relayAt)
	}
}

// Item 2: a follow over two links pins both mailboxes it passed.
func TestKeepTwoLinkFollowPinsBoth(t *testing.T) {
	d, td, p, k := rkConnU(t)
	p.PeerFeatures = append(p.PeerFeatures, capRelayFollow)
	old := p.Relay.Mailbox
	k1, k2 := rkKey(0x61), rkKey(0x62)
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k2, rkLink(t, k, k1), rkLink(t, k1, k2))))
	if p.Relay.Mailbox != relayauth.MailboxID(rkPub(k2)) {
		t.Fatalf("not followed over two links (mailbox %s)", p.Relay.Mailbox)
	}
	for _, mb := range []string{old, relayauth.MailboxID(rkPub(k1))} {
		if p.Keep == nil {
			t.Fatal("no pin made")
		}
		if _, ok := p.Keep.Pins[mb]; !ok {
			t.Fatalf("mailbox %s not pinned", mb)
		}
	}
}

// Item 3: a follow toward a peer without relay_follow makes no keep.
func TestKeepNoneTowardAPeerWithoutRelayFollow(t *testing.T) {
	d, td, p, k := rkConnU(t)
	p.PeerFeatures = slices.DeleteFunc(p.PeerFeatures, func(f string) bool { return f == capRelayFollow })
	k1 := rkKey(0x61)
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))))
	if p.Keep != nil {
		t.Fatalf("a keep toward a peer without relay_follow: %+v", p.Keep)
	}
}

// --- the mutants' gaps ---

// A re-deposit takes a fresh ts ("Deposits sent again"): the kept inner's
// old ts is not the one deposited again.
func TestTellReDepositTakesAFreshTS(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	stale := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for i := range p.Keep.Entries {
			e := &p.Keep.Entries[i]
			in, err := envelope.ParseInner(e.Inner, envelope.ModeSealed)
			if err != nil {
				t.Fatal(err)
			}
			in.TS = stale
			if e.Inner, err = marshalHeld(in); err != nil {
				t.Fatal(err)
			}
		}
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
	})
	fx.drain()
	for _, k := range kept(fx, c) {
		in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		if in.TS.Equal(stale) {
			t.Fatal("deposited again with its old ts")
		}
	}
}

// Kept entries for a mailbox Q never followed P away from are not deposited
// again by a telling for it.
func TestTellUnpinnedEntriesStay(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		mb := p.Keep.Entries[0].Mailbox
		k1 := rkKey(0x6c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		delete(p.Keep.Pins, mb) // never followed away from it
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: mb}, m.now(), m.now())
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				t.Fatal("deposited again for a mailbox not followed away from")
			}
		}
		if len(p.Keep.Entries) != 1 || p.Keep.Entries[0].Mailbox != mb {
			t.Fatalf("the entry changed: %+v", p.Keep.Entries)
		}
	})
}

// A marker leaves the keep at the telling (told), it is not left waiting.
func TestTellMarkerLeavesTheKeep(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := p.Relay.Mailbox
		p.Keep = &RelayKeep{Entries: []KeptEntry{{InnerID: "marker", MsgID: "01J0000000000000000000000Z", Mailbox: old, Type: "message.deliver", At: m.now(), First: m.now()}}}
		k1 := rkKey(0x6d)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		if len(p.Keep.Entries) != 0 {
			t.Fatalf("the marker stayed: %+v", p.Keep.Entries)
		}
	})
}

// Toward a connection suspended by a rotation conflict nothing is
// deposited again: told at once.
func TestTellSuspendedToldAtOnce(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Conflict = &RotationConflict{}
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				t.Fatal("deposited again toward a suspended connection")
			}
		}
		if !auditedIn(m, "undelivered_cutoff") {
			t.Fatal("not told or audited")
		}
	})
}

// Housekeeping ends a re-deposit still waiting at its cutoff.
func TestTellCutoffAtHousekeeping(t *testing.T) {
	fx, c := keepFx(t)
	fx.gateShut = true
	fx.do(func(m *Manager) {
		e := &OutboxEntry{ID: "re", Op: OpDeposit, PeerID: c, InnerID: "x", Type: "message.deliver", Cutoff: m.now().Add(time.Hour),
			AwaitToken: true, NotBefore: m.now().Add(48 * time.Hour), Payload: []byte("x")}
		m.st.Outbox = append(m.st.Outbox, e)
		m.housekeeping(m.now().Add(time.Hour))
		if !e.Done {
			t.Fatal("housekeeping left a re-deposit past its cutoff")
		}
	})
}

// An old mailbox's mailbox_unknown queues its telling with the stop.
func TestTellQueuedAtAnOldMailboxUnknown(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		mb := oldMailbox(m, "")
		o := lastOld(m)
		o.Collect.Stopped, o.Collect.TellingDue = time.Time{}, false
		m.mailboxGone(mb, m.now())
		if len(sentTellings(t, m, c)) != 1 || o.Collect.TellingDue {
			t.Fatal("not queued with the stop")
		}
	})
}

// --- the pair's round (GC #21801) ---

// followAgain follows c from its current mailbox to a new one, pinning the passed one; it returns the passed mailbox.
func followAgain(m *Manager, c string, seed byte) string {
	p := m.peer(c)
	passed := p.Relay.Mailbox
	k := rkKey(seed)
	p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
	m.keepPin(p, []string{passed}, m.now())
	return passed
}

// Item 1: a re-deposit's late 201 at a mailbox P has since told is judged
// against that telling, never pinned again: below its last_msg_id, dropped.
func TestTellReDepositLate201AtAToldMailbox(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	var second string
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		second = followAgain(m, c, 0x6e) // the re-deposits went to second; P moves on before their 201
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: second, LastMsgID: "7ZZZZZZZZZZZZZZZZZZZZZZZZZ"}, m.now(), m.now())
	})
	fx.drain() // the re-deposits' 201s at second, told already
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if p.Keep != nil {
			if _, pinned := p.Keep.Pins[second]; pinned {
				t.Fatal("pinned again after its telling")
			}
			for _, e := range p.Keep.Entries {
				if e.Mailbox == second {
					t.Fatalf("kept at a told mailbox, below its last_msg_id: %+v", e)
				}
			}
		}
	})
}

// Item 3: a deleted message's re-deposit that ends another way than its cutoff is audited, never told.
func TestTellDeletedReDepositEndingOtherwiseIsNotTold(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0x6f)
		m.keepDeleted(c, "m-1")
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				m.notDelivered(e, "undelivered_refused", m.now())
			}
		}
	})
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeNotDelivered || a.Kind == NoticeUnconfirmed {
				t.Fatalf("a deleted message's re-deposit was told: %+v", a)
			}
		}
	})
}

// Item 4: a marker carries the message_id its entry was queued with, so a real delete marks it and it is never told.
func TestTellMarkerOfADeletedMessageIsNotTold(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		n := len(m.st.Outbox)
		m.sendTo(p, "message.deliver", []byte(`{"message_id":"m-7","text":"hi"}`), m.now())
		e := m.st.Outbox[n]
		if e.MessageID != "m-7" {
			t.Fatalf("the message_id not recorded at queue time: %+v", e)
		}
		// Its payload swapped for one sealed to the app: c's epoch cannot read it back, so a marker is kept.
		k := len(m.st.Outbox)
		m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now())
		e.Payload = m.st.Outbox[k].Payload
		m.keepDeposit(p, e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		if len(p.Keep.Entries) != 1 || p.Keep.Entries[0].Inner != nil || p.Keep.Entries[0].MessageID != "m-7" {
			t.Fatalf("the marker: %+v", p.Keep.Entries)
		}
		m.keepDeleted(c, "m-7") // the member's delete, as the messaging feature makes it
		old := followAgain(m, c, 0x70)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
	})
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed {
				t.Fatal("a deleted message's marker was told")
			}
		}
	})
}

// Item 5: a re-deposit kept again keeps its entry's first 201 and its cutoff, also when the entry left the keep
// meanwhile (M35: the cutoff then comes from the outbox entry alone).
func TestTellReDepositKeptAgainKeepsFirstAndCutoff(t *testing.T) {
	fx, c := keepFx(t)
	old, ks := keepThree(t, fx, c)
	var cutoff time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		cutoff = m.now().UTC().Add(KeepWindow)
		p.Keep.Entries = nil // left the keep before the re-deposits' 201s
	})
	fx.setClk(fx.clk.Add(time.Hour)) // the re-deposits' 201s come later than the first ones
	fx.drain()
	got := kept(fx, c)
	if len(got) != 3 {
		t.Fatalf("%d kept again", len(got))
	}
	for _, k := range got {
		var first time.Time
		for _, o := range ks {
			if o.InnerID == k.InnerID {
				first = o.First
			}
		}
		if !k.First.Equal(first) || !k.Cutoff.Equal(cutoff) {
			t.Fatalf("kept again without its first 201 or cutoff: %+v (first %v, cutoff %v)", k, first, cutoff)
		}
	}
}

// Item 6 (m04): a message collected above last_msg_id is recorded from
// dispatch, with its msg_id.
func TestTellAboveFromDispatch(t *testing.T) {
	d, td, _, k := rkConnU(t)
	d.withLock(func(m *Manager) {
		// A gap the relay gave just now (so no drain can show it gone): last_msg_id cannot pass it.
		m.st.Relay.Collect.Unprocessed = []string{"g000"}
		m.st.Relay.Collect.GivenAt = map[string]time.Time{"g000": m.now()}
		m.registry["message.deliver"] = &typeEntry{spec: TypeSpec{Type: "message.deliver", From: []string{KindConnection}},
			handler: HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { return nil, nil })}
	})
	msgID, _ := sendCFrom(d, td, rkPub(k), "message.deliver", `{"message_id":"m-1","text":"x","sent_at":"2026-11-30T00:00:00Z"}`)
	sendCFrom(d, td, rkPub(k), "message.receipt", `{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)
	d.withLock(func(m *Manager) {
		above, receipt := false, false
		for _, p := range m.st.Connections {
			for _, kid := range p.DedupeKept {
				switch kid.Class {
				case keptRest:
					above = above || len(kid.In) == 1 && kid.In[0] == (KeptIn{Mailbox: m.st.Relay.Mailbox, MsgID: strings.ToUpper(msgID)})
				case keptReceipt:
					// (0.101.8) a receipt's id: its time and class only
					receipt = len(kid.In) == 0 && kid.Copy.IsZero()
				}
			}
		}
		if !above {
			t.Fatal("not recorded from dispatch above last_msg_id")
		}
		if !receipt {
			t.Fatal("a receipt's id not recorded bare (no copy time, no msg_id)")
		}
	})
}

// Item 6 (m05, m26): housekeeping runs the holds' ticks, and reads an
// earlier release's record of the ids above last_msg_id into the kept ids.
func TestTellTicksAtHousekeeping(t *testing.T) {
	fx, c := keepFx(t)
	fx.gateShut = true
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.TellDedupe = []TellHold{{Mailbox: "m", Telling: "-", IDs: []string{"x"}, Until: m.now().Add(time.Hour)}}
		m.st.Relay.Collect.Above = map[string]string{"01J0000000000000000000000A": c + "|earlier"}
		m.housekeeping(m.now().Add(2 * time.Hour))
		if p.TellDedupe != nil {
			t.Fatal("housekeeping left an ended hold")
		}
		if m.st.Relay.Collect.Above != nil {
			t.Fatal("housekeeping left the earlier record")
		}
		if k := p.DedupeKept["earlier"]; k == nil || len(k.In) != 1 || k.In[0].MsgID != "01J0000000000000000000000A" {
			t.Fatalf("the earlier record not read: %+v", p.DedupeKept)
		}
	})
}

// Item 6 (m07): the handler takes the telling's deposited_at from the relay's time of the message.
func TestTellHandlerUsesTheRelaysTime(t *testing.T) {
	fx, c := keepFx(t)
	old, _ := keepThree(t, fx, c)
	fx.do(func(m *Manager) {
		at := m.now().Add(-3 * 24 * time.Hour)
		s := &Session{m: m, peer: m.peer(c), now: m.now(), relayAt: at}
		in := &envelope.Inner{ID: "01JAAAAAAAAAAAAAAAAAAAAAAE", Type: peerwire.TypeRelayMailboxClosed, Body: []byte(`{"mailbox":"` + old + `","last_msg_id":null}`)}
		_, _ = m.hMailboxClosed(context.Background(), s, in)
		n := 0
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				n++
				if !e.Cutoff.Equal(at.UTC().Add(KeepWindow)) {
					t.Fatalf("the cutoff from %v, not the relay's time", e.Cutoff.Add(-KeepWindow))
				}
			}
		}
		if n == 0 {
			t.Fatal("nothing deposited again")
		}
	})
}

// Item 6 (m06): the 76 days run from the latest 201 of the telling.
func TestTellDedupeFromTheLatest201(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.TellDedupe = []TellHold{{Mailbox: "m", Telling: "tell-1", IDs: []string{"x"}}}
		e := &OutboxEntry{PeerID: c, Type: peerwire.TypeRelayMailboxClosed, InnerID: "tell-1"}
		t1 := m.now()
		m.tellingAttempt(p, e, true, true, t1)
		m.tellingAttempt(p, e, true, true, t1.Add(time.Hour))
		if !p.TellDedupe[0].Until.Equal(t1.UTC().Add(time.Hour).Add(TellDedupeWindow)) {
			t.Fatalf("not from the latest 201: %v", p.TellDedupe[0].Until)
		}
	})
}

// Item 6 (n12): an owed telling whose retry still cannot be queued stays owed (and deduped).
func TestTellOwedThroughAFailedRetry(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Fork = &ForkSuspension{}
		p.TellDedupe = []TellHold{{Mailbox: relayauth.MailboxID(rkPub(rkKey(0x72))), Owed: m.now(), IDs: []string{"x"}}}
		m.tellTick(p, m.now().Add(time.Hour))
		if len(p.TellDedupe) != 1 || p.TellDedupe[0].Telling != "" || !m.tellDeduped(p, "x", m.now()) {
			t.Fatalf("an owed telling lost at a failed retry: %+v", p.TellDedupe)
		}
	})
}

// Item 6 (m09b, m10): a told mailbox is remembered 60 days, also when the keep has nothing else.
func TestTellToldLivesSixtyDays(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Keep = &RelayKeep{Told: map[string]ToldMailbox{"m": {At: t0, Cutoff: t0.Add(KeepWindow)}}}
		m.keepTick(p, t0.Add(KeepWindow-time.Second))
		if p.Keep == nil || len(p.Keep.Told) != 1 {
			t.Fatal("a told mailbox forgotten before 60 days, or with the keep otherwise empty")
		}
		m.keepTick(p, t0.Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("a told mailbox kept past 60 days")
		}
	})
}

// (GC #21801) P sends last_msg_id upper case, as Q compares it, whatever form it was recorded in.
func TestTellLastMsgIDUpperCase(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		id := ulidAt(t, m.now().Add(-time.Hour))
		oldMailbox(m, strings.ToLower(id))
		m.queueTellings(m.now())
		got := sentTellings(t, m, c)
		if len(got) != 1 || got[0].LastMsgID != id || !lastOld(m).Collect.Told {
			t.Fatalf("tellings %+v", got)
		}
	})
}

// (GC #21857 item 5) A delete after the kept entry left, with no first 201
// recorded or past its 60 days, ends the re-deposit at once.
func TestTellDeletedAfterTheKeepLeftPastItsDays(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd0)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		p.Keep.Entries = nil
		re.KeepFirst = m.now().Add(-KeepWindow)
		m.keepDeleted(c, "m-1")
		if !re.Done {
			t.Fatal("past its 60 days, the delete left it waiting")
		}
	})
	// With no first 201 recorded: ended at once too.
	fx2, c2 := keepFx(t)
	sendBody(t, fx2, c2, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx2.do(func(m *Manager) {
		p := m.peer(c2)
		old := followAgain(m, c2, 0xd4)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		p.Keep.Entries = nil
		re.KeepFirst = time.Time{}
		m.keepDeleted(c2, "m-1")
		if !re.Done {
			t.Fatal("with no first 201, the delete left it waiting")
		}
	})
}

// A re-deposit of a message not deleted is not ended at 60 days after its
// first 201: only its cutoff ends it.
func TestTellNotDeletedReDepositRunsToItsCutoff(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd5)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		re.Cutoff = re.KeepFirst.Add(KeepWindow + time.Hour)
		m.deletedRedepositTicks(re.KeepFirst.Add(KeepWindow))
		if re.Done {
			t.Fatal("a message not deleted ended at its first 201's 60 days")
		}
	})
}

// (GC #21857 item 1) A delivered or read receipt ends the message's
// re-deposit still waiting, silently: never told at its cutoff.
func TestTellReceiptEndsTheReDeposit(t *testing.T) {
	for _, kind := range []string{"delivered", "read"} {
		fx, c := keepFx(t)
		sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			old := followAgain(m, c, 0xd1)
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
			var re *OutboxEntry
			for _, e := range m.st.Outbox {
				if !e.Done && !e.Cutoff.IsZero() {
					re = e
				}
			}
			if re == nil {
				t.Fatal("no re-deposit")
			}
			m.keepReceipt(p, []byte(`{"message_id":"m-2","receipt":"`+kind+`"}`))
			if re.Done {
				t.Fatal("another message's receipt ended it")
			}
			m.keepReceipt(p, []byte(`{"message_id":"m-1","receipt":"`+kind+`"}`))
			if !re.Done || !auditedIn(m, "redeposit_receipt_ended") {
				t.Fatalf("%s: the receipt left the re-deposit waiting", kind)
			}
			m.cutoffTicks(re.Cutoff)
		})
		fx.do(func(m *Manager) {
			for _, a := range fx.sink.got {
				if a.Kind == NoticeUnconfirmed || a.Kind == NoticeNotDelivered {
					t.Fatalf("%s: a received message was told: %+v", kind, a)
				}
			}
		})
	}
}

// (GC #21857 item 2) Removing the connection: a deleted message's
// re-deposit still waiting is not told as undelivered.
func TestTellRemovalKeepsTheDeletedExceptionTold(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-2","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd2)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		for i := range p.Keep.Entries {
			if p.Keep.Entries[i].MessageID == "m-1" {
				p.Keep.Entries[i].Deleted = true
			}
		}
		m.removePeerWith(p, "", nil, m.now())
	})
	fx.do(func(m *Manager) {
		told := 0
		for _, a := range fx.sink.got {
			if a.Kind == NoticeNotDelivered {
				told++
			}
		}
		if told != 1 {
			t.Fatalf("%d told undelivered; want the one not deleted", told)
		}
	})
}

// (GC #21857 item 4) A re-deposit's late 201 at a told mailbox above its
// last_msg_id (or with none) goes again: with its first cutoff, the old
// entry replaced, no duplicate, the cap applied.
func TestTellReDepositLate201AboveGoesAgain(t *testing.T) {
	for _, last := range []string{"m0", ""} { // the fixture's msg_ids are m1, m2, ...
		fx, c := keepFx(t)
		old, ks := keepThree(t, fx, c)
		var cutoff time.Time
		var second string
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
			cutoff = m.now().UTC().Add(KeepWindow)
			second = followAgain(m, c, 0xd3)
		})
		fx.setClk(fx.clk.Add(time.Hour))
		fx.do(func(m *Manager) {
			m.tellingReceived(m.peer(c), &peerwire.MailboxClosed{Mailbox: second, LastMsgID: last}, m.now(), m.now())
		})
		fx.drain() // the re-deposits' 201s at second, told already: above, so they go again
		fx.do(func(m *Manager) {
			p := m.peer(c)
			if len(p.Keep.Entries) != len(ks) {
				t.Fatalf("last %q: %d kept, want %d", last, len(p.Keep.Entries), len(ks))
			}
			seen := map[string]bool{}
			for _, e := range p.Keep.Entries {
				if seen[e.InnerID] {
					t.Fatalf("a duplicate %s", e.InnerID)
				}
				seen[e.InnerID] = true
				if !e.Cutoff.Equal(cutoff) || e.Mailbox == second {
					t.Fatalf("last %q: kept %+v, want the first cutoff %v", last, e, cutoff)
				}
			}
			n := 0
			for _, o := range m.st.Outbox {
				if !o.Done && o.PeerID == c && !o.Cutoff.IsZero() {
					n++
					if !o.Cutoff.Equal(cutoff) {
						t.Fatalf("re-deposit %+v", o)
					}
				}
			}
			if n != len(ks) {
				t.Fatalf("last %q: %d re-deposits, want %d", last, n, len(ks))
			}
		})
	}
}

// (GC #21857 item 5) A re-deposit's 201 whose inner cannot be read back
// keeps the readable kept entry's content: never a marker for it.
func TestTellUnreadable201KeepsTheReadableEntry(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Exp = m.now().Add(time.Hour)
		k := p.Keep.Entries[0]
		want := append([]byte(nil), k.Inner...)
		m.keepAdd(p, KeptEntry{InnerID: k.InnerID, MsgID: k.MsgID, Mailbox: k.Mailbox}, &OutboxEntry{Mailbox: k.Mailbox}, m.now())
		got := p.Keep.Entries[0]
		if len(p.Keep.Entries) != 1 || !bytes.Equal(got.Inner, want) || got.MessageID != "m-1" {
			t.Fatalf("a marker replaced a readable entry: %+v", got)
		}
		// (GC #21924 item 1) Its exp and type stay with it.
		if !got.Exp.Equal(k.Exp) || got.Type != k.Type {
			t.Fatalf("exp %v type %q, want %v %q", got.Exp, got.Type, k.Exp, k.Type)
		}
	})
}

// (GC #21857 item 4) holdInner records the message_id of a member message.
func TestTellHoldInnerRecordsTheMessageID(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		in := &envelope.Inner{ID: m.newID(m.now()), Type: "message.deliver", TS: m.now(), Body: []byte(`{"message_id":"m-9","text":"hi"}`)}
		m.holdInner(m.peer(c), in, "")
		for _, e := range m.st.Outbox {
			if !e.Done && e.InnerID == in.ID {
				if e.MessageID != "m-9" {
					t.Fatalf("held entry %+v", e)
				}
				return
			}
		}
		t.Fatal("not held")
	})
}

// (GC #21857 item 4) deletedRedeposit, each way alone.
func TestTellDeletedRedepositBranches(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		cut := m.now().Add(time.Hour)
		in2 := m.newID(m.now())
		p.Keep = &RelayKeep{Deleted: map[string]time.Time{"m-1": m.now(), "": m.now()}, Entries: []KeptEntry{
			{InnerID: in2, Deleted: true}, {InnerID: "in-3"},
		}}
		held := func(id string) []byte {
			j, _ := (&envelope.Inner{ID: id, Type: "message.deliver", TS: m.now(), Body: []byte(`{}`)}).Marshal(envelope.ModeSealed)
			return j
		}
		cases := []struct {
			name string
			e    *OutboxEntry
			want bool
		}{
			{"not a re-deposit", &OutboxEntry{MessageID: "m-1"}, false},
			{"deleted by message_id", &OutboxEntry{Cutoff: cut, MessageID: "m-1"}, true},
			{"no message_id", &OutboxEntry{Cutoff: cut, InnerID: "in-3"}, false},
			{"its kept entry deleted", &OutboxEntry{Cutoff: cut, InnerID: in2}, true},
			{"its held entry's kept entry deleted", &OutboxEntry{Cutoff: cut, Held: held(in2)}, true},
			{"a kept entry not deleted", &OutboxEntry{Cutoff: cut, InnerID: "in-3", MessageID: "m-3"}, false},
		}
		for _, tc := range cases {
			if got := m.deletedRedeposit(p, tc.e); got != tc.want {
				t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
		if m.deletedRedeposit(nil, cases[1].e) {
			t.Error("no peer")
		}
		p.Keep = nil
		if m.deletedRedeposit(p, cases[1].e) {
			t.Error("no keep")
		}
	})
}

// (GC #21924 item 2) A delete with the hold not applying (no relay_follow,
// or the switch off) ends a waiting re-deposit at once, its keep gone.
func TestTellDeletedWithoutTheHold(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd6)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		if re == nil {
			t.Fatal("no re-deposit")
		}
		p.Keep.Entries = nil
		m.opt.RelayKeyRotation = false // the hold no longer applies
		m.keepDeleted(c, "m-1")
		if !re.Done {
			t.Fatal("without the hold, the delete left its re-deposit waiting")
		}
	})
}

// (GC #21924 item 2) A receipt from another connection ends nothing.
func TestTellReceiptFromAnotherConnection(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd7)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		var re *OutboxEntry
		for _, e := range m.st.Outbox {
			if !e.Done && !e.Cutoff.IsZero() {
				re = e
			}
		}
		other := &Peer{ID: "someone-else", Keep: &RelayKeep{}}
		m.keepReceipt(other, []byte(`{"message_id":"m-1","receipt":"delivered"}`))
		if re == nil || re.Done {
			t.Fatal("another connection's receipt ended the re-deposit")
		}
	})
}

// (GC #21924 item 3) An empty inner id ends no re-deposit.
func TestTellEndRedepositNeedsAnID(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		old := followAgain(m, c, 0xd8)
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		m.endRedeposit(p, "", m.now())
		for _, e := range m.st.Outbox {
			if !e.Cutoff.IsZero() && e.Done {
				t.Fatal("an empty id ended a re-deposit")
			}
		}
	})
}
