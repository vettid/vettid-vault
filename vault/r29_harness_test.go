package vault

import (
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// rpRunWorld runs seed rs as rpRun does, with modes md, and returns its
// world after the quiet phase, for tests that look at the end state.
func rpRunWorld(t *testing.T, rs uint64, steps int, burst bool, md rpModes) *rpWorld {
	t.Helper()
	w := rpNewWorld(t, rs, false, md)
	rng := rand.New(rand.NewPCG(rs, 7))
	for _, a := range rpGen(rs, steps, burst, md) {
		w.exec(a, rng)
		w.epochSnap(a.String())
	}
	w.quiesce()
	return w
}

// The relay model's msg_ids are ULIDs in the relay's order, so that
// relay.mailbox.closed can carry one as last_msg_id (RELAY-PROTOCOL §1).
func TestRPMsgIDs(t *testing.T) {
	for _, n := range []uint64{1, 9, 10, 1 << 32, ^uint64(0)} {
		if id := rpMsgID(n); !envelope.ValidULID(id) {
			t.Fatalf("rpMsgID(%d) = %q, not a ULID", n, id)
		}
	}
	for _, c := range [][2]uint64{{1, 2}, {9, 10}, {99, 100}, {1 << 32, 1<<32 + 1}} {
		if !msgIDBefore(rpMsgID(c[0]), rpMsgID(c[1])) || msgIDBefore(rpMsgID(c[1]), rpMsgID(c[0])) {
			t.Fatalf("rpMsgID(%d) is not before rpMsgID(%d)", c[0], c[1])
		}
	}
	const mb = "ahzwlodtj53bczcqpcoi5vwyrj"
	body, err := (&peerwire.MailboxClosed{Mailbox: mb, LastMsgID: rpMsgID(42)}).Marshal()
	if err != nil {
		t.Fatalf("a telling with the model's msg_id does not marshal: %v", err)
	}
	c, err := peerwire.ParseMailboxClosed(body)
	if err != nil || c.Mailbox != mb || c.LastMsgID != rpMsgID(42) {
		t.Fatalf("the telling does not read back: %+v, %v", c, err)
	}
}

// With relay rotation a telling is marshalled (by the hook's rpMsgID), sent
// and accepted: plain
// seed 10104782597887527373 audited telling_unsendable for every telling,
// and lost a note, while the model's msg_ids were not ULIDs. It converges.
func TestRPTellingSent(t *testing.T) {
	w := rpRunWorld(t, 10104782597887527373, 40, false, rpModes{relayrot: true})
	if v := w.verdict(); v != "" {
		t.Fatalf("verdict %q, want converged", v)
	}
	accepted := 0
	for s := 0; s < 2; s++ {
		if w.f.audited(s, "telling_unsendable") {
			t.Fatalf("side %d audited telling_unsendable", s)
		}
		if p := w.f.p(s); p != nil {
			for _, h := range p.TellDedupe {
				if h.Telling != "" && !h.Until.IsZero() {
					accepted++
				}
			}
		}
	}
	if accepted == 0 {
		t.Fatal("no relay.mailbox.closed was accepted by the relay")
	}
}

// RK14 end to end: plain seed 7896570916727821893 has a note re-deposited
// after its receiver's telling, handled once, and converges. With the
// tellings ignored the note would not be re-deposited.
func TestRPRedepositDelivers(t *testing.T) {
	w := rpRunWorld(t, 7896570916727821893, 40, false, rpModes{relayrot: true})
	if v := w.verdict(); v != "" {
		t.Fatalf("verdict %q, want converged", v)
	}
	for s := 0; s < 2; s++ {
		got := w.f.handledIDs(1 - s)
		for _, a := range w.f.m(s).st.Audit {
			if a.Event == "redeposit" && got[a.Ref] == 1 {
				return
			}
		}
	}
	t.Fatal("no re-deposited note was handled")
}

// The quiet phase polls each side whatever its queue holds, so each side's
// unlock drain completes (0.100.6 §12.2), which S1's end waits for. Plain
// seed 2237194884017522496's rotating side had nothing queued and never
// completed it.
func TestRPQuietPhaseEmptyPoll(t *testing.T) {
	w := rpRunWorld(t, 2237194884017522496, 40, false, rpModes{relayrot: true})
	for s := 0; s < 2; s++ {
		if !w.f.m(s).unlockDrain {
			t.Fatalf("side %d's unlock drain never completed", s)
		}
	}
}

// toldHow: each way a sender's member is told, under the note's own id,
// that it may not have been delivered (the notice and its audit), which of
// them is an accepted end and which a fallback that still fails, and what
// does not count.
func TestRPToldHow(t *testing.T) {
	const id, other = "01MW2NP9PG7T6WNZN95AZ2KPJQ", "01MW2NP9PG7T6WNZN95AZ2KPJR"
	const unconf, notDel = NoticeUnconfirmed, NoticeNotDelivered
	for _, c := range []struct {
		name, event, ref, notice, noticeRef string
		want                                int
	}{
		{"§8.3 case 6", "undelivered_stale", id, notDel, id, rpToldNotice},
		{"§8.3 case 9", "undelivered_key_gone", id, notDel, id, rpToldNotice},
		{"§8.3 removed", "undelivered_removed", id, notDel, id, rpToldNotice},
		{"RK14 step 6: no telling came", "keep_unconfirmed", id, unconf, id, rpToldFallback},
		{"RK14 step 5's cutoff", "undelivered_cutoff", id, unconf, id, rpToldFallback},
		{"mailbox_unknown not at the hold's limit", "undelivered_mailbox_unknown", id, notDel, id, rpToldFallback},
		{"past 16 days: toldRef's alone", "undelivered_window", id, unconf, id, rpToldNone},
		{"unreadable: a re-seal fault's end", "undelivered_unreadable", id, notDel, id, rpToldNone},
		{"refused", "undelivered_refused", id, notDel, id, rpToldNone},
		{"unconfirmed_late: toldRef's", "unconfirmed_late", id, unconf, id, rpToldNone},
		{"audit with no notice", "undelivered_stale", id, "", "", rpToldNone},
		{"notice with no audit", "redeposit", id, notDel, id, rpToldNone},
		{"another note's audit", "undelivered_stale", other, notDel, id, rpToldNone},
		{"another note's notice", "undelivered_stale", id, notDel, other, rpToldNone},
		{"another notice kind", "undelivered_stale", id, "connection.stale", id, rpToldNone},
		{"undelivered_stale with delivery_unconfirmed", "undelivered_stale", id, unconf, id, rpToldNone},
		{"keep_unconfirmed with not_delivered", "keep_unconfirmed", id, notDel, id, rpToldNone},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.f.m(0).auditRef(w.f.clk, c.event, w.f.id[0], c.ref)
			if c.notice != "" {
				w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: c.notice, Ref: c.noticeRef, Feed: true})
			}
			if got := w.toldHow(0, id); got != c.want {
				t.Fatalf("toldHow = %d, want %d", got, c.want)
			}
			if w.toldHow(1, id) != rpToldNone {
				t.Fatal("the other side's audit and notice count")
			}
		})
	}
}

// A note the relay dropped at T is excused by a long lock only if no
// telling covers the dropped copy: the receiver's telling with a
// last_msg_id below it that the relay accepted, or one the sender
// recorded. Otherwise RK14's re-deposit decides, and a sender that
// ignores tellings fails.
func TestRPTTLExcuseNeedsNoTelling(t *testing.T) {
	const note, mb, copyID = "01MW2NP9PG7T6WNZN95AZ2KPJQ", "oldmailbox", "00000000000000000000000005"
	for _, c := range []struct {
		name    string
		set     func(w *rpWorld)
		covered bool
	}{
		{"no telling", func(w *rpWorld) {}, false},
		{"the receiver's telling, accepted", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, LastMsgID: "00000000000000000000000004", Until: w.f.clk.Add(time.Hour)}}
			})
		}, true},
		{"the receiver's telling, null last_msg_id", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour)}}
			})
		}, true},
		{"the receiver's telling, not yet accepted", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) { p.TellDedupe = []TellHold{{Mailbox: mb}} })
		}, false},
		{"the receiver's telling, past the copy", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, LastMsgID: copyID, Until: w.f.clk.Add(time.Hour)}}
			})
		}, false},
		{"another mailbox's telling", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: "other", Until: w.f.clk.Add(time.Hour)}}
			})
		}, false},
		{"the sender's record", func(w *rpWorld) {
			w.do(0, func(_ *Manager, p *Peer) {
				p.Keep = &RelayKeep{Told: map[string]ToldMailbox{mb: {LastMsgID: "00000000000000000000000004"}}}
			})
		}, true},
		{"the sender's record, past the copy", func(w *rpWorld) {
			w.do(0, func(_ *Manager, p *Peer) {
				p.Keep = &RelayKeep{Told: map[string]ToldMailbox{mb: {LastMsgID: copyID}}}
			})
		}, false},
		{"the sender's record, another mailbox", func(w *rpWorld) {
			w.do(0, func(_ *Manager, p *Peer) {
				p.Keep = &RelayKeep{Told: map[string]ToldMailbox{"other": {}}}
			})
		}, false},
		{"the receiver's telling, its deadline from a 5xx", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(TellDedupeWindow), TriedAt: w.f.clk}}
			})
		}, false},
		{"the receiver's telling, a 503 and then a 201", func(w *rpWorld) {
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour + TellDedupeWindow), TriedAt: w.f.clk}}
			})
		}, true},
		{"the receiver's telling latched, then a telling to the sender dropped at T", func(w *rpWorld) {
			w.sent[0] = []string{note}
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour)}}
			})
			w.latchCovers()
			w.tellDropped[0] = []time.Time{w.f.clk.Add(time.Hour - TellDedupeWindow)}
		}, false},
		{"an older copy covered, the newest not", func(w *rpWorld) {
			w.ttlAt[note] = []rpDropped{{mb: mb, id: "00000000000000000000000003"}, {mb: "newmailbox", id: copyID}}
			w.do(0, func(_ *Manager, p *Peer) {
				p.Keep = &RelayKeep{Told: map[string]ToldMailbox{mb: {}}}
			})
		}, false},
		{"the receiver's telling, itself dropped at T", func(w *rpWorld) {
			w.tellDropped[0] = []time.Time{w.f.clk.Add(time.Hour - TellDedupeWindow)}
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour)}}
			})
		}, false},
		{"the receiver's telling, another telling dropped at T", func(w *rpWorld) {
			w.tellDropped[0] = []time.Time{w.f.clk.Add(-48 * time.Hour)}
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour)}}
			})
		}, true},
		{"latched, then pruned", func(w *rpWorld) {
			w.sent[0] = []string{note}
			w.do(1, func(_ *Manager, p *Peer) {
				p.TellDedupe = []TellHold{{Mailbox: mb, Until: w.f.clk.Add(time.Hour)}}
			})
			w.pullBoth()                                              // latches
			w.do(1, func(_ *Manager, p *Peer) { p.TellDedupe = nil }) // the hold's 76 days over
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.ttlNote[note] = true
			w.ttlAt[note] = []rpDropped{{mb: mb, id: copyID}}
			c.set(w)
			if got := w.rk14Covers(0, note); got != c.covered {
				t.Fatalf("rk14Covers = %v, want %v", got, c.covered)
			}
			if got := w.ttlExcused(0, note, true, false); got == c.covered {
				t.Fatalf("excused %v with a long lock", got)
			}
		})
	}
}

// At a stale end a note told by an RK14 fallback is note-told, as
// notesLost counts it, not note-lost; one told by §8.3 (undelivered_*)
// is accounted for; one neither waiting nor told is note-lost.
func TestRPStaleEndNoteTold(t *testing.T) {
	const id = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	for _, c := range []struct{ name, event, notice, want string }{
		{"told by keep_unconfirmed", "keep_unconfirmed", NoticeUnconfirmed, "note-told@0"},
		{"told by undelivered_cutoff", "undelivered_cutoff", NoticeUnconfirmed, "note-told@0"},
		{"mailbox_unknown not at the hold's limit", "undelivered_mailbox_unknown", NoticeNotDelivered, "note-told@0"},
		{"undelivered_cutoff without its notice", "undelivered_cutoff", "", "note-lost@0"},
		{"undelivered_stale without its notice", "undelivered_stale", "", "note-lost@0"},
		{"told by §8.3", "undelivered_stale", NoticeNotDelivered, ""},
		{"not told", "", "", "note-lost@0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.sent[0] = []string{id}
			if c.event != "" {
				w.f.m(0).auditRef(w.f.clk, c.event, w.f.id[0], id)
			}
			if c.notice != "" {
				w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: c.notice, Ref: id, Feed: true})
			}
			if got := strings.Join(w.notesUnaccounted(), ","); got != c.want {
				t.Fatalf("notesUnaccounted = %q, want %q", got, c.want)
			}
		})
	}
}

// expire books a copy dropped at T (its mailbox and msg_id), a telling
// dropped at T unseen, and latches coverage right away.
func TestRPExpireBooksDrops(t *testing.T) {
	w := rpNewWorld(t, 1, false, rpModes{})
	const note = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	past := w.f.clk.Add(-time.Second)
	w.q[0] = append(w.q[0],
		rpMsg{m: Message{MsgID: "00000000000000000000000007"}, exp: past, from: 1, typ: "test.note", note: note, mb: "mbx"},
		rpMsg{m: Message{MsgID: "00000000000000000000000008"}, exp: past, from: 1, typ: peerwire.TypeRelayMailboxClosed, mb: "mbx"})
	w.do(1, func(_ *Manager, p *Peer) {
		p.Keep = &RelayKeep{Told: map[string]ToldMailbox{"mbx": {}}}
	})
	w.sent[1] = []string{note}
	w.expire()
	if !w.ttlNote[note] || len(w.ttlAt[note]) != 1 || w.ttlAt[note][0] != (rpDropped{mb: "mbx", id: "00000000000000000000000007", cause: "expired", at: w.f.clk}) {
		t.Fatalf("the drop not booked: %v %v", w.ttlNote[note], w.ttlAt[note])
	}
	if len(w.tellDropped[0]) != 1 {
		t.Fatal("a telling dropped at T unseen not marked")
	}
	if !w.sndCovered[note+"|00000000000000000000000007"] {
		t.Fatal("coverage not latched at expire")
	}
}

// Both oracles use the TTL excuse only for a copy no telling covers: with
// a long lock, an uncovered note is excused; a covered one is not.
func TestRPTTLExcuseAtBothOracles(t *testing.T) {
	const note, mb, copyID = "01MW2NP9PG7T6WNZN95AZ2KPJQ", "mbx", "00000000000000000000000005"
	for _, covered := range []bool{false, true} {
		w := rpNewWorld(t, 1, false, rpModes{})
		w.sent[0] = []string{note}
		w.ttlNote[note] = true
		w.ttlAt[note] = []rpDropped{{mb: mb, id: copyID}}
		w.locks[1] = [][2]time.Time{{w.f.clk.Add(-20 * 24 * time.Hour), w.f.clk}}
		if covered {
			w.do(0, func(_ *Manager, p *Peer) { p.Keep = &RelayKeep{Told: map[string]ToldMailbox{mb: {}}} })
		}
		lost, _ := w.notesLost()
		un := w.notesUnaccounted()
		want := ""
		if covered {
			want = "note-lost@0"
		}
		if strings.Join(lost, ",") != want || strings.Join(un, ",") != want {
			t.Fatalf("covered %v: notesLost %v, notesUnaccounted %v, want %q", covered, lost, un, want)
		}
	}
}

// At a stale end a note told by a fallback is note-told even while an
// entry for it still waits in the outbox (the fallback is judged first).
func TestRPStaleEndFallbackBeforeWaiting(t *testing.T) {
	const id = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	w := rpNewWorld(t, 1, false, rpModes{})
	w.sent[0] = []string{id}
	w.f.m(0).auditRef(w.f.clk, "keep_unconfirmed", w.f.id[0], id)
	w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: NoticeUnconfirmed, Ref: id, Feed: true})
	w.f.m(0).st.Outbox = append(w.f.m(0).st.Outbox, &OutboxEntry{InnerID: id, Op: OpDeposit, NotBefore: w.f.clk.Add(time.Hour)})
	waiting := false
	for _, e := range w.f.m(0).st.Outbox {
		waiting = waiting || !e.Done && e.InnerID == id
	}
	if !waiting {
		t.Fatal("setup: the entry does not wait")
	}
	if got := strings.Join(w.notesUnaccounted(), ","); got != "note-told@0" {
		t.Fatalf("notesUnaccounted = %q, want note-told@0", got)
	}
}

// undelivered_mailbox_unknown is told as RK14 "The hold" states only at the
// hold's limit: the side ends stale, and its hold began at least HoldLimit
// before the end. Ended at the first refusal, or at a follow, it is a
// fallback: note-told, a failure.
func TestRPHeldToTheLimit(t *testing.T) {
	const id = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	for _, c := range []struct {
		name         string
		stale, over  bool
		since        time.Duration // this hold began this long before the end
		oldHold      bool          // an earlier hold's audit, a limit ago
		want         int
		wantVerdicts string
	}{
		{"at the hold's limit", true, true, HoldLimit, false, rpToldNotice, ""},
		{"a note held days after its hold began", true, true, HoldLimit + 10*24*time.Hour, false, rpToldNotice, ""},
		{"held less than the limit", true, false, HoldLimit - time.Hour, false, rpToldFallback, "note-told@0"},
		{"an older hold on record, this one not over", true, false, time.Hour, true, rpToldFallback, "note-told@0"},
		{"over, but ended before the limit", true, true, HoldLimit - time.Hour, false, rpToldFallback, "note-told@0"},
		{"not stale", false, true, HoldLimit, false, rpToldFallback, "note-told@0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.sent[0] = []string{id}
			w.do(0, func(m *Manager, p *Peer) {
				if c.oldHold {
					m.auditRef(w.f.clk.Add(-HoldLimit-24*time.Hour), "deposit_held_mailbox_unknown", p.ID, "")
				}
				m.auditRef(w.f.clk.Add(-time.Hour), "deposit_held_mailbox_unknown", p.ID, "")
				m.auditRef(w.f.clk, "undelivered_mailbox_unknown", p.ID, id)
				p.RelayHold = &RelayHold{Since: w.f.clk.Add(-c.since), Over: c.over}
				if c.stale {
					p.State = PeerStale
				}
			})
			w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: NoticeNotDelivered, Ref: id, Feed: true})
			if got := w.toldHow(0, id); got != c.want {
				t.Fatalf("toldHow = %d, want %d", got, c.want)
			}
			if got := strings.Join(w.notesUnaccounted(), ","); got != c.wantVerdicts {
				t.Fatalf("notesUnaccounted = %q, want %q", got, c.wantVerdicts)
			}
		})
	}
}

// rrDrop (the relay model's mailbox removal) books a copy dropped at T and a
// telling dropped at T, as expire does.
func TestRPRRDropBooksDrops(t *testing.T) {
	w := rpNewWorld(t, 1, false, rpModes{relayrot: true})
	const note = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	mb := w.mbox[0]
	x := w.rr.mb[mb]
	if x == nil {
		t.Fatal("setup: no relay mailbox")
	}
	past := w.f.clk.Add(-time.Second)
	w.q[x.side] = append(w.q[x.side],
		rpMsg{m: Message{MsgID: "00000000000000000000000007"}, at: past, exp: past, from: 1 - x.side, typ: "test.note", note: note, mb: mb},
		rpMsg{m: Message{MsgID: "00000000000000000000000008"}, at: past, exp: past, from: 1 - x.side, typ: peerwire.TypeRelayMailboxClosed, mb: mb})
	w.rrDrop(mb, x, w.f.clk)
	if len(w.ttlAt[note]) != 1 || w.ttlAt[note][0].mb != mb {
		t.Fatalf("the copy not booked: %v", w.ttlAt[note])
	}
	if len(w.tellDropped[x.side]) != 1 {
		t.Fatal("the telling not booked")
	}
}

// At a stale end, toldRef's window ends count as told only with the
// member's notice under the note's id (R5).
func TestRPStaleEndWindowNeedsNotice(t *testing.T) {
	const id = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	for _, c := range []struct {
		name   string
		notice bool
		want   string
	}{{"undelivered_window with its notice", true, ""}, {"undelivered_window alone", false, "note-lost@0"}} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.sent[0] = []string{id}
			w.f.m(0).auditRef(w.f.clk, "undelivered_window", w.f.id[0], id)
			if c.notice {
				w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: NoticeUnconfirmed, Ref: id, Feed: true})
			}
			if got := strings.Join(w.notesUnaccounted(), ","); got != c.want {
				t.Fatalf("notesUnaccounted = %q, want %q", got, c.want)
			}
			want := 0
			if c.notice {
				want = 1
			}
			if _, _, _, win := w.noteTally(); win != want {
				t.Fatalf("window tally %d, want %d", win, want)
			}
		})
	}
}

// The notes excused by a long lock are sorted by why the relay dropped
// them, how long the receiver's lock was and what the sender's app shows;
// an untold one is a class of its own, accepted (#33935).
func TestRPExcusedBreakdown(t *testing.T) {
	const id = "01MW2NP9PG7T6WNZN95AZ2KPJQ"
	w := rpNewWorld(t, 1, false, rpModes{})
	w.sent[0] = []string{id}
	w.ttlNote[id] = true
	drop := w.f.clk.Add(-time.Hour)
	w.ttlAt[id] = []rpDropped{{mb: "mbx", id: "00000000000000000000000009", cause: "expired", at: drop}}
	w.locks[1] = [][2]time.Time{{drop.Add(-15 * 24 * time.Hour), drop.Add(time.Hour)}} // the receiver locked over 14 days
	got := w.excusedBreakdown()
	if got["expired, lock >14d, app shows sent"] != 1 || len(got) != 1 {
		t.Fatalf("breakdown %v", got)
	}
	w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: NoticeUnconfirmed, Ref: id, Feed: true})
	if got := w.excusedBreakdown(); got["expired, lock >14d, app shows not confirmed"] != 1 {
		t.Fatalf("told: %v", got)
	}
	if !rpAccepted("lock-untold") {
		t.Fatal("lock-untold not accepted")
	}
}
