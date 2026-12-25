package vault

import (
	"math/rand/v2"
	"testing"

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

// With relay rotation a telling is marshalled, sent and accepted: plain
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

// toldAny: each way a sender's member is told, under the note's own id,
// that it may not have been delivered (the notice and its audit); nothing
// else counts.
func TestRPToldAny(t *testing.T) {
	const id, other = "01MW2NP9PG7T6WNZN95AZ2KPJQ", "01MW2NP9PG7T6WNZN95AZ2KPJR"
	const unconf, notDel = NoticeUnconfirmed, NoticeNotDelivered
	for _, c := range []struct {
		name, event, ref, notice, noticeRef string
		want                                bool
	}{
		{"RK14 step 6", "keep_unconfirmed", id, unconf, id, true},
		{"§8.3 case 6", "undelivered_stale", id, notDel, id, true},
		{"§8.3 case 9", "undelivered_key_gone", id, notDel, id, true},
		{"§8.3 mailbox_unknown", "undelivered_mailbox_unknown", id, notDel, id, true},
		{"past 16 days: toldRef's alone", "undelivered_window", id, notDel, id, false},
		{"audit with no notice", "keep_unconfirmed", id, "", "", false},
		{"notice with no audit", "redeposit", id, unconf, id, false},
		{"another note's audit", "keep_unconfirmed", other, unconf, id, false},
		{"another note's notice", "keep_unconfirmed", id, unconf, other, false},
		{"unconfirmed_late: toldRef's", "unconfirmed_late", id, unconf, id, false},
		{"another notice kind", "keep_unconfirmed", id, "connection.stale", id, false},
		{"§8.3 removed", "undelivered_removed", id, notDel, id, true},
		{"unreadable: a re-seal fault's end", "undelivered_unreadable", id, notDel, id, false},
		{"refused", "undelivered_refused", id, notDel, id, false},
		{"keep_unconfirmed with not_delivered", "keep_unconfirmed", id, notDel, id, false},
		{"undelivered_stale with delivery_unconfirmed", "undelivered_stale", id, unconf, id, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.f.m(0).auditRef(w.f.clk, c.event, w.f.id[0], c.ref)
			if c.notice != "" {
				w.f.sink[0].got = append(w.f.sink[0].got, Activity{Kind: c.notice, Ref: c.noticeRef, Feed: true})
			}
			if got := w.toldAny(0, id); got != c.want {
				t.Fatalf("toldAny = %v, want %v", got, c.want)
			}
			if w.toldAny(1, id) {
				t.Fatal("the other side's audit and notice count")
			}
		})
	}
}
