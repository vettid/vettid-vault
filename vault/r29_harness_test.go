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
// unlock drain completes. Plain seed 2237194884017522496's rotating side
// had nothing queued and never completed it, so S1's end was never judged.
func TestRPQuietPhaseEmptyPoll(t *testing.T) {
	w := rpRunWorld(t, 2237194884017522496, 40, false, rpModes{relayrot: true})
	for s := 0; s < 2; s++ {
		if !w.f.m(s).unlockDrain {
			t.Fatalf("side %d's unlock drain never completed", s)
		}
	}
}

// toldAny: each way a sender tells its member, by the note's own id, that
// it may not have been delivered; nothing else counts.
func TestRPToldAny(t *testing.T) {
	const id, other = "01MW2NP9PG7T6WNZN95AZ2KPJQ", "01MW2NP9PG7T6WNZN95AZ2KPJR"
	for _, c := range []struct {
		event, ref string
		want       bool
	}{
		{"keep_unconfirmed", id, true},     // RK14 step 6
		{"undelivered_window", id, true},   // §8.3 case 1
		{"undelivered_stale", id, true},    // §8.3 case 6
		{"undelivered_key_gone", id, true}, // §8.3 case 9
		{"undelivered_mailbox_unknown", id, true},
		{"keep_unconfirmed", other, false}, // another note
		{"unconfirmed_late", id, false},    // toldRef's, with the peer's refusal
		{"redeposit", id, false},           // not a notice
		{"keep_unconfirmed", "", false},    // a drop record's telling names its record
		{"telling_unsendable", "", false},
	} {
		t.Run(c.event+"/"+c.ref, func(t *testing.T) {
			w := rpNewWorld(t, 1, false, rpModes{})
			w.f.m(0).auditRef(w.f.clk, c.event, w.f.id[0], c.ref)
			if got := w.toldAny(0, id); got != c.want {
				t.Fatalf("toldAny after %s ref %q = %v, want %v", c.event, c.ref, got, c.want)
			}
			if w.toldAny(1, id) {
				t.Fatal("the other side's audit counts")
			}
		})
	}
}
