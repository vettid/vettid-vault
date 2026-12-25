package vault

import (
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// The RK14 lock case (GC #33805): P processes a note M2 from its mailbox
// while an earlier message M1 is still open, so last_msg_id stays below
// M1 and M2 is above it. P rotates its relay key and locks within a
// minute, and unlocks more than 16 days later, after the old mailbox's
// stop (anchor + 13 days). The telling's dedupe holds only the ids §8.2
// still remembers, so Q's re-deposit of M2 (RK14 step 5, a fresh ts) must
// still not be run a second time.
//
// M1 is a relay.token.issued from Q whose token names a mailbox P does not
// know: rule T defers it (deferAck), so it is held, and given again by the
// relay every visibility timeout (60 s in the relay model).
// Rule T defers it for at most two visibility timeouts, so P must lock
// within that time, before a redelivery processes M1.
func TestRK14LockPastDedupeRunsOnce(t *testing.T) {
	w := rpNewWorld(t, 33805, testing.Verbose(), rpModes{relayrot: true})
	const p, q = 0, 1
	// Q sends M1 (deferred at P), then the note M2.
	w.do(q, func(m *Manager, peer *Peer) {
		k := rkKey(0x5a) // a relay key Q never announced
		tok := rkTokAt(t, k, w.pub[p], "https://relay.example.org", w.f.clk.Add(-time.Minute), w.f.clk.Add(25*24*time.Hour))
		if m.sendTo(peer, tokenIssuedType, peerwire.TokenIssuedBody(TokStanding, tok), w.f.clk) == "" {
			t.Fatal("setup: M1 not sent")
		}
	})
	w.exec(rpAction{Op: rpSend, A: q}, nil)
	if len(w.sent[q]) != 1 {
		t.Fatal("setup: M2 not sent")
	}
	m2 := w.sent[q][0]
	w.pullBoth()
	w.collect(p, 32, false, false, nil)
	if got := w.f.handledIDs(p)[m2]; got != 1 {
		t.Fatalf("setup: M2 handled %d times", got)
	}
	w.do(p, func(m *Manager, _ *Peer) {
		if len(m.st.Deferred) != 1 || len(m.st.Relay.Collect.Unprocessed) != 1 {
			t.Fatalf("setup: M1 not open (deferred %d, unprocessed %v)", len(m.st.Deferred), m.st.Relay.Collect.Unprocessed)
		}
	})
	// P rotates its relay key and locks within a minute.
	w.exec(rpAction{Op: rpRotate, A: p, B: 0}, nil)
	w.tick(p) // the rotation's relay calls
	w.collect(p, 32, false, false, nil)
	w.do(p, func(m *Manager, _ *Peer) {
		if len(m.st.Relay.Old) != 1 || len(m.st.Relay.Old[0].Collect.Unprocessed) != 1 {
			t.Fatalf("setup: no old mailbox with M1 open: %d old", len(m.st.Relay.Old))
		}
	})
	w.lock(p)
	// Q goes on collecting; P unlocks 20 days later.
	w.advanceLive(20 * 24 * time.Hour)
	w.open(p)
	// The unlock's own write (persistState → prune) has forgotten M2 in
	// §8.2, before the collector records the stop: M1 is still open.
	w.do(p, func(m *Manager, peer *Peer) {
		if _, ok := m.st.SeenInner[peer.ID+"|"+m2]; ok {
			t.Fatal("setup: §8.2 still remembers M2 at the unlock")
		}
		o := m.st.Relay.Old[0].Collect
		if !o.Stopped.IsZero() || len(o.Unprocessed) != 1 {
			t.Fatalf("setup: stop %v, open %v at the unlock", o.Stopped, o.Unprocessed)
		}
	})
	w.unlockCollect(p)
	w.do(p, func(m *Manager, peer *Peer) {
		o := m.st.Relay.Old[0].Collect
		if o.Stopped.IsZero() || o.LastMsgID != "" && !msgIDBefore(o.LastMsgID, o.Unprocessed[0]) {
			t.Fatalf("setup: stop %v, last_msg_id %q, open %v", o.Stopped, o.LastMsgID, o.Unprocessed)
		}
		for _, h := range peer.TellDedupe {
			if slices.Contains(h.IDs, m2) {
				t.Fatal("setup: the telling's dedupe holds M2")
			}
		}
	})
	w.quiesce()
	w.dumpAudit()
	for _, l := range w.trace {
		t.Log(l)
	}
	if got := w.f.handledIDs(p)[m2]; got != 1 {
		t.Fatalf("M2 handled %d times", got)
	}
}
