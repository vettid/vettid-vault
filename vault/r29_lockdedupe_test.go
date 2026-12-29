package vault

import (
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// The RK14 lock case: P processes a note M2 from its mailbox
// while an earlier message M1 is still open, so last_msg_id stays below
// M1 and M2 is above it. P rotates its relay key and locks within a
// minute, and unlocks more than 16 days later, after the old mailbox's
// stop (anchor + 13 days). The telling's dedupe holds only the ids §8.2
// still remembers, so Q's re-deposit of M2 (RK14 step 5, a fresh ts) must
// still not be run a second time.
//
// M1 is a relay.token.issued from Q whose token names a mailbox P does not
// know: rule T defers it (openRuleT), so it is held, and given again by the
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

// The retry case: Q's deposit of the note X is stored as
// mA but its answer is lost. P processes mA, so last_msg_id passes it and
// nothing is open. P rotates its relay key and locks; Q's retry lands in
// the old mailbox as mB, above last_msg_id, and Q keeps X under mB. P
// unlocks more than 16 days later, after the stop: the telling covers mB,
// and Q's re-deposit of X must still not run it a second time.
func TestRK14RetryPastDedupeRunsOnce(t *testing.T) {
	w := rpNewWorld(t, 33805, testing.Verbose(), rpModes{relayrot: true, lost: true})
	const p, q = 0, 1
	w.fail[q] = 1 // Q's next deposit: stored, its answer lost
	w.exec(rpAction{Op: rpSend, A: q}, nil)
	x := w.sent[q][0]
	w.pullBoth()
	w.collect(p, 32, false, false, nil)
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("setup: X handled %d times", got)
	}
	w.exec(rpAction{Op: rpRotate, A: p, B: 0}, nil)
	w.tick(p)
	w.collect(p, 32, false, false, nil)
	w.lock(p)
	// Q retries X before it collects P's update (a retry comes seconds
	// after a lost answer; the follow at Q's next collect): the retry
	// lands in P's old mailbox as mB.
	landed := false
	for i := 0; i < 48*60 && !landed; i++ {
		w.do(q, func(_ *Manager, peer *Peer) {
			if peer.Keep != nil {
				for _, k := range peer.Keep.Entries {
					landed = landed || k.InnerID == x
				}
			}
		})
		if !landed {
			w.f.advance(time.Minute)
			w.pull(q)
		}
	}
	if !landed {
		t.Fatal("setup: Q's retry never landed")
	}
	w.advanceLive(20 * 24 * time.Hour)
	w.open(p)
	w.unlockCollect(p)
	oldLast := ""
	w.do(p, func(m *Manager, _ *Peer) { oldLast = m.st.Relay.Old[0].Collect.LastMsgID })
	w.do(p, func(m *Manager, _ *Peer) {
		o := m.st.Relay.Old[0].Collect
		if o.Stopped.IsZero() || o.LastMsgID == "" {
			t.Fatalf("setup: stop %v, last_msg_id %q", o.Stopped, o.LastMsgID)
		}
	})
	w.do(q, func(_ *Manager, peer *Peer) {
		for _, k := range peer.Keep.Entries {
			if k.InnerID == x && !msgIDBefore(oldLast, k.MsgID) {
				t.Fatalf("setup: X kept under %s, not above last_msg_id %s", k.MsgID, oldLast)
			}
		}
	})
	w.quiesce()
	w.dumpAudit()
	for _, l := range w.trace {
		t.Log(l)
	}
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("X handled %d times", got)
	}
}

// A lost answer, then mailbox_unknown: Q's deposit of the note X is stored as mA but its
// answer is lost, and Q locks before its retry. P processes mA, rotates
// its relay key and goes on collecting; the relay ends the old mailbox.
// Q unlocks on day 15: its retry meets mailbox_unknown, which shows only
// that this attempt was never stored, and the deposit is held, then
// re-addressed at Q's follow. P, locked over day 16, must still not run X
// a second time.
func TestRK14UnknownAfterLostAnswerRunsOnce(t *testing.T) {
	t.Run("both", func(t *testing.T) { rk14UnknownAfterLostAnswer(t) })
	// Q's rule alone: the tried deposit keeps its ts through mailbox_unknown
	// and its re-address, so P refuses the late copy for its ts, whatever
	// its dedupe still holds.
	t.Run("q-alone", func(t *testing.T) {
		keptRecord = false
		defer func() { keptRecord = true }()
		rk14UnknownAfterLostAnswer(t)
	})
}

func rk14UnknownAfterLostAnswer(t *testing.T) {
	w := rpNewWorld(t, 33805, testing.Verbose(), rpModes{relayrot: true, lost: true})
	const p, q = 0, 1
	w.fail[q] = 1
	w.exec(rpAction{Op: rpSend, A: q}, nil)
	x := w.sent[q][0]
	w.pullBoth()
	w.lock(q)
	w.collect(p, 32, false, false, nil)
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("setup: X handled %d times", got)
	}
	w.exec(rpAction{Op: rpRotate, A: p, B: 0}, nil)
	w.tick(p)
	w.collect(p, 32, false, false, nil)
	// P locks on day 14.5; Q unlocks on day 15, after the relay ended
	// the old mailbox and within X's 16 days, so its retry meets
	// mailbox_unknown and X is re-addressed at Q's follow; P unlocks on
	// day 17, past §8.2's 16 days.
	w.advanceLive(14*24*time.Hour + 12*time.Hour)
	w.lock(p)
	w.advanceLive(12 * time.Hour)
	w.open(q)
	w.unlockCollect(q)
	w.advanceLive(2 * 24 * time.Hour)
	w.open(p)
	w.unlockCollect(p)
	w.quiesce()
	w.dumpAudit()
	for _, l := range w.trace {
		t.Log(l)
	}
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("X handled %d times", got)
	}
}

// The expired retry: Q's deposit of the note X is stored
// as mA but its answer is lost; P processes mA and locks. Q's retry gets
// a 201 as mB in P's mailbox, and the relay drops it at its retention,
// never collected. P unlocks on day 17 and its collects of the mailbox
// are empty; it then rotates away from it, and after the stop the
// telling's last_msg_id is mA: Q deposits X again, and it must still not
// run a second time.
func TestRK14ExpiredRetryPastDedupeRunsOnce(t *testing.T) {
	w := rpNewWorld(t, 33805, testing.Verbose(), rpModes{relayrot: true, lost: true})
	const p, q = 0, 1
	w.fail[q] = 1
	w.exec(rpAction{Op: rpSend, A: q}, nil)
	x := w.sent[q][0]
	w.pullBoth()
	w.collect(p, 32, false, false, nil)
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("setup: X handled %d times", got)
	}
	w.lock(p)
	w.advanceLive(17 * 24 * time.Hour) // Q retries; the relay drops mB unseen
	w.do(q, func(_ *Manager, peer *Peer) {
		kept := false
		for _, k := range peer.Keep.Entries {
			kept = kept || k.InnerID == x
		}
		if !kept {
			t.Fatal("setup: Q keeps no retry of X")
		}
	})
	w.open(p)
	w.unlockCollect(p)
	w.collect(p, 32, false, false, nil) // empty
	w.exec(rpAction{Op: rpRotate, A: p, B: 0}, nil)
	w.tick(p)
	w.quiesce()
	w.dumpAudit()
	for _, l := range w.trace {
		t.Log(l)
	}
	if got := w.f.handledIDs(p)[x]; got != 1 {
		t.Fatalf("X handled %d times", got)
	}
}

// (0.100.32, rule (c)) Through the real dispatch with a real sealed copy:
// side 0's note reaches side 1 and is run, but side 0 never gets the
// answer, and its retry meets mailbox_unknown and is held. Re-addressed
// on day 15 it keeps its ts; side 1 collects it on day 17, when its
// dedupe no longer holds the id, and refuses it for its ts. A copy sealed
// with a fresh ts (the rule before) would run a second time.
func TestRK14TriedReaddressRefusedForItsTS(t *testing.T) {
	for _, keepTried := range []bool{true, false} {
		f := newR29Fx(t)
		f.longTokens()
		e, in := f.waitingNote(0, "tried-x")
		id := in.ID
		f.release(0)
		f.settle()
		if n := f.arrived(1, "tried-x"); n != 1 {
			t.Fatalf("setup: arrived %d times", n)
		}
		f.advance(15 * 24 * time.Hour)
		f.do(0, func(m *Manager, p *Peer) {
			// Its answer was lost, and its retry met mailbox_unknown: held,
			// tried; then the follow re-addresses it.
			if !slices.Contains(m.st.Outbox, e) {
				m.st.Outbox = append(m.st.Outbox, e)
			}
			e.Done, e.Tried, e.RelayHeld = false, keepTried, true
			m.readdress(p, e, true, f.clk)
			m.sealHeld(p)
			if e.Held != nil || len(e.Payload) == 0 {
				t.Fatal("setup: not sealed again")
			}
		})
		f.advance(2 * 24 * time.Hour)
		f.do(1, func(m *Manager, p *Peer) {
			m.prune()          // §8.2 forgets the first copy
			p.DedupeKept = nil // and the dedupe after a telling has ended
			p.TellDedupe = nil
		})
		f.deliver(0, 1, kAny)
		want := 1
		if !keepTried {
			want = 2
		}
		if n := f.arrived(1, "tried-x"); n != want {
			t.Fatalf("keep tried %v: arrived %d times, want %d", keepTried, n, want)
		}
		if keepTried && !f.auditedRef(1, "stale_or_future", id) {
			t.Fatal("not refused for its ts")
		}
	}
}
