package vault

import (
	"bytes"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// §3.4.2 RK7 (owner decision a, GC #26996): the rest of handleRekeyInit's
// drops after Tables A and B also count as accepted, as the replayed,
// crossing-pending and non-current-epoch drops do (rk7drops_test.go).
// Each row's rekey hs.init comes from side 1's later relay key K', and is
// dropped without an answer; its RK7 record sits under the message's own
// epoch and closes K's pass under it.
//
// Not rows: AcceptRekey's own error return (rekey_rejected), which is
// not reached after a passed precheck (see its comment in handleRekeyInit),
// and the answer's Export error, which a Responder Respond has just
// returned never gives (it fails only once the Responder is done).
func TestRK7OtherRekeyInitDropsClose(t *testing.T) {
	rows := []struct {
		name, audit string
		// init readies side 0 and takes side 1's rekey hs.init.
		init func(f *r29Fx) Message
		// arm readies side 0 once it follows K', just before the hs.init
		// is processed; it returns what undoes it, or nil.
		arm func(f *r29Fx) func()
	}{
		{name: "a crossing rekey with the higher th1", init: func(f *r29Fx) Message {
			// Side 0's own rekey, its hs.init not delivered, and side 1's with a higher th1. Each of side 1's tries
			// is higher with probability 1 − ours, so a side 0 that drew a high th1 starts its rekey again rather
			// than wait on side 1: the setup then fails with probability about (1/9)^16, not 1/65.
			for range 16 {
				f.rekey(0)
				ours, ok := f.ownRekeyTh1()
				if !ok {
					f.t.Fatal("setup: side 0 has no open rekey")
				}
				for range 8 {
					theirs := f.rk7Init(f.clk)
					msg := f.rkTake(kHSInit, "rk-0900")
					if handshake.SimultaneousRekeyWinner(ours, theirs) {
						return msg
					}
				}
				f.abandonOwnRekey()
			}
			f.t.Fatal("setup: no rekey hs.init from side 1 with a th1 higher than side 0's")
			return Message{}
		}},
		{name: "undepositable", audit: "rekey_undepositable", arm: func(f *r29Fx) func() {
			f.do(0, func(_ *Manager, p *Peer) { p.Standing.Exp = f.clk.Add(-time.Minute) })
			return nil
		}},
		{name: "replaced by a reconnect", audit: "rekey_replaced_by_reconnect", arm: func(f *r29Fx) func() {
			// A reconnect naming another epoch than the current one (as
			// after a demotion, or by strict F1) is open.
			named := bytes.Repeat([]byte{0x5e}, 16)
			f.do(0, func(m *Manager, p *Peer) {
				if og := m.startReconnectCtx(p, named, f.clk); og == nil || !bytes.Equal(og.Named, named) {
					f.t.Fatal("setup: no reconnect naming another epoch")
				}
			})
			return nil
		}},
		{name: "refused by Respond", audit: "rekey_refused", arm: func(f *r29Fx) func() {
			// Any error of Respond's: here the pending hs.init is spent
			// before it is answered.
			testPendingInitHook = func(pi *handshake.PendingInit) { pi.Discard() }
			return func() { testPendingInitHook = nil }
		}},
	}
	kp := rkPub(rkKey(0xa7))
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			f := newR29Fx(t)
			f.longTokens()
			id := f.m(0).sessions[f.id[0]].Current().ID()
			var msg Message
			if r.init != nil {
				msg = r.init(f)
			} else {
				f.rk7Init(f.clk)
				msg = f.rkTake(kHSInit, "rk-0900")
			}
			f.rk7FromK1(&msg)
			if r.arm != nil {
				if undo := r.arm(f); undo != nil {
					defer undo()
				}
			}
			if f.rk7Closes(id[:], f.pk(1)) {
				t.Fatal("setup: K's pass is already closed")
			}
			n, a, rk := f.answerCount(0), f.auditCount(0, r.audit), f.rekeyAudits(0)
			f.process(0, msg)
			if r.audit != "" && f.auditCount(0, r.audit) != a+1 {
				t.Fatalf("setup: the rekey hs.init from K' was not dropped %s", r.audit)
			}
			if r.audit == "" {
				if _, ok := f.ownRekeyTh1(); !ok || f.rekeyAudits(0) != rk {
					t.Fatal("setup: side 0's lower-th1 rekey did not win the crossing silently")
				}
			}
			if f.answerCount(0) != n {
				t.Fatal("setup: side 0 answered the rekey hs.init from K'")
			}
			if !f.rk7Recorded(id[:], kp) || !f.rk7Closes(id[:], f.pk(1)) {
				t.Fatal("the dropped rekey hs.init from K' did not close K's pass under its epoch")
			}
		})
	}
}

// abandonOwnRekey abandons side 0's open rekey toward side 1 (its hs.init not sent), so that another can start.
func (f *r29Fx) abandonOwnRekey() {
	f.t.Helper()
	f.do(0, func(m *Manager, p *Peer) {
		for _, id := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[id]; og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey {
				m.abandonOutgoing(id, f.clk)
			}
		}
	})
	if _, ok := f.ownRekeyTh1(); ok {
		f.t.Fatal("setup: side 0's rekey was not abandoned")
	}
}

// ownRekeyTh1 is the th1 of side 0's open rekey toward side 1.
func (f *r29Fx) ownRekeyTh1() (th1 [32]byte, ok bool) {
	for _, og := range f.m(0).st.Outgoing {
		if og.New == nil && og.PeerID == f.id[0] && og.Purpose == handshake.PurposeRekey && len(og.Th1) == 32 {
			copy(th1[:], og.Th1)
			return th1, true
		}
	}
	return th1, false
}

// rekeyAudits counts side s's audit records of a rekey hs.init's drops.
func (f *r29Fx) rekeyAudits(s int) int {
	n := 0
	for _, a := range f.m(s).st.Audit {
		if len(a.Event) > 6 && a.Event[:6] == "rekey_" {
			n++
		}
	}
	return n
}
