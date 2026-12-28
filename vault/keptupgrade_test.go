package vault

import (
	"testing"
	"time"
)

// The first unlock after an upgrade: P's state comes from a release
// without RK14 step 2's record (none, not begun), with M2 only in §8.2's
// dedupe. P locks for 20 days; the unlock's own write (persistState →
// prune) begins the record before §8.2 forgets M2, so Q's re-deposit of
// M2 after the telling does not run it again. Rotation off, the same.
func TestKeptUpgradeAcrossALongLock(t *testing.T) {
	defer func() { keptRecord = true }()
	for _, rot := range []bool{true, false} {
		w := rpNewWorld(t, 34002, testing.Verbose(), rpModes{relayrot: rot})
		const p, q = 0, 1
		keptRecord = false // the earlier release, until the unlock
		w.do(p, func(m *Manager, peer *Peer) {
			peer.DedupeKept, m.st.KeptBegun = nil, false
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
		w.do(p, func(m *Manager, peer *Peer) {
			if _, ok := m.st.SeenInner[peer.ID+"|"+m2]; !ok || m.st.KeptBegun || len(peer.DedupeKept) > 0 {
				t.Fatal("setup: not the earlier release's state")
			}
		})
		if rot {
			w.exec(rpAction{Op: rpRotate, A: p, B: 0}, nil)
			w.tick(p)
		}
		w.lock(p) // its write is the earlier release's
		keptRecord = true
		w.advanceLive(20 * 24 * time.Hour)
		w.open(p)
		w.do(p, func(m *Manager, peer *Peer) {
			if _, ok := m.st.SeenInner[peer.ID+"|"+m2]; ok {
				t.Fatal("setup: §8.2 still holds M2 after 20 days")
			}
			if !m.st.KeptBegun {
				t.Fatal("the unlock's write did not begin the record")
			}
			if _, ok := peer.DedupeKept[m2]; !ok {
				t.Fatalf("rotation %v: M2 forgotten at the upgrade's first write", rot)
			}
		})
		w.unlockCollect(p)
		w.quiesce()
		if got := w.f.handledIDs(p)[m2]; got != 1 {
			t.Fatalf("rotation %v: M2 handled %d times", rot, got)
		}
	}
}

// A collect is not settled while last_msg_id is below a msg_id already
// processed, which Done let go past its bound (Top): 257 processed above
// an open one, then the open one; last_msg_id reaches only the 256th.
func TestKeptNotSettledBelowTheTop(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	r := &MailboxCollect{}
	open := ulidAt(t, base)
	r.given(open, base)
	var got []string
	for i := 1; i <= collectTrack+1; i++ {
		id := ulidAt(t, base.Add(time.Duration(i)*time.Millisecond))
		r.given(id, base)
		r.processed(id)
		got = append(got, id)
	}
	r.processed(open)
	r.advance()
	if r.LastMsgID == "" || r.Top != got[collectTrack] || !aboveLast(r.LastMsgID, r.Top) {
		t.Fatalf("setup: last_msg_id %s, top %s", r.LastMsgID, r.Top)
	}
	r.settleCandidate(base.Add(time.Minute), []string{r.LastMsgID})
	if !r.Settled.IsZero() {
		t.Fatal("settled with last_msg_id below a msg_id processed")
	}
	// Once last_msg_id reaches the top, the next such collect settles.
	r.LastMsgID = r.Top
	r.settleCandidate(base.Add(2*time.Minute), got[:1])
	if r.Settled.IsZero() {
		t.Fatal("not settled at the top")
	}
}

// An id's record keeps one msg_id per mailbox, the highest, however many
// copies come; one no mailbox needs goes at housekeeping, within §8.2's
// window too.
func TestKeptOneMsgIDPerMailbox(t *testing.T) {
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	k := &KeptID{At: base}
	var top, first string
	for i := range 2000 {
		top = ulidAt(t, base.Add(time.Duration(i)*time.Millisecond))
		k.addIn("mb-a", top)
		b := ulidAt(t, base.Add(-time.Duration(i)*time.Millisecond))
		if i == 0 {
			first = b
		}
		k.addIn("mb-b", b)
	}
	if len(k.In) != 2 || k.In[0].MsgID != top || k.In[1].MsgID != first {
		t.Fatalf("%d msg_ids kept: %+v", len(k.In), k.In[:min(len(k.In), 3)])
	}
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		mb := m.st.Relay.Mailbox
		at := m.now()
		m.st.Relay.Collect.LastMsgID = ulidAt(t, at)
		p.DedupeKept = map[string]*KeptID{"x": {At: at, In: []KeptIn{{Mailbox: mb, MsgID: ulidAt(t, at.Add(-time.Second))}}}}
		m.keptTick(p, at)
		if x := p.DedupeKept["x"]; x == nil || len(x.In) != 0 {
			t.Fatalf("a msg_id at or below last_msg_id kept within §8.2's window: %+v", x)
		}
	})
}
