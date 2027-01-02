package vault

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
)

type stickyFail struct {
	store.Store
	mu    sync.Mutex
	arm   bool
	bad   map[string]bool
}

func (s *stickyFail) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	if piece(key) {
		s.mu.Lock()
		if s.arm {
			s.arm = false
			s.bad[key] = true
		}
		b := s.bad[key]
		s.mu.Unlock()
		if b {
			return "", errors.New("sticky: put failed")
		}
	}
	return s.Store.Put(ctx, key, data, ifMatch)
}

// One piece's put fails for good while another connection's piece keeps
// getting messages that land: the other's successes end neither the run
// nor the wait (§7.6.2), so the alarm and the lock come near ten minutes.
func TestPiecesOtherPieceDoesNotEndTheRun(t *testing.T) {
	r, ts, clk := timeRig(t)
	const other = "c-other"
	r.m.mu.Lock()
	r.m.opt.PiecesTestConn = pieceTestConn + "," + other
	sf := &stickyFail{Store: ts, bad: map[string]bool{}}
	r.m.opt.Store = sf
	var alarms []time.Duration
	start := clk.now()
	r.m.opt.Lifecycle = func(ev LifecycleEvent) {
		if ev.Event == "alarm.state_unsaved" {
			alarms = append(alarms, clk.now().Sub(start))
		}
	}
	body := []byte(`{"t":"x"}`)
	if err := r.m.pieceAppend(other, "01OTHER0", "in", body, r.m.now()); err != nil {
		t.Fatal(err)
	}
	sf.mu.Lock()
	sf.arm = true
	sf.mu.Unlock()
	r.write() // other's put fails for good from now on
	n := 0
	var lockedAt time.Duration
	for clk.now().Sub(start) < 3*time.Hour {
		if clk.now().Before(r.m.nextWriteTry) {
			clk.set(r.m.nextWriteTry)
		}
		n++
		_ = r.m.pieceAppend(pieceTestConn, "01MINE"+string(rune('A'+n%26))+time.Duration(n).String(), "in", body, r.m.now())
		r.m.dirty = true
		f0 := r.m.pc.failing
		aerr := r.m.pieceAppend(pieceTestConn, "01MINEX"+time.Duration(n).String(), "in", body, r.m.now())
		err := r.m.persist(context.Background(), false)
		if !f0.IsZero() && r.m.pc.failing != f0 && r.m.piecesPending() {
			t.Fatalf("at %v: the run restarted with a put still waiting (append %v)", clk.now().Sub(start), aerr)
		}
		if errors.Is(err, errPiecesRefused) || r.m.lockPending {
			lockedAt = clk.now().Sub(start)
			break
		}
		clk.add(time.Second)
	}
	r.m.mu.Unlock()
	t.Logf("locked at %v, alarms at %v", lockedAt, alarms)
	if lockedAt == 0 || lockedAt > 13*time.Minute || len(alarms) == 0 || alarms[0] > 12*time.Minute {
		t.Fatalf("a put failing for good: lock at %v, alarms %v; want both near ten minutes", lockedAt, alarms)
	}
}

// Deletes refused for a while (puts healthy): repeated unlocks' probes fill
// piece_drop to its bound, never past it; once deletes work again, the
// unlock's read completes and pieces are written again (§7.6.2).
func TestPiecesDropBoundRecovers(t *testing.T) {
	r, ts, clk := timeRig(t)
	relock := func() {
		r.m.Crash()
		m, _, err := r.f.unlock(testPIN, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		m.now = clk.now
		m.opt.Store = ts
		m.mu.Unlock()
		r.m = m
	}
	ts.mu.Lock()
	ts.delFail = true
	ts.mu.Unlock()
	r.m.mu.Lock()
	ps := r.m.st.Pieces
	ctx := context.Background()
	for len(ps.Drop) < pieceDropMax-pieceDropRoom-1 {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: r.m.now()})
	}
	r.write()
	r.m.mu.Unlock()
	for i := 0; i < 60; i++ {
		relock()
		r.m.mu.Lock()
		r.write()
		r.write()
		n := len(r.m.st.Pieces.Drop)
		r.m.mu.Unlock()
		clk.add(time.Minute)
		if n > pieceDropMax {
			t.Fatalf("unlock %d: %d drops, past the bound", i, n)
		}
	}
	ts.mu.Lock()
	ts.delFail = false
	ts.mu.Unlock()
	relock()
	r.m.mu.Lock()
	for i := 0; i < 100; i++ {
		r.write()
		clk.add(time.Minute)
	}
	stuck := !r.m.pc.poolDone || !r.m.pc.probed
	r.m.mu.Unlock()
	if stuck {
		t.Fatal("stuck for good: the unlock's read or the probe never completes")
	}
	if _, err := r.send(1); err != nil {
		t.Fatalf("no piece written once deletes work again: %v", err)
	}
}
