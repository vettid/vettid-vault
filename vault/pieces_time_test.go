package vault

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/piecewire"
)

// pieceClock is a vault clock the store moves: a call that takes time
// moves it by that much.
type pieceClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *pieceClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *pieceClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}
func (c *pieceClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

// timeStore gives the pieces' store calls time (§7.6.2 "what can go
// wrong"): each piece put, read and delete takes its delay on the vault's
// clock, and then fails if set (a store that hangs until its timeout). The
// state's own writes take no time and don't fail.
type timeStore struct {
	store.Store
	clk                        *pieceClock
	mu                         sync.Mutex
	putDelay, getDelay, delDel time.Duration
	putFail, delFail           bool
	headerFail                 bool   // the header's writes fail
	failDel                    string // a key whose delete always fails
	puts, gets, dels           int
}

func piece(key string) bool { return strings.Contains(key, "/att/p") }

func (s *timeStore) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	if !piece(key) {
		s.mu.Lock()
		hf := s.headerFail && strings.Contains(key, "/header/")
		s.mu.Unlock()
		if hf {
			return "", errors.New("timeStore: header write failed")
		}
		return s.Store.Put(ctx, key, data, ifMatch)
	}
	s.mu.Lock()
	s.puts++
	d, fail := s.putDelay, s.putFail
	s.mu.Unlock()
	s.clk.add(d)
	if fail {
		return "", errors.New("timeStore: put timed out")
	}
	return s.Store.Put(ctx, key, data, ifMatch)
}

func (s *timeStore) Get(ctx context.Context, key string) ([]byte, store.Version, error) {
	if !piece(key) {
		return s.Store.Get(ctx, key)
	}
	s.mu.Lock()
	s.gets++
	d := s.getDelay
	s.mu.Unlock()
	s.clk.add(d)
	return s.Store.Get(ctx, key)
}

func (s *timeStore) Delete(ctx context.Context, key string, ifMatch store.Version) error {
	if !piece(key) {
		return s.Store.Delete(ctx, key, ifMatch)
	}
	s.mu.Lock()
	s.dels++
	d, fail := s.delDel, s.delFail || key == s.failDel
	s.mu.Unlock()
	s.clk.add(d)
	if fail {
		return errors.New("timeStore: delete failed")
	}
	return s.Store.Delete(ctx, key, ifMatch)
}

// timeRig is a ready piece rig on a clock the store moves.
func timeRig(t *testing.T) (*pieceRig, *timeStore, *pieceClock) {
	t.Helper()
	r := rigReady(t)
	clk := &pieceClock{}
	r.m.mu.Lock()
	clk.set(r.m.now())
	r.m.now = clk.now
	ts := &timeStore{Store: r.m.opt.Store, clk: clk}
	r.m.opt.Store = ts
	r.m.mu.Unlock()
	return r, ts, clk
}

// batches writes as the batch loop does, with its real back-off (a write
// isn't tried before nextWriteTry), for up to limit on the vault's clock.
// It reports when the vault asked to lock (zero: never) and the alarms.
func batches(t *testing.T, r *pieceRig, clk *pieceClock, limit time.Duration) (lockedAt time.Duration, alarms []time.Duration) {
	t.Helper()
	start := clk.now()
	r.m.mu.Lock()
	r.m.opt.Lifecycle = func(ev LifecycleEvent) {
		if ev.Event == "alarm.state_unsaved" {
			alarms = append(alarms, clk.now().Sub(start))
		}
	}
	r.m.mu.Unlock()
	for clk.now().Sub(start) < limit {
		r.m.mu.Lock()
		if r.m.unsavedFails > 0 && clk.now().Before(r.m.nextWriteTry) && !r.m.lockPending {
			clk.set(r.m.nextWriteTry) // the batch waits its back-off
			r.m.mu.Unlock()
			continue
		}
		r.m.dirty = true
		_ = r.m.persist(context.Background(), false)
		locked := r.m.lockPending
		r.m.mu.Unlock()
		if locked {
			return clk.now().Sub(start), alarms
		}
		clk.add(time.Second) // the next batch
	}
	return 0, alarms
}

// A store that hangs (each piece put takes its timeout and fails) is
// refused for good and locks the vault, measured from the end of each
// failed try: the count goes on, however long a try takes. One alarm, at
// ten minutes of waiting at the latest.
func TestPiecesHangingStoreLocks(t *testing.T) {
	for _, hang := range []time.Duration{0, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute} {
		r, ts, clk := timeRig(t)
		if _, err := r.send(1); err != nil {
			t.Fatal(err)
		}
		ts.mu.Lock()
		ts.putDelay, ts.putFail = hang, true
		ts.mu.Unlock()
		ts.mu.Lock()
		p0 := ts.puts
		ts.mu.Unlock()
		lockedAt, alarms := batches(t, r, clk, 6*time.Hour)
		ts.mu.Lock()
		tries := ts.puts - p0
		ts.mu.Unlock()
		if tries < pieceRefusedTries {
			t.Fatalf("hang %v: locked after %d tries, want at least %d", hang, tries, pieceRefusedTries)
		}
		if lockedAt == 0 || lockedAt > 30*time.Minute+5*hang {
			t.Fatalf("hang %v: locked at %v, want within half an hour and five tries", hang, lockedAt)
		}
		if len(alarms) != 1 || alarms[0] > pieceRefusedAfter+2*hang+2*time.Minute {
			t.Fatalf("hang %v: alarms at %v, want one by ten minutes of waiting", hang, alarms)
		}
		if lockedAt < pieceRefusedAfter {
			t.Fatalf("hang %v: locked after %v, before ten minutes of failures", hang, lockedAt)
		}
	}
}

// A slow store that answers is no fault: nothing locks, no alarm, and the
// message's write is stored.
func TestPiecesSlowStoreGoesOn(t *testing.T) {
	r, ts, clk := timeRig(t)
	ts.mu.Lock()
	ts.putDelay, ts.getDelay, ts.delDel = 50*time.Second, 20*time.Second, 20*time.Second
	ts.mu.Unlock()
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	lockedAt, alarms := batches(t, r, clk, time.Hour)
	r.m.mu.Lock()
	behind := r.m.stateBehind
	r.m.mu.Unlock()
	if lockedAt != 0 || len(alarms) != 0 || behind {
		t.Fatalf("a slow store: locked at %v, alarms %v, behind %v", lockedAt, alarms, behind)
	}
}

// Slow and failing, with a success between: the success ends the run, and
// the count starts again (failing is reset by a success).
func TestPiecesSuccessEndsTheRun(t *testing.T) {
	r, ts, clk := timeRig(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	ts.mu.Lock()
	ts.putDelay, ts.putFail = time.Minute, true
	ts.mu.Unlock()
	if at, _ := batches(t, r, clk, 8*time.Minute); at != 0 {
		t.Fatalf("locked at %v, before ten minutes", at)
	}
	ts.mu.Lock()
	ts.putFail = false
	ts.mu.Unlock()
	// Until the waiting put lands (its back-off, at most a minute and a
	// quarter): the next failures then begin well within the gap (pieceFailGap) of the
	// last one, so only the success can end the run.
	for i := 0; ; i++ {
		r.m.mu.Lock()
		waiting := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0].pending != nil
		r.m.mu.Unlock()
		if !waiting {
			break
		}
		if i > 200 {
			t.Fatal("the put never landed with the store answering")
		}
		if at, _ := batches(t, r, clk, time.Second); at != 0 {
			t.Fatalf("locked at %v with the store answering", at)
		}
	}
	r.m.mu.Lock()
	gap := clk.now().Sub(r.m.pc.lastFail)
	r.m.mu.Unlock()
	if gap >= pieceFailGap {
		t.Fatalf("setup: %v since the last failure, the gap alone would end the run", gap)
	}
	if _, err := r.send(2); err != nil {
		t.Fatal(err)
	}
	ts.mu.Lock()
	ts.putFail = true
	ts.mu.Unlock()
	if at, _ := batches(t, r, clk, 8*time.Minute); at != 0 {
		t.Fatalf("locked at %v: the run before the success still counted", at)
	}
}

// The delete pass's time (§7.6.2): 5 seconds on the vault's clock and the
// call under way, whatever the store does with the context.
func TestPiecesDeletePassTime(t *testing.T) {
	r, ts, clk := timeRig(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	ctx := context.Background()
	for range 10 {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: clk.now()})
	}
	ts.mu.Lock()
	ts.delDel = 2 * time.Second
	ts.mu.Unlock()
	r.m.pieceDeletes(ctx, ps, clk.now())
	ts.mu.Lock()
	dels := ts.dels
	ts.mu.Unlock()
	if dels != 3 {
		t.Fatalf("%d deletes in a pass of 2-second calls, want 3 (0, 2 and 4 seconds in)", dels)
	}
}

// One delete that always fails holds back no other (§7.6.2): the next pass
// starts behind it, and every other drop is deleted.
func TestPiecesFailingDeleteHoldsBackNoOther(t *testing.T) {
	r, ts, _ := timeRig(t)
	r.m.mu.Lock()
	ps := r.m.st.Pieces
	ctx := context.Background()
	var names [][]byte
	for range 40 {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: r.m.now()})
		names = append(names, name)
	}
	ts.mu.Lock()
	ts.failDel = pieceKey(r, names[0])
	ts.mu.Unlock()
	for range 4 {
		r.write()
	}
	left := 0
	for _, d := range ps.Drop {
		for _, n := range names[1:] {
			if string(d.Name) == string(n) {
				left++
			}
		}
	}
	r.m.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d drops still listed behind the one that always fails", left)
	}
}

// When the drop bound stops the intake, the host hears of it once, and
// again only after the list has moved.
func TestPiecesDropBoundAlarm(t *testing.T) {
	r, ts, _ := timeRig(t)
	alarms := 0
	r.m.mu.Lock()
	r.m.opt.Lifecycle = func(ev LifecycleEvent) {
		if ev.Event == "alarm.state_unsaved" {
			alarms++
		}
	}
	ps := r.m.st.Pieces
	ctx := context.Background()
	for len(ps.Drop) < pieceDropMax-pieceDropRoom {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: r.m.now()})
	}
	r.m.mu.Unlock()
	ts.mu.Lock()
	ts.delFail = true
	ts.mu.Unlock()
	for i := range 3 {
		if _, err := r.send(i); !errors.Is(err, errPieceNoName) {
			t.Fatalf("send %d at the bound: %v, want no name", i, err)
		}
	}
	if alarms != 1 {
		t.Fatalf("%d alarms while the bound stops the intake, want 1", alarms)
	}
	ts.mu.Lock()
	ts.delFail = false
	ts.mu.Unlock()
	r.m.mu.Lock()
	r.write() // the list moves
	r.m.mu.Unlock()
	if alarms != 1 {
		t.Fatalf("%d alarms after the list moved, want still 1", alarms)
	}
	ts.mu.Lock()
	ts.delFail = true
	ts.mu.Unlock()
	r.m.mu.Lock()
	for len(ps.Drop) < pieceDropMax-pieceDropRoom {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: r.m.now()})
	}
	r.m.mu.Unlock()
	if _, err := r.send(9); !errors.Is(err, errPieceNoName) {
		t.Fatalf("send at the bound again: %v", err)
	}
	if alarms != 2 {
		t.Fatalf("%d alarms after the list moved and stopped again, want 2", alarms)
	}
}

// piece_drop stays within its bound (§7.6.2): many unlocks and failing
// probes, with every delete failing, add nothing past it; and on a healthy
// store many unlocks a day don't stop the intake.
func TestPiecesDropBoundHolds(t *testing.T) {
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
	for i := range 200 {
		relock()
		r.m.mu.Lock()
		r.write()
		r.write()
		n := len(r.m.st.Pieces.Drop)
		r.m.mu.Unlock()
		if n > 2 {
			t.Fatalf("unlock %d on a healthy store: %d drops listed", i, n)
		}
		clk.add(time.Minute)
	}
	if _, err := r.send(1); err != nil {
		t.Fatalf("after 200 unlocks: %v", err)
	}
	ts.mu.Lock()
	ts.delFail, ts.putFail = true, true
	ts.mu.Unlock()
	for i := range 300 {
		relock()
		for range 3 {
			r.m.mu.Lock()
			r.write()
			n := len(r.m.st.Pieces.Drop)
			r.m.mu.Unlock()
			if n > pieceDropMax {
				t.Fatalf("unlock %d with a failing store: %d drops listed, past %d", i, n, pieceDropMax)
			}
			clk.add(2 * time.Minute)
		}
	}
}

// The probe's back-off has a count of its own (§7.6.2): a minute, doubling
// to an hour, whatever other puts did.
func TestPiecesProbeBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 16 * time.Minute, 32 * time.Minute, time.Hour, time.Hour}
	for i, w := range want {
		if got := pieceProbeBackoff(i + 1); got != w {
			t.Fatalf("after %d failed probes: %v, want %v", i+1, got, w)
		}
	}
	r, ts, clk := timeRig(t)
	r.m.Crash()
	m, _, err := r.f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.now, m.opt.Store = clk.now, ts
	m.mu.Unlock()
	r.m = m
	ts.mu.Lock()
	ts.putFail = true
	ts.mu.Unlock()
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.write() // the unlock's own write; the probe goes at the next
	drops := len(r.m.st.Pieces.Drop)
	var gaps []time.Duration
	for range 400 {
		ts.mu.Lock()
		p0 := ts.puts
		ts.mu.Unlock()
		t0 := clk.now()
		r.write()
		ts.mu.Lock()
		probed := ts.puts > p0
		ts.mu.Unlock()
		if probed {
			gaps = append(gaps, r.m.pc.probeNext.Sub(t0))
		}
		clk.add(30 * time.Second)
	}
	if len(gaps) < 6 {
		t.Fatalf("only %d probes in 200 minutes", len(gaps))
	}
	for i, g := range gaps[:6] {
		if g != want[i] {
			t.Fatalf("probe back-offs %v, want %v", gaps, want)
		}
	}
	if n := len(r.m.st.Pieces.Drop); n > drops {
		t.Fatalf("failing probes listed %d drops", n-drops)
	}
}

func mustName(t *testing.T) []byte {
	t.Helper()
	n, err := piecewire.NewName()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func pieceKey(r *pieceRig, name []byte) string { return piecewire.ObjectKey(r.f.vid, name) }

// A state write stored with its header write failing leads the header by
// one; the drops it listed are not deleted until a header names it
// (§7.6.2), since the state an unlock takes may be the one before.
func TestPiecesDeleteWaitsForTheHeader(t *testing.T) {
	r, ts, _ := timeRig(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	r.m.mu.Unlock()
	if _, err := r.send(2); err != nil { // the piece's object replaced: its old one goes on piece_drop
		t.Fatal(err)
	}
	ts.mu.Lock()
	ts.headerFail = true
	ts.mu.Unlock()
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.write() // the state stored (listing the old object), its header not
	seq := r.m.writtenSeq
	var listed []PieceDrop
	for _, d := range r.m.st.Pieces.Drop {
		if d.Seq == seq {
			listed = append(listed, d)
		}
	}
	if len(listed) == 0 || !r.m.headerBehind {
		t.Fatalf("setup: %d drops listed by the write at %d, header behind %v", len(listed), seq, r.m.headerBehind)
	}
	ts.mu.Lock()
	d0 := ts.dels
	ts.mu.Unlock()
	r.write() // its pass: the header still one behind
	r.write()
	ts.mu.Lock()
	dels := ts.dels - d0
	ts.mu.Unlock()
	for _, d := range listed {
		if _, _, err := r.mem.Get(context.Background(), pieceKey(r, d.Name)); err != nil || dels != 0 {
			t.Fatalf("a drop the header-behind write listed was deleted (%d delete calls): %v", dels, err)
		}
	}
	ts.mu.Lock()
	ts.headerFail = false
	ts.mu.Unlock()
	r.write() // the header catches up
	r.write() // now deleted
	for _, d := range listed {
		if _, _, err := r.mem.Get(context.Background(), pieceKey(r, d.Name)); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("not deleted once the header caught up: %v", err)
		}
	}
}

// The key of a replaced object is wiped once it is replaced (§7.6.2): the
// object is only deleted, never read again.
func TestPiecesReplacedKeyWiped(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	old := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0].Key
	r.m.mu.Unlock()
	if _, err := r.send(2); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	now := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0].Key
	r.m.mu.Unlock()
	if &now[0] == &old[0] {
		t.Fatal("setup: the object wasn't replaced")
	}
	for _, b := range old {
		if b != 0 {
			t.Fatal("the replaced object's key wasn't wiped")
		}
	}
}

// takeName takes only names a stored write put in the pool (§7.6.2),
// whatever their order: a name drawn by a write that wasn't stored may
// already be on its way to the store under another object.
func TestPiecesTakeNameOnlyStored(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	unstored := mustName(t)
	ps.Pool = append([]PoolName{{Name: unstored, Seq: r.m.writtenSeq + 1}}, ps.Pool...)
	got := r.m.takeName(ps)
	if got == nil || string(got) == string(unstored) {
		t.Fatalf("took %x, the name no stored write holds is %x", got, unstored)
	}
	ps.Pool = []PoolName{{Name: unstored, Seq: r.m.writtenSeq + 1}}
	if got := r.m.takeName(ps); got != nil {
		t.Fatalf("took %x from a pool with no stored name", got)
	}
}

// A lock wipes the pieces' keys (§7.6.2): each object's key, the filter key.
func TestPiecesLockWipesKeys(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	key := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0].Key
	ids := r.m.st.Pieces.IDsKey
	r.m.mu.Unlock()
	if err := r.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, k := range [][]byte{key, ids} {
		for _, b := range k {
			if b != 0 {
				t.Fatalf("a key survived the lock: %x", k)
			}
		}
	}
}

// The unlock's read keeps to the drop bound (§7.6.2): with the list near
// it, leftovers that don't fit wait (no piece is written meanwhile), and
// the list never passes it. With the room a taken change keeps (an
// unlock's leftovers, one write's foreign objects, a probe), an unlock
// after a stored write at the intake's limit never waits.
func TestPiecesUnlockKeepsTheBound(t *testing.T) {
	setup := func(t *testing.T, drops int) *pieceRig {
		r := rigReady(t)
		r.m.mu.Lock()
		ps := r.m.st.Pieces
		for len(ps.Drop) < drops {
			ps.Drop = append(ps.Drop, PieceDrop{Name: mustName(t), Seq: r.m.writtenSeq, At: r.m.now()}) // waiting their day
		}
		r.write()
		// Leftovers under every stored pool name, as after puts whose
		// write wasn't stored.
		for _, p := range ps.Pool {
			_, _ = r.mem.Put(context.Background(), pieceKey(r, p.Name), []byte("a leftover"), "")
		}
		r.m.mu.Unlock()
		r.crash()
		return r
	}
	t.Run("near the bound", func(t *testing.T) {
		r := setup(t, pieceDropMax-5)
		r.m.mu.Lock()
		defer r.m.mu.Unlock()
		r.write() // the unlock's own write
		if n := len(r.m.st.Pieces.Drop); n > pieceDropMax || r.m.pc.poolDone {
			t.Fatalf("%d drops (bound %d), pool read done %v: leftovers that don't fit must wait", n, pieceDropMax, r.m.pc.poolDone)
		}
		// Deletes shorten the list: the rest of the read gets through. The
		// drops here wait their day, so let it pass.
		r.m.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
		for i := 0; i < 40 && !r.m.pc.poolDone; i++ {
			r.write()
		}
		if n := len(r.m.st.Pieces.Drop); n > pieceDropMax || !r.m.pc.poolDone {
			t.Fatalf("after the deletes: %d drops, pool read done %v", n, r.m.pc.poolDone)
		}
	})
	t.Run("full, nothing left over", func(t *testing.T) {
		// A name with no object needs no room: the read goes through with
		// the list full.
		r := rigReady(t)
		r.m.mu.Lock()
		ps := r.m.st.Pieces
		for range 3 { // a write's own pass may shorten it: top up until the stored list is full
			for len(ps.Drop) < pieceDropMax {
				ps.Drop = append(ps.Drop, PieceDrop{Name: mustName(t), Seq: r.m.writtenSeq, At: r.m.now()})
			}
			r.write()
		}
		if len(ps.Drop) != pieceDropMax {
			r.m.mu.Unlock()
			t.Fatalf("setup: %d drops stored", len(ps.Drop))
		}
		r.m.mu.Unlock()
		r.crash()
		r.m.mu.Lock()
		defer r.m.mu.Unlock()
		r.write()
		if !r.m.pc.poolDone {
			t.Fatal("the unlock's read waited for room it didn't need")
		}
	})
	t.Run("at the intake's limit", func(t *testing.T) {
		r := setup(t, pieceDropMax-pieceDropRoom+PieceBurst)
		r.m.mu.Lock()
		defer r.m.mu.Unlock()
		r.write()
		if n := len(r.m.st.Pieces.Drop); n > pieceDropMax || !r.m.pc.poolDone {
			t.Fatalf("%d drops (bound %d), pool read done %v: want the unlock through", n, pieceDropMax, r.m.pc.poolDone)
		}
	})
}

// At the drop bound a message still goes into a piece that already waits
// for this write's object: it adds nothing to piece_drop (§7.6.2).
func TestPiecesBoundTakesADirtyPiece(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	for len(ps.Drop)+r.m.pc.promised+pieceDropRoom < pieceDropMax {
		ps.Drop = append(ps.Drop, PieceDrop{Name: mustName(t), Seq: r.m.writtenSeq, At: r.m.now()})
	}
	if err := r.m.pieceAppend(pieceTestConn, "01JMSG00000000000000000077", "in", json.RawMessage(`{"t":"x"}`), r.m.now()); err != nil {
		t.Fatalf("an append to the dirty piece at the bound: %v", err)
	}
}

// A full list at an unlock (§7.6.2): nothing is taken, and the host hears
// of it, with and without a leftover under a stored pool name (the probe
// waits for room too, so its gate mustn't hide the bound).
func TestPiecesFullListAtUnlockAlarms(t *testing.T) {
	for _, leftover := range []bool{false, true} {
		r := rigReady(t)
		r.m.mu.Lock()
		ps := r.m.st.Pieces
		for range 3 { // a write's own pass may shorten it: top up until the stored list is full
			for len(ps.Drop) < pieceDropMax {
				ps.Drop = append(ps.Drop, PieceDrop{Name: mustName(t), Seq: r.m.writtenSeq, At: r.m.now()})
			}
			r.write()
		}
		if leftover {
			_, _ = r.mem.Put(context.Background(), pieceKey(r, ps.Pool[0].Name), []byte("a leftover"), "")
		}
		r.m.mu.Unlock()
		r.crash()
		alarms := 0
		r.m.mu.Lock()
		r.m.opt.Lifecycle = func(ev LifecycleEvent) {
			if ev.Event == "alarm.state_unsaved" {
				alarms++
			}
		}
		r.write() // the unlock's own write
		r.write()
		r.m.mu.Unlock()
		for i := range 3 {
			if _, err := r.send(i); !errors.Is(err, errPieceNoName) {
				t.Fatalf("leftover %v: send %d with a full list: %v, want no name", leftover, i, err)
			}
		}
		if alarms != 1 {
			t.Fatalf("leftover %v: %d alarms with the list full after the unlock, want 1", leftover, alarms)
		}
	}
}

// A drop whose delete always needs more than the pass's budget (a slow
// conflict) holds back no other: the next pass starts behind it.
func TestPiecesSlowConflictHoldsBackNoOther(t *testing.T) {
	r, ts, clk := timeRig(t)
	r.m.mu.Lock()
	ps := r.m.st.Pieces
	ctx := context.Background()
	slow := mustName(t)
	v0, _ := r.mem.Put(ctx, pieceKey(r, slow), []byte("old"), "")
	_, _ = r.mem.Put(ctx, pieceKey(r, slow), []byte("moved"), v0) // its version moved: a conflict, a read, a delete
	ps.Drop = append(ps.Drop, PieceDrop{Name: slow, Ver: v0, Seq: r.m.writtenSeq, At: clk.now()})
	var others [][]byte
	for range 20 {
		name := mustName(t)
		v, _ := r.mem.Put(ctx, pieceKey(r, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: clk.now()})
		others = append(others, name)
	}
	ts.mu.Lock()
	ts.delDel, ts.getDelay = 3*time.Second, 3*time.Second // the conflict's three calls need 9 s, past the pass's 5
	ts.mu.Unlock()
	for range 30 {
		r.write()
		clk.add(time.Minute)
	}
	left := 0
	for _, d := range ps.Drop {
		for _, n := range others {
			if string(d.Name) == string(n) {
				left++
			}
		}
	}
	r.m.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d of %d drops left behind the slow conflict after 30 passes", left, len(others))
	}
}
