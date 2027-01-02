package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/piecewire"
)

// randFaults gives every counted store operation (a piece's put or delete,
// the state's put) a chance of one of four faults (§7.6.2): it fails; it
// lands but its outcome is lost; another object is already there; or it
// arrives late, after its retry or after a crash and an unlock.
type randFaults struct {
	store.Store
	mu      sync.Mutex
	r       *rand.Rand
	p       float64 // the chance of a fault
	late    []lateOp
	deleted map[string]bool // piece keys the vault deleted
	exempt  map[string]bool // late puts that landed after their name was deleted (§7.6.10's residual)
	foreign int             // foreign objects met since the last stored write
	faults  int
	trace   func(string)
	// uncertain: a state write's outcome was lost or is on its way.
	uncertain bool
}

type lateOp struct {
	del  bool
	key  string
	data []byte
	ver  store.Version
}

func (f *randFaults) pick(key string) (kind string) {
	if !counted(key) {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.trace != nil {
		defer func() { f.trace("op " + key[strings.LastIndex(key, "/")+1:] + " " + kind) }()
	}
	if f.r.Float64() >= f.p {
		return ""
	}
	f.faults++
	kinds := []string{"fail", "lose", "late"}
	if strings.Contains(key, "/att/p") {
		kinds = append(kinds, "foreign")
	}
	if strings.HasSuffix(key, "/state") {
		kinds = []string{"fail", "lose", "late"} // a lost or late outcome: the next write conflicts, a split brain (§12.3)
	}
	return kinds[f.r.IntN(len(kinds))]
}

func (f *randFaults) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	switch f.pick(key) {
	case "fail":
		return "", errors.New("randFaults: put failed")
	case "lose":
		if _, err := f.Store.Put(ctx, key, data, ifMatch); err != nil {
			return "", err
		}
		f.markUncertain(key)
		return "", errors.New("randFaults: outcome lost")
	case "late":
		f.mu.Lock()
		f.late = append(f.late, lateOp{key: key, data: append([]byte(nil), data...), ver: ifMatch})
		f.mu.Unlock()
		f.markUncertain(key)
		return "", errors.New("randFaults: put on its way")
	case "foreign":
		if ifMatch == "" {
			f.mu.Lock()
			f.foreign++
			f.mu.Unlock()
			_, _ = f.Store.Put(ctx, key, []byte("another instance's object"), "")
		}
	}
	return f.Store.Put(ctx, key, data, ifMatch)
}

func (f *randFaults) Delete(ctx context.Context, key string, ifMatch store.Version) error {
	switch f.pick(key) {
	case "fail":
		return errors.New("randFaults: delete failed")
	case "lose":
		if err := f.Store.Delete(ctx, key, ifMatch); err != nil {
			return err
		}
		f.markDeleted(key)
		return errors.New("randFaults: outcome lost")
	case "late":
		f.mu.Lock()
		f.late = append(f.late, lateOp{del: true, key: key, ver: ifMatch})
		f.mu.Unlock()
		return errors.New("randFaults: delete on its way")
	}
	err := f.Store.Delete(ctx, key, ifMatch)
	if err == nil {
		f.markDeleted(key)
	}
	return err
}

// markUncertain notes a state write whose outcome the vault can't know.
func (f *randFaults) markUncertain(key string) {
	if strings.HasSuffix(key, "/state") {
		f.mu.Lock()
		f.uncertain = true
		f.mu.Unlock()
	}
}

func (f *randFaults) markDeleted(key string) {
	if strings.Contains(key, "/att/p") {
		f.mu.Lock()
		f.deleted[key] = true
		f.mu.Unlock()
	}
}

// land lets one late operation arrive.
func (f *randFaults) land(ctx context.Context) {
	f.mu.Lock()
	if len(f.late) == 0 {
		f.mu.Unlock()
		return
	}
	i := f.r.IntN(len(f.late))
	op := f.late[i]
	f.late = append(f.late[:i:i], f.late[i+1:]...)
	f.mu.Unlock()
	if op.del {
		if f.Store.Delete(ctx, op.key, op.ver) == nil {
			f.markDeleted(op.key)
		}
		return
	}
	if _, err := f.Store.Put(ctx, op.key, op.data, op.ver); err == nil && strings.Contains(op.key, "/att/p") {
		f.mu.Lock()
		if f.deleted[op.key] {
			f.exempt[op.key] = true
		}
		f.mu.Unlock()
	}
}

// randRun is one random series.
type randRun struct {
	t      *testing.T
	seed   uint64
	r      *rand.Rand
	f      *fixture
	mem    *store.Memory
	fs     *randFaults
	m      *Manager // nil while locked
	clk    time.Time
	next   int
	unsent []string   // appended since the last stored write
	acked  []string   // stored by a write
	maybe  []string   // pending at a state write whose outcome was lost or late
	groups [][]string // the same, one group per such write: stored whole or not at all
}

func (x *randRun) fail(format string, a ...any) {
	x.t.Helper()
	x.t.Fatalf("seed %d: %s", x.seed, fmt.Sprintf(format, a...))
}

func (x *randRun) unlock() {
	if x.m != nil {
		return
	}
	m, _, err := x.f.unlock(testPIN, 0, 0)
	if err != nil {
		return // a fault in the unlock's own write: locked, tried again later
	}
	m.mu.Lock()
	m.now = func() time.Time { return x.clk }
	m.opt.Store, m.opt.PiecesTestConn = x.fs, pieceTestConn
	m.mu.Unlock()
	x.m = m
	x.checkStored()
}

func (x *randRun) crash() {
	if x.m != nil {
		x.m.Crash()
		x.m = nil
	}
	x.unsent = nil // never acked: the relay would bring them again
}

func (x *randRun) step() {
	ctx := context.Background()
	if x.m == nil {
		x.unlock()
		return
	}
	switch k := x.r.IntN(100); {
	case k < 45:
		x.next++
		id := fmt.Sprintf("01JRND%020d", x.next)
		body, _ := json.Marshal(map[string]string{"text": strings.Repeat("y", 200+x.r.IntN(12000))})
		x.m.mu.Lock()
		err := x.m.pieceAppend(pieceTestConn, id, "in", body, x.clk)
		x.m.mu.Unlock()
		if err == nil {
			x.unsent = append(x.unsent, id)
		}
	case k < 75:
		x.m.mu.Lock()
		x.fs.mu.Lock()
		x.fs.foreign = 0
		x.fs.mu.Unlock()
		x.m.dirty = true
		err := x.m.persist(ctx, false)
		locked := x.m.lockPending || x.m.locked
		zeroized := x.m.st == nil
		x.fs.mu.Lock()
		foreign := x.fs.foreign
		x.fs.mu.Unlock()
		x.m.mu.Unlock()
		x.fs.mu.Lock()
		unc := x.fs.uncertain
		x.fs.uncertain = false
		x.fs.mu.Unlock()
		if err == nil {
			x.acked = append(x.acked, x.unsent...)
			x.unsent = nil
		} else if unc {
			x.maybe = append(x.maybe, x.unsent...)
			if len(x.unsent) > 0 {
				x.groups = append(x.groups, append([]string(nil), x.unsent...))
			}
			x.unsent = nil
		}
		if zeroized {
			x.crash() // a split brain after a lost or late state write (§12.3)
			return
		}
		if locked {
			if foreign == 0 && !errors.Is(err, errPiecesRefused) {
				x.fail("the vault locked with neither a foreign object nor ten minutes of refusals: %v", err)
			}
			x.crash() // the lock: nothing stored is lost
			return
		}
	case k < 85:
		x.fs.land(ctx)
	case k < 90:
		x.clk = x.clk.Add(25 * time.Hour) // no-version drops come due
		x.m.mu.Lock()
		x.m.now = func() time.Time { return x.clk }
		x.m.mu.Unlock()
	default:
		x.crash()
		return
	}
	x.checkMemory()
}

// checkMemory holds after every step, against the index in memory. It is
// lenient where the store itself is uncertain: an object is excused by any
// operation still on its way to it, and any "not found" the vault met counts
// as deleted. The strict check is checkStored's, after every unlock and at
// the end, against exactly what a write stored.
//
// checkMemory holds after every step, against the index in memory: every
// named piece's object is in the store and opens; every piece object in the
// store is named, dropped, in the pool, on its way (a pending put) or
// §7.6.10's residual.
func (x *randRun) checkMemory() {
	x.m.mu.Lock()
	if ps := x.m.st.Pieces; ps != nil && len(ps.Drop) > pieceDropMax {
		n := len(ps.Drop)
		x.m.mu.Unlock()
		x.fail("piece_drop holds %d entries, past its bound %d", n, pieceDropMax)
	}
	x.m.mu.Unlock()
	x.t.Helper()
	x.m.mu.Lock()
	defer x.m.mu.Unlock()
	ps := x.m.st.Pieces
	if ps == nil {
		return
	}
	known := map[string]bool{}
	for _, cp := range ps.Conns {
		for _, p := range cp.Pieces {
			if p.pending != nil {
				known[piecewire.ObjectKey(x.m.st.VaultID, p.pending.name)] = true
			}
			if p.Obj == nil {
				continue
			}
			k := piecewire.ObjectKey(x.m.st.VaultID, p.Obj)
			known[k] = true
			if p.Bad {
				continue
			}
			obj, _, err := x.mem.Get(context.Background(), k)
			if err != nil {
				x.fail("the index names %s, which the store doesn't hold", k)
			}
			if _, err := piecewire.Open(p.Key, x.m.st.VaultID, p.PID, p.Obj, p.Sum, obj); err != nil {
				x.fail("piece %x doesn't open: %v", p.PID, err)
			}
		}
	}
	for _, d := range ps.Drop {
		known[piecewire.ObjectKey(x.m.st.VaultID, d.Name)] = true
	}
	for _, p := range ps.Pool {
		known[piecewire.ObjectKey(x.m.st.VaultID, p.Name)] = true
	}
	x.fs.mu.Lock()
	defer x.fs.mu.Unlock()
	for _, op := range x.fs.late {
		known[op.key] = true
	}
	for _, k := range x.mem.Keys("vaults/" + x.f.vid + "/att/p") {
		if !known[k] && !x.fs.exempt[k] {
			x.fail("%s is in the store, but not named, dropped, in the pool or on its way", k)
		}
	}
}

// checkStored holds right after an unlock, when memory is exactly the
// stored state: the pieces hold exactly the messages stored by a write,
// once each, in order.
func (x *randRun) checkStored() {
	x.t.Helper()
	x.m.mu.Lock()
	ps := x.m.st.Pieces
	var got []string
	if ps != nil && ps.Conns[pieceTestConn] != nil {
		for _, p := range ps.Conns[pieceTestConn].Pieces {
			var msgs []PieceMsg
			var err error
			for try := 0; try < 50; try++ { // reads fail in passing too
				if msgs, err = x.m.pieceRead(p); err == nil || errors.Is(err, errPieceUnavailable) {
					break
				}
			}
			if err != nil {
				x.m.mu.Unlock()
				x.fail("piece %x unreadable after the unlock: %v", p.PID, err)
			}
			for _, m := range msgs {
				got = append(got, m.ID)
			}
		}
	}
	x.m.mu.Unlock()
	// Every stored message once, in order; those pending at a state write
	// whose outcome was lost or late may be there too.
	idx := map[string]int{}
	for i, id := range got {
		if _, dup := idx[id]; dup {
			x.fail("%s stored twice", id)
		}
		idx[id] = i
	}
	last := -1
	for _, id := range x.acked {
		i, ok := idx[id]
		if !ok || i < last {
			x.fail("after the unlock the pieces hold %v, want the stored %v in order", got, x.acked)
		}
		last = i
	}
	for _, id := range got {
		if !slices.Contains(x.acked, id) && !slices.Contains(x.maybe, id) {
			x.fail("%s is stored, but no write that stored it was seen", id)
		}
	}
	// What the store really took: a write stores all of its messages or
	// none, so each uncertain write's messages are there together or not
	// at all (those also stored by a later write are there anyway).
	for _, g := range x.groups {
		in := 0
		for _, id := range g {
			if _, ok := idx[id]; ok {
				in++
			}
		}
		if in != 0 && in != len(g) {
			x.fail("%d of the %d messages of one uncertain state write are stored: %v of %v", in, len(g), got, g)
		}
	}
	x.checkMemory()
}

// Random series at the store's level: appends, writes, late operations,
// clock jumps, crashes and unlocks in random order, with several faults of
// every kind per run, during unlocks and probes too. The invariants hold
// after every step. PIECES_RAND=n runs n series (default 1,000).
func TestPiecesRandomSeries(t *testing.T) {
	runs := 1000
	if s := os.Getenv("PIECES_RAND"); s != "" {
		runs, _ = strconv.Atoi(s)
	}
	if testing.Short() {
		runs = 200
	}
	faults := 0
	first := uint64(1)
	if s := os.Getenv("PIECES_SEED"); s != "" {
		first, _ = strconv.ParseUint(s, 10, 64)
		runs = int(first)
	}
	for seed := first; seed <= uint64(runs); seed++ {
		r := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
		f := newFixture(t)
		x := &randRun{t: t, seed: seed, r: r, f: f, mem: f.store.(*store.Memory), clk: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)}
		x.fs = &randFaults{Store: f.store, r: r, p: 0.08, deleted: map[string]bool{}, exempt: map[string]bool{}}
		if os.Getenv("PIECES_SEED") != "" {
			x.fs.trace = func(s string) { t.Log(s) }
		}
		f.opts.Store, f.opts.PiecesTestConn = x.fs, pieceTestConn
		f.opts.Now = func() time.Time { return x.clk }
		f.m.mu.Lock()
		f.m.opt.Store, f.m.opt.PiecesTestConn = x.fs, pieceTestConn
		f.m.now = func() time.Time { return x.clk }
		f.m.mu.Unlock()
		x.m = f.m
		for i := 0; i < 60; i++ {
			x.step()
		}
		// The end: faults stop, late operations arrive, the vault settles.
		x.fs.mu.Lock()
		x.fs.p = 0
		x.fs.mu.Unlock()
		for len(x.fs.late) > 0 {
			x.fs.land(context.Background())
		}
		x.crash()
		x.unlock()
		if x.m == nil {
			x.fail("no unlock with the faults stopped")
		}
		faults += x.fs.faults
	}
	t.Logf("%d series, %d faults", runs, faults)
}

// Get fails piece reads by chance too (a passing fault), and marks a
// piece key the vault found missing as gone.
func (f *randFaults) Get(ctx context.Context, key string) ([]byte, store.Version, error) {
	if strings.Contains(key, "/att/p") {
		f.mu.Lock()
		fail := f.p > 0 && f.r.Float64() < f.p/2
		f.mu.Unlock()
		if fail {
			return nil, "", errors.New("randFaults: read failed")
		}
	}
	b, v, err := f.Store.Get(ctx, key)
	if errors.Is(err, store.ErrNotFound) && strings.Contains(key, "/att/p") {
		f.mu.Lock()
		f.deleted[key] = true
		f.mu.Unlock()
	}
	return b, v, err
}
