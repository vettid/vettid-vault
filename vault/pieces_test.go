package vault

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/piecewire"
)

const pieceTestConn = "c-pieces"

// pieceFaults counts the pieces' puts and deletes and the state's puts, and
// injects one fault at one of them (§7.6.2's "what can go wrong").
type pieceFaults struct {
	store.Store
	mu   sync.Mutex
	n    int    // operations counted so far
	at   int    // the operation that faults (1-based; 0: none)
	kind string // "fail": nothing done; "lose": done, reported failed; "foreign": another object already there
	hit  bool
	ops  []string
	// stateFail fails every state write while set.
	stateFail bool
	// puts counts the puts (pieces' and the state's); putAt, if set, is the
	// put that gets kind's fault instead of the at-th operation.
	puts, putAt int
	// lostState: a state write landed with its outcome lost (or late).
	lostState bool
	// lateIDs: the messages pending at the state write that is late.
	lateIDs []string
	// delFail fails every piece delete while set, counting them in
	// delCalls; getFail fails every piece read.
	delFail, getFail bool
	delCalls         int
	getCalls         int // the pieces' reads
	// late holds a "late" operation: reported failed now, arriving later.
	late    *lateOp
	deleted map[string]bool // piece keys the vault deleted
	exempt  map[string]bool // a late put that arrived after its name was deleted (§7.6.10)
}

func counted(key string) bool {
	return strings.Contains(key, "/att/p") || strings.HasSuffix(key, "/state")
}

func (f *pieceFaults) next(op, key string) (fault string) {
	if !counted(key) {
		return ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	f.ops = append(f.ops, op+" "+key)
	if f.n == f.at {
		f.hit = true
		return f.kind
	}
	return ""
}

func (f *pieceFaults) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	f.mu.Lock()
	sf := f.stateFail
	f.mu.Unlock()
	if sf && strings.HasSuffix(key, "/state") {
		return "", errors.New("pieceFaults: state write failed")
	}
	fault := f.next("put", key)
	if counted(key) {
		f.mu.Lock()
		f.puts++
		if f.putAt != 0 && f.puts == f.putAt {
			fault, f.hit = f.kind, true
		}
		f.mu.Unlock()
	}
	switch fault {
	case "fail":
		return "", errors.New("pieceFaults: put failed")
	case "lose":
		if _, err := f.Store.Put(ctx, key, data, ifMatch); err != nil {
			return "", err
		}
		if strings.HasSuffix(key, "/state") {
			// The state landed, the vault sees a failure: its next write
			// conflicts and it zeroizes (§12.3); what it was writing may or
			// may not be stored.
			f.mu.Lock()
			f.lostState = true
			f.mu.Unlock()
		}
		return "", errors.New("pieceFaults: outcome lost")
	case "foreign":
		if strings.Contains(key, "/att/p") && ifMatch == "" {
			_, _ = f.Store.Put(ctx, key, []byte("someone else's object"), "")
		}
	case "late":
		// A late state write too: reported failed now, it may land later
		// (§12.3), before or after the vault's retry.
		f.mu.Lock()
		f.late = &lateOp{key: key, data: append([]byte(nil), data...), ver: ifMatch}
		f.mu.Unlock()
		return "", errors.New("pieceFaults: put on its way")
	}
	return f.Store.Put(ctx, key, data, ifMatch)
}

// landLate lets the late operation arrive.
func (f *pieceFaults) landLate(ctx context.Context) {
	f.mu.Lock()
	op := f.late
	f.late = nil
	f.mu.Unlock()
	if op == nil {
		return
	}
	if op.del {
		if f.Store.Delete(ctx, op.key, op.ver) == nil {
			f.mu.Lock()
			f.deleted[op.key] = true
			f.mu.Unlock()
		}
		return
	}
	if _, err := f.Store.Put(ctx, op.key, op.data, op.ver); err == nil {
		f.mu.Lock()
		if strings.HasSuffix(op.key, "/state") {
			f.lostState = true // the late state write landed: its messages are stored
		}
		if f.deleted[op.key] {
			f.exempt[op.key] = true
		}
		f.mu.Unlock()
	}
}

func (f *pieceFaults) Delete(ctx context.Context, key string, ifMatch store.Version) error {
	if strings.Contains(key, "/att/p") {
		f.mu.Lock()
		f.delCalls++
		df := f.delFail
		f.mu.Unlock()
		if df {
			return errors.New("pieceFaults: delete refused")
		}
	}
	switch f.next("delete", key) {
	case "fail":
		return errors.New("pieceFaults: delete failed")
	case "lose":
		if err := f.Store.Delete(ctx, key, ifMatch); err != nil {
			return err
		}
		f.mu.Lock()
		f.deleted[key] = true
		f.mu.Unlock()
		return errors.New("pieceFaults: outcome lost")
	case "late":
		f.mu.Lock()
		f.late = &lateOp{del: true, key: key, ver: ifMatch}
		f.mu.Unlock()
		return errors.New("pieceFaults: delete on its way")
	}
	err := f.Store.Delete(ctx, key, ifMatch)
	if err == nil && strings.Contains(key, "/att/p") {
		f.mu.Lock()
		f.deleted[key] = true
		f.mu.Unlock()
	}
	return err
}

// pieceRig is a vault with pieces on for pieceTestConn, over a fault store.
type pieceRig struct {
	t       *testing.T
	f       *fixture
	mem     *store.Memory
	fs      *pieceFaults
	m       *Manager
	sent    []string // message ids appended and then stored by a write
	maybe   []string // ids pending at a state write whose outcome was lost
	pending []string // ids appended since the last stored write (script)
	body    []byte
}

func newPieceRig(t *testing.T) *pieceRig {
	f := newFixture(t)
	r := &pieceRig{t: t, f: f, mem: f.store.(*store.Memory), fs: &pieceFaults{Store: f.store, deleted: map[string]bool{}, exempt: map[string]bool{}}, body: bytes.Repeat([]byte("x"), 9000)}
	f.opts.Store, f.opts.PiecesTestConn = r.fs, pieceTestConn
	f.m.mu.Lock()
	f.m.opt.Store, f.m.opt.PiecesTestConn = r.fs, pieceTestConn
	f.m.mu.Unlock()
	r.m = f.m
	return r
}

// write makes a state write; false when it wasn't made (a piece waits, or
// the vault locks).
func (r *pieceRig) write() bool {
	r.m.dirty = true
	r.fs.mu.Lock()
	lost0, late0 := r.fs.lostState, r.fs.late
	r.fs.mu.Unlock()
	ok := r.m.persist(context.Background(), false) == nil
	r.fs.mu.Lock()
	defer r.fs.mu.Unlock()
	switch {
	case ok:
		r.sent, r.pending = append(r.sent, r.pending...), nil // what the store took
	case !lost0 && r.fs.lostState:
		r.maybe, r.pending = append(r.maybe, r.pending...), nil // stored unseen; the vault zeroizes at its next write
	case r.fs.late != late0 && r.fs.late != nil && strings.HasSuffix(r.fs.late.key, "/state"):
		r.fs.lateIDs = append([]string(nil), r.pending...) // stored if it lands
	}
	return ok
}

// send appends one message to the test connection, making the writes it
// needs, as a batch would: a message without a name waits for the next
// write. It reports the id, stored or not yet.
func (r *pieceRig) send(i int) (string, error) {
	id := fmt.Sprintf("01JMSG%020d", i)
	body, _ := json.Marshal(map[string]string{"text": string(r.body)})
	for try := 0; try < 4; try++ {
		r.m.mu.Lock()
		if r.m.st == nil {
			r.m.mu.Unlock()
			return "", ErrLocked // zeroized (a split brain after a lost state outcome)
		}
		err := r.m.pieceAppend(pieceTestConn, id, "in", body, r.m.now())
		r.m.mu.Unlock()
		if err == nil {
			return id, nil
		}
		if !errors.Is(err, errPieceNoName) && !errors.Is(err, errPieceBusy) {
			return "", err
		}
		r.m.mu.Lock()
		r.write()
		r.m.mu.Unlock()
	}
	return "", errPieceNoName
}

// crash drops the vault without a write and unlocks it again, as after a
// crash: what memory held and no write stored is gone.
func (r *pieceRig) crash() {
	r.t.Helper()
	r.m.Crash()
	m, _, err := r.f.unlock(testPIN, 0, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	r.m = m
}

// script runs the same sends and writes each time; onFault runs once, right
// after the faulting operation's write.
func (r *pieceRig) script(crashAtFault bool) {
	r.m.mu.Lock()
	r.write() // the unlock's own write: the stored pool read, a new pool drawn
	r.m.mu.Unlock()
	for i := 0; i < 12; i++ {
		id, err := r.send(i)
		if err != nil {
			continue // not taken: a real batch leaves it unacked at the relay
		}
		r.pending = append(r.pending, id)
		if i%3 == 2 {
			r.m.mu.Lock()
			r.write()
			locked := r.m.locked || r.m.lockPending || r.m.st == nil
			r.m.mu.Unlock()
			if locked {
				return
			}
		}
		if crashAtFault && r.fs.hit && !r.fs.crashed() {
			r.crash()
			r.pending = nil                     // never acked: the relay would bring them again
			r.fs.landLate(context.Background()) // a late operation arrives after the crash and the unlock
		} else if !crashAtFault && r.fs.hit && i%3 == 2 {
			r.fs.landLate(context.Background()) // after its retry
		}
	}
	for try := 0; try < 3; try++ {
		r.m.mu.Lock()
		ok := r.m.st != nil && r.write()
		r.m.mu.Unlock()
		if ok {
			break
		}
	}
	// One more write, so the drops the last write listed are deleted.
	r.m.mu.Lock()
	if r.m.st != nil {
		r.write()
	}
	r.m.mu.Unlock()
}

var pieceCrashed sync.Map

func (f *pieceFaults) crashed() bool {
	_, done := pieceCrashed.LoadOrStore(f, true)
	return done
}

// check holds §7.6.2's promise against what the store really holds: every
// stored message is in a piece the index names, exactly once and in order,
// each piece opens, and every object in the store is named, dropped or in
// the pool.
func (r *pieceRig) check(label string) {
	r.t.Helper()
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	if ps == nil {
		if len(r.sent) != 0 {
			r.t.Fatalf("%s: no index, %d messages stored", label, len(r.sent))
		}
		return
	}
	var got []string
	named := map[string]string{}
	var pieces []*Piece
	if cp := ps.Conns[pieceTestConn]; cp != nil {
		pieces = cp.Pieces
	}
	for _, p := range pieces {
		k := piecewire.ObjectKey(r.m.st.VaultID, p.Obj)
		named[k] = "piece"
		obj, _, err := r.mem.Get(context.Background(), k)
		if err != nil {
			r.t.Fatalf("%s: the index names %s, which the store doesn't hold: %v", label, k, err)
		}
		pt, err := piecewire.Open(p.Key, r.m.st.VaultID, p.PID, p.Obj, p.Sum, obj)
		if err != nil {
			r.t.Fatalf("%s: piece %x doesn't open: %v", label, p.PID, err)
		}
		var c pieceContent
		if err := json.Unmarshal(pt, &c); err != nil || c.V != pieceContentV {
			r.t.Fatalf("piece content: %v (v %d)", err, c.V)
		}
		for _, x := range c.Msgs {
			got = append(got, x.ID)
		}
	}
	// Every stored message is there once, in order; messages written but
	// never acked may be there too, after those of their write.
	seen := map[string]int{}
	for i, id := range got {
		if _, dup := seen[id]; dup {
			r.t.Fatalf("%s: %s twice", label, id)
		}
		seen[id] = i
	}
	last := -1
	for _, id := range r.sent {
		i, ok := seen[id]
		if !ok {
			r.t.Fatalf("%s: %s was stored but is in no piece (pieces hold %v)", label, id, got)
		}
		if i < last {
			r.t.Fatalf("%s: out of order at %s", label, id)
		}
		last = i
	}
	for _, d := range ps.Drop {
		named[piecewire.ObjectKey(r.m.st.VaultID, d.Name)] = "drop"
	}
	for _, p := range ps.Pool {
		named[piecewire.ObjectKey(r.m.st.VaultID, p.Name)] = "pool"
	}
	for _, k := range r.mem.Keys("vaults/" + r.m.st.VaultID + "/att/p") {
		if _, ok := named[k]; !ok && !r.fs.exempt[k] {
			r.t.Fatalf("%s: %s is in the store, but not named, dropped or in the pool", label, k)
		}
	}
}

// A clean run: every message stored, every piece opens, nothing left over.
func TestPiecesCleanRun(t *testing.T) {
	r := newPieceRig(t)
	r.script(false)
	r.check("clean")
	if len(r.sent) != 12 {
		t.Fatalf("%d of 12 messages stored", len(r.sent))
	}
	r.m.mu.Lock()
	closed := 0
	for _, p := range r.m.st.Pieces.Conns[pieceTestConn].Pieces {
		if p.Closed {
			closed++
		}
	}
	r.m.mu.Unlock()
	if closed == 0 {
		t.Fatal("no piece was closed: the run never passed PieceTarget")
	}
}

// Every store operation of the run, one at a time, fails, loses its
// outcome, or meets a foreign object; the run goes on, or the vault crashes
// and unlocks right after. §7.6.2's promise holds in every case, and only
// foreign objects lock the vault.
func TestPiecesFaultAtEveryOperation(t *testing.T) {
	base := newPieceRig(t)
	base.script(false)
	total := base.fs.n
	if total < 12 {
		t.Fatalf("the baseline run made only %d operations", total)
	}
	checked := 0
	for _, kind := range []string{"fail", "lose", "foreign", "late"} {
		for _, crash := range []bool{false, true} {
			for at := 1; at <= total; at++ {
				label := fmt.Sprintf("%s at %d/%d (crash %v)", kind, at, total, crash)
				r := newPieceRig(t)
				r.fs.at, r.fs.kind = at, kind
				r.script(crash)
				if !r.fs.hit {
					continue // the run took another path and didn't reach it
				}
				locked := r.m.lockPending || r.m.locked || r.m.st == nil
				if locked && kind != "foreign" && !r.fs.lostState {
					t.Fatalf("%s: a passing fault locked the vault (ops %v)", label, r.fs.ops)
				}
				if !locked {
					r.check(label)
				}
				r.checkStored(label) // after a crash and an unlock: exactly what was stored
				checked++
			}
		}
	}
	t.Logf("%d runs checked, %d operations in the baseline", checked, total)
	if checked < total {
		t.Fatalf("only %d runs reached their fault", checked)
	}
}

// Sixteen foreign objects in one write mean another instance is writing:
// the vault locks, and nothing it stored is lost.
func TestPiecesForeignObjectsLock(t *testing.T) {
	r := newPieceRig(t)
	r.m.mu.Lock()
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write() // the new pool stored: usable
	for _, p := range r.m.st.Pieces.Pool {
		_, _ = r.mem.Put(context.Background(), piecewire.ObjectKey(r.m.st.VaultID, p.Name), []byte("another instance's"), "")
	}
	r.m.mu.Unlock()
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	err := r.m.persist(context.Background(), false)
	pending := r.m.lockPending
	r.m.mu.Unlock()
	if !errors.Is(err, errPiecesForeign) || !pending {
		t.Fatalf("err %v, lock pending %v: want the vault to lock", err, pending)
	}
}

// A passing fault waits with the same bytes under the same name, and a
// retry whose first attempt landed takes that object (the hash matches).
func TestPiecesRetryKeepsNameAndBytes(t *testing.T) {
	r := newPieceRig(t)
	r.m.mu.Lock()
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write()
	r.m.mu.Unlock()
	r.fs.putAt, r.fs.kind = r.fs.puts+1, "lose" // the next put, the piece's, lands with its outcome lost
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	err := r.m.persist(context.Background(), false)
	if !errors.Is(err, errPiecesWait) {
		r.m.mu.Unlock()
		t.Fatalf("err %v, want the state write to wait", err)
	}
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	name := bytes.Clone(p.pending.name)
	ok := r.write()
	r.m.mu.Unlock()
	if !ok || !bytes.Equal(p.Obj, name) {
		t.Fatalf("retry: written %v, object %x, want the same name %x", ok, p.Obj, name)
	}
	r.sent = []string{"01JMSG00000000000000000001"}
	r.check("retry")
}

// A piece that fails its check is unavailable, never read as empty.
func TestPiecesBadObjectIsNeverEmpty(t *testing.T) {
	r := newPieceRig(t)
	r.script(false)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	k := piecewire.ObjectKey(r.m.st.VaultID, p.Obj)
	_, v, _ := r.mem.Get(context.Background(), k)
	if _, err := r.mem.Put(context.Background(), k, []byte("rolled back"), v); err != nil {
		t.Fatal(err)
	}
	p.loaded, p.msgs = false, nil
	if msgs, err := r.m.pieceRead(p); !errors.Is(err, errPieceUnavailable) || msgs != nil || !p.Bad {
		t.Fatalf("read %v, %v, bad %v: want unavailable", msgs, err, p.Bad)
	}
}

// The switch is set by no release build: outside package vault, no file
// but a test names Options.PiecesTestConn.
func TestPiecesSwitchOffInReleaseBuilds(t *testing.T) {
	root := filepath.Join("..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if filepath.Dir(path) == filepath.Join("..", "vault") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		src, _ := os.ReadFile(path)
		if bytes.Contains(src, []byte("PiecesTestConn")) {
			t.Errorf("%s (package %s) names PiecesTestConn: only tests may set it", path, f.Name.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// After a crash the unlock reads the stored pool (§7.6.2): a name with an
// object left by the write that wasn't stored goes on piece_drop at the
// object's version; a name with none stays in the pool. No old object is
// ever named, and a healthy unlock adds nothing to piece_drop.
func TestPiecesUnlockReadsTheStoredPool(t *testing.T) {
	r := newPieceRig(t)
	r.m.mu.Lock()
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write() // the pool stored: usable
	old := map[string]bool{}
	for _, p := range r.m.st.Pieces.Pool {
		old[string(p.Name)] = true
	}
	r.m.mu.Unlock()
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	// The piece put lands; the state write after it fails; then a crash.
	r.fs.putAt, r.fs.kind = r.fs.puts+2, "fail"
	r.m.mu.Lock()
	r.write()
	r.m.mu.Unlock()
	if !r.fs.hit {
		t.Fatalf("setup: the state write wasn't reached (ops %v)", r.fs.ops)
	}
	left := map[string]store.Version{}
	for _, k := range r.mem.Keys("vaults/" + r.f.vid + "/att/p") {
		name, _ := hex.DecodeString(strings.TrimPrefix(k, "vaults/"+r.f.vid+"/att/p"))
		if old[string(name)] {
			_, v, _ := r.mem.Get(context.Background(), k)
			left[string(name)] = v
		}
	}
	if len(left) == 0 {
		t.Fatal("setup: no object left under a stored pool name")
	}
	r.crash()
	r.m.mu.Lock()
	// Before the unlock's own write, no name is usable: the stored pool's
	// names may already hold objects.
	if err := r.m.pieceAppend(pieceTestConn, "01JMSG00000000000000000009", "in", json.RawMessage(`{}`), r.m.now()); !errors.Is(err, errPieceNoName) {
		r.m.mu.Unlock()
		t.Fatalf("append before the unlock's write: %v, want no name", err)
	}
	before := map[string]bool{} // what the stored state already listed
	for _, d := range r.m.st.Pieces.Drop {
		before[string(d.Name)] = true
	}
	r.write() // the unlock's own write
	dropped := map[string]store.Version{}
	added := 0
	for _, d := range r.m.st.Pieces.Drop {
		if !before[string(d.Name)] {
			dropped[string(d.Name)] = d.Ver
			added++
		}
	}
	pool := map[string]bool{}
	for _, p := range r.m.st.Pieces.Pool {
		pool[string(p.Name)] = true
	}
	for n := range old {
		v, isLeft := left[n]
		switch {
		case isLeft && (dropped[n] != v || pool[n]):
			r.m.mu.Unlock()
			t.Fatalf("a leftover under %x: dropped at %q (want %q), in the pool %v", n, dropped[n], v, pool[n])
		case !isLeft && (!pool[n] || dropped[n] != "" || func() bool { _, ok := dropped[n]; return ok }()):
			r.m.mu.Unlock()
			t.Fatalf("an empty stored pool name %x: in the pool %v, dropped %v", n, pool[n], dropped[n])
		}
	}
	if added != len(left) {
		r.m.mu.Unlock()
		t.Fatalf("the unlock dropped %d names, want the %d leftovers", added, len(left))
	}
	r.write() // the new pool stored; the leftovers deleted at their versions
	r.write()
	for n := range left {
		if _, _, err := r.mem.Get(context.Background(), piecewire.ObjectKey(r.f.vid, []byte(n))); !errors.Is(err, store.ErrNotFound) {
			r.m.mu.Unlock()
			t.Fatalf("leftover %x not deleted: %v", n, err)
		}
	}
	r.m.mu.Unlock()
	if _, err := r.send(2); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	ok := r.write()
	obj := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0].Obj
	r.m.mu.Unlock()
	if _, was := left[string(obj)]; !ok || was {
		t.Fatalf("after the unlock: written %v, object %x (a leftover's name: %v)", ok, obj, was)
	}
	// A clean lock and unlock add nothing to piece_drop.
	r.m.mu.Lock()
	r.write()
	drops := len(r.m.st.Pieces.Drop)
	r.m.mu.Unlock()
	if err := r.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := r.f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	r.m.mu.Lock()
	r.write()
	got := len(r.m.st.Pieces.Drop)
	r.m.mu.Unlock()
	if got > drops {
		t.Fatalf("a clean unlock added %d drops", got-drops)
	}
}

// A put of an earlier session that lands on a kept pool name after the
// unlock read it empty is never used: the vault's create-only put meets it,
// finds it foreign, drops the name and takes the next (§7.6.2).
func TestPiecesLatePutOnAKeptName(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	ps := r.m.st.Pieces
	var first []byte
	for _, p := range ps.Pool {
		if p.Seq != 0 && p.Seq <= r.m.writtenSeq {
			first = p.Name
			break
		}
	}
	r.m.mu.Unlock()
	// The late put: someone else's bytes under the name the next piece takes.
	if _, err := r.mem.Put(context.Background(), piecewire.ObjectKey(r.f.vid, first), []byte("an earlier session's object"), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	ok := r.write()
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	dropped := false
	for _, d := range r.m.st.Pieces.Drop {
		dropped = dropped || bytes.Equal(d.Name, first)
	}
	r.m.mu.Unlock()
	if !ok || bytes.Equal(p.Obj, first) || !dropped {
		t.Fatalf("written %v, object %x (the late put's name %x), name dropped %v", ok, p.Obj, first, dropped)
	}
	got, _, _ := r.mem.Get(context.Background(), piecewire.ObjectKey(r.f.vid, first))
	if string(got) != "an earlier session's object" {
		t.Fatal("the late put's object was overwritten")
	}
}

// After each unlock the probe goes first (§7.6.2). While it fails, no
// message goes into a piece, state writes go ahead, the vault never locks
// for it, and the next probe backs off from a minute. Once a put has
// succeeded, ten minutes of refused puts lock the vault.
func TestPiecesProbeAndRefusedForGood(t *testing.T) {
	t.Run("probe failing", func(t *testing.T) {
		r := newPieceRig(t)
		r.m.mu.Lock()
		if _, err := r.m.pieces(); err != nil {
			t.Fatal(err)
		}
		r.write() // the unlock's own write: a new pool
		r.fs.mu.Lock()
		r.fs.putAt, r.fs.kind = r.fs.puts+1, "fail" // the probe's put
		r.fs.mu.Unlock()
		start := r.m.now()
		ok := r.write() // the pool stored: the probe runs, and fails
		probeNext := r.m.pc.probeNext
		err := r.m.pieceAppend(pieceTestConn, "01JMSG00000000000000000001", "in", json.RawMessage(`{}`), r.m.now())
		ok2 := r.write()
		locked := r.m.lockPending || r.m.locked
		r.m.mu.Unlock()
		if !r.fs.hit {
			t.Fatalf("setup: the probe's put wasn't reached (ops %v)", r.fs.ops)
		}
		if !ok || !ok2 || locked {
			t.Fatalf("state writes %v %v, lock %v: want writes to go ahead and no lock", ok, ok2, locked)
		}
		if !errors.Is(err, errPieceNoName) {
			t.Fatalf("append while the probe fails: %v, want none taken", err)
		}
		if probeNext.Sub(start) < 30*time.Second {
			t.Fatalf("next probe in %v, want a minute or more", probeNext.Sub(start))
		}
	})
	t.Run("refused for good after a put", func(t *testing.T) {
		r := newPieceRig(t)
		r.m.mu.Lock()
		if _, err := r.m.pieces(); err != nil {
			t.Fatal(err)
		}
		r.write()
		r.write() // the probe lands
		probed := r.m.pc.probed
		r.m.mu.Unlock()
		if !probed {
			t.Fatal("setup: the probe didn't land")
		}
		if _, err := r.send(2); err != nil {
			t.Fatal(err)
		}
		r.m.mu.Lock()
		// Failing for longer than ten minutes, tries going on.
		r.m.pc.failing, r.m.pc.lastFail, r.m.pc.fails = r.m.now().Add(-11*time.Minute), r.m.now().Add(-time.Minute), pieceRefusedTries
		r.fs.mu.Lock()
		r.fs.putAt, r.fs.kind = r.fs.puts+1, "fail"
		r.fs.mu.Unlock()
		alarms := 0
		r.m.opt.Lifecycle = func(ev LifecycleEvent) {
			if ev.Event == "alarm.state_unsaved" {
				alarms++
			}
		}
		err := r.m.persist(context.Background(), false)
		pending, behind := r.m.lockPending, r.m.stateBehind
		r.m.mu.Unlock()
		if !errors.Is(err, errPiecesRefused) || !pending || !behind || alarms != 1 {
			t.Fatalf("err %v, lock %v, behind %v, alarms %d; want the vault to lock, its memory marked ahead, the host told", err, pending, behind, alarms)
		}
	})
}

// Get marks a piece key the vault found missing as gone: a delete that
// finds nothing counts as done, and a put arriving after it is §7.6.10's
// residual.
func (f *pieceFaults) Get(ctx context.Context, key string) ([]byte, store.Version, error) {
	f.mu.Lock()
	gf := f.getFail
	if strings.Contains(key, "/att/p") {
		f.getCalls++
	}
	f.mu.Unlock()
	if gf && strings.Contains(key, "/att/p") {
		return nil, "", errors.New("pieceFaults: read failed")
	}
	b, v, err := f.Store.Get(ctx, key)
	if errors.Is(err, store.ErrNotFound) && strings.Contains(key, "/att/p") {
		f.mu.Lock()
		f.deleted[key] = true
		f.mu.Unlock()
	}
	return b, v, err
}

// checkStored crashes the vault and unlocks it, and checks the stored
// index against the store: the pieces hold exactly the messages stored by
// a write, once each and in order; each opens; and no object is both named
// and dropped.
func (r *pieceRig) checkStored(label string) {
	r.t.Helper()
	r.fs.mu.Lock()
	r.fs.at = 0
	r.fs.mu.Unlock()
	r.fs.landLate(context.Background())
	if r.fs.lostState && len(r.fs.lateIDs) > 0 {
		r.maybe = append(r.maybe, r.fs.lateIDs...)
		r.fs.lateIDs = nil
	}
	r.crash()
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	var got []string
	named := map[string]bool{}
	if ps != nil && ps.Conns[pieceTestConn] != nil {
		for _, p := range ps.Conns[pieceTestConn].Pieces {
			named[string(p.Obj)] = true
			msgs, err := r.m.pieceRead(p)
			if err != nil {
				r.t.Fatalf("%s: stored piece %x unreadable: %v", label, p.PID, err)
			}
			for _, x := range msgs {
				got = append(got, x.ID)
			}
		}
	}
	if ps != nil {
		for _, d := range ps.Drop {
			if named[string(d.Name)] {
				r.t.Fatalf("%s: %x is both named and dropped", label, d.Name)
			}
		}
	}
	// Every stored message, once, in order; messages pending at a state
	// write whose outcome was lost may be there too, after them.
	idx := map[string]int{}
	for i, id := range got {
		if _, dup := idx[id]; dup {
			r.t.Fatalf("%s: %s stored twice", label, id)
		}
		idx[id] = i
	}
	maybe := map[string]bool{}
	for _, id := range r.maybe {
		maybe[id] = true
	}
	last := -1
	for _, id := range r.sent {
		i, ok := idx[id]
		if !ok || i < last {
			r.t.Fatalf("%s: stored pieces hold %v, want %v in order (and perhaps %v)", label, got, r.sent, r.maybe)
		}
		last = i
	}
	for _, id := range got {
		if !slices.Contains(r.sent, id) && !maybe[id] {
			r.t.Fatalf("%s: %s is stored but no write that stored it was seen", label, id)
		}
	}
	// What the store really took: a state write that landed unseen stored
	// all of its messages; none landed, none of them.
	want := append([]string(nil), r.sent...)
	for _, id := range r.maybe {
		if !slices.Contains(want, id) {
			want = append(want, id)
		}
	}
	if !r.fs.lostState {
		want = r.sent
	}
	var gotSet, wantSet []string
	gotSet, wantSet = append(gotSet, got...), append(wantSet, want...)
	slices.Sort(gotSet)
	slices.Sort(wantSet)
	if !slices.Equal(gotSet, wantSet) {
		r.t.Fatalf("%s: stored pieces hold %v, want exactly %v (the store took the lost write: %v)", label, got, want, r.fs.lostState)
	}
}

// The per-write limits (§7.6.2): one connection takes at most
// PiecePerConn names in a write, new messages at most PieceNewMax; and
// names already promised count, so a pool that writes left short is never
// overdrawn (which would lock the vault at the write).
func TestPiecesNameLimits(t *testing.T) {
	r := newPieceRig(t)
	conns := []string{"ca", "cb", "cc"}
	r.m.mu.Lock()
	r.m.opt.PiecesTestConn = strings.Join(conns, ",")
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write() // the probe lands
	big := json.RawMessage(`"` + strings.Repeat("z", PieceTarget+10) + `"`)
	n := 0
	appendTo := func(c string) error {
		n++
		return r.m.pieceAppend(c, fmt.Sprintf("01JLIM%020d", n), "in", big, r.m.now())
	}
	// One connection: each big message closes its piece; the fifth needs a
	// fifth name in this write.
	for i := 0; i < PiecePerConn; i++ {
		if err := appendTo("ca"); err != nil {
			t.Fatalf("append %d to ca: %v", i, err)
		}
	}
	if err := appendTo("ca"); !errors.Is(err, errPieceNoName) {
		t.Fatalf("a fifth name for ca: %v, want none", err)
	}
	for i := 0; i < PiecePerConn; i++ {
		if err := appendTo("cb"); err != nil {
			t.Fatalf("append %d to cb: %v", i, err)
		}
	}
	if err := appendTo("cc"); !errors.Is(err, errPieceNoName) {
		t.Fatalf("a ninth name for new messages: %v, want none", err)
	}
	if !r.write() {
		t.Fatal("the write failed")
	}
	// Writes that aren't stored use names without refilling the pool: the
	// promised ones count, so the pool is never overdrawn.
	r.fs.mu.Lock()
	r.fs.at, r.fs.kind = 0, ""
	r.fs.mu.Unlock()
	failState := func() {
		r.fs.mu.Lock()
		r.fs.stateFail = true
		r.fs.mu.Unlock()
	}
	failState()
	small := json.RawMessage(`{}`)
	for round := 0; round < 10; round++ {
		taken := 0
		for _, c := range conns {
			n++
			if err := r.m.pieceAppend(c, fmt.Sprintf("01JLIM%020d", n), "in", small, r.m.now()); err == nil {
				taken++
			} else if !errors.Is(err, errPieceNoName) {
				t.Fatal(err)
			}
		}
		r.m.dirty = true
		err := r.m.persist(context.Background(), false)
		if errors.Is(err, errPiecesForeign) || r.m.lockPending {
			t.Fatalf("round %d: the pool was overdrawn (%v)", round, err)
		}
		if taken == 0 {
			break
		}
	}
	r.m.mu.Unlock()
}

// A name with no known version (a foreign object found under it) is
// deleted only 24 hours after the write that listed it, read first.
func TestPiecesNoVersionDropWaitsADay(t *testing.T) {
	r := newPieceRig(t)
	now := r.m.now()
	r.m.mu.Lock()
	r.m.now = func() time.Time { return now }
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write() // the probe lands
	name := r.m.st.Pieces.Pool[0].Name
	for _, p := range r.m.st.Pieces.Pool {
		if p.Seq <= r.m.writtenSeq {
			name = p.Name
			break
		}
	}
	k := piecewire.ObjectKey(r.m.st.VaultID, name)
	_, _ = r.mem.Put(context.Background(), k, []byte("another instance's"), "")
	r.m.mu.Unlock()
	for i := 0; i < 20; i++ { // until a piece put meets it
		if _, err := r.send(i); err != nil {
			t.Fatal(err)
		}
		r.m.mu.Lock()
		r.write()
		dropped := false
		for _, d := range r.m.st.Pieces.Drop {
			dropped = dropped || bytes.Equal(d.Name, name)
		}
		r.m.mu.Unlock()
		if dropped {
			break
		}
	}
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.write()
	if _, _, err := r.mem.Get(context.Background(), k); err != nil {
		t.Fatalf("the foreign object is gone before a day: %v", err)
	}
	now = now.Add(25 * time.Hour)
	r.write()
	if _, _, err := r.mem.Get(context.Background(), k); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a day later the foreign object is still there: %v", err)
	}
}

// The id filter (§7.6.1) never misses an id it holds, and its false
// positives stay near the designed 0.8% (10 bits a message, 7 hashes).
func TestPieceFilter(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	var msgs []PieceMsg
	for i := 0; i < 300; i++ {
		msgs = append(msgs, PieceMsg{ID: fmt.Sprintf("01JFLT%020d", i)})
	}
	p := &Piece{IDs: pieceFilter(key, msgs)}
	for _, x := range msgs {
		if !pieceMayHold(key, p, x.ID) {
			t.Fatalf("%s: a false negative", x.ID)
		}
	}
	falsePos := 0
	const tries = 100000
	for i := 0; i < tries; i++ {
		if pieceMayHold(key, p, fmt.Sprintf("01JOTH%020d", i)) {
			falsePos++
		}
	}
	if rate := float64(falsePos) / tries; rate > 0.02 {
		t.Fatalf("false positives %.2f%%, want about 0.8%%", 100*rate)
	}
	if pieceMayHold(key, &Piece{}, "anything") {
		t.Fatal("an empty filter holds nothing")
	}
}
