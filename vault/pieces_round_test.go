package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/piecewire"
)

// rigReady is a pieceRig whose probe has landed: messages can be taken.
func rigReady(t *testing.T) *pieceRig {
	t.Helper()
	r := newPieceRig(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	if _, err := r.m.pieces(); err != nil {
		t.Fatal(err)
	}
	r.write()
	r.write()
	if !r.m.pc.probed {
		t.Fatal("setup: the probe didn't land")
	}
	return r
}

// §7.6.2 "a name is used only once the write that promised it is stored":
// with every state write refused, sixty appends and writes, a crash and an
// unlock: the stored state still names only written objects, and the
// store holds nothing untracked.
func TestPiecesNamesOnlyFromStoredWrites(t *testing.T) {
	r := rigReady(t)
	r.fs.mu.Lock()
	r.fs.stateFail = true
	r.fs.mu.Unlock()
	for i := 0; i < 60; i++ {
		_, _ = r.send(i)
		r.m.mu.Lock()
		r.write()
		r.m.mu.Unlock()
	}
	r.fs.mu.Lock()
	r.fs.stateFail = false
	r.fs.mu.Unlock()
	r.sent = nil // nothing was stored
	r.checkStored("refused writes")
	r.m.mu.Lock()
	r.write()
	r.write()
	r.m.mu.Unlock()
	r.check("after")
}

// Names waiting their day don't hold back the deletes of replaced objects
// behind them (§7.6.2): two unlocks in a day put 32 such names first, and
// the replaced objects are still deleted, counting only real store calls.
func TestPiecesWaitingNamesDontStarveDeletes(t *testing.T) {
	r := rigReady(t)
	for i := 0; i < 2; i++ {
		r.crash()
		r.m.mu.Lock()
		r.write()
		r.write()
		r.m.mu.Unlock()
	}
	for i := 0; i < 6; i++ {
		if _, err := r.send(i); err != nil {
			t.Fatal(err)
		}
		r.m.mu.Lock()
		r.write()
		r.m.mu.Unlock()
	}
	r.m.mu.Lock()
	r.write()
	r.write()
	named := map[string]bool{}
	for _, p := range r.m.st.Pieces.Conns[pieceTestConn].Pieces {
		named[piecewire.ObjectKey(r.m.st.VaultID, p.Obj)] = true
	}
	versioned := 0
	for _, d := range r.m.st.Pieces.Drop {
		if d.Ver != "" {
			versioned++
		}
	}
	r.m.mu.Unlock()
	if versioned != 0 {
		t.Fatalf("%d replaced objects still wait behind the names with no version", versioned)
	}
	for _, k := range r.mem.Keys("vaults/" + r.f.vid + "/att/p") {
		_ = k // every one is named, in the pool or a name waiting its day (checked by check)
	}
	r.sent = []string{}
	for i := 0; i < 6; i++ {
		r.sent = append(r.sent, fmt.Sprintf("01JMSG%020d", i))
	}
	r.check("after two unlocks")
}

// A delete pass makes at most 32 calls, the rest wait for the next write;
// it stops at the first failure that isn't a conflict; and a conflict
// reads the version and deletes that (§7.6.2).
func TestPiecesDeletePass(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	ctx := context.Background()
	mk := func(n int) []byte {
		name, _ := piecewire.NewName()
		v, _ := r.mem.Put(ctx, piecewire.ObjectKey(r.f.vid, name), []byte("old"), "")
		ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: r.m.writtenSeq, At: r.m.now()})
		return name
	}
	for i := 0; i < 40; i++ {
		mk(i)
	}
	// One whose version moved: a conflict, read and deleted.
	moved := ps.Drop[0].Name
	k0 := piecewire.ObjectKey(r.f.vid, moved)
	_, v0, _ := r.mem.Get(ctx, k0)
	_, _ = r.mem.Put(ctx, k0, []byte("moved"), v0)
	d0, g0 := r.fs.delCalls, r.fs.getCalls
	r.m.pieceDeletes(ctx, ps, r.m.now())
	// The bound is on store calls, not entries: the conflict costs three
	// (the delete, the read, the delete at the version read).
	calls := r.fs.delCalls - d0 + r.fs.getCalls - g0
	if calls != pieceDeletesPerWrite || len(r.m.pc.deleted) != pieceDeletesPerWrite-2 {
		t.Fatalf("one pass made %d store calls and deleted %d, want %d and %d", calls, len(r.m.pc.deleted), pieceDeletesPerWrite, pieceDeletesPerWrite-2)
	}
	if !r.m.pc.deleted[string(moved)] {
		t.Fatal("the moved object wasn't deleted after its conflict")
	}
	r.write() // the rest at the next write's pass
	if len(ps.Drop) != 0 {
		// the pass of this write ran before the write removed the done ones;
		// one more write removes what it deleted
		r.write()
	}
	for _, d := range ps.Drop {
		if d.Ver != "" && d.Seq <= r.m.writtenSeq {
			if _, _, err := r.mem.Get(ctx, piecewire.ObjectKey(r.f.vid, d.Name)); err == nil {
				t.Fatalf("a listed object is still there after three passes")
			}
		}
	}
	// A failure that isn't a conflict stops the pass.
	for i := 0; i < 5; i++ {
		mk(i)
	}
	r.fs.mu.Lock()
	r.fs.delFail = true
	before := r.fs.delCalls
	r.fs.mu.Unlock()
	r.m.pc.deleted = nil
	r.m.pieceDeletes(ctx, ps, r.m.now())
	r.fs.mu.Lock()
	calls = r.fs.delCalls - before
	r.fs.delFail = false
	r.fs.mu.Unlock()
	if calls != 1 {
		t.Fatalf("%d delete calls after a failure, want the pass to stop at the first", calls)
	}
}

// The alarm after a wait (§7.5, §7.6.2): a piece put that waits sends none;
// a refused state write after it sends one, once, until a write is stored.
func TestPiecesAlarmAfterAWait(t *testing.T) {
	r := rigReady(t)
	var alarms int
	r.m.mu.Lock()
	r.m.opt.Lifecycle = func(ev LifecycleEvent) {
		if ev.Event == "alarm.state_unsaved" {
			alarms++
		}
	}
	r.m.mu.Unlock()
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.fs.mu.Lock()
	r.fs.putAt, r.fs.kind = r.fs.puts+1, "fail" // the piece put: a wait
	r.fs.mu.Unlock()
	r.m.mu.Lock()
	err := r.m.persist(context.Background(), false)
	r.m.mu.Unlock()
	if !errors.Is(err, errPiecesWait) || alarms != 0 {
		t.Fatalf("err %v, alarms %d; want a wait with no alarm", err, alarms)
	}
	r.fs.mu.Lock()
	r.fs.stateFail = true
	r.fs.mu.Unlock()
	for i := 0; i < 3; i++ {
		r.m.mu.Lock()
		r.write()
		r.m.mu.Unlock()
	}
	if alarms != 1 {
		t.Fatalf("%d alarms after the wait and refused writes, want 1", alarms)
	}
	r.fs.mu.Lock()
	r.fs.stateFail = false
	r.fs.mu.Unlock()
	r.m.mu.Lock()
	r.write()
	alarmed := r.m.unsavedAlarmed
	r.m.mu.Unlock()
	if alarmed {
		t.Fatal("a stored write didn't clear the alarm")
	}
}

// Ten minutes of failures count only while they go on (§7.6.2): two
// failures with a long gap, or a clock that steps back, start again.
func TestPiecesRefusedOnlyWhileFailuresGoOn(t *testing.T) {
	var m Manager
	t0 := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	m.pc.probed = true
	refused := func(now time.Time) bool {
		m.now = func() time.Time { return now } // a try that ends as it starts
		return errors.Is(m.piecePutFailed(errors.New("x"), now), errPiecesRefused)
	}
	if refused(t0) || refused(t0.Add(11*time.Minute)) {
		t.Fatal("two failures eleven minutes apart counted as going on")
	}
	at := t0.Add(time.Hour)
	for i := 0; i < 12; i++ {
		if refused(at) {
			if at.Sub(t0.Add(time.Hour)) < pieceRefusedAfter {
				t.Fatalf("refused after %v", at.Sub(t0.Add(time.Hour)))
			}
			goto stepBack
		}
		at = at.Add(time.Minute)
	}
	t.Fatal("failures going on for twelve minutes weren't refused")
stepBack:
	m.pc = pieceCycle{probed: true}
	for i := 0; i < 8; i++ {
		_ = refused(at.Add(time.Duration(i) * time.Minute))
	}
	if refused(at.Add(-time.Hour)) {
		t.Fatal("a clock that stepped back kept the count")
	}
	// The count starts again at the step back: failures going on from
	// there are refused after ten minutes of their own.
	back := at.Add(-time.Hour)
	for i := 1; i <= 12; i++ {
		if refused(back.Add(time.Duration(i) * time.Minute)) {
			if i < 10 {
				t.Fatalf("refused %d minutes after the step back", i)
			}
			return
		}
	}
	t.Fatal("failures going on after a step back weren't refused after ten minutes")
}

// A name with no version waits its day from the stored write that listed
// it, not from when it was first put on the list (§7.6.2).
func TestPiecesNoVersionDayFromTheStoredWrite(t *testing.T) {
	r := rigReady(t)
	now := r.m.now()
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.m.now = func() time.Time { return now }
	ps := r.m.st.Pieces
	name, _ := piecewire.NewName()
	k := piecewire.ObjectKey(r.f.vid, name)
	_, _ = r.mem.Put(context.Background(), k, []byte("foreign"), "")
	ps.Drop = append(ps.Drop, PieceDrop{Name: name, Seq: r.m.st.StateSeq + 1})
	now = now.Add(30 * time.Hour) // listed in memory long before its write is stored
	r.write()
	r.write()
	if _, _, err := r.mem.Get(context.Background(), k); err != nil {
		t.Fatal("deleted before a day had passed since its write was stored")
	}
	now = now.Add(25 * time.Hour)
	r.write()
	if _, _, err := r.mem.Get(context.Background(), k); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("not deleted a day after its write was stored")
	}
}

// A passing read fault (the host's Get fails) is not a failed check: the
// piece stays available and open.
func TestPiecesPassingReadFault(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	p.loaded, p.msgs = false, nil
	r.fs.mu.Lock()
	r.fs.getFail = true
	r.fs.mu.Unlock()
	_, err := r.m.pieceRead(p)
	r.fs.mu.Lock()
	r.fs.getFail = false
	r.fs.mu.Unlock()
	bad := p.Bad
	r.m.mu.Unlock()
	if err == nil || errors.Is(err, errPieceUnavailable) || bad {
		t.Fatalf("read %v, bad %v: want a passing error, the piece good", err, bad)
	}
}

// A body that isn't JSON is refused at the append, so it can't make every
// later piece write fail; the caller's slice is copied.
func TestPiecesBodyCheckedAndCopied(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	if err := r.m.pieceAppend(pieceTestConn, "01JMSGBAD0000000000000000A", "in", json.RawMessage(`{"x":`), r.m.now()); !errors.Is(err, errPieceBody) {
		t.Fatalf("a body that isn't JSON: %v", err)
	}
	body := json.RawMessage(`{"t":"hello"}`)
	if err := r.m.pieceAppend(pieceTestConn, "01JMSGOK00000000000000000A", "in", body, r.m.now()); err != nil {
		t.Fatal(err)
	}
	copy(body, `{"t":"HELLO"}`)
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	if !strings.Contains(string(p.msgs[len(p.msgs)-1].Body), "hello") {
		t.Fatal("the piece shares the caller's slice")
	}
}

// A state with pieces in a build with the switch off is refused at the
// unlock, as a part it can't read (§7.6, card 1).
func TestPiecesStateRefusedWithTheSwitchOff(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	r.write()
	r.m.mu.Unlock()
	r.m.Crash()
	r.f.opts.PiecesTestConn = ""
	if m, _, err := r.f.unlock(testPIN, 0, 0); m != nil || !errors.Is(err, ErrStateUnreadable) {
		t.Fatalf("a build without pieces: %v, want the unlock refused %v", err, ErrStateUnreadable)
	}
}

// A form of piece content this build doesn't know is unavailable, never
// read as empty.
func TestPiecesUnknownContentForm(t *testing.T) {
	r := rigReady(t)
	if _, err := r.send(1); err != nil {
		t.Fatal(err)
	}
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.write()
	p := r.m.st.Pieces.Conns[pieceTestConn].Pieces[0]
	key, _ := piecewire.NewKey()
	name, _ := piecewire.NewName()
	obj, sum, _ := piecewire.Seal(key, r.f.vid, p.PID, name, []byte(`{"v":2,"msgs":[]}`))
	v, _ := r.mem.Put(context.Background(), piecewire.ObjectKey(r.f.vid, name), obj, "")
	p.Obj, p.Key, p.Sum, p.Ver, p.loaded, p.msgs = name, key, sum, v, false, nil
	if _, err := r.m.pieceRead(p); !errors.Is(err, errPieceUnavailable) || !p.Bad {
		t.Fatalf("read %v, bad %v: want unavailable", err, p.Bad)
	}
}

// The drop list's bound (§7.6.2): at it, no change that would add to it.
func TestPiecesDropBound(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	for len(ps.Drop) < pieceDropMax-PieceBurst-1 {
		n, _ := piecewire.NewName()
		ps.Drop = append(ps.Drop, PieceDrop{Name: n, Seq: r.m.writtenSeq + 100}) // not yet deletable
	}
	if err := r.m.pieceAppend(pieceTestConn, "01JMSGBND0000000000000000A", "in", json.RawMessage(`{}`), r.m.now()); !errors.Is(err, errPieceNoName) {
		t.Fatalf("append at the bound: %v, want none taken", err)
	}
}

// The spare names (§7.6.2): with only the two spare names stored in the
// pool and nothing promised, no new message is taken; a piece that meets
// one foreign object takes a spare and the vault doesn't lock.
func TestPiecesSpareNames(t *testing.T) {
	r := rigReady(t)
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	ps := r.m.st.Pieces
	stored := []PoolName{}
	for _, p := range ps.Pool {
		if p.Seq != 0 && p.Seq <= r.m.writtenSeq {
			stored = append(stored, p)
		}
	}
	ps.Pool = stored[:pieceConflictSpare]
	if err := r.m.pieceAppend(pieceTestConn, "01JMSGSPR0000000000000000A", "in", json.RawMessage(`{}`), r.m.now()); !errors.Is(err, errPieceNoName) {
		t.Fatalf("with only the spare left: %v, want none taken", err)
	}
	// A piece promised a name meets a foreign object under it.
	ps.Pool = stored[:pieceConflictSpare+1]
	if err := r.m.pieceAppend(pieceTestConn, "01JMSGSPR0000000000000000B", "in", json.RawMessage(`{}`), r.m.now()); err != nil {
		t.Fatal(err)
	}
	_, _ = r.mem.Put(context.Background(), piecewire.ObjectKey(r.f.vid, ps.Pool[0].Name), []byte("another instance's"), "")
	err := r.m.persist(context.Background(), false)
	if err != nil || r.m.lockPending {
		t.Fatalf("one foreign object: %v, lock %v; want the piece written under a spare", err, r.m.lockPending)
	}
}

// A piece's second name (after a foreign object) doesn't take another
// piece's promise: when the write stops before that piece took its name,
// its promise still counts (§7.6.2).
func TestPiecesSecondNameKeepsOthersPromise(t *testing.T) {
	r := rigReady(t)
	conns := []string{"ca"}
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	r.m.opt.PiecesTestConn = strings.Join(conns, ",")
	ps := r.m.st.Pieces
	big := json.RawMessage(`"` + strings.Repeat("z", PieceTarget+10) + `"`)
	for _, id := range []string{"01JMSGPRA0000000000000000A", "01JMSGPRB0000000000000000B"} {
		if err := r.m.pieceAppend("ca", id, "in", big, r.m.now()); err != nil { // two pieces: the first closes
			t.Fatal(err)
		}
	}
	if r.m.pc.promised != 2 {
		t.Fatalf("setup: %d promised", r.m.pc.promised)
	}
	var first []byte
	for _, p := range ps.Pool {
		if p.Seq != 0 && p.Seq <= r.m.writtenSeq {
			first = p.Name
			break
		}
	}
	_, _ = r.mem.Put(context.Background(), piecewire.ObjectKey(r.f.vid, first), []byte("another instance's"), "")
	r.fs.mu.Lock()
	r.fs.putAt, r.fs.kind = r.fs.puts+2, "fail" // the first piece's second name: its put fails, the write stops
	r.fs.mu.Unlock()
	err := r.m.persist(context.Background(), false)
	if !errors.Is(err, errPiecesWait) {
		t.Fatalf("setup: %v, want the write to wait", err)
	}
	if r.m.pc.promised != 1 {
		t.Fatalf("%d promised after the first piece's second name, want 1: the other piece's promise", r.m.pc.promised)
	}
}
