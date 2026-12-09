package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/pushwire"
)

// countStore counts the writes (puts and deletes) that reach the store.
type countStore struct {
	store.Store
	n atomic.Int32
}

func (c *countStore) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	c.n.Add(1)
	return c.Store.Put(ctx, key, data, ifMatch)
}

func (c *countStore) Delete(ctx context.Context, key string, ifMatch store.Version) error {
	c.n.Add(1)
	return c.Store.Delete(ctx, key, ifMatch)
}

// plantedPanic is the value of the panics the tests plant.
type plantedPanic struct{}

// gateFunc is a TransferGate that runs f on every admission.
type gateFunc func()

func (g gateFunc) Admit(context.Context, int) (func(), error) {
	g()
	return func() {}, nil
}

// hasFrame reports a frame of pe in function fn (inlined into another
// or not).
func hasFrame(pe *PanicError, fn string) bool {
	for _, f := range pe.Frames {
		if strings.Contains(f, fn) {
			return true
		}
	}
	return false
}

// The attachments runner's real cleanups (attLoop's, transfer's) take
// m.mu; a panic in a region locked inline leaves it held by the panicking
// goroutine. The cleanups record the panic and pass it on instead of
// taking the lock again, so the panic is reported at once, described
// where it happened, Crash gives up on the held lock within its bound, and
// nothing is stored after it. The panic is planted under an inline lock at
// a real step: the AttachStep hook at "thumb" (attLoop's pass) and the
// instance's admission (inside transfer).
func TestAPanicUnderAnInlineLockInTheAttachmentsRunnerEndsTheVault(t *testing.T) {
	for _, c := range []struct{ site, frame string }{
		{"attLoop", "(*Manager).attMaintain"},
		{"transfer", "(*Manager).transfer"},
		{"owner fetch", "(*Manager).ownerFetchJob"},
	} {
		t.Run(c.site, func(t *testing.T) {
			d := newDevFixture(t)
			cs := &countStore{Store: d.store}
			got := make(chan *PanicError, 1)
			var planted atomic.Bool
			plant := func() {
				d.m.mu.Lock() // a region locked inline, never unlocked
				planted.Store(true)
				panic(plantedPanic{})
			}
			before := attLoopIDs()
			t.Cleanup(func() { releasePlanted(t, d.m, &planted, before, c.site != "attLoop") })
			id := "01JB2Z6V9K3M4N5P6Q7R8S9T70"
			began := time.Now()
			d.withLock(func(m *Manager) {
				m.opt.Store = cs
				m.opt.OnPanic = func(pe *PanicError) { got <- pe }
				a := m.st.attach()
				switch c.site {
				case "attLoop":
					m.opt.Hooks.AttachStep = func(step string) error {
						if step == "thumb" {
							plant()
						}
						return nil
					}
					a.Entries[id] = &AttEntry{ID: id, Conn: "c1", Dir: DirOut, State: AttSending, CW: true, Stopped: true,
						Key: make([]byte, 32), Thumb: []byte("thumbnail")}
				case "owner fetch":
					// An owner fetch's transfer (its own cleanup over
					// transfer's): the admission panics.
					m.opt.Transfers = gateFunc(plant)
					m.attStart(context.Background())
					m.att.fetchQ = append(m.att.fetchQ, &attFetch{device: d.devPeer.ID, req: envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T72", Type: "message.attachment.get"},
						att: id, at: m.now()})
					return
				case "transfer":
					m.opt.Transfers = gateFunc(plant)
					a.Entries[id] = &AttEntry{ID: id, Conn: "c1", Dir: DirOut, State: AttPreparing, Key: make([]byte, 32),
						Blob: &AttBlob{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T71", Key: make([]byte, 32)}}
				}
				m.attStart(context.Background())
			})
			var pe *PanicError
			select {
			case pe = <-got:
			case <-time.After(crashLockWait + 3*time.Second):
				t.Fatal("the panic was not reported: the cleanup took the lock the panic held")
			}
			if d := time.Since(began); d >= crashLockWait {
				t.Fatalf("reported after %v, not at once", d)
			}
			if pe.Type != "vault.plantedPanic" || len(pe.Frames) == 0 || !strings.Contains(pe.Frames[0], "panicpaths_test.go:") || !hasFrame(pe, c.frame) {
				t.Fatalf("described as %s %q", pe.Type, pe.Frames)
			}
			if !d.m.Panicked() || d.m.RecordedPanic() != pe {
				t.Fatalf("panicked %v, recorded %+v", d.m.Panicked(), d.m.RecordedPanic())
			}
			writes := cs.n.Load()
			t0 := time.Now()
			d.m.Crash() // the planted region holds the lock for ever
			if el := time.Since(t0); el < crashLockWait || el > crashLockWait+2*time.Second {
				t.Fatalf("Crash returned after %v", el)
			}
			if err := d.m.persist(context.Background(), false); err != ErrLocked {
				t.Fatalf("persist after the panic: %v", err)
			}
			if n := cs.n.Load(); n != writes {
				t.Fatalf("%d writes after the panic", n-writes)
			}
		})
	}
}

// attLoopIDs gives the ids of the goroutines in an attachments runner's
// loop.
func attLoopIDs() map[string]bool {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	ids := map[string]bool{}
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		if !bytes.Contains(g, []byte(".(*Manager).attLoop(")) {
			continue
		}
		if f := bytes.Fields(g); len(f) > 1 && string(f[0]) == "goroutine" {
			ids[string(f[1])] = true
		}
	}
	return ids
}

// releasePlanted ends what a planted panic left behind once its test is
// over. The planted region never unlocks m.mu, so Crash gives up on it
// and the test's runner is never stopped: its next pass would wait on the
// lock for the rest of the run, which a slow -race run can't tell from a
// hang. Under the planted lock the vault is zeroized as Crash would have
// (attStop ends the runner), the lock is released, and the test waits for
// its own runners (those not in before) to end. ownRunner: the runner
// outlives the panic (it didn't panic itself), so there is one to wait for.
func releasePlanted(t *testing.T, m *Manager, planted *atomic.Bool, before map[string]bool, ownRunner bool) {
	if !planted.Load() {
		return
	}
	ours := map[string]bool{}
	for id := range attLoopIDs() {
		if !before[id] {
			ours[id] = true
		}
	}
	if ownRunner && len(ours) == 0 {
		t.Error("no runner of the test's own to wait for")
	}
	if m.mu.TryLock() {
		// Unlocking an unlocked mutex would end the whole test binary.
		m.mu.Unlock()
		t.Error("the panic's path released the planted lock")
		return
	}
	m.zeroize()
	m.mu.Unlock()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		left := 0
		for id := range attLoopIDs() {
			if ours[id] {
				left++
			}
		}
		if left == 0 {
			return
		}
		if time.Now().After(end) {
			t.Errorf("%d of the test's attachments runners still parked", left)
			return
		}
	}
}

// The orphan purge's part under the lock refuses after a panic: no blob
// is listed for deletion, and nothing of the purge is recorded or written.
func TestAfterAPanicTheOrphanPurgeDoesNothing(t *testing.T) {
	for _, panicked := range []bool{false, true} {
		d := newDevFixture(t)
		cs := &countStore{Store: d.store}
		r := &attRunner{ctx: context.Background(), lastRun: map[string]time.Time{}, running: map[string]bool{}, fetching: map[string]int{}}
		var list BlobList
		d.withLock(func(m *Manager) {
			m.opt.Store = cs
			m.att = r
			list.Blobs = []BlobEntry{{BlobID: "01JB2Z6V9K3M4N5P6Q7R8S9T71", CreatedAt: m.attNow().Add(-48 * time.Hour).Format(time.RFC3339)}}
		})
		if panicked {
			d.m.RecordPanic(&PanicError{Type: "runtime.plainError"})
		}
		del, ok := d.m.attPurgeList(r, list)
		if !panicked {
			// The check proves something: without a panic the orphan goes.
			if !ok || len(del) != 1 || !r.purged || cs.n.Load() == 0 {
				t.Fatalf("no panic: %v %v purged %v writes %d", del, ok, r.purged, cs.n.Load())
			}
			continue
		}
		if ok || len(del) != 0 || r.purged || cs.n.Load() != 0 {
			t.Fatalf("after a panic: %v %v purged %v writes %d", del, ok, r.purged, cs.n.Load())
		}
		d.withLock(func(m *Manager) {
			if !m.st.attach().PurgedAt.IsZero() {
				t.Fatal("the purge was recorded after a panic")
			}
		})
	}
}

// A lock that meets a panic ends without a lifecycle "locked" (the
// process's end says error), for a plain lock and for a deletion's.
func TestAfterAPanicNoLockIsReported(t *testing.T) {
	for _, deleting := range []bool{false, true} {
		for _, panicked := range []bool{false, true} {
			d := newDevFixture(t)
			var events []string
			d.withLock(func(m *Manager) {
				m.opt.Lifecycle = func(ev LifecycleEvent) { events = append(events, ev.Event) }
				if deleting {
					m.st.Deleting = &Deletion{At: m.now(), Via: "host"}
				}
			})
			if panicked {
				d.m.RecordPanic(&PanicError{Type: "runtime.plainError"})
			}
			_ = d.m.Lock(context.Background())
			reported := false
			for _, e := range events {
				reported = reported || e == "locked"
			}
			if reported == panicked || !d.m.Locked() {
				t.Fatalf("deleting %v, panicked %v: events %q, locked %v", deleting, panicked, events, d.m.Locked())
			}
		}
	}
}

// The outbox drain sends nothing after a panic, neither the stored
// entries nor the memory-only ones, and drops none of them.
func TestAfterAPanicTheOutboxDrainSendsNothing(t *testing.T) {
	for _, panicked := range []bool{false, true} {
		d := newDevFixture(t)
		mb := d.devPeer.Relay.Mailbox
		d.withLock(func(m *Manager) {
			p := d.devPeer
			e := func(id string) *OutboxEntry {
				return &OutboxEntry{ID: id, Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("p"), BestEffort: true, Created: m.now()}
			}
			m.st.Outbox = append(m.st.Outbox, e("stored"))
			m.volatile = append(m.volatile, e("memory"))
		})
		before := d.depositsTo(mb)
		if panicked {
			d.m.RecordPanic(&PanicError{Type: "runtime.plainError"})
		}
		d.m.drainOutbox(context.Background())
		sent := d.depositsTo(mb) - before
		d.withLock(func(m *Manager) {
			var stored *OutboxEntry
			for _, e := range m.st.Outbox {
				if e.ID == "stored" {
					stored = e
				}
			}
			switch {
			case !panicked && (sent != 2 || len(m.volatile) != 0):
				t.Fatalf("no panic: %d sent, %d memory-only left: the check proves nothing", sent, len(m.volatile))
			case panicked && (sent != 0 || stored == nil || stored.Done || len(m.volatile) != 1):
				t.Fatalf("after a panic: %d sent, stored %+v, %d memory-only left", sent, stored, len(m.volatile))
			}
		})
	}
}

// hangSealer's Destroy (zeroize's) blocks until released.
type hangSealer struct {
	testSealer
	entered, release chan struct{}
}

func (s hangSealer) Destroy() {
	close(s.entered)
	<-s.release
}

// A zeroize that never returns (a lock it takes held for ever) neither
// stops OnPanic nor holds the panic's end beyond crashLockWait.
func TestAPanicWhoseZeroizeHangsEndsWithinItsBound(t *testing.T) {
	s := hangSealer{entered: make(chan struct{}), release: make(chan struct{})}
	defer close(s.release)
	told := make(chan *PanicError, 1)
	m := &Manager{opt: Options{Sealer: s, OnPanic: func(pe *PanicError) { told <- pe }}}
	pe := &PanicError{Type: "runtime.plainError"}
	ended := make(chan struct{})
	began := time.Now()
	go func() {
		defer close(ended)
		m.Fail(pe)
	}()
	select {
	case got := <-told:
		if got != pe {
			t.Fatalf("told %+v", got)
		}
	case <-time.After(crashLockWait + 3*time.Second):
		t.Fatal("OnPanic not called while the zeroize hangs")
	}
	select {
	case <-s.entered:
	case <-time.After(crashLockWait + 3*time.Second):
		t.Fatal("the zeroize did not start")
	}
	select {
	case <-ended:
		if d := time.Since(began); d < crashLockWait-100*time.Millisecond || d > crashLockWait+2*time.Second {
			t.Fatalf("ended after %v", d)
		}
	case <-time.After(crashLockWait + 3*time.Second):
		t.Fatal("the end waited for a zeroize that never returns")
	}
	if !m.Panicked() {
		t.Fatal("not panicked")
	}
}

// panicSink is an activity sink that panics on one kind.
type panicSink struct {
	recSink
	kind string
}

func (s *panicSink) RecordActivity(_ *Session, a Activity) {
	if a.Kind == s.kind {
		panic(plantedPanic{})
	}
}

// panicGW is a push gateway whose wakes panic, or answer gone.
type panicGW struct {
	*fakeGW
	gone bool
}

func (g *panicGW) Wake(context.Context, ed25519.PrivateKey, string) (string, error) {
	if g.gone {
		return "", &pushwire.Error{Status: 410, Code: pushwire.CodeTokenGone}
	}
	panic(plantedPanic{})
}

// The relay stream reader (its goFn set by track) and the push sender and
// its applier (newPusher given m.Go by pushSync) are goroutines of the
// vault's own: a panic in one ends the vault (OnPanic, Panicked), never a
// plain goroutine's end of the process.
func TestThePushAndRelayGoroutinesAreTheVaults(t *testing.T) {
	wait := func(t *testing.T, got chan *PanicError, typ, frame string) {
		t.Helper()
		select {
		case pe := <-got:
			if pe.Type != typ || !hasFrame(pe, frame) {
				t.Fatalf("described as %s %q", pe.Type, pe.Frames)
			}
		case <-time.After(crashLockWait + 3*time.Second):
			t.Fatal("not reported")
		}
	}
	t.Run("relay reader", func(t *testing.T) {
		got := make(chan *PanicError, 1)
		m := &Manager{opt: Options{OnPanic: func(pe *PanicError) { got <- pe }}}
		c := NewClientRelay("https://relay.example.org", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32)), nil, time.Now)
		m.track(c)
		// The collector a tracked relay makes (Collector), on a stream
		// whose read panics: a zero relayclient.Stream has no connection.
		// Should a zero stream ever stop panicking, the test fails (no
		// report), never passes vacuously.
		w := c.newWSCollector(&relayclient.Stream{})
		w.start(context.Background())
		wait(t, got, "runtime.errorString", "(*wsCollector).start")
		if !m.Panicked() {
			t.Fatal("not panicked")
		}
	})
	for _, c := range []struct {
		name  string
		gone  bool
		frame string
	}{{"push sender", false, "(*pusher).run"}, {"push applier", true, "(*pusher).applier"}} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			got := make(chan *PanicError, 1)
			d.m.addFeature(&panicSink{kind: "push.token_gone"})
			d.withLock(func(m *Manager) {
				m.opt.OnPanic = func(pe *PanicError) { got <- pe }
				m.opt.Push, m.opt.PushTiming = &panicGW{fakeGW: newFakeGW(), gone: c.gone}, fastPush
				m.st.Push = &PushRegistration{DeviceID: d.devPeer.ID, WakeSeed: bytes.Repeat([]byte{6}, 32), WakeBlob: "blob"}
				m.pushSync()
				m.push.trigger(true)
			})
			wait(t, got, "vault.plantedPanic", c.frame)
			if !d.m.Panicked() {
				t.Fatal("not panicked")
			}
		})
	}
}

// A deletion that meets a panic ends without a lifecycle "locked" (its
// mark refused, the vault zeroized as a crash would): the host's deletion
// (LockReason, the header's mark refused after the panic), and one a batch
// marked (ProcessBatch's deletePending; the panic lands after the batch's
// flush stored the header's mark, and the host's mark then fails). Without
// a panic they report "deleted", or "locked" when the host's mark fails.
func TestAfterAPanicADeletionReportsNoLock(t *testing.T) {
	for _, c := range []struct {
		path             string
		panicked, noMark bool
		want             string
		notices          bool // anything deposited (the deletion's notices)
		gone             int  // mailbox deletions
	}{
		{"host", false, false, "[deleted]", true, 1},
		{"host", true, false, "[]", false, 0},
		{"batch", false, false, "[deleted]", true, 1},
		{"batch", false, true, "[locked]", false, 0},
		{"batch", true, true, "[]", false, 0},
		// A deletion whose header mark was stored before the panic finishes
		// all the same (the host's mark, the mailbox, the erase, `deleted`),
		// but without its notices: nothing is sent after a panic.
		{"batch", true, false, "[deleted]", false, 1},
	} {
		d := newDevFixture(t)
		var events []string
		pe := &PanicError{Type: "runtime.plainError"}
		d.withLock(func(m *Manager) {
			m.opt.Lifecycle = func(ev LifecycleEvent) { events = append(events, ev.Event) }
			m.opt.DeleteRetry = fastRetry
			if c.noMark {
				m.opt.MarkDeleting = func(context.Context, string) error { return errors.New("host down") }
			}
			if c.path == "batch" {
				m.beginDelete("app", m.now()) // as vault.delete's handler: finished at the batch's end
				m.opt.Hooks.AfterFlush = func() error {
					if c.panicked {
						m.RecordPanic(pe) // another goroutine's, after the flush
					}
					return nil
				}
			}
		})
		before := len(d.relay.deposits)
		if c.path == "host" {
			if c.panicked {
				d.m.RecordPanic(pe)
			}
			_ = d.m.LockReason(context.Background(), LockDelete)
		} else {
			_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
		}
		if got := fmt.Sprint(events); got != c.want || !d.m.Locked() {
			t.Fatalf("%+v: events %s, locked %v", c, got, d.m.Locked())
		}
		if sent := len(d.relay.deposits) > before; sent != c.notices || d.relay.mailboxDeleted != c.gone {
			t.Fatalf("%+v: notices sent %v, mailbox deleted %d times", c, sent, d.relay.mailboxDeleted)
		}
	}
}

// After a panic the host reports a flush would send (alarms, app key,
// backup bit) are not sent: no write stores what they describe. The
// clears of orphaned next keys still go: they only take a key off the
// host's row, which no stored header names.
func TestAfterAPanicNoHostReportIsSent(t *testing.T) {
	for _, panicked := range []bool{false, true} {
		d := newDevFixture(t)
		var events []string
		if panicked {
			d.m.RecordPanic(&PanicError{Type: "runtime.plainError"})
		}
		d.withLock(func(m *Manager) {
			m.opt.Lifecycle = func(ev LifecycleEvent) { events = append(events, ev.Event) }
			m.alarms = []string{"x"}
			m.appKeyChanged, m.backupChanged = true, true
			m.orphans = []orphanClear{{key: bytes.Repeat([]byte{7}, 32), seq: 2, hseq: 3}}
			m.reportAlarms()
			m.reportAppKey()
		})
		want := "[alarm.x " + EventAppKey + " " + EventAppKeyNextClear + " " + EventCredentialBackup + "]"
		if panicked {
			want = "[" + EventAppKeyNextClear + "]"
		}
		if got := fmt.Sprint(events); got != want {
			t.Fatalf("panicked %v: events %s, want %s", panicked, got, want)
		}
	}
}

// panicDestroySealer's Destroy (the zeroize's) panics.
type panicDestroySealer struct{ testSealer }

func (panicDestroySealer) Destroy() { panic(plantedPanic{}) }

// A zeroize that panics in turn changes nothing: OnPanic is told, the
// panic's end returns, and the process lives on to end as OnPanic decides.
func TestAPanicWhoseZeroizePanicsEndsAllTheSame(t *testing.T) {
	told := make(chan *PanicError, 1)
	m := &Manager{opt: Options{Sealer: panicDestroySealer{}, OnPanic: func(pe *PanicError) { told <- pe }}}
	pe := &PanicError{Type: "runtime.plainError"}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		m.Fail(pe)
	}()
	select {
	case <-ended:
	case <-time.After(crashLockWait + 3*time.Second):
		t.Fatal("Fail did not return")
	}
	select {
	case got := <-told:
		if got != pe {
			t.Fatalf("told %+v", got)
		}
	default:
		t.Fatal("OnPanic not told")
	}
}

// Collector makes its stream collector with newWSCollector (whose reader
// runs through the relay's goFn), never a wsCollector of its own.
func TestTheStreamCollectorIsMadeByNewWSCollector(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "relay.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name == "newWSCollector" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if id, ok := x.Type.(*ast.Ident); ok && id.Name == "wsCollector" {
					t.Errorf("%s makes a wsCollector itself: use newWSCollector", fn.Name.Name)
				}
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "newWSCollector" && fn.Name.Name == "Collector" {
					found = true
				}
			}
			return true
		})
	}
	if !found {
		t.Error("Collector does not call newWSCollector")
	}
}
