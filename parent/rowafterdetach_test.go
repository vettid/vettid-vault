package parent_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/hostproto"
	"github.com/vettid/vettid-vault/internal/parenttest"
	"github.com/vettid/vettid-vault/parent"
)

// gatedTables is an instances table whose next write or delete can be
// held: armed, the call says it has begun and waits until released (or,
// with hang, until its context ends).
type gatedTables struct {
	*parenttest.Tables
	mu               sync.Mutex
	holdPut, holdDel bool
	hang             bool
	holdStart        bool // the next row write waits at its start, before it is counted
	startIn, startGo chan struct{}
	putIn, delIn     chan struct{}
	release          chan struct{}
	puts, dels       atomic.Int64
	putsAfterDel     atomic.Int64
	lastDel          atomic.Int64 // UnixNano of the last delete's start
}

func newGatedTables(t *parenttest.Tables) *gatedTables {
	return &gatedTables{Tables: t, putIn: make(chan struct{}, 1), delIn: make(chan struct{}, 1), release: make(chan struct{}),
		startIn: make(chan struct{}, 1), startGo: make(chan struct{})}
}

func (g *gatedTables) PutInstance(ctx context.Context, r parent.InstanceRow) error {
	g.mu.Lock()
	start := g.holdStart
	g.holdStart = false
	g.mu.Unlock()
	if start {
		g.startIn <- struct{}{}
		<-g.startGo
	}
	g.puts.Add(1)
	if g.dels.Load() > 0 {
		g.putsAfterDel.Add(1)
	}
	g.mu.Lock()
	hold, hang := g.holdPut, g.hang
	g.holdPut = false
	g.mu.Unlock()
	if hold {
		g.putIn <- struct{}{}
		if hang {
			<-ctx.Done()
			return ctx.Err()
		}
		<-g.release
	}
	return g.Tables.PutInstance(ctx, r)
}

func (g *gatedTables) DeleteInstance(ctx context.Context, id string) error {
	g.dels.Add(1)
	g.lastDel.Store(time.Now().UnixNano())
	g.mu.Lock()
	hold := g.holdDel
	g.holdDel = false
	g.mu.Unlock()
	if hold {
		g.delIn <- struct{}{}
		<-g.release
	}
	return g.Tables.DeleteInstance(ctx, id)
}

// rawEnclave is an enclave that answers Ping and Stats.
type rawEnclave struct {
	conn *hostproto.Conn
}

// gatedQueues is a queue service whose next Create can be held: armed,
// it says so on createIn and waits for createGo.
type gatedQueues struct {
	*parenttest.Queues
	hold     atomic.Bool
	createIn chan struct{}
	createGo chan struct{}
	// holdDestroy: the next Destroy (the shutdown's) says so on
	// destroyIn and waits for createGo too.
	holdDestroy atomic.Bool
	destroyIn   chan struct{}
}

func (q *gatedQueues) Destroy(ctx context.Context, url string) error {
	if q.holdDestroy.CompareAndSwap(true, false) {
		q.destroyIn <- struct{}{}
		<-q.createGo
	}
	return q.Queues.Destroy(ctx, url)
}

func (q *gatedQueues) Create(ctx context.Context, name string) (string, error) {
	if q.hold.CompareAndSwap(true, false) {
		q.createIn <- struct{}{}
		<-q.createGo
	}
	return q.Queues.Create(ctx, name)
}

func connectRaw(t *testing.T, h *harness, boot string) *rawEnclave {
	t.Helper()
	return connectRawLoad(t, h, boot, "1")
}

// connectRawLoad is connectRaw whose enclave answers each Ping with this
// load, so that its row can be told from another session's.
func connectRawLoad(t *testing.T, h *harness, boot, load string) *rawEnclave {
	t.Helper()
	c, err := net.Dial("tcp", h.ctl)
	if err != nil {
		t.Fatal(err)
	}
	e := &rawEnclave{}
	e.conn = hostproto.NewConn(c, func(ctx context.Context, f *hostproto.Frame) [][]byte {
		switch f.Kind {
		case hostproto.KindPing:
			return hostproto.Strings(hostproto.StatusOK, load)
		case hostproto.KindStats:
			return hostproto.Strings(hostproto.StatusOK)
		case hostproto.KindShutdown:
			return hostproto.Strings(hostproto.StatusOK)
		}
		return nil
	}, nil)
	t.Cleanup(e.conn.Close)
	if r, err := e.conn.Call(context.Background(), hostproto.KindHello, []byte(pcr), []byte(boot)); err != nil || string(r[0]) != hostproto.StatusOK {
		t.Fatalf("hello: %v %q", err, r)
	}
	if err := e.conn.Notify(hostproto.KindDescriptor, []byte(pcr), []byte(`{"v":1}`), []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	return e
}

func gatedHarness(t *testing.T) (*harness, *gatedTables, *gatedQueues) {
	var g *gatedTables
	q := &gatedQueues{createIn: make(chan struct{}, 1), createGo: make(chan struct{}), destroyIn: make(chan struct{}, 1)}
	h := newHarness(t, func(c *parent.Config) {
		g = newGatedTables(c.Tables.(*parenttest.Tables))
		q.Queues = c.Queues.(*parenttest.Queues)
		c.Tables, c.Queues = g, q
		c.Heartbeat = 50 * time.Millisecond
	})
	// Registered after newHarness's, so it runs before the parent stops: a
	// test that failed with a gate still armed or held does not leave the
	// stop waiting on it.
	t.Cleanup(func() { g.open(); q.open() })
	return h, g, q
}

// open disarms the gates and lets every held call go on (once).
func (g *gatedTables) open() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.holdPut, g.holdDel, g.hang, g.holdStart = false, false, false, false
	select {
	case <-g.release:
	default:
		close(g.release)
	}
	select {
	case <-g.startGo:
	default:
		close(g.startGo)
	}
}

func (q *gatedQueues) open() {
	q.hold.Store(false)
	q.holdDestroy.Store(false)
	select {
	case <-q.createGo:
	default:
		close(q.createGo)
	}
}

func hasRow(h *harness) bool { _, ok := h.tables.Instance("i-test"); return ok }

// stays checks for a while that the instance has no registry row.
func staysWithoutRow(t *testing.T, h *harness, g *gatedTables) {
	t.Helper()
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if hasRow(h) {
			t.Fatalf("a registry row after the enclave disconnected (%d writes after the delete)", g.putsAfterDel.Load())
		}
	}
}

// A heartbeat that pinged the enclave just before it went, and had not
// written the row yet, must not write it after the disconnection deleted
// it: the row would route requests to an instance with no enclave for
// up to 90 s, and nothing would delete it again. (Before: it wrote the
// row back.)
func TestHeartbeatPingedBeforeADisconnectWritesNoRow(t *testing.T) {
	h, g, q := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	// After a disconnection the first heartbeat pings, then checks the
	// queue (ensureQueue) before the write: it is held there.
	q.hold.Store(true)
	e.conn.Close()
	waitFor(t, "row deleted", func() bool { return g.dels.Load() > 0 && !hasRow(h) })
	e = connectRaw(t, h, "boot-2")
	select {
	case <-q.createIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat reached the queue check")
	}
	dels := g.dels.Load()
	e.conn.Close()
	waitFor(t, "row deleted again", func() bool { return g.dels.Load() > dels })
	g.putsAfterDel.Store(0)
	q.open()
	staysWithoutRow(t, h, g)
	if n := g.putsAfterDel.Load(); n != 0 {
		t.Fatalf("%d registry writes after the disconnection's delete", n)
	}
}

// A heartbeat whose write is already under way when the enclave goes:
// the disconnection's delete waits for that write, so the row is gone
// afterwards. (Before: the delete ran first and the write put the row
// back.)
func TestRowWriteUnderWayEndsBeforeTheDelete(t *testing.T) {
	h, g, _ := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdPut = true
	g.mu.Unlock()
	select {
	case <-g.putIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat wrote the row")
	}
	e.conn.Close()
	// The disconnection is seen, and its delete waits for the write.
	time.Sleep(300 * time.Millisecond)
	if n := g.dels.Load(); n != 0 {
		g.open()
		t.Fatalf("%d deletes while a row write was under way", n)
	}
	g.open()
	waitFor(t, "row deleted", func() bool { return g.dels.Load() > 0 && !hasRow(h) })
	staysWithoutRow(t, h, g)
}

// The reverse order: the enclave comes back while the delete of its
// disconnection is still going. The new session's row is written after
// that delete, and stays.
func TestEnclaveBackDuringTheDeleteKeepsItsRow(t *testing.T) {
	h, g, _ := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdDel = true
	g.mu.Unlock()
	e.conn.Close()
	select {
	case <-g.delIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no delete after the disconnection")
	}
	n := g.puts.Load()
	connectRaw(t, h, "boot-2")
	time.Sleep(200 * time.Millisecond) // the new session's heartbeats come while the delete is held
	if p := g.puts.Load(); p != n {
		g.open()
		t.Fatalf("%d row writes while a delete was under way", p-n)
	}
	g.open()
	waitFor(t, "the new session's row", func() bool { return g.puts.Load() > n && hasRow(h) })
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if !hasRow(h) {
			t.Fatal("the new session's row was deleted")
		}
	}
}

// A write that hangs holds the disconnection's delete for at most the
// write's own limit (registryWriteTimeout).
func TestHangingRowWriteHoldsTheDeleteForItsLimitOnly(t *testing.T) {
	const limit = 300 * time.Millisecond
	t.Cleanup(parent.SetRegistryWriteTimeoutForTest(limit)) // restored after the parent has stopped
	h, g, _ := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdPut, g.hang = true, true
	g.mu.Unlock()
	var entered time.Time
	select {
	case <-g.putIn:
		entered = time.Now()
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat wrote the row")
	}
	e.conn.Close()
	waitFor(t, "row deleted", func() bool { return g.dels.Load() > 0 && !hasRow(h) })
	if took := time.Unix(0, g.lastDel.Load()).Sub(entered); took > limit+time.Second {
		t.Fatalf("the delete waited %v for a hanging write (limit %v)", took, limit)
	}
	staysWithoutRow(t, h, g)
}

// The parent's own shutdown deletes the row too: a heartbeat's write
// under way ends before that delete, and none starts after it.
func TestShutdownDeleteComesAfterARowWriteUnderWay(t *testing.T) {
	h, g, _ := gatedHarness(t)
	connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdPut = true
	g.mu.Unlock()
	select {
	case <-g.putIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat wrote the row")
	}
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.stop() }()
	time.Sleep(300 * time.Millisecond)
	if n := g.dels.Load(); n != 0 {
		g.open()
		<-stopped
		t.Fatalf("%d deletes while a row write was under way", n)
	}
	g.open()
	<-stopped
	if hasRow(h) {
		t.Fatalf("a registry row after the parent stopped (%d writes after the delete)", g.putsAfterDel.Load())
	}
}

// The enclave comes back at once, and the new session's heartbeat
// writes its row before the old disconnection's delete gets the row's
// lock: that delete leaves the new row alone. The old session's last
// write is still under way at the disconnection (held at its start), so
// the row it puts back is not taken for the new session's.
func TestEnclaveBackBeforeTheDeleteKeepsItsRow(t *testing.T) {
	in, goOn := make(chan struct{}, 1), make(chan struct{})
	var once atomic.Bool
	t.Cleanup(parent.SetDetachHookForTest(func() {
		if once.CompareAndSwap(false, true) {
			in <- struct{}{}
			<-goOn
		}
	}))
	h, g, _ := gatedHarness(t)
	t.Cleanup(func() {
		select {
		case <-goOn:
		default:
			close(goOn)
		}
	})
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdStart = true
	g.mu.Unlock()
	select {
	case <-g.startIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no heartbeat wrote the row")
	}
	e.conn.Close()
	select {
	case <-in:
	case <-time.After(5 * time.Second):
		t.Fatal("no disconnection seen")
	}
	puts := g.puts.Load()
	g.mu.Lock()
	close(g.startGo)
	g.mu.Unlock()
	connectRawLoad(t, h, "boot-2", "2")
	// The row the old session's write (held at its start above, counted
	// only now) puts back is not the new session's: wait for the row the
	// new session wrote, with its own load.
	waitFor(t, "the new session's row", func() bool {
		r, ok := h.tables.Instance("i-test")
		return g.puts.Load() > puts && ok && r.Load == 2
	})
	close(goOn)
	time.Sleep(200 * time.Millisecond)
	if n := g.dels.Load(); n != 0 {
		t.Fatalf("the old disconnection deleted the new session's row (%d deletes)", n)
	}
	if !hasRow(h) {
		t.Fatal("no registry row for the connected session")
	}
}

// Quick disconnections in a row while a delete hangs: each later one
// deletes for the earlier ones, so one delete waits behind the hanging
// one, not one for each, and the row is gone at the end.
func TestQuickDisconnectionsQueueOneDelete(t *testing.T) {
	h, g, _ := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	g.mu.Lock()
	g.holdDel = true
	g.mu.Unlock()
	e.conn.Close()
	select {
	case <-g.delIn:
	case <-time.After(5 * time.Second):
		t.Fatal("no delete after the disconnection")
	}
	const more = 6
	for i := range more {
		e := connectRaw(t, h, fmt.Sprintf("boot-%d", i+2))
		e.conn.Close()
		waitFor(t, "the disconnection", func() bool { return strings.Count(h.logged(), `"msg":"enclave disconnected"`) >= i+2 })
	}
	g.open()
	waitFor(t, "a later disconnection's delete", func() bool { return g.dels.Load() >= 2 })
	time.Sleep(300 * time.Millisecond)
	if n := g.dels.Load(); n != 2 {
		t.Fatalf("%d deletes for %d disconnections in a row: want the held one and one more", n, more+1)
	}
	if hasRow(h) {
		t.Fatal("a registry row after the last disconnection")
	}
}

// A descriptor that comes during the shutdown, after its row delete and
// with the enclave still connected: the publish it starts (the event
// worker's, whose context outlives Run's) writes no row.
func TestNoRowWrittenAfterTheShutdownDelete(t *testing.T) {
	h, g, q := gatedHarness(t)
	e := connectRaw(t, h, "boot-1")
	waitFor(t, "registry row", func() bool { return hasRow(h) })
	// The shutdown is held right after its row delete (at the queue's).
	q.holdDestroy.Store(true)
	stopped := make(chan struct{})
	go func() { defer close(stopped); h.stop() }()
	select {
	case <-q.destroyIn:
	case <-time.After(10 * time.Second):
		t.Fatal("no shutdown")
	}
	if g.dels.Load() == 0 || hasRow(h) {
		t.Fatal("the queue deleted before the row")
	}
	g.putsAfterDel.Store(0)
	if err := e.conn.Notify(hostproto.KindDescriptor, []byte(pcr), []byte(`{"v":1}`), []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	q.open()
	<-stopped
	if hasRow(h) || g.putsAfterDel.Load() != 0 {
		t.Fatalf("a registry row written after the shutdown's delete (%d writes)", g.putsAfterDel.Load())
	}
}
