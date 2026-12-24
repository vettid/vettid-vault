package vault

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// A wait that ends once Run has been cancelled answers nothing, as for a lock: the continuation does not run, and
// the wait's end still runs once (the handler's books are closed).
func TestDeferWaitStoppingNoAnswer(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	ctx, cancel := context.WithCancel(context.Background())
	done := f.runAsync(ctx)
	runStarted(t, f.m)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its cancellation")
	}
	close(ch)
	for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	settle(f.m)
	if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
		t.Fatalf("a stopping vault answered: %+v", r)
	}
	if g.count() != 0 {
		t.Fatal("the continuation ran after Run was cancelled")
	}
	if g.endedCount() != 1 {
		t.Fatalf("the wait's end ran %d times, want 1", g.endedCount())
	}
}

// Before Run starts (a test host, or a batch processed without Run) a wait still answers: stopping is false.
func TestDeferWaitAnswersBeforeRun(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	close(ch)
	if r := awaitReply(f, f.app, id, 5*time.Second); r == nil {
		t.Fatal("no answer before Run")
	}
}

// A blob call (DeferBlob) whose fetch ends once Run has been cancelled answers nothing either, and its call does
// not run.
func TestBlobCallStoppingNoAnswer(t *testing.T) {
	d := newDevFixture(t)
	st := &blobStub{}
	d.m.addFeature(st)
	max, ttl := int64(1<<24), int64(3600)
	d.m.limits.MaxBlobBytes, d.m.limits.BlobTTLSeconds = &max, &ttl
	data, k, sum, err := envelope.SealBlob([]byte("hello blob"))
	if err != nil {
		t.Fatal(err)
	}
	d.relay.blobs = &stubBlobs{byID: map[string]stubBlob{}}
	id := "01JB2Z6V9K3M4N5P6Q7R8S0009"
	d.relay.blobs.byID[id] = stubBlob{mailbox: mailboxOf(d.relay.key), data: data}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.m.Run(ctx) }()
	runStarted(t, d.m)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its cancellation")
	}
	body := `{"id":"` + id + `","key":"` + base64.StdEncoding.EncodeToString(k) + `","sha256":"` + base64.StdEncoding.EncodeToString(sum[:]) + `","size":10}`
	req := d.sendAs(d.self(), "test.blobcall", body)
	// The fetch runs and the blob is deleted; then the call takes the vault's lock, clears its busy mark and,
	// the vault stopping, answers nothing.
	deleted, finished := false, false
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !(deleted && finished); time.Sleep(10 * time.Millisecond) {
		d.relay.blobs.mu.Lock()
		deleted = len(d.relay.blobs.byID) == 0
		d.relay.blobs.mu.Unlock()
		d.m.mu.Lock()
		finished = len(d.m.blobBusy) == 0
		d.m.mu.Unlock()
	}
	if !deleted {
		t.Fatal("the blob was not deleted")
	}
	if !finished {
		t.Fatal("the blob call did not end")
	}
	// The call's decision is made under the lock: taking it once more waits it out (its busy mark is gone).
	d.m.mu.Lock()
	busy := len(d.m.blobBusy)
	d.m.mu.Unlock()
	if busy != 0 {
		t.Fatalf("%d blob calls still marked busy", busy)
	}
	settle(d.m)
	for _, x := range d.appInbox() {
		if x.Re == req {
			t.Fatalf("a stopping vault answered a blob call: %+v", x)
		}
	}
	st.mu.Lock()
	runs := st.runs
	st.mu.Unlock()
	if runs != 0 {
		t.Fatal("the blob call ran after Run was cancelled")
	}
}

// runStarted waits until Run has recorded its context; it fails the test if Run does not start.
func runStarted(t *testing.T, m *Manager) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		m.mu.Lock()
		started := m.runCtx != nil
		m.mu.Unlock()
		if started {
			return
		}
	}
	t.Fatal("Run did not start")
}

// A wait that ends once Run is cancelled, while Run is still held inside its collect (it has not returned),
// answers nothing either: stopping holds from the cancellation itself, not from Run's return.
func TestDeferWaitStoppingBeforeRunReturns(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	inCollect, release := make(chan struct{}), make(chan struct{})
	r := &refusingRelay{err: ErrRelayClosed, first: func() { close(inCollect); <-release }}
	f.refuseAll(r, time.Hour, newHKClock(time.Now()))
	ctx, cancel := context.WithCancel(context.Background())
	done := f.runAsync(ctx)
	select {
	case <-inCollect: // Run is held in its first collect, without the vault's lock
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not collect")
	}
	cancel()
	close(ch)
	for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	if g.endedCount() != 1 {
		t.Fatalf("the wait's end ran %d times, want 1", g.endedCount())
	}
	select {
	case <-done:
		t.Fatal("Run returned before the check: the order was not held")
	default:
	}
	// The wait's decision is made under the lock: taking it once more waits it out (its busy mark is gone).
	f.m.mu.Lock()
	busy := len(f.m.waitBusy)
	f.m.mu.Unlock()
	if busy != 0 {
		t.Fatalf("%d waits still marked busy", busy)
	}
	if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
		t.Fatalf("a cancelled vault answered: %+v", r)
	}
	if g.count() != 0 {
		t.Fatal("the continuation ran after Run was cancelled")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its release")
	}
}

// A Run that returns on its own (its relay closed), its caller's context still live, is stopping too: a wait that
// ends after that answers nothing. Run's own context is what counts, not its caller's.
func TestDeferWaitStoppingAfterRunReturnsOnItsOwn(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	f.refuseAll(&refusingRelay{err: ErrRelayClosed}, time.Hour, newHKClock(time.Now()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := f.runAsync(ctx)
	select {
	case err := <-done:
		if !errors.Is(err, ErrRelayClosed) {
			t.Fatalf("Run returned %v, want ErrRelayClosed", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return on its own")
	}
	if ctx.Err() != nil {
		t.Fatal("the caller's context ended")
	}
	f.m.mu.Lock()
	locked, gone := f.m.locked, f.m.st == nil
	f.m.mu.Unlock()
	if locked || gone {
		t.Fatalf("the vault is locked (%v) or zeroized (%v): the lock's guard, not stopping, would be tested", locked, gone)
	}
	close(ch)
	for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	// The wait's decision is made under the lock: taking it once more waits it out (its busy mark is gone).
	f.m.mu.Lock()
	busy := len(f.m.waitBusy)
	f.m.mu.Unlock()
	if busy != 0 {
		t.Fatalf("%d waits still marked busy", busy)
	}
	if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
		t.Fatalf("a vault whose Run returned answered: %+v", r)
	}
	if g.count() != 0 || g.endedCount() != 1 {
		t.Fatalf("continuation ran %d times, end ran %d times; want 0 and 1", g.count(), g.endedCount())
	}
}
