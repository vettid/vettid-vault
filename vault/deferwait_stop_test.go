package vault

import (
	"context"
	"encoding/base64"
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
	// The fetch runs and the blob is deleted; then the vault, stopping, answers nothing.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		d.relay.blobs.mu.Lock()
		left := len(d.relay.blobs.byID)
		d.relay.blobs.mu.Unlock()
		if left == 0 {
			break
		}
	}
	time.Sleep(200 * time.Millisecond)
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

// A wait that ends the moment Run is cancelled, before Run has returned, answers nothing either: stopping holds
// from the cancellation itself, not from Run's return.
func TestDeferWaitStoppingBeforeRunReturns(t *testing.T) {
	f := newOCFixture(t)
	ch := make(chan struct{})
	g := &waitStub{ch: ch, bound: time.Minute}
	f.m.addFeature(g)
	id := f.sendAs(f.app, "test.wait", `{}`)
	ctx, cancel := context.WithCancel(context.Background())
	done := f.runAsync(ctx)
	runStarted(t, f.m)
	cancel()
	close(ch) // at once: Run may not have returned yet
	for end := time.Now().Add(5 * time.Second); g.endedCount() == 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after its cancellation")
	}
	settle(f.m)
	if r := find(f.inbox(f.app)[f.app.peer.ID], reply(id)); r != nil {
		t.Fatalf("a cancelled vault answered: %+v", r)
	}
	if g.count() != 0 || g.endedCount() != 1 {
		t.Fatalf("continuation ran %d times, end ran %d times; want 0 and 1", g.count(), g.endedCount())
	}
}
