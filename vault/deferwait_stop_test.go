package vault

import (
	"context"
	"testing"
	"time"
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
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		f.m.mu.Lock()
		started := f.m.runCtx != nil
		f.m.mu.Unlock()
		if started {
			break
		}
	}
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
