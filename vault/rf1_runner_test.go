package vault

import (
	"context"
	"testing"
	"time"
)

// The attachments runner lives only as long as Run: when Run returns while
// the caller's context is still live (here Start's write fails), the
// runner it started ends too (pair finding 4).
func TestRunnerEndsWithRun(t *testing.T) {
	fx := newRotFx(t)
	_ = fx.m.Lock(context.Background())
	m, _, err := fx.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fx.m = m
	testAfterAttStart = func(m *Manager) { m.dirty = true } // something for Start's last write
	defer func() { testAfterAttStart = nil }()
	fx.fs.mu.Lock()
	fx.fs.passState, fx.fs.failState = 1, 1000 // Start's unlock write passes, the one after attStart fails
	fx.fs.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Run(ctx) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Run returned no error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return")
	}
	if ctx.Err() != nil {
		t.Fatal("the caller's context ended")
	}
	for i := 0; ; i++ {
		m.mu.Lock()
		r := m.att
		m.mu.Unlock()
		if r == nil || r.ctx.Err() != nil {
			return
		}
		if i == 100 {
			t.Fatal("the attachments runner outlives Run")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A run loop after an earlier one ended gets a runner of its own: the
// earlier runner, its context ended, may still be recorded until its loop
// clears it (review of finding 4's fix).
func TestRunnerRestartsAfterRun(t *testing.T) {
	for i := 0; i < 20; i++ {
		fx := newRotFx(t)
		_ = fx.m.Lock(context.Background())
		m, _, err := fx.unlock(testPIN, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		fx.m = m
		testAfterAttStart = func(m *Manager) { m.dirty = true }
		fx.fs.mu.Lock()
		fx.fs.passState, fx.fs.failState = 1, 1
		fx.fs.mu.Unlock()
		if err := m.Run(t.Context()); err == nil {
			t.Fatal("Run returned no error")
		}
		testAfterAttStart = nil
		if err := m.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		r := m.att
		m.mu.Unlock()
		if r == nil || r.ctx.Err() != nil {
			t.Fatalf("run %d: no live runner after the second start", i)
		}
		_ = m.Lock(context.Background())
	}
}
