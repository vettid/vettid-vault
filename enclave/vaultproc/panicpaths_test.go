package vaultproc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/hostproto"
	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/internal/vaultipc"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vault/store"
)

// panicBound is crashLockWait (vault): how long a panic's end waits at
// most for the zeroize.
const panicBound = 2 * time.Second

// hangSealer's Destroy (the zeroize's) blocks until released, holding the
// manager's lock.
type hangSealer struct {
	testSealer
	entered, release chan struct{}
}

func (s hangSealer) Destroy() {
	close(s.entered)
	<-s.release
}

// plantedPanic is the value of the panics the tests plant.
type plantedPanic struct{}

// panicStore panics on a write once armed.
type panicStore struct {
	store.Store
	armed atomic.Bool
}

func (s *panicStore) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	if s.armed.Load() {
		panic(plantedPanic{})
	}
	return s.Store.Put(ctx, key, data, ifMatch)
}

// openManager is an open vault (a real Manager on the real relay) on st,
// sealed with sealer.
func openManager(t *testing.T, st store.Store, sealer vault.Sealer) *vault.Manager {
	t.Helper()
	r := relaytest.Start(t, relaytest.Options{})
	k, err := vault.MinKDF()
	if err != nil {
		t.Fatal(err)
	}
	opts := vault.Options{Store: st, Sealer: sealer,
		Release: vault.Release{PCR0: "dev", Number: 1}, MarkDeleting: vault.NoHostMark, ConfirmAppKey: vault.NoHostAppKey,
		Relay: func(base string, key ed25519.PrivateKey) vault.Relay {
			return vault.NewClientRelay(base, key, nil, time.Now)
		}}
	m, err := vault.Create(context.Background(), vault.CreateParams{Options: opts, UserGUID: "u1", PIN: "123456",
		UnlockSecret: bytes.Repeat([]byte{9}, 32), KDF: k, RelayURL: r.URL})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A supervisor's lock during which a goroutine panicked (Panicked after
// the lock ran) is answered as an error (not-deleted for a deletion),
// never as a lock done, though the lock itself returned no error a plain
// lock would answer.
func TestALockAfterAPanicIsAnError(t *testing.T) {
	for _, c := range []struct{ reason, want string }{{"", hostproto.StatusError}, {vault.LockDelete, vaultipc.StatusNotDeleted}} {
		pr, m := runningProc(t)
		m.RecordPanic(&vault.PanicError{Type: "runtime.plainError"})
		if r := pr.lock(context.Background(), c.reason); string(r[0]) != c.want {
			t.Fatalf("%q: answered %q", c.reason, r[0])
		}
	}
}

// A run loop that ended with a panic as the lock began is answered from
// its end (an error, not-deleted for a deletion), even where the manager
// itself shows no panic yet: the lock does not run.
func TestALockAfterTheLoopsPanicDoesNotRun(t *testing.T) {
	for _, c := range []struct{ reason, want string }{{"", hostproto.StatusError}, {vault.LockDelete, vaultipc.StatusNotDeleted}} {
		pr, m := runningProc(t)
		done := make(chan error, 1)
		done <- &vault.PanicError{Type: "runtime.plainError"}
		pr.runDone = done
		if r := pr.lock(context.Background(), c.reason); string(r[0]) != c.want {
			t.Fatalf("%q: answered %q", c.reason, r[0])
		}
		if m.Locked() {
			t.Fatalf("%q: the lock ran", c.reason)
		}
	}
}

// The capacity process's idle loop runs under its recover
// (idleRecovered), never as a plain goroutine (TestNoPlainGoroutines does
// not look at this package).
func TestTheCapacityIdleLoopRunsRecovered(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "capacity.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var started []string
	ast.Inspect(f, func(n ast.Node) bool {
		if g, ok := n.(*ast.GoStmt); ok {
			name := "a function literal"
			if id, ok := g.Call.Fun.(*ast.Ident); ok {
				name = id.Name
			}
			started = append(started, name)
		}
		return true
	})
	if len(started) != 1 || started[0] != "idleRecovered" {
		t.Fatalf("capacity.go starts %q: only idleRecovered", started)
	}
}

// A run loop that ended on its own with a panic decides the process's end
// without asking Locked(), which would wait for the manager's lock: here
// the panic's own zeroize holds it and never returns (its wait is bounded,
// the lock stays held).
func TestARunEndedByAPanicDoesNotWaitForTheLock(t *testing.T) {
	s := hangSealer{testSealer: testSealer{key: bytes.Repeat([]byte{7}, 32)}, entered: make(chan struct{}), release: make(chan struct{})}
	defer close(s.release)
	ps := &panicStore{Store: store.NewMemory()}
	m := openManager(t, ps, s)
	ps.armed.Store(true) // the loop's first write panics
	pr := &proc{log: slog.New(slog.NewTextHandler(io.Discard, nil)), exit: make(chan int, 2), runDone: make(chan error, 1)}
	go pr.run(context.Background(), m)
	var err error
	select {
	case err = <-pr.runDone:
	case <-time.After(panicBound + 5*time.Second):
		t.Fatal("the run loop did not end")
	}
	select {
	case <-s.entered: // the lock is held from here
	default:
		t.Fatal("the loop ended before its zeroize took the lock")
	}
	var pe *vault.PanicError
	if !errors.As(err, &pe) || pe.Type != "vaultproc.plantedPanic" {
		t.Fatalf("the loop ended with %v", err)
	}
	select {
	case code := <-pr.exit:
		if code != ExitError {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the run's end waited for the manager's lock")
	}
}

// A panic in the capacity process's idle loop (here its channel call on
// no connection) is recovered and ends the process as an error.
func TestACapacityIdleLoopPanicEndsAsAnError(t *testing.T) {
	got := make(chan int, 1)
	defer func(f func(int)) { capacityExit = f }(capacityExit)
	capacityExit = func(code int) { got <- code }
	go idleRecovered(channel{}, make(chan struct{}), nil, time.Millisecond)
	select {
	case code := <-got:
		if code != ExitError {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no exit")
	}
}
