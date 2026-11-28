package enclave

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/suite"
)

// panicBound is crashLockWait (vault): how long a panic's end waits at
// most for the zeroize.
const panicBound = 2 * time.Second

// plantedPanic is the value of the panic the test plants.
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

// hangSealer seals with a fixed key; its Destroy (the zeroize's) blocks
// until released, holding the manager's lock.
type hangSealer struct {
	key              []byte
	entered, release chan struct{}
}

func (s hangSealer) Seal(_ context.Context, pt, aad []byte) ([]byte, error) {
	n, _ := suite.NewNonce()
	ct, err := suite.SealX(s.key, n, aad, pt)
	return append(n, ct...), err
}

func (s hangSealer) Unseal(_ context.Context, b, aad []byte) ([]byte, error) {
	if len(b) < 40 {
		return nil, errors.New("short")
	}
	return suite.OpenX(s.key, b[:24], aad, b[24:])
}

func (s hangSealer) Destroy() {
	close(s.entered)
	<-s.release
}

// panickingManager is an open vault whose run loop panics at its first
// write and whose zeroize then never returns (holding the manager's lock
// until the test ends); OnPanic sends to told.
func panickingManager(t *testing.T) (m *vault.Manager, s hangSealer, told chan *PanicError) {
	t.Helper()
	s = hangSealer{key: bytes.Repeat([]byte{7}, 32), entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { close(s.release) })
	ps := &panicStore{Store: store.NewMemory()}
	told = make(chan *PanicError, 1)
	r := relaytest.Start(t, relaytest.Options{})
	k, err := vault.MinKDF()
	if err != nil {
		t.Fatal(err)
	}
	opts := vault.Options{Store: ps, Sealer: s, Release: vault.Release{PCR0: "dev", Number: 1}, MarkDeleting: vault.NoHostMark,
		ConfirmAppKey: vault.NoHostAppKey, OnPanic: func(pe *PanicError) { told <- pe },
		Relay: func(base string, key ed25519.PrivateKey) vault.Relay {
			return vault.NewClientRelay(base, key, nil, time.Now)
		}}
	m, err = vault.Create(context.Background(), vault.CreateParams{Options: opts, UserGUID: "u1", PIN: "123456",
		UnlockSecret: bytes.Repeat([]byte{9}, 32), KDF: k, RelayURL: r.URL})
	if err != nil {
		t.Fatal(err)
	}
	ps.armed.Store(true) // the loop's first write panics
	return m, s, told
}

// A panic in the run loop ends the vault the bounded way (Fail): recorded,
// OnPanic told with where it happened, and RunRecovered returns within
// the zeroize's bound though the zeroize never returns.
func TestRunRecoveredEndsAPanicWithinItsBound(t *testing.T) {
	m, s, told := panickingManager(t)
	var err error
	ended := make(chan error, 1)
	began := time.Now()
	go func() { ended <- RunRecovered(context.Background(), m) }()
	var pe *PanicError
	select {
	case pe = <-told:
	case <-time.After(panicBound + 3*time.Second):
		t.Fatal("OnPanic not called")
	}
	if pe.Type != "enclave.plantedPanic" || len(pe.Frames) == 0 || !strings.Contains(pe.Frames[0], "runrecovered_test.go:") {
		t.Fatalf("described as %s %q", pe.Type, pe.Frames)
	}
	select {
	case err = <-ended:
	case <-time.After(panicBound + 3*time.Second):
		t.Fatal("RunRecovered waited for a zeroize that never returns")
	}
	if d := time.Since(began); d > panicBound+2*time.Second {
		t.Fatalf("returned after %v", d)
	}
	var got *PanicError
	if !errors.As(err, &got) || got != pe || !m.Panicked() {
		t.Fatalf("returned %v, panicked %v", err, m.Panicked())
	}
	select {
	case <-s.entered:
	default:
		t.Fatal("not zeroized")
	}
}

// The in-process host drops a vault whose loop panicked without asking
// Locked(), which would wait for the lock the panic's zeroize holds.
func TestLocalHostDropsAPanickedVaultWithoutTheLock(t *testing.T) {
	m, _, _ := panickingManager(t)
	stopped := make(chan error, 1)
	h := &LocalHost{vaults: map[string]*running{}, stopped: func(_ string, err error) { stopped <- err }}
	h.start("v1", m, time.Time{})
	h.mu.Lock()
	r := h.vaults["v1"]
	h.mu.Unlock()
	select {
	case <-r.done:
	case <-time.After(panicBound + 3*time.Second):
		t.Fatal("the host waited for the manager's lock")
	}
	if err := <-stopped; !errors.Is(err, ErrPanic) {
		t.Fatalf("stopped with %v", err)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.vaults["v1"] != nil {
		t.Fatal("the panicked vault was kept")
	}
}
