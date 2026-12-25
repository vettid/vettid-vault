package vault

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vault/store"
)

// sizeStore refuses a state object larger than max, as the parent refuses
// one larger than MaxObject ("object too large to store"), and records the
// size of each state it stored or refused.
type sizeStore struct {
	store.Store
	mu      sync.Mutex
	max     int
	stored  []int
	refused []int
}

func (s *sizeStore) Put(ctx context.Context, key string, data []byte, ifMatch store.Version) (store.Version, error) {
	if strings.HasSuffix(key, "/state") {
		s.mu.Lock()
		if s.max > 0 && len(data) > s.max {
			s.refused = append(s.refused, len(data))
			s.mu.Unlock()
			return "", errors.New("sizestore: object too large to store")
		}
		s.stored = append(s.stored, len(data))
		s.mu.Unlock()
	}
	return s.Store.Put(ctx, key, data, ifMatch)
}

func (s *sizeStore) last() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stored[len(s.stored)-1]
}

// A reproduction, not a rule (card GC #34225): a connection's messages grow
// the receiving vault's one state object past the store's limit (here the
// last good state plus 64 KiB stands in for the parent's 64 MiB). What
// happens then: every write is refused, nothing is acked or answered, the
// lock loses what was in memory, and a vault whose last good state is
// itself over the limit when the unlock writes it does not open.
func TestStateTooLargeReproduction(t *testing.T) {
	a, b := firstContact(t, connected)
	ss := &sizeStore{Store: b.store}
	b.m.mu.Lock()
	b.m.opt.Store = ss
	if err := b.m.persist(context.Background(), false); err != nil {
		b.m.mu.Unlock()
		t.Fatal(err)
	}
	b.m.mu.Unlock()
	start := ss.last()
	ss.max = start + 64<<10
	pk := a.m.keys.relay.Public().(ed25519.PublicKey)

	// a sends b batches of 20 messages of a type b does not know: each is
	// answered unsupported_type, its answer cached (§8.2), its inner id
	// and msg_id kept for the dedupe; the state grows by each.
	batch := func(n, round int) (error, *fakeCollector) {
		a.m.mu.Lock()
		for _, p := range a.m.st.Connections {
			for range n {
				a.m.sendTo(p, "x.repro", []byte(`{}`), a.m.now())
			}
		}
		a.m.mu.Unlock()
		var msgs []Message
		for i, d := range srTake(t, a, b) {
			msgs = append(msgs, Message{MsgID: fmt.Sprintf("r%d-%d", round, i), Sender: relayauth.EncodeKey(pk), JTI: d.jti, Payload: d.payload})
		}
		c := &fakeCollector{}
		return b.m.ProcessBatch(context.Background(), c, msgs), c
	}
	handled, round := 0, 0
	var err error
	var c *fakeCollector
	for ; round < 500; round++ {
		if err, c = batch(20, round); err != nil {
			break
		}
		handled += 20
		srTake(t, b, a) // its answers, sent
	}
	if err == nil {
		t.Fatal("the state never outgrew the store's limit")
	}
	t.Logf("last good state %d bytes; %d messages later (%d bytes) the write is refused: %v", start, handled, ss.refused[0], err)

	b.m.mu.Lock()
	behind := b.m.stateBehind
	b.m.mu.Unlock()
	if !behind || len(c.acked) != 0 || len(srTake(t, b, a)) != 0 {
		t.Fatalf("after the refused write: behind %v, acked %d", behind, len(c.acked))
	}
	t.Logf("the refused batch: nothing acked to the relay, nothing answered; the vault is behind")

	// Every later write is refused too: the state only grows.
	for i := range 3 {
		if err, c = batch(1, 1000+i); err == nil || len(c.acked) != 0 {
			t.Fatalf("a later batch: %v, acked %d", err, len(c.acked))
		}
	}
	t.Logf("3 later batches, each refused (%d refusals so far), none acked", len(ss.refused))

	// The lock: its write is refused too, and the vault locks anyway.
	var locked []LifecycleEvent
	b.m.mu.Lock()
	b.m.opt.Lifecycle = func(ev LifecycleEvent) { locked = append(locked, ev) }
	b.m.mu.Unlock()
	if err := b.m.Lock(context.Background()); err == nil {
		t.Fatal("the lock's write was stored")
	}
	if len(locked) != 1 || locked[0].Event != "locked" {
		t.Fatalf("lifecycle %+v", locked)
	}
	t.Logf("the lock: its write refused, locked anyway; what was in memory since the last good state is gone")

	// The unlock opens the last good state; its own write, under the limit
	// still, is stored. Make the limit fall below that state (the case of a
	// last good state at the limit that the unlock's own additions cross):
	// the unlock's write is refused and the vault does not open.
	good := ss.last()
	ss.max = good - 1
	opts := b.opts
	opts.Store = ss
	m, _, err := Unlock(context.Background(), UnlockParams{Options: opts, VaultID: b.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	if err := m.Start(context.Background()); err == nil {
		t.Fatal("the unlock's write was stored")
	} else {
		t.Logf("a last good state of %d bytes over the limit: the unlock's own write is refused before any request is handled: %v", good, err)
	}
}

// srDep is a deposit taken from the relay, undelivered.
type srDep struct {
	payload []byte
	jti     string
}

// srTake flushes from's deposits to to's mailbox and returns them,
// undelivered.
func srTake(t *testing.T, from, to *devFixture) []srDep {
	t.Helper()
	from.m.mu.Lock()
	from.m.flushThenDrain(context.Background())
	from.m.mu.Unlock()
	from.relay.mu.Lock()
	defer from.relay.mu.Unlock()
	toPK := to.m.keys.relay.Public().(ed25519.PublicKey)
	var out []srDep
	kept := from.relay.deposits[:0]
	for _, dep := range from.relay.deposits {
		if dep.mailbox != to.m.st.Relay.Mailbox {
			kept = append(kept, dep)
			continue
		}
		jti := ""
		if c, err := relayauth.ParseToken(dep.token, toPK); err == nil {
			jti = c.Jti
		}
		out = append(out, srDep{dep.payload, jti})
	}
	from.relay.deposits = kept
	return out
}
