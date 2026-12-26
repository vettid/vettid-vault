package vault

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// crashOpen ends side s without its last unwritten changes and opens it
// again from its store, on the scenario's clock and relay stub.
func (f *r29Fx) crashOpen(s int) {
	f.t.Helper()
	d := f.d[s]
	d.m.Crash()
	old := d.relay
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		f.t.Fatalf("side %d: unlock: %v", s, err)
	}
	d.m = m
	if old != d.relay {
		old.mu.Lock()
		d.relay.mu.Lock()
		d.relay.deposits, d.relay.revoked, d.relay.claims, d.relay.blobs = old.deposits, old.revoked, old.claims, old.blobs
		d.relay.now, d.relay.failWith = old.now, old.failWith
		d.relay.mu.Unlock()
		old.mu.Unlock()
	}
	m.now = func() time.Time { return f.clk }
	m.register(TypeSpec{Type: "test.note", From: []string{KindConnection}, Connections: PeersBoth},
		HandlerFunc(func(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
			f.got[s] = append(f.got[s], string(in.Body))
			return nil, nil
		}))
	m.features = append(m.features, f.sink[s])
	startWrite(m)
}

// §7.5: an accepted withdrawal reaches its end through everything at once.
// P removes Q with content full and the relay down; P crashes and opens
// again; the relay comes back. Every token P issued Q is revoked at the
// relay, and Q is told of the removal unless the notice's one try (best
// effort, §7.4) met the outage. Checked after every write.
func TestStateWithdrawalsArrive(t *testing.T) {
	for _, tc := range []struct {
		name                string
		full, outage, crash bool
	}{
		{"plain", false, false, false},
		{"full", true, false, false},
		{"outage", true, true, false},
		{"crash", true, false, true},
		{"all", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) { withdrawalsArrive(t, tc.full, tc.outage, tc.crash) })
	}
}

func withdrawalsArrive(t *testing.T, full, outage, crash bool) {
	checkEveryWrite(t)
	f := newR29Fx(t)
	f.longTokens()
	f.settle()
	var jtis []string
	f.do(0, func(m *Manager, p *Peer) {
		for _, it := range m.st.Issued {
			if it.PeerID == p.ID {
				jtis = append(jtis, it.JTI)
			}
		}
		m.dirty = true
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if full {
			m.opt.StateLimit = m.stateUsed() // content full
			f.d[0].opts.StateLimit = m.opt.StateLimit
		}
	})
	if len(jtis) == 0 {
		t.Fatal("setup: P issued Q no tokens")
	}
	down := &relayclient.Error{Status: 503}
	if outage {
		f.d[0].relay.mu.Lock()
		f.d[0].relay.failWith = down
		f.d[0].relay.mu.Unlock()
	}
	f.do(0, func(m *Manager, p *Peer) { m.removeConnection(p, "out", f.clk) })
	f.advance(time.Minute)
	f.tick(0)
	if crash {
		f.crashOpen(0)
	}
	f.advance(time.Minute)
	f.tick(0)
	f.d[0].relay.mu.Lock()
	f.d[0].relay.failWith = nil
	f.d[0].relay.mu.Unlock()
	for range 12 { // the deposits' backoff after the outage
		f.advance(time.Hour)
		f.tick(0)
		f.deliver(0, 1, kAny)
		f.d[1].appInbox()
	}
	// The notice is best effort (§7.4): tried once, its end then. Without
	// an outage that try reaches Q; through one, the removal's own audit
	// entry stands for it, and the revocations below are what binds.
	if !outage {
		f.do(1, func(m *Manager, p *Peer) {
			if p != nil && p.State != PeerStale {
				t.Fatalf("Q was not told of the removal: its connection is %s", p.State)
			}
		})
	}
	f.d[0].relay.mu.Lock()
	revoked := slices.Clone(f.d[0].relay.revoked)
	f.d[0].relay.mu.Unlock()
	for _, j := range jtis {
		if !slices.Contains(revoked, "jti:"+j) {
			t.Fatalf("token %s P issued Q is not revoked at the relay (revoked %v)", j, revoked)
		}
	}
}
