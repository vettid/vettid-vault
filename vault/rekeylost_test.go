package vault

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// A vault's rekey with one of its devices whose hs.init was lost (a
// desktop off longer than the relay keeps it) is not left open for ever:
// housekeeping abandons it past HandshakeTTL, whatever the peer's kind,
// and the next unlock's rekey of every device (§6.5) starts a new one.
func TestLostDeviceRekeyStartsAgain(t *testing.T) {
	g := newGapF(t)
	p := g.td.peer
	p.Standing.Exp = g.clk.Add(365 * 24 * time.Hour)
	rekeys := func() (ids []string) {
		g.d.withLock(func(m *Manager) {
			for id, og := range m.st.Outgoing {
				if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey && !og.Replaced {
					ids = append(ids, id)
				}
			}
		})
		return ids
	}
	g.d.withLock(func(m *Manager) { m.startRekey(p, g.clk) })
	g.drain()
	first := rekeys()
	if len(first) != 1 || len(g.take()) == 0 {
		t.Fatalf("setup: %d rekeys", len(first))
	}
	// The hs.init is lost: nothing answers it. Before the TTL an unlock
	// starts nothing new.
	g.clk = g.clk.Add(HandshakeTTL - time.Hour)
	g.d.withLock(func(m *Manager) {
		m.housekeeping(g.clk)
		m.startRekey(p, g.clk) // as the unlock does for every active device
	})
	g.drain()
	g.take()
	if ids := rekeys(); len(ids) != 1 || ids[0] != first[0] {
		t.Fatalf("before the TTL: %v, want only %s", ids, first[0])
	}
	// Past it, housekeeping abandons the rekey (and its 7-day rule may
	// start a new one at once); an unlock then has one open rekey, not the
	// lost one.
	g.clk = g.clk.Add(2 * time.Hour)
	g.d.withLock(func(m *Manager) { m.housekeeping(g.clk) })
	after := rekeys()
	t.Logf("after housekeeping: %v (the lost one %s)", after, first[0])
	for _, id := range after {
		if id == first[0] {
			t.Fatal("the lost rekey is still open past HandshakeTTL")
		}
	}
	g.d.withLock(func(m *Manager) { m.startRekey(p, g.clk) })
	g.drain()
	ids := rekeys()
	if len(ids) != 1 || ids[0] == first[0] || len(g.take()) == 0 {
		t.Fatalf("after the unlock: %v (the lost one %s), or no new hs.init deposited", ids, first[0])
	}
}
