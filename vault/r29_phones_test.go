package vault

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// Card GC #34736: two connected members who both replace their phone on
// the same day (a transfer, a recovery, a transfer) after 14 days apart.
// Each key change restarts the reconnect on both sides (the changing side's
// own restart, and H5 at the peer that follows its link), and every restart
// spends the same held reconnect token. With the relay's byte quota counted
// (the random pair's relay does, as the relay's chargeToken), the old quota
// of 4 messages and 64 KiB held a single try from 6 identity links, and the
// connection ended stale (the rapid-rotation residual, §3.4.1). 0.102.4's
// quota, 8 messages and 768 KiB (owner decision a, GC #40295), keeps the
// tries: these tests fail at the old quota in most orders of the shifted
// timings and the extra replacements, and pass at the new one.
//
// What this doesn't show: the relay and the phones are the harness's
// models, not the real relay or apps.
const rpPhonesSeed = 12665927945844835464

// rpPhonesOrders runs acts in the seed's world with each of the delivery
// orders 1..n, and returns the verdicts that aren't converged.
func rpPhonesOrders(t *testing.T, acts []rpAction, n uint64, md rpModes) map[uint64]string {
	t.Helper()
	bad := map[uint64]string{}
	for k := uint64(1); k <= n; k++ {
		w := rpNewWorld(t, rpPhonesSeed, false, md)
		rng := rand.New(rand.NewPCG(k, 7))
		for _, a := range acts {
			w.exec(a, rng)
			w.epochSnap(a.String())
		}
		w.quiesce()
		if v := w.verdict(); v != "" && !strings.HasPrefix(v, "lock-untold") {
			bad[k] = v
		}
	}
	return bad
}

// The seed's own run.
func TestRPBothPhonesReplacedSameDay(t *testing.T) {
	if v, _ := rpRun(t, rpPhonesSeed, 40, false, false); v != "" {
		t.Fatalf("verdict %q, want converged", v)
	}
}

// The seed's steps with 20 other delivery orders: none ends stale.
func TestRPPhonesReplacedOrders(t *testing.T) {
	acts := rpGen(rpPhonesSeed, 40, false, rpRunModes)
	if bad := rpPhonesOrders(t, acts, 20, rpRunModes); len(bad) > 0 {
		t.Fatalf("orders not converged: %v", bad)
	}
}

// A reconnect carrying a long chain fits the reconnect token (§6.6, owner
// decision of 2027-01-02, GC #40295): side 0 changes its identity n times
// while side 1 collects nothing, then reconnects with every link. With 23
// and with 32 links (MaxRotations) the relay, counting the token's bytes as
// it does, takes the hs.init; before, from 23 links it never fit.
func TestRPLongChainReconnectFits(t *testing.T) {
	// The modes pinned: under R29RP_RELAYROT no reconnect starts past 24
	// links (the relay links count too), which is not this test's case.
	for _, n := range []int{23, handshake.MaxRotations} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			w := rpNewWorld(t, rpPhonesSeed, true, rpModes{})
			rng := rand.New(rand.NewPCG(1, 7))
			for range n {
				w.exec(rpAction{Op: rpRotate, A: 0, B: 0}, rng)
				w.exec(rpAction{Op: rpTick, A: 0}, rng)
			}
			m := w.f.m(0)
			m.mu.Lock()
			p := w.f.p(0)
			links := len(m.st.Rotations) // every one since the epoch side 1 last confirmed
			m.startReconnect(p, m.now())
			started := m.hasOutgoing(p.ID, handshake.PurposeReconnect)
			m.dirty = true
			_ = m.persist(context.Background(), false)
			m.drainOutbox(context.Background())
			m.mu.Unlock()
			if links < n || !started {
				t.Fatalf("setup: %d own links, reconnect started %v; want %d and a reconnect", links, started, n)
			}
			c := tokenClaims(t, w.f.m(1), p.Reconnect.Token) // side 1 issued it
			if w.quota[c.Jti] != 1 {
				t.Fatalf("%d deposits on the reconnect token, want the hs.init", w.quota[c.Jti])
			}
			if n == handshake.MaxRotations && w.qbytes[c.Jti] <= 65536 {
				t.Fatalf("setup: the %d-link hs.init is %d bytes, not past the old quota", n, w.qbytes[c.Jti])
			}
			t.Logf("%d links: an hs.init of %d bytes, taken", n, w.qbytes[c.Jti])
			for _, l := range w.trace {
				if strings.Contains(l, "refused") {
					t.Fatalf("a reconnect with %d links refused: %s", n, l)
				}
			}
			if w.refused[CodeQuotaExceeded] != 0 {
				t.Fatalf("%d quota refusals for a reconnect with %d links", w.refused[CodeQuotaExceeded], n)
			}
		})
	}
}

// rpPhonesShifted is the seed's steps with one tick of side 0 inserted at
// step 6: the timing that lost the connection in 16 of 20 orders at the
// old quota (card GC #34736).
func rpPhonesShifted() []rpAction {
	base := rpGen(rpPhonesSeed, 40, false, rpRunModes)
	return append(append(append([]rpAction(nil), base[:6]...), rpAction{Op: rpTick, A: 0}), base[6:]...)
}

// The shifted timing in 20 orders: none ends stale at 0.102.4's quota.
func TestRPPhonesShiftedTiming(t *testing.T) {
	heavyState(t) // 20 two-vault runs: the state-heavy step, without -race
	if bad := rpPhonesOrders(t, rpPhonesShifted(), 20, rpRunModes); len(bad) > 0 {
		t.Fatalf("orders not converged: %v", bad)
	}
}

// rpPhonesExtra is the seed's steps with x more phone replacements per side
// (a transfer, then a collect by the peer) at places drawn by variant j.
func rpPhonesExtra(x, j int) []rpAction {
	acts := rpGen(rpPhonesSeed, 40, false, rpRunModes)
	r := rand.New(rand.NewPCG(77, uint64(x)*1000+uint64(j)))
	for s := range 2 {
		for range x {
			p := r.IntN(len(acts) + 1)
			ins := []rpAction{{Op: rpRotate, A: s, B: 1}, {Op: rpCollect, A: 1 - s, B: 3}}
			acts = append(append(append([]rpAction(nil), acts[:p]...), ins...), acts[p:]...)
		}
	}
	return acts
}

// Two extra phone replacements per side, 20 placements in 3 orders each:
// none ends stale at 0.102.4's quota (at the old one about one run in ten
// did, card GC #34736).
func TestRPPhonesExtraReplacements(t *testing.T) {
	heavyState(t) // 60 two-vault runs: without -race
	for j := range 20 {
		if bad := rpPhonesOrders(t, rpPhonesExtra(2, j), 3, rpRunModes); len(bad) > 0 {
			t.Fatalf("placement %d: orders not converged: %v", j, bad)
		}
	}
}
