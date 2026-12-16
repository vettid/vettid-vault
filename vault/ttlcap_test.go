package vault

import (
	"math"
	"testing"
	"time"
)

// VAULT-MESSAGING §8.3 case 6, §3.4.2 RK14 (owner decision a, GC #27485): a relay's message_ttl_seconds is relied on
// up to 14 days. Exactly 14 days is kept, anything longer is taken as 14 days, a shorter one is kept as reported.
func TestMessageTTLIsCappedAt14Days(t *testing.T) {
	const day = 24 * 3600
	for _, c := range []struct{ in, want int64 }{
		{14 * day, 14 * day},
		{14*day + 1, 14 * day},
		{20 * day, 14 * day},
		{maxLimitSeconds, 14 * day},
		{math.MaxInt64, 14 * day},
		{3600, 3600},
		{0, 0},
	} {
		if got := normalLimits(Limits{MessageTTLSeconds: c.in}).MessageTTLSeconds; got != c.want {
			t.Errorf("message_ttl_seconds %d kept as %d, want %d", c.in, got, c.want)
		}
	}
	if time.Duration(maxMessageTTLSeconds)*time.Second != 14*24*time.Hour {
		t.Fatal("maxMessageTTLSeconds is not 14 days")
	}
}

// The stale bound does not read the relay's TTL: even a TTL above 14 days that reached the vault's limits some other
// way leaves it at the last token's exp plus StaleReach.
func TestStaleReachIgnoresALongerTTL(t *testing.T) {
	exp := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	p := &Peer{ID: "c1", Kind: KindConnection}
	m := &Manager{st: &State{Issued: []IssuedToken{{JTI: "j1", PeerID: p.ID, Exp: exp}}}}
	m.limits.MessageTTLSeconds = 400 * 24 * 3600 // not through normalLimits
	if got := m.staleReachUntil(p); !got.Equal(exp.Add(StaleReach)) {
		t.Fatalf("until %v, want %v", got, exp.Add(StaleReach))
	}
}
