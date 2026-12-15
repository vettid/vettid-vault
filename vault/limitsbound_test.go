package vault

import (
	"context"
	"crypto/ed25519"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Each of the relay's limits in seconds is kept between 0 and maxLimitSeconds, whatever the relay sent: MaxInt64,
// the first value whose time.Duration overflows, a negative one, 0 and a normal one.
func TestNormalLimitsBoundsEverySecondsLimit(t *testing.T) {
	overflowEdge := int64(math.MaxInt64/int64(time.Second)) + 1
	cases := []struct {
		in, want int64
	}{
		{math.MaxInt64, maxLimitSeconds},
		{overflowEdge, maxLimitSeconds},
		{maxLimitSeconds + 1, maxLimitSeconds},
		{maxLimitSeconds, maxLimitSeconds},
		{-1, 0},
		{math.MinInt64, 0},
		{0, 0},
		{3600, 3600},
	}
	fields := map[string]func(*Limits) *int64{
		"message_ttl_seconds":             func(l *Limits) *int64 { return &l.MessageTTLSeconds },
		"visibility_timeout_seconds":      func(l *Limits) *int64 { return &l.VisibilityTimeoutSeconds },
		"max_token_lifetime_seconds":      func(l *Limits) *int64 { return &l.MaxTokenLifetimeSeconds },
		"open_token_max_lifetime_seconds": func(l *Limits) *int64 { return &l.OpenTokenMaxLifetimeSeconds },
		"claim_ttl_seconds":               func(l *Limits) *int64 { return &l.ClaimTTLSeconds },
		"blob_ttl_seconds": func(l *Limits) *int64 {
			if l.BlobTTLSeconds == nil {
				l.BlobTTLSeconds = new(int64)
			}
			return l.BlobTTLSeconds
		},
	}
	for name, field := range fields {
		for _, c := range cases {
			var l Limits
			*field(&l) = c.in
			got := normalLimits(l)
			want := c.want
			if name == "message_ttl_seconds" {
				want = min(want, maxMessageTTLSeconds) // also at most 14 days (TestMessageTTLIsCappedAt14Days)
			}
			if v := *field(&got); v != want {
				t.Errorf("%s %d: %d, want %d", name, c.in, v, want)
			}
		}
	}
	if normalLimits(Limits{}).BlobTTLSeconds != nil {
		t.Error("an absent blob_ttl_seconds was made present")
	}
}

// The bound leaves room: every site's arithmetic on a bounded limit (a doubling plus a margin, at most) stays a
// positive time.Duration.
func TestMaxLimitSecondsLeavesRoom(t *testing.T) {
	d := time.Duration(maxLimitSeconds) * time.Second
	if d <= 0 || d/time.Second != time.Duration(maxLimitSeconds) {
		t.Fatalf("maxLimitSeconds overflows as a Duration: %v", d)
	}
	if two := 2*d + LongPollWait + time.Hour; two <= d {
		t.Fatalf("doubled with a margin it overflows: %v", two)
	}
	if maxLimitSeconds < int64(400*24*time.Hour/time.Second) {
		t.Fatal("the bound would cut a relay's RELAY_MAX_TOKEN_LIFETIME without its long-lifetime flag (400 days)")
	}
}

// A hostile relay's limits, once kept, reach no site as a wrong wait or TTL: every site that makes a time.Duration
// of one gets a positive, sane value (or the absent one), never an overflow.
func TestEverySiteWithHostileLimits(t *testing.T) {
	for _, v := range []int64{math.MaxInt64, int64(math.MaxInt64/int64(time.Second)) + 1, -1, math.MinInt64} {
		m := &Manager{limits: normalLimits(Limits{
			MessageTTLSeconds: v, VisibilityTimeoutSeconds: v, MaxTokenLifetimeSeconds: v,
			OpenTokenMaxLifetimeSeconds: v, ClaimTTLSeconds: v,
		})}
		if m.limits.MessageTTLSeconds > maxMessageTTLSeconds {
			t.Errorf("%d: message TTL %d kept above 14 days", v, m.limits.MessageTTLSeconds)
		}
		if r := m.retention(); r <= 0 || r > 14*24*time.Hour {
			t.Errorf("%d: retention %v", v, r)
		}
		if b, ok := m.leaseBound(); ok && b <= 0 {
			t.Errorf("%d: leaseBound %v", v, b)
		}
		for _, kind := range []string{KindConnection, KindApp} {
			if ttl := m.standingTTL(kind); ttl <= 0 || ttl > StandingMax {
				t.Errorf("%d: standingTTL(%s) %v", v, kind, ttl)
			}
		}
		for _, l := range []int64{m.limits.OpenTokenMaxLifetimeSeconds, m.limits.ClaimTTLSeconds, m.limits.MaxTokenLifetimeSeconds,
			m.limits.MessageTTLSeconds, m.limits.VisibilityTimeoutSeconds} {
			if d := time.Duration(l) * time.Second; d < 0 {
				t.Errorf("%d: a kept limit makes a negative Duration %v", v, d)
			}
		}
	}
}

// hostileLimits is a relay that registers absurd limits.
type hostileLimits struct{ Relay }

func (r hostileLimits) Register(ctx context.Context) (Limits, error) {
	if _, err := r.Relay.Register(ctx); err != nil {
		return Limits{}, err
	}
	return Limits{MessageTTLSeconds: math.MaxInt64, VisibilityTimeoutSeconds: math.MaxInt64, MaxTokenLifetimeSeconds: math.MaxInt64,
		OpenTokenMaxLifetimeSeconds: math.MinInt64, ClaimTTLSeconds: -1}, nil
}

// Whatever the Relay implementation, the vault keeps bounded limits: at creation and at an unlock.
func TestTheVaultKeepsBoundedLimits(t *testing.T) {
	bounded := func(m *Manager) bool {
		l := m.limits
		return l.MessageTTLSeconds == maxMessageTTLSeconds && l.VisibilityTimeoutSeconds == maxLimitSeconds &&
			l.MaxTokenLifetimeSeconds == maxLimitSeconds && l.OpenTokenMaxLifetimeSeconds == 0 && l.ClaimTTLSeconds == 0
	}
	f := newFixture(t)
	inner := f.opts.Relay
	f.opts.Relay = func(base string, key ed25519.PrivateKey) Relay { return hostileLimits{inner(base, key)} }
	k, err := MinKDF()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Create(context.Background(), CreateParams{Options: f.opts, UserGUID: "u2", PIN: testPIN, UnlockSecret: testSecret, KDF: k,
		RelayURL: "https://relay.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	if !bounded(m) {
		t.Fatalf("created: %+v", m.limits)
	}
	m.Crash()
	if err := f.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	u, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !bounded(u) {
		t.Fatalf("unlocked: %+v", u.limits)
	}
	u.Crash()
}

// Every assignment of the vault's relay limits (m.limits) goes through normalLimits: on the same line, or by a
// m.limits = normalLimits(m.limits) a few lines after (the if-assign forms). A site added later without it fails
// here.
func TestEveryLimitsAssignmentIsBounded(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	// Any receiver, any position on the left of the assignment (m.limits, x.limits, a, m.limits = ...).
	assign := regexp.MustCompile(`^[^=]*\.limits\b[^=]*[^=!<>:]=[^=]`)
	seen := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		for i, l := range lines {
			if !assign.MatchString(l) {
				continue
			}
			seen++
			if strings.Contains(l, "normalLimits(") {
				continue
			}
			ok := false
			// The if-assign forms: the bounding line right after the if's block, at the assignment's indentation, with
			// no return between them that would leave a path unbounded other than the error's.
			indent := l[:len(l)-len(strings.TrimLeft(l, "\t"))]
			for _, next := range lines[i+1 : min(i+8, len(lines))] {
				if strings.HasPrefix(next, indent+"m.limits = normalLimits(m.limits)") {
					ok = true
					break
				}
			}
			if !ok {
				t.Errorf("%s:%d: m.limits set without normalLimits: %s", f, i+1, strings.TrimSpace(l))
			}
		}
	}
	if seen < 9 {
		t.Fatalf("found %d assignments of m.limits; the scan no longer sees them", seen)
	}
}
