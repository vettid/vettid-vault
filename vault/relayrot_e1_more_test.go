package vault

import (
	"testing"
	"time"
)

// VAULT-MESSAGING 0.100.21 §3.4.2 RK17's resend at an advance to a key
// between: how its deposit is answered, what it owes when it cannot be
// queued, and S1's state at the advance.

// e1Resent advances the key for c to K1 with the standing token for K1 (so
// the resend can go at once) and returns the resend queued in its place.
func e1Resent(t *testing.T, fx *rotFx, c string) *OutboxEntry {
	t.Helper()
	var upd *OutboxEntry
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if keyFor(m, c) != 1 {
			t.Fatalf("setup: the key for the peer is K%d, want K1", keyFor(m, c))
		}
		u := liveUpdates(m, c)
		if len(u) != 1 {
			t.Fatalf("setup: %d updates queued at the advance, want 1", len(u))
		}
		upd = u[0]
	})
	return upd
}

// A definite refusal of the resend's deposit, on the standing token for
// K1 its resends would use, ends the resends to the peer (§3.4 (b)); the
// entry itself waits for a fresh token: after token_revoked, S1 toward K2
// still going on, for the token for the current key (§3.4.1 S9). A
// mailbox_unknown is held instead (RK14) and ends nothing.
func TestE1ResendRefused(t *testing.T) {
	for _, code := range []string{CodeTokenRevoked, CodeTokenExpired} {
		t.Run(code+" ends the resends", func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.drain()
			upd := e1Resent(t, fx, c)
			var mb string
			fx.do(func(m *Manager) { mb = m.peer(c).Relay.Mailbox })
			fx.w.mu.Lock()
			fx.w.depositErr = map[string]error{mb: relayErr(401, code)}
			fx.w.mu.Unlock()
			fx.drain()
			fx.do(func(m *Manager) {
				rec := m.st.Relay.Recipients[c]
				if upd.Attempts == 0 {
					t.Fatal("setup: the resend was not the deposit refused")
				}
				if !rec.Ended {
					t.Fatal("a definite refusal of the resend did not end the resends")
				}
				if upd.Done || !upd.AwaitToken {
					t.Fatal("the refused resend did not wait for a fresh token")
				}
				if code == CodeTokenRevoked && rec.S9At.IsZero() {
					t.Fatal("token_revoked in S1 did not start S9's wait for the token for the current key")
				}
			})
		})
	}
	t.Run("mailbox_unknown is held", func(t *testing.T) {
		fx, c := rk17Fx(t)
		fx.drain()
		upd := e1Resent(t, fx, c)
		var mb string
		fx.do(func(m *Manager) { mb = m.peer(c).Relay.Mailbox })
		fx.w.mu.Lock()
		fx.w.depositErr = map[string]error{mb: relayErr(404, CodeMailboxUnknown)}
		fx.w.mu.Unlock()
		fx.drain()
		fx.do(func(m *Manager) {
			if upd.Done || !upd.RelayHeld {
				t.Fatalf("the resend was not held (done %v held %v)", upd.Done, upd.RelayHeld)
			}
			if m.st.Relay.Recipients[c].Ended {
				t.Fatal("a held resend ended the resends")
			}
		})
	})
}

// When the resend cannot be queued while unlocked, an update the second
// write still owed stays owed: only a resend that went clears it.
func TestE1ResendNotQueuedKeepsTheOwedUpdate(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.UpdateDue = true
		rec.Standing = "" // no token to carry: no update can be built
		rec.Sent = time.Time{}
		bodies := captureUpdates(m)
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if keyFor(m, c) != 1 {
			t.Fatalf("setup: the key for the peer is K%d, want K1", keyFor(m, c))
		}
		if n := len(liveUpdates(m, c)); n != 0 || len(*bodies) != 0 {
			t.Fatalf("setup: %d updates queued (%d built), want none", n, len(*bodies))
		}
		if !rec.UpdateDue {
			t.Fatal("the owed update was cleared though no resend was queued")
		}
		if !rec.Sent.IsZero() {
			t.Fatal("§3.4 (b)'s hourly clock restarted with no resend")
		}
	})
}

// RK17 resends at an advance to a key between whatever S1's state: a
// connection whose S1 ended stale (as S1's end leaves it: the record
// stale, the connection stale) gets the resend, and stays stale.
func TestE1ResendToAStaleS1(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		p, rec := m.peer(c), m.st.Relay.Recipients[c]
		rec.Stale = true
		m.s1EndStale(p, rec, false, m.now())
		if p.State != PeerStale {
			t.Fatalf("setup: the connection is %s after S1 ended stale, want stale", p.State)
		}
	})
	e1Resent(t, fx, c)
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].Stale || m.peer(c).State != PeerStale {
			t.Fatal("an advance to a key between ended a stale S1")
		}
	})
}

// Between two vaults only: a peer that is not a connection gets no resend
// at a key between (S2 moves a device only to the current key; the guard
// is defensive).
func TestE1ResendOnlyToAConnection(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		p, rec := m.peer(c), m.st.Relay.Recipients[c]
		rec.Sent = time.Time{}
		before := len(liveUpdates(m, c))
		p.Kind = KindApp
		m.resendAtKeyBetween(p, rec, m.now())
		p.Kind = KindConnection
		if n := len(liveUpdates(m, c)); n != before {
			t.Fatalf("%d updates queued to a device, want none", n-before)
		}
		if !rec.Sent.IsZero() {
			t.Fatal("§3.4 (b)'s hourly clock restarted with no resend")
		}
	})
}
