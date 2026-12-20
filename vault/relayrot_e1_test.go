package vault

import (
	"bytes"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// VAULT-MESSAGING 0.100.21 §3.4.2 RK17, "The resend at such an advance":
// when a kept relay.token.issued advances the vault's key for a connection
// to a key that is not its current one, the updates still in the outbox end
// and one new update is queued in their place, built as §3.4 (b)'s resend.

// liveUpdates is the updates to c still in the outbox.
func liveUpdates(m *Manager, c string) []*OutboxEntry {
	var out []*OutboxEntry
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == c && e.Type == peerwire.TypeRelayAddressUpdate {
			out = append(out, e)
		}
	}
	return out
}

// captureUpdates records a copy of each update body the vault deposits
// (the body is wiped after the hook).
func captureUpdates(m *Manager) *[][]byte {
	var got [][]byte
	m.opt.Hooks.UpdateBody = func(b []byte) { got = append(got, bytes.Clone(b)) }
	return &got
}

// The advance to K1 ends the update with links from K0 and queues one new
// update (a new inner id) whose links run from K1 to the current K2; it
// restarts §3.4 (b)'s hourly clock without counting as the unlock's resend.
// Either kind of token moves it; after the reconnect token alone the update
// waits for the standing token for K1.
func TestE1ResendAtAdvanceToKeyBetween(t *testing.T) {
	for _, kind := range []string{TokStanding, TokReconnect} {
		t.Run(kind, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				rec := m.st.Relay.Recipients[c]
				if !m.depositAddressUpdate(m.peer(c), rec, m.now()) {
					t.Fatal("setup: no update queued")
				}
				old := liveUpdates(m, c)
				if len(old) != 1 {
					t.Fatalf("setup: %d updates queued, want 1", len(old))
				}
				bodies := captureUpdates(m)
				rec.Sent = time.Time{}
				fx.issue(m, c, kind, 1, 20*24*time.Hour, "k1-"+kind)
				if keyFor(m, c) != 1 {
					t.Fatalf("setup: the key for the peer is K%d, want K1", keyFor(m, c))
				}
				if !old[0].Done {
					t.Fatal("the update with links from K0 was not ended")
				}
				now := liveUpdates(m, c)
				if len(now) != 1 {
					t.Fatalf("%d updates queued after the advance to K1, want 1", len(now))
				}
				if now[0].InnerID == old[0].InnerID {
					t.Fatal("the new update reuses the ended one's inner id")
				}
				if len(*bodies) != 1 {
					t.Fatalf("%d update bodies built at the advance, want 1", len(*bodies))
				}
				u, err := peerwire.ParseAddressUpdate((*bodies)[0])
				if err != nil {
					t.Fatal(err)
				}
				if len(u.Links) == 0 || !bytes.Equal(u.Links[0].Old, rk17Key(m, 1)) || !bytes.Equal(u.Links[len(u.Links)-1].New, rk17Key(m, 2)) {
					t.Fatal("the new update's links do not run from K1 to the current K2")
				}
				if !rec.Sent.Equal(m.now().UTC()) {
					t.Fatal("the resend did not restart §3.4 (b)'s hourly clock")
				}
				if m.rk.resent[c] {
					t.Fatal("the resend counted as the unlock's resend")
				}
				// An unlock's resend within the hour sends nothing more, once
				// the resend is out of the outbox; an hour later it does.
				now[0].Done = true
				m.resendAddressUpdates(m.now())
				if n := len(liveUpdates(m, c)); n != 0 {
					t.Fatalf("%d updates after an unlock's resend within the hour, want none", n)
				}
				rec.Sent = rec.Sent.Add(-addressUpdateResendEvery)
				m.resendAddressUpdates(m.now())
				if n := len(liveUpdates(m, c)); n != 1 {
					t.Fatalf("%d updates after an unlock's resend an hour on, want 1", n)
				}
			})
		})
	}
}

// Not queued while locked, while a rotation of the vault's own is pending,
// or after a definite refusal ended the resends; the older updates still
// end. Not at an advance to the current key either: S1 is over.
func TestE1ResendGuards(t *testing.T) {
	cases := []struct {
		name  string
		set   func(m *Manager, rec *RelayRecipient)
		toKey int
	}{
		{"locked", func(m *Manager, _ *RelayRecipient) { m.locked = true }, 1},
		{"own rotation pending", func(m *Manager, _ *RelayRecipient) { m.st.Relay.Pending = &PendingRelay{} }, 1},
		{"resends ended", func(_ *Manager, rec *RelayRecipient) { rec.Ended = true }, 1},
		{"current key", func(*Manager, *RelayRecipient) {}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				rec := m.st.Relay.Recipients[c]
				if !m.depositAddressUpdate(m.peer(c), rec, m.now()) {
					t.Fatal("setup: no update queued")
				}
				old := liveUpdates(m, c)
				tc.set(m, rec)
				rec.Sent = time.Time{}
				bodies := captureUpdates(m)
				// The advance itself, as a kept token makes it.
				if !m.s2AdvanceTo(m.peer(c), relayauth.EncodeKey(rk17Key(m, tc.toKey)), m.now()) {
					t.Fatal("setup: the key for the peer did not move")
				}
				m.locked, m.st.Relay.Pending = false, nil
				if !old[0].Done {
					t.Fatal("the older update was not ended")
				}
				if n := len(liveUpdates(m, c)); n != 0 || len(*bodies) != 0 {
					t.Fatalf("%d updates queued (%d built), want none", n, len(*bodies))
				}
				if !rec.Sent.IsZero() {
					t.Fatal("§3.4 (b)'s hourly clock restarted with no resend")
				}
			})
		})
	}
}

// After the reconnect token for K1 alone, the resend waits for the
// standing token for K1 and then goes, signed with K1; if instead the held
// standing token names a key newer than K1, it ends unsent (§3.4.1 S1: an
// update only on a token naming the key for the peer).
func TestE1ResendWaitsForTheStandingToken(t *testing.T) {
	t.Run("standing token for K1 arrives", func(t *testing.T) {
		fx, c := rk17Fx(t)
		fx.drain()
		var k1MB string
		var upd *OutboxEntry
		fx.do(func(m *Manager) {
			k1MB = relayauth.MailboxID(rk17Key(m, 1))
			fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
			if u := liveUpdates(m, c); len(u) == 1 {
				upd = u[0]
			} else {
				t.Fatalf("setup: %d updates queued at the advance, want 1", len(u))
			}
		})
		n := fx.depositCount()
		fx.drain()
		fx.do(func(m *Manager) {
			if upd.Done || upd.Tried {
				t.Fatal("the resend was deposited before the standing token for K1 arrived")
			}
		})
		for _, s := range fx.signersTo(c, n) {
			if s == k1MB {
				t.Fatal("a deposit was signed with K1 before the standing token for K1 arrived")
			}
		}
		n = fx.depositCount()
		fx.do(func(m *Manager) { fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1") })
		fx.drain()
		got := false
		for _, s := range fx.signersTo(c, n) {
			got = got || s == k1MB
		}
		fx.do(func(m *Manager) {
			if !got || !upd.Tried {
				t.Fatal("the resend was not deposited with K1 once the standing token for K1 arrived")
			}
		})
	})
	t.Run("held standing token names a newer key", func(t *testing.T) {
		fx, c := rk17Fx(t)
		fx.drain()
		var upd *OutboxEntry
		fx.do(func(m *Manager) {
			fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
			u := liveUpdates(m, c)
			if len(u) != 1 {
				t.Fatalf("setup: %d updates queued at the advance, want 1", len(u))
			}
			upd = u[0]
			// A standing token for K2 held while the key for the peer is K1
			// (as a carried one is held: it moves nothing).
			m.peer(c).Standing = fx.peerTok(m, c, rk17Key(m, 2), 20*24*time.Hour, "held-k2")
		})
		fx.drain()
		fx.do(func(m *Manager) {
			if keyFor(m, c) != 1 {
				t.Fatalf("setup: the key for the peer moved to K%d", keyFor(m, c))
			}
			if !upd.Done || upd.Tried {
				t.Fatal("the resend did not end unsent on a standing token naming K2")
			}
		})
	})
}
