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
				// An unlock's resend within the hour sends nothing more.
				m.resendAddressUpdates(m.now())
				if n := len(liveUpdates(m, c)); n != 1 {
					t.Fatalf("%d updates after an unlock's resend within the hour, want 1", n)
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
			})
		})
	}
}
