package connauth

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
)

// A challenge held back for its order during a relay-key rotation is
// handled after its exp (judged at its collect, VAULT-MESSAGING §3.4.1):
// it arrives dead, as one dropped at its exp: no pending challenge, no
// notice to the devices.
func TestAChallengeHandledAfterItsExpArrivesDead(t *testing.T) {
	for _, late := range []time.Duration{0, time.Minute} {
		a, b := pair()
		if r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`); !r.OK() {
			t.Fatalf("request: %s", r.Code)
		}
		ch := last(t, a.h, "connection.authenticate.challenge")
		exp := t0.Add(-late)
		featuretest.CallExp(b.f, b.h, t0, exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
		if len(b.f.d.In) != 0 {
			t.Fatalf("exp %v before handling: a dead challenge is pending: %+v", late, b.f.d.In)
		}
		for _, m := range b.h.Sent {
			if m.Type == "connection.authenticate.pending" {
				t.Fatalf("exp %v before handling: the devices were told of a dead challenge", late)
			}
		}
	}
}
