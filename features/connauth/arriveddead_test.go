package connauth

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
)

// A challenge held back for its order during a relay-key rotation and
// handled after its exp (the vault judges a durable message's exp at its
// batch's start, GC #30845; the handler runs later in the batch): it
// arrives dead. No pending challenge, no notice to the devices, and no
// ask: no bucket, cooldown or held answer. One handled as collected at its
// exp is unchanged.
func TestAChallengeHandledAfterItsExpArrivesDead(t *testing.T) {
	for _, tc := range []struct{ held, split bool }{{true, false}, {false, false}, {true, true}} {
		held := tc.held
		a, b := pair()
		b.h.AsksOn = true
		if r := featuretest.Call(a.f, a.h, t0, "desktop", "connection.authenticate.request", `{"connection_id":"cB","context":"sign-in"}`); !r.OK() {
			t.Fatalf("request: %s", r.Code)
		}
		ch := last(t, a.h, "connection.authenticate.challenge")
		at, exp := t0.Add(time.Minute), t0.Add(time.Minute)
		if held {
			b.h.HeldFrom, at = t0, t0.Add(2*time.Minute)
		}
		if tc.split {
			// The batch starts before the exp, the handler runs after it
			// (HandledAt): dead too.
			at, b.h.Clock = t0.Add(30*time.Second), t0.Add(2*time.Minute)
		}
		featuretest.CallExp(b.f, b.h, at, exp, "connection:cA", "connection.authenticate.challenge", string(ch.Body))
		pending := false
		for _, m := range b.h.Sent {
			pending = pending || m.Type == "connection.authenticate.pending"
		}
		if !held {
			if len(b.f.d.In) != 1 || !pending {
				t.Fatalf("not held, at its exp: pending %v, %d in", pending, len(b.f.d.In))
			}
			continue
		}
		if len(b.f.d.In) != 0 || pending {
			t.Fatalf("a dead challenge: %d pending, notice %v", len(b.f.d.In), pending)
		}
		if st := b.h.Asks["cA"]; st != nil {
			t.Fatalf("a dead challenge was asked: %+v", st)
		}
	}
}
