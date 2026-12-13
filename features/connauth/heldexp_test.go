package connauth

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// 0.100.8 §10.4.1 (owner #26885): a suppressed sign-in challenge's due
// time, min(now + d, exp - 1 minute), uses the exp the vault would give it
// were it open, after the receiver's 10-minute cap, not the challenger's
// envelope exp; the same exp is kept with the held answer, which is
// dropped once it passes.
func TestASuppressedSignInIsAnsweredWithinItsEnforcedExp(t *testing.T) {
	a, b := pair()
	b.h.AsksOn = true
	b.h.AskRand = func(n int64) int64 { return n - 1 } // the longest delay, 20 minutes
	b.h.Asks = map[string]*vault.AskState{"cA": {Muted: true}}
	body := `{"connection_id":"cB","context":"example.org, Firefox on Linux","purpose":"` + peerwire.PurposeSignIn + `"}`
	if r := featuretest.Call(a.f, a.h, t0, "app", "connection.authenticate.request", body); !r.OK() {
		t.Fatalf("request: %s", r.Code)
	}
	ch := last(t, a.h, "connection.authenticate.challenge")
	featuretest.CallExp(b.f, b.h, t0, t0.Add(time.Hour), "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	held := b.h.Asks["cA"].Held
	enforced := t0.Add(peerwire.ConnAuthChallengeTTL)
	if len(held) != 1 || !held[0].Exp.Equal(enforced) || held[0].Due.After(t0.Add(9*time.Minute)) {
		t.Fatalf("held %+v, want exp %v and due within 9 minutes", held, enforced)
	}
	if rel := b.h.ReleaseAsks(held[0].Due); len(rel) != 1 {
		t.Fatalf("not answered at its due time: %+v", rel)
	}

	// Held past the enforced exp (a lock, the unlock's hold): nothing.
	a.f.d.Out = map[string]*Challenge{}
	b.h.Asks = map[string]*vault.AskState{"cA": {Muted: true}}
	if r := featuretest.Call(a.f, a.h, t0, "app", "connection.authenticate.request", body); !r.OK() {
		t.Fatalf("request: %s", r.Code)
	}
	ch = last(t, a.h, "connection.authenticate.challenge")
	featuretest.CallExp(b.f, b.h, t0, t0.Add(time.Hour), "connection:cA", "connection.authenticate.challenge", string(ch.Body))
	b.h.Reset()
	if rel := b.h.ReleaseAsks(enforced); len(rel) != 0 || len(b.h.SentOfType(peerwire.TypeConnAuthResponse)) != 0 || len(b.h.Asks["cA"].Held) != 0 {
		t.Fatalf("answered after its exp: %+v", rel)
	}
}
