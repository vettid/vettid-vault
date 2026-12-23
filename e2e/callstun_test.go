//go:build devenclave && e2e

package e2e

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callswire"
)

// downIssuer is a calling service that cannot be reached.
type downIssuer struct{ asked atomic.Int32 }

func (d *downIssuer) Credentials(context.Context, int) (*callswire.Answer, error) {
	d.asked.Add(1)
	return nil, errors.New("unreachable")
}

// VAULT-MESSAGING 0.100.24 §10.10 through the Manager and the real calls feature: a release's calls_stun
// (Options.CallsSTUN) reaches a call's configuration while the issuer has given no STUN URLs.
func TestCallsSTUNReachesTheConfiguration(t *testing.T) {
	r := relaytest.Start(t, nil)
	fallback := []string{"stun:fallback.example:3478"}
	ia := &downIssuer{}
	a := newTestVault(t, r.URL, "a", func(o *vault.Options) { o.Calls, o.CallsSTUN = ia, fallback })
	b := newTestVault(t, r.URL, "b", nil)
	ctx := ctxT(t, 120*time.Second)
	aConn, _ := connect(t, a, b, 600)
	deadline := time.Now().Add(10 * time.Second)
	for ia.asked.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the pool never asked the issuer")
		}
		time.Sleep(20 * time.Millisecond)
	}

	call, err := a.app.CallStart(ctx, aConn, "audio", "v=0 offer")
	if err != nil {
		t.Fatal(err)
	}
	defer call.Destroy()
	if len(call.ICE.Servers) != 1 || call.ICE.Servers[0].Username != "" ||
		!slices.Equal(call.ICE.Servers[0].URLs, fallback) {
		t.Fatalf("the caller's configuration: %+v", call.ICE.Servers)
	}
}
