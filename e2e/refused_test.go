//go:build devenclave && e2e

package e2e

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/vault"
)

func TestRefusedToldEndToEnd(t *testing.T) {
	r := relaytest.Start(t, nil)
	a := newTestVault(t, r.URL, "a", nil)
	b := newTestVault(t, r.URL, "b", func(o *vault.Options) { o.StateLimit = 2 << 20 })
	aConn, _ := connect(t, a, b, 3600)
	const N = 25
	for i := 0; i < N; i++ {
		sendText(t, a, a.app, aConn, strings.Repeat(string(rune('a'+i%26)), 16*1024))
	}
	time.Sleep(12 * time.Second)
	refused, delivered := 0, 0
	l := mustOK(t, a.request(a.app, "message.list", `{"connection_id":"`+aConn+`","limit":5}`))
	var ms []struct {
		Outcome   string `json:"outcome"`
		Delivered bool   `json:"delivered"`
	}
	_ = json.Unmarshal(l["messages"], &ms)
	for _, m := range ms {
		if m.Outcome == "refused" {
			refused++
		}
		if m.Delivered {
			delivered++
		}
	}
	f := mustOK(t, a.request(a.app, "feed.list", `{}`))
	n := strings.Count(string(f["items"]), "message.not_delivered")
	if refused == 0 {
		t.Fatal("setup: none refused")
	}
	if n != 1 {
		t.Fatalf("%d message.not_delivered items in the sender's feed, want one (refused %d, delivered %d)", n, refused, delivered)
	}
}
