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

// §8.2 "Why a message is left open" (0.101.8): an ephemeral message is
// never held back for room, so a call's messages must pass a full quarter
// through the reserve (§7.5). With A's quarter at B full (A's messages
// refused for room), a call connects each way: offer, ringing, answer, ICE
// both ways and the hang-up.
func TestCallsConnectWithAFullQuarter(t *testing.T) {
	r := relaytest.Start(t, nil)
	a := newTestVault(t, r.URL, "a", nil)
	b := newTestVault(t, r.URL, "b", func(o *vault.Options) { o.StateLimit = 2 << 20 })
	ctx := ctxT(t, 180*time.Second)
	aConn, bConn := connect(t, a, b, 3600)
	for i := 0; i < 40; i++ {
		sendText(t, a, a.app, aConn, strings.Repeat(string(rune('a'+i%26)), 16*1024))
	}
	time.Sleep(12 * time.Second)
	l := mustOK(t, a.request(a.app, "message.list", `{"connection_id":"`+aConn+`","limit":5}`))
	var ms []struct {
		Outcome string `json:"outcome"`
	}
	_ = json.Unmarshal(l["messages"], &ms)
	refused := 0
	for _, m := range ms {
		if m.Outcome == "refused" {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("setup: A's quarter at B is not full (none refused)")
	}
	cand := []map[string]any{{"candidate": "candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", "sdp_mid": "0", "sdp_mline_index": 0}}
	for _, dir := range []struct {
		name                   string
		caller, callee         *testVault
		callerConn, calleeConn string
	}{
		{"incoming at B", a, b, aConn, bConn},
		{"outgoing from B", b, a, bConn, aConn},
	} {
		call, err := dir.caller.app.CallStart(ctx, dir.callerConn, "audio", "v=0 offer")
		if err != nil {
			t.Fatalf("%s: start: %v", dir.name, err)
		}
		ev := waitEvent(t, dir.callee.app, "call.offer", has("call_id", call.ID))
		in, err := dir.callee.app.IncomingCall(ev)
		if err != nil {
			t.Fatalf("%s: %v", dir.name, err)
		}
		if err := dir.callee.app.CallRinging(ctx, call.ID); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, dir.caller.app, "call.ringing", has("call_id", call.ID))
		if err := dir.callee.app.CallAnswer(ctx, in, "v=0 answer"); err != nil {
			t.Fatal(err)
		}
		ans := waitEvent(t, dir.caller.app, "call.answer", has("call_id", call.ID))
		if sdp, err := dir.caller.app.CallAccept(call, ans); err != nil || sdp != "v=0 answer" {
			t.Fatalf("%s: accept %q %v", dir.name, sdp, err)
		}
		if err := dir.caller.app.CallICE(ctx, call.ID, cand); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, dir.callee.app, "call.ice", has("call_id", call.ID))
		if err := dir.callee.app.CallICE(ctx, call.ID, cand); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, dir.caller.app, "call.ice", has("call_id", call.ID))
		if err := dir.caller.app.CallEnd(ctx, call.ID, "hangup"); err != nil {
			t.Fatal(err)
		}
		waitEvent(t, dir.callee.app, "call.end", has("reason", "hangup"))
		call.Destroy()
	}
}
