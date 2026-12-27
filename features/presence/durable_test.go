package presence

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	ft "github.com/vettid/vettid-vault/internal/featuretest"
)

// VAULT-MESSAGING §7.5: presence passes the state's limit within the
// reserve because it leaves nothing durable. Several hundred pings and
// pongs from a contact leave the saved state as it was, and every answer
// goes from memory only.
func TestPresenceLeavesNothingDurable(t *testing.T) {
	f, h := setup()
	before, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", i)
		ft.CallExp(f, h, at, at.Add(PingTTL), "connection:c1", "presence.ping", `{"ping_id":"`+id+`"}`)
		ft.CallExp(f, h, at, at.Add(PingTTL), "connection:c1", "presence.pong", `{"ping_id":"`+id+`","state":"available"}`)
	}
	after, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("the saved state changed: %s -> %s", before, after)
	}
	pongs := h.SentOfType("presence.pong")
	if len(pongs) == 0 {
		t.Fatal("no pong sent: the test sends nothing")
	}
	for _, p := range pongs {
		if !p.Opt.MemoryOnly {
			t.Fatalf("a pong kept in the outbox: %+v", p.Opt)
		}
	}
}
