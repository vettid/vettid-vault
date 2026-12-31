package vault_test

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/calls"
	"github.com/vettid/vettid-vault/vault"
)

// VAULT-MESSAGING 0.101.15 §7.5 through the real inbound path, the real
// calls feature and real writes: in a full vault a contact that sends
// call.offers without pause is stopped at its share, and another
// contact's call still rings.
func TestAContactsCallsStopAtItsShareAndAnothersRing(t *testing.T) {
	if testing.Short() {
		t.Skip("long: about 700 real writes")
	}
	f := calls.New(calls.Options{})
	v := vault.NewShareVault(t, f, 1536<<10)
	v.Offers(t, 0, 1)
	v.AtLimit()
	n := 0
	for ; n < 1500; n++ {
		id := v.Offers(t, 0, 1)[0]
		if _, in := f.Get(id); !in {
			break
		}
	}
	grew, marked := v.ShareGrowth(0)
	if n == 1500 || !marked || grew > vault.ShareReserve+4096 || grew < vault.ShareReserve/2 {
		t.Fatalf("after %d offers: marked %v, its share grew %d, the share is %d", n, marked, grew, vault.ShareReserve)
	}
	time.Sleep(1100 * time.Millisecond) // past the offers' exp: none rings any more
	id := v.Offers(t, 1, 1)[0]
	if c, ok := f.Get(id); !ok || c.State != "ringing" {
		t.Fatalf("another contact's call: stored %v, state %q, want ringing", ok, c.State)
	}
}
