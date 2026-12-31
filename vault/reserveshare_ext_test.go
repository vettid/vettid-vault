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
	vault.HeavyState(t)
	f := calls.New(calls.Options{})
	v := vault.NewShareVault(t, f, 1536<<10)
	v.Offers(t, 0, 1)
	v.AtLimit()
	// Ended only by an offer that is missing with the share used up (within
	// one message): one that expired in a stall before it was handled is
	// missing too, and the loop goes on.
	n := 0
	for ; n < 1500; n++ {
		id := v.Offers(t, 0, 1)[0]
		if _, in := f.Get(id); !in {
			if g, _ := v.ShareGrowth(0); g >= vault.ShareReserve-8192 {
				break
			}
		}
	}
	grew, marked := v.ShareGrowth(0)
	if n == 1500 || !marked || grew > vault.ShareReserve+4096 || grew < vault.ShareReserve/2 {
		t.Fatalf("after %d offers: marked %v, its share grew %d, the share is %d", n, marked, grew, vault.ShareReserve)
	}
	time.Sleep(1100 * time.Millisecond) // past the offers' exp: none rings any more
	// The other contact's call rings; up to three tries, as one can expire
	// in a stall before it is handled.
	rang := false
	for try := 0; try < 3 && !rang; try++ {
		id := v.Offers(t, 1, 1)[0]
		c, ok := f.Get(id)
		rang = ok && c.State == "ringing"
	}
	if !rang {
		t.Fatal("another contact's call did not ring in three tries")
	}
}
