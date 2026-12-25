package parent

import (
	"testing"

	"github.com/vettid/vettid-vault/vault"
)

// VAULT-MESSAGING §7.5: the vault's state limit, and what can pass it at
// once (vault.StateHeadroom), fit in the object the parent stores
// (MaxObject, less the 57 bytes of the state blob's header and tag).
func TestStateLimitFitsMaxObject(t *testing.T) {
	if got, max := vault.StateLimit+vault.StateHeadroom(), MaxObject-57; got > max {
		t.Fatalf("StateLimit %d + headroom %d = %d > %d", vault.StateLimit, vault.StateHeadroom(), got, max)
	} else {
		t.Logf("StateLimit + headroom %d of %d: %d bytes to spare", got, max, max-got)
	}
}
