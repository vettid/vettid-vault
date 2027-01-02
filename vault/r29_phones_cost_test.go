//go:build vettid_testcost

package vault

import (
	"fmt"
	"testing"
)

// The seed's steps with 300 delivery orders (about 4 minutes): none ends
// stale. Before vettid/vettid-vault#442, 148 of them did.
func TestRPPhonesReplacedManyOrders(t *testing.T) {
	acts := rpGen(rpPhonesSeed, 40, false, rpRunModes)
	if bad := rpPhonesOrders(t, acts, 300, rpRunModes); len(bad) > 0 {
		t.Fatalf("%d of 300 orders not converged: %v", len(bad), bad)
	}
}

// The neighbouring cases (card GC #34736): the last same-day pair as both
// recoveries, both transfers, or one of each, with relay-key rotation off
// and on; 50 orders each.
func TestRPPhonesReplacedNeighbours(t *testing.T) {
	for _, c := range []struct {
		name          string
		first, second int
	}{{"both recovery", 2, 2}, {"both transfer", 1, 1}, {"recovery then transfer", 2, 1}, {"transfer then recovery", 1, 2}} {
		for _, rot := range []bool{false, true} {
			md := rpRunModes
			md.relayrot = rot
			name := fmt.Sprintf("%s, rotation %v", c.name, rot)
			t.Run(name, func(t *testing.T) {
				if bad := rpPhonesOrders(t, rpPhonesVariant(t, c.first, c.second), 50, md); len(bad) > 0 {
					t.Fatalf("%d of 50 orders not converged: %v", len(bad), bad)
				}
			})
		}
	}
}

// rpPhonesVariant is the seed's steps with its last same-day pair of
// replacements (steps 29 and 31) as the given kinds: 1 transfer, 2 recovery.
func rpPhonesVariant(t *testing.T, first, second int) []rpAction {
	t.Helper()
	acts := append([]rpAction(nil), rpGen(rpPhonesSeed, 40, false, rpRunModes)...)
	for _, c := range []struct{ i, kind int }{{29, first}, {31, second}} {
		a := &acts[c.i]
		if a.Op != rpRotate || a.B%3 == 0 {
			t.Fatalf("step %d is %s, want a phone replacement", c.i, a.String())
		}
		a.B = c.kind
	}
	return acts
}
