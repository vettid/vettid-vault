package vault

import "testing"

// heavyState marks a long simulation of one vault filling its state
// (§7.5): it runs without -race, in CI's step of its own (the state's
// simulations), and is skipped under -race, which finds nothing in a
// single vault's own goroutine and would take most of the package's time.
func heavyState(t *testing.T) {
	t.Helper()
	if raceOn {
		t.Skip("a long single-vault simulation: run without -race")
	}
}
