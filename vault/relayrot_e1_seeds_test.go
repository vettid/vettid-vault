package vault

import (
	"strconv"
	"testing"
)

// e1Seeds are relay-rotation random-pair seeds that ended stale (or held a
// lock past T) before RK17's resend at an advance to a key between
// (VAULT-MESSAGING 0.100.21): both sides rotated quickly, one refused the
// other's crossing update superseded_relay, and the update went again only
// at the next unlock. Each converges with the resend.
//
// One of them now runs a note twice. With the relay model's msg_ids
// ULID-shaped and the quiet phase polling each side, its tellings are sent:
// one comes more than 16 days after its receiver processed a note, with a
// last_msg_id of null, and the re-deposit is run again, since RK14 step 2's
// dedupe after the telling keeps only the ids §8.2 still holds (the spec
// question GC #33805). It is pinned as it ends today, so that the fix
// changes this test.
var e1Seeds = []struct {
	seed  uint64
	burst bool
	want  string // the verdict; "" converged
}{
	{seed: 4780161752802594335},
	{seed: 14421562385475584893},
	{seed: 12955302286026899962, burst: true},
	{seed: 9766951090205296863, burst: true, want: "diverged:note-duplicate@0"},
}

func TestE1RelayRotSeeds(t *testing.T) {
	saved := rpRunModes
	t.Cleanup(func() { rpRunModes = saved })
	for _, c := range e1Seeds {
		t.Run(strconv.FormatUint(c.seed, 10), func(t *testing.T) {
			rpRunModes = rpModes{relayrot: true}
			if v, _ := rpRun(t, c.seed, 40, c.burst, false); v != c.want {
				t.Fatalf("verdict %q, want %q", v, c.want)
			}
		})
	}
}
