package vault

import (
	"strconv"
	"testing"
)

// rf2Seeds are random-pair seeds that lost a test.note on main 0a18ec5
// because one side was locked for T or more: a note sealed under an epoch
// the receiver had already dropped reached it, and was dropped unknown_kid
// with nobody told (0.100.4 §8.3 "Told when it cannot be opened"). The
// receiver's notice and the sender's resend settle them.
var rf2Seeds = []struct {
	seed  uint64
	burst bool
	modes rpModes
}{
	{seed: 12589287003910759953},                                // plain
	{seed: 3217212671136740539, burst: true},                    // burst
	{seed: 4069054981819097834, burst: true},                    // burst
	{seed: 14239641124649499727, modes: rpModes{shuffle: true}}, // shuffle
	{seed: 7112347953987416112, modes: rpModes{refresh: true}},  // refresh
	{seed: 13174720459996184092, modes: rpModes{lost: true}},    // lostans
}

func TestRF2LongLockSeeds(t *testing.T) {
	saved := rpRunModes
	t.Cleanup(func() { rpRunModes = saved })
	for _, c := range rf2Seeds {
		t.Run(strconv.FormatUint(c.seed, 10), func(t *testing.T) {
			rpRunModes = c.modes
			if v, _ := rpRun(t, c.seed, 40, c.burst, false); v != "" {
				t.Fatalf("verdict %q, want none (no note lost)", v)
			}
		})
	}
}
