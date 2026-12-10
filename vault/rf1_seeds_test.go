package vault

import (
	"strconv"
	"testing"
)

// rf1Seeds are random-pair seeds that lost a test.note on main 0a18ec5
// because one side made current an epoch the other had abandoned while
// pending, and every rekey under it went unanswered (0.100.4 §6.3.1 "The
// rekey fallback"): a crossing of rotations in a burst. The fallback alone
// settles them.
var rf1Seeds = []struct {
	seed  uint64
	burst bool
}{
	{seed: 6054203122105671207, burst: true},
	{seed: 9080628699910006458, burst: true},
	{seed: 15292399319622993201, burst: true},
	{seed: 15431888346976477091, burst: true},
	{seed: 3200356124509223103, burst: true},
}

func TestRF1SplitSeeds(t *testing.T) {
	saved := rpRunModes
	t.Cleanup(func() { rpRunModes = saved })
	for _, c := range rf1Seeds {
		t.Run(strconv.FormatUint(c.seed, 10), func(t *testing.T) {
			rpRunModes = rpModes{}
			if v, _ := rpRun(t, c.seed, 40, c.burst, false); v != "" {
				t.Fatalf("verdict %q, want none (no note lost)", v)
			}
		})
	}
}
