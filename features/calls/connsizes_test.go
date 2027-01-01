package calls

import (
	"encoding/json"
	"testing"
)

// A contact's incoming calls count in its part as stored (ConnSizes,
// VAULT-MESSAGING §7.5, 0.101.15); the member's own outgoing calls do not.
func TestIncomingCallsCountInTheContactsPart(t *testing.T) {
	f := New(Options{})
	f.calls = map[string]*Call{
		"in1":  {ID: "in1", Conn: "cA", Dir: DirIn, State: StateEnded, Created: t0, Exp: t0},
		"in2":  {ID: "in2", Conn: "cA", Dir: DirIn, State: StateEnded, Created: t0, Exp: t0},
		"out1": {ID: "out1", Conn: "cA", Dir: DirOut, State: StateEnded, Created: t0, Exp: t0},
		"in3":  {ID: "in3", Conn: "cB", Dir: DirIn, State: StateEnded, Created: t0, Exp: t0},
	}
	if _, err := f.Save(); err != nil {
		t.Fatal(err)
	}
	want := func(ids ...string) int {
		n := 0
		for _, id := range ids {
			b, _ := json.Marshal(f.calls[id])
			n += len(b) + len(id) + 4
		}
		return n
	}
	got := f.ConnSizes()
	if got["cA"] != want("in1", "in2") || got["cB"] != want("in3") {
		t.Fatalf("sizes %v, want cA %d (its incoming calls only), cB %d", got, want("in1", "in2"), want("in3"))
	}
}
