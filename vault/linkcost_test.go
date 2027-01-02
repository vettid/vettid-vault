package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// linkCostRun builds a contact chain of n links, then sends a minute's
// allowance of messages (60), each carrying the last 32 links again, and
// reports the stored links parsed again and the time under the lock.
func linkCostRun(t *testing.T, n int) (parses int, took time.Duration) {
	t.Helper()
	f := newR29Fx(t) // with room: rotationFx leaves content full, which caps a contact's new links
	f.longTokens()
	f.rotate(0)
	f.settle()
	a := f.d[0].m.keys.ik
	var ls []json.RawMessage
	k := a
	for range n {
		var l json.RawMessage
		l, k = newLink(t, f, k)
		ls = append(ls, l)
	}
	q, p, unlock := q1(f)
	defer unlock()
	for i := 0; i < n; i += 32 {
		batch := ls[i:min(i+32, n)]
		q.dispatch(context.Background(), p, rotateMsg(fmt.Sprintf("01JLINKFOLLOW%013d", i), f.clk, batch...), q.sessions[p.ID].Current(), nil, nil, f.clk)
	}
	if len(p.Chain) < n {
		t.Fatalf("setup: chain %d, want %d", len(p.Chain), n)
	}
	last := ls[n-32:]
	p0 := linkParses.Load()
	start := time.Now()
	for i := 0; i < 60; i++ {
		q.dispatch(context.Background(), p, rotateMsg(fmt.Sprintf("01JLINKFLOOD%014d", i), f.clk, last...), q.sessions[p.ID].Current(), nil, nil, f.clk)
	}
	return int(linkParses.Load() - p0), time.Since(start)
}

// The cost of a contact's links doesn't grow with its chain (card GC
// #35603): a minute's allowance of messages (60), each resending the
// contact's last 32 links, parses none of the contact's stored links again,
// whether its chain holds 32, 128 or 512 links. It counts work, not time;
// the time is logged.
func TestLinkCostDoesNotGrowWithTheChain(t *testing.T) {
	t.Cleanup(func() { linkMemoOff.Store(false) })
	for _, n := range []int{32, 128, 512, 1536} {
		parses, took := linkCostRun(t, n)
		t.Logf("chain %4d: %d stored links parsed during the flood, %v", n, parses, took)
		if parses != 0 {
			t.Fatalf("chain %d: %d stored links parsed again during the flood, want 0", n, parses)
		}
	}
	// The same flood without the memo: the judged paths ran (the count is
	// not zero because nothing was judged).
	linkMemoOff.Store(true)
	if parses, _ := linkCostRun(t, 32); parses < 60*32*32 {
		t.Fatalf("without the memo the flood parsed %d stored links: the judged paths didn't run", parses)
	}
}
