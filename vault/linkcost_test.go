package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	chains := []int{32, 128, 512, 1536}
	if raceOn {
		chains = []int{32, 512} // the same point, at a cost -race can carry
	}
	for _, n := range chains {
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

// While a chain grows by ordinary identity.rotate messages of 32 links, the
// memo never holds more than its live entries plus linkMemoSlack (card GC
// #35603): checked after every message, not only at the end.
func TestLinkMemoBoundedWhileTheChainGrows(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	k := f.d[0].m.keys.ik
	q, p, unlock := q1(f)
	defer unlock()
	peak := 0
	grow := 2048
	if raceOn {
		grow = 512
	}
	for i := 0; i < grow; i += 32 {
		var batch []json.RawMessage
		for range 32 {
			var l json.RawMessage
			l, k = newLink(t, f, k)
			batch = append(batch, l)
		}
		q.dispatch(context.Background(), p, rotateMsg(fmt.Sprintf("01JLINKGROW%015d", i), f.clk, batch...), q.sessions[p.ID].Current(), nil, nil, f.clk)
		n, most := len(p.links.m), p.storedLinks()+linkMemoSlack
		if n > most {
			t.Fatalf("after %d links: %d entries, past %d (live %d + slack)", i+32, n, most, p.storedLinks())
		}
		peak = max(peak, n-len(p.Chain)-len(p.Seen))
	}
	if len(p.Chain) < grow {
		t.Fatalf("setup: chain %d", len(p.Chain))
	}
	t.Logf("chain %d: memo %d entries, at most %d beyond the chain and seen links", len(p.Chain), len(p.links.m), peak)
}

// Pending answers' links are live too (card GC #35603): with four answers of
// 32 links each, a flood of messages whose links rule C judges against them
// parses each answer link once, not once per message.
func TestLinkMemoKeepsThePendingAnswers(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	k := f.d[0].m.keys.ik
	q, p, unlock := q1(f)
	defer unlock()
	for a := range 4 {
		var links []json.RawMessage
		for range 32 {
			var l json.RawMessage
			l, k = newLink(t, f, k)
			links = append(links, l)
		}
		id := fmt.Sprintf("zz-answer-%d", a)
		q.st.Awaiting[id] = &AwaitingHS{ID: id, PeerID: p.ID, Links: links}
	}
	// A flood of messages of 32 links from a key the contact never had.
	_, stranger, _ := ed25519GenerateKey()
	sk := stranger
	var flood []json.RawMessage
	for range 32 {
		var l json.RawMessage
		l, sk = newLink(t, f, sk)
		flood = append(flood, l)
	}
	p0, tr0 := linkParses.Load(), linkTrims.Load()
	for i := range 20 {
		q.dispatch(context.Background(), p, rotateMsg(fmt.Sprintf("01JLINKSTRANGE%012d", i), f.clk, flood...), q.sessions[p.ID].Current(), nil, nil, f.clk)
		// Links the contact no longer stores (dead entries), so that the
		// memo trims between the messages.
		for j := range 2 * linkMemoSlack / 20 {
			_, _ = p.knownLink(json.RawMessage(fmt.Sprintf(`"dead-%d-%d"`, i, j)))
		}
	}
	parses, trims := linkParses.Load()-p0, linkTrims.Load()-tr0
	t.Logf("%d stored links parsed, %d trims; memo %d entries; answers %d", parses, trims, len(p.links.m), len(p.answers))
	if trims == 0 {
		t.Fatal("setup: no trim during the flood")
	}
	if parses > 2*4*32+2*32+2*linkMemoSlack+20*(2*linkMemoSlack/20) {
		t.Fatalf("%d stored links parsed for 20 messages against 4 answers of 32 links, want each about once", parses)
	}
	if trims > 3 {
		t.Fatalf("%d trims for %d dead entries, want one about every %d", trims, 20*(2*linkMemoSlack/20), linkMemoSlack)
	}
}

func ed25519GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	return pub, priv, err
}
