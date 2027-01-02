package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// sameRotation reports whether two parses are the same.
func sameRotation(a, b *handshake.Rotation) bool {
	if a == nil || b == nil {
		return a == b
	}
	return reflect.DeepEqual(a, b) // every field, the compact link's digest and the kem included
}

// linkMemoCheckEvery: the random pair checks the memo after every such
// step and at the end (LINKMEMO_EVERY=1: after every step).
var linkMemoCheckEvery = func() int {
	if os.Getenv("LINKMEMO_EVERY") != "" {
		return 1
	}
	return 8
}()

// checkLinkMemo holds the memo to the state after a step (card GC #35603):
// every entry is what a fresh parse of its bytes gives, so the memo is
// never a second truth, whatever a step did to the links it parsed.
func (w *rpWorld) checkLinkMemo(step string) {
	w.t.Helper()
	for s := range 2 {
		m := w.f.m(s)
		m.mu.Lock()
		if m.st != nil {
			for _, p := range m.allPeers() {
				for _, e := range p.links.m {
					r, err := handshake.ParseKnown(e.raw)
					if (err == nil) != (e.err == nil) || err == nil && !sameRotation(r, e.r) {
						m.mu.Unlock()
						w.t.Fatalf("after %s: side %d's memo for %s holds another parse than its bytes give", step, s, p.ID)
					}
				}
			}
		}
		m.mu.Unlock()
	}
}

// Old and new side by side (card GC #35603): the random pair's seeds give
// the same verdict and the same outcome with the memo as when every link
// is parsed each time, the order of evidence included (the fingerprint
// covers the audits and the epochs).
func TestLinkMemoSameVerdicts(t *testing.T) {
	heavyState(t) // CI runs it in the state-heavy step, without -race
	t.Log("the memo against parsing each time, side by side")
	saved := rpRunModes
	t.Cleanup(func() { rpRunModes = saved; linkMemoOff.Store(false) })
	type seed struct {
		s     uint64
		burst bool
		md    rpModes
	}
	// By default four of the note-loss seeds, three of the split ones and
	// three others (LINKMEMO_SEEDS=all: every kept seed and 24 others).
	all := os.Getenv("LINKMEMO_SEEDS") == "all"
	var seeds []seed
	for i, c := range r30NoteSeeds {
		if all || i < 4 {
			seeds = append(seeds, seed{c.seed, c.burst, rpModes{refresh: c.refresh, lost: c.lost}})
		}
	}
	for i, c := range rf1Seeds {
		if all || i < 3 {
			seeds = append(seeds, seed{c.seed, c.burst, rpModes{}})
		}
	}
	n := 3
	if all {
		n = 24
	}
	for i := range n {
		seeds = append(seeds, seed{uint64(0x51ED5) + uint64(i)*0x9E3779B97F4A7C15, i%2 == 0, rpModes{refresh: i%3 == 0}})
	}
	for _, c := range seeds {
		t.Run(fmt.Sprint(c.s), func(t *testing.T) {
			rpRunModes = c.md
			linkMemoOff.Store(true)
			a := linkParses.Load()
			v0, _, fp0 := rpRunFP(t, c.s, 40, c.burst, false)
			b := linkParses.Load()
			linkMemoOff.Store(false)
			v1, _, fp1 := rpRunFP(t, c.s, 40, c.burst, false)
			if v0 != v1 || fp0 != fp1 {
				t.Fatalf("with the memo: verdict %q fingerprint %s; parsing each time: %q %s", v1, fp1, v0, fp0)
			}
			t.Logf("parses: %d each time, %d with the memo", b-a, linkParses.Load()-b)
		})
	}
}

// The memo holds at most its live entries plus linkMemoSlack (card GC
// #35603), at every step, whatever was dropped: a chain rebuilt link by link
// (the old slices dead) never makes it grow past that, and after a trim
// every stored link's entry is still there.
func TestLinkMemoTrimsDeadEntries(t *testing.T) {
	mk := func(i int) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`"%s"`, strings.Repeat(string(rune('A'+i%26)), 4+i%7)))
	}
	var p Peer
	trims := 0
	for round := range 20 {
		p.Chain = nil
		for i := range 100 {
			p.Chain = append(p.Chain, mk(round*100+i)) // new slices: the last round's are dead
		}
		for _, x := range p.Chain {
			before := len(p.links.m)
			_, _ = p.knownLink(x)
			if len(p.links.m) < before {
				trims++
			}
			if n, most := len(p.links.m), p.storedLinks()+linkMemoSlack; n > most {
				t.Fatalf("round %d: %d entries, past %d (live %d + slack)", round, n, most, p.storedLinks())
			}
		}
		for _, x := range p.Chain {
			if _, ok := p.links.m[linkKey{p: &x[0], n: len(x)}]; !ok {
				t.Fatalf("round %d: a stored link's entry was dropped", round)
			}
		}
	}
	if trims == 0 {
		t.Fatal("no trim in 2,000 parses with the chain replaced 20 times")
	}
}

// A stored link that doesn't parse keeps its error on every hit (card GC
// #35603): it is never taken as a parsed link the second time.
func TestLinkMemoKeepsAParseError(t *testing.T) {
	var p Peer
	bad := json.RawMessage(`{"not":"a link"}`)
	p.Chain = []json.RawMessage{bad}
	for i := range 3 {
		if r, err := p.knownLink(bad); err == nil || r != nil {
			t.Fatalf("try %d: parsed %v, %v; want the parse error", i, r, err)
		}
		if r, err := p.storedRotation(bad); err == nil || r != nil {
			t.Fatalf("try %d: parsed %v, %v; want the parse error", i, r, err)
		}
	}
	if n := len(p.chainRotations()); n != 0 {
		t.Fatalf("%d rotations from a chain that doesn't parse", n)
	}
}

// The seen links are kept at a trim (card GC #35603): a contact's seen
// links stay in the memo while dead entries around them go.
func TestLinkMemoTrimKeepsSeenLinks(t *testing.T) {
	var p Peer
	for i := range 8 {
		p.Seen = append(p.Seen, json.RawMessage(fmt.Sprintf(`{"seen":%d}`, i)))
	}
	for _, x := range p.Seen {
		_, _ = p.storedRotation(x)
	}
	for i := range 3 * linkMemoSlack { // dead entries, past a trim
		_, _ = p.knownLink(json.RawMessage(fmt.Sprintf(`"dead-%d"`, i)))
	}
	for _, x := range p.Seen {
		if _, ok := p.links.m[linkKey{p: &x[0], n: len(x)}]; !ok {
			t.Fatal("a seen link's entry was dropped at a trim")
		}
	}
	if n := len(p.links.m); n > len(p.Seen)+linkMemoSlack {
		t.Fatalf("%d entries for %d seen links: dead entries not trimmed", n, len(p.Seen))
	}
}

// When a pending answer ends, the memo lets go of its links at once, also
// for a contact that then goes quiet (card GC #35603).
func TestLinkMemoLetsGoOfAnEndedAnswer(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle()
	k := f.d[0].m.keys.ik
	q, p, unlock := q1(f)
	defer unlock()
	var links []json.RawMessage
	for range 32 {
		var l json.RawMessage
		l, k = newLink(t, f, k)
		links = append(links, l)
	}
	q.st.Awaiting["zz-answer"] = &AwaitingHS{ID: "zz-answer", PeerID: p.ID, Links: links}
	for _, x := range q.answerLinks(p) {
		_, _ = p.knownLink(x)
	}
	if n := len(p.links.m); n < 32 {
		t.Fatalf("setup: %d entries for an answer of 32 links", n)
	}
	q.forgetAwaiting("zz-answer")
	for _, x := range links {
		if _, ok := p.links.m[linkKey{p: &x[0], n: len(x)}]; ok {
			t.Fatal("an ended answer's link is still in the memo")
		}
	}
	if len(p.answers) != 0 {
		t.Fatalf("%d answer links still recorded after the answer ended", len(p.answers))
	}
}
