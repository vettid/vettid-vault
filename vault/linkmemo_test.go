package vault

import (
	"encoding/json"
	"fmt"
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
				for k, e := range p.links.m {
					var r *handshake.Rotation
					var err error
					if k.known {
						r, err = handshake.ParseKnown(e.raw)
					} else {
						r, err = handshake.ParseRotation(e.raw)
					}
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
	saved := rpRunModes
	t.Cleanup(func() { rpRunModes = saved; linkMemoOff.Store(false) })
	type seed struct {
		s     uint64
		burst bool
		md    rpModes
	}
	var seeds []seed
	for _, c := range r30NoteSeeds {
		seeds = append(seeds, seed{c.seed, c.burst, rpModes{refresh: c.refresh, lost: c.lost}})
	}
	for _, c := range rf1Seeds {
		seeds = append(seeds, seed{c.seed, c.burst, rpModes{}})
	}
	for i := range 24 {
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

// The memo follows the stored links (card GC #35603): once it holds twice
// what the contact stores, the entries of links no longer stored go, and
// those still stored stay.
func TestLinkMemoTrimsDeadEntries(t *testing.T) {
	mk := func(i int) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`"%s"`, strings.Repeat(string(rune('A'+i%26)), 4+i%7)))
	}
	var p Peer
	for i := range 300 {
		p.Chain = append(p.Chain, mk(i))
	}
	for _, x := range p.Chain {
		_, _ = p.knownLink(x)
	}
	old := p.Chain
	p.Chain = nil
	for i := range 300 {
		p.Chain = append(p.Chain, mk(i)) // the same bytes, new slices: the old ones are dead
	}
	for _, x := range p.Chain {
		_, _ = p.knownLink(x)
	}
	if n := len(p.links.m); n > 2*len(p.Chain) {
		t.Fatalf("%d entries for %d stored links: the dead ones weren't dropped", n, len(p.Chain))
	}
	for _, x := range p.Chain {
		if _, ok := p.links.m[linkKey{p: &x[0], n: len(x), known: true}]; !ok {
			t.Fatal("a stored link's entry was dropped")
		}
	}
	_ = old
}
