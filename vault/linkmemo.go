package vault

import (
	"encoding/json"
	"sync/atomic"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// linkMemo caches the parses of a contact's stored identity links, so that
// judging a message's links (rule C, Table B, the seen links) parses each
// stored link once, not once per link in every message (card GC #35603).
//
// It holds no truth of its own. An entry is keyed by the exact slice it was
// parsed from, which it keeps, so the key can't be reused by other bytes:
// a link the state replaces (a compaction, a new chain after a resolution,
// a pruned seen link) is another slice and simply misses. Stored links are
// never changed in place. It is memory only: a load starts empty, and a
// lock drops it with the state.
type linkMemo struct {
	m map[linkKey]linkParse
}

type linkKey struct {
	p     *byte
	n     int
	known bool // ParseKnown (else ParseRotation)
}

type linkParse struct {
	raw json.RawMessage // held: keeps the key's bytes alive and unchanged
	r   *handshake.Rotation
	err error
}

// linkMemoMin is the size below which a contact's memo is never trimmed.
// Past it, and past twice the contact's stored links, the entries of links
// no longer stored are dropped (trim), so that the memo follows the chain
// however long, and holds only a bounded number of dead entries.
const linkMemoMin = 256

var (
	// linkParses counts real parses through the memo (misses), for the
	// tests that count work, not time.
	linkParses atomic.Int64
	// linkMemoOff (tests only) parses every time, as before the memo, so
	// that a test can run old and new side by side.
	linkMemoOff atomic.Bool
)

func (lm *linkMemo) parse(raw json.RawMessage, known bool, live func() int, stored func() map[*byte]int) (*handshake.Rotation, error) {
	if len(raw) == 0 {
		if known {
			return handshake.ParseKnown(raw)
		}
		return handshake.ParseRotation(raw)
	}
	k := linkKey{p: &raw[0], n: len(raw), known: known}
	if linkMemoOff.Load() {
		linkParses.Add(1)
		if known {
			return handshake.ParseKnown(raw)
		}
		return handshake.ParseRotation(raw)
	}
	if e, ok := lm.m[k]; ok {
		return e.r, e.err
	}
	if n := len(lm.m); n >= linkMemoMin && n >= 2*live() {
		lm.trim(stored())
	}
	if lm.m == nil {
		lm.m = map[linkKey]linkParse{}
	}
	var r *handshake.Rotation
	var err error
	if known {
		r, err = handshake.ParseKnown(raw)
	} else {
		r, err = handshake.ParseRotation(raw)
	}
	linkParses.Add(1)
	lm.m[k] = linkParse{raw: raw, r: r, err: err}
	return r, err
}

// trim keeps the entries of the links still stored (first byte to length).
func (lm *linkMemo) trim(stored map[*byte]int) {
	kept := make(map[linkKey]linkParse, len(stored))
	for k, e := range lm.m {
		if n, ok := stored[k.p]; ok && n == k.n {
			kept[k] = e
		}
	}
	lm.m = kept
}

// knownLink is handshake.ParseKnown for a link p stores (its chain, its
// seen links, a pending answer's links).
func (p *Peer) knownLink(raw json.RawMessage) (*handshake.Rotation, error) {
	return p.links.parse(raw, true, p.storedLinks, p.storedKeys)
}

// storedRotation is handshake.ParseRotation for a link p stores.
func (p *Peer) storedRotation(raw json.RawMessage) (*handshake.Rotation, error) {
	return p.links.parse(raw, false, p.storedLinks, p.storedKeys)
}

// storedLinks is how many links p's chain and seen links hold.
func (p *Peer) storedLinks() int { return len(p.Chain) + len(p.Seen) }

// storedKeys is p's chain and seen links by first byte and length (a
// pending answer's link that trim drops is simply parsed again).
func (p *Peer) storedKeys() map[*byte]int {
	out := make(map[*byte]int, len(p.Chain)+len(p.Seen))
	for _, l := range [][]json.RawMessage{p.Chain, p.Seen} {
		for _, x := range l {
			if len(x) > 0 {
				out[&x[0]] = len(x)
			}
		}
	}
	return out
}

// chainRotations is parseRotations(p.Chain), through the memo.
func (p *Peer) chainRotations() []*handshake.Rotation {
	out := make([]*handshake.Rotation, 0, len(p.Chain))
	for _, x := range p.Chain {
		if r, err := p.knownLink(x); err == nil {
			out = append(out, r)
		}
	}
	return out
}
