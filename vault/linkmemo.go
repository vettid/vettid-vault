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
// The stored bytes and the rotations it returns are read-only: nothing
// changes a stored link in place, and no caller changes a returned
// rotation (they are shared between calls).
//
// It holds no truth of its own. An entry is keyed by the exact slice it was
// parsed from, which it keeps, so the key can't be reused by other bytes:
// a link the state replaces (a compaction, a new chain after a resolution,
// a pruned seen link) is another slice and simply misses. Stored links are
// never changed in place. It is memory only: a load starts empty, and a
// lock drops it with the state.
type linkMemo struct {
	m      map[linkKey]linkParse
	misses int // parses since the last trim
}

// linkKey is a stored link's slice. One entry serves both parsers: a full
// link parses the same by ParseKnown and ParseRotation; only a compact
// known link (a JSON string) differs, and ParseRotation refuses it, so
// that is never taken from the memo.
type linkKey struct {
	p *byte
	n int
}

type linkParse struct {
	raw json.RawMessage // held: keeps the key's bytes alive and unchanged
	r   *handshake.Rotation
	err error
}

// linkMemoSlack bounds a contact's dead entries (links no longer stored:
// compacted, pruned, a pending answer that ended): after this many parses
// since the last trim, the memo drops every entry whose link isn't stored
// (trim). Every entry was a parse, so it never holds more than one entry a
// stored link plus linkMemoSlack, however long the chain and however it
// grew.
const linkMemoSlack = 64

var (
	// linkParses counts real parses through the memo (misses), and
	// linkTrims its trims, for the tests that count work, not time.
	linkParses, linkTrims atomic.Int64
	// linkMemoOff (tests only) parses every time, as before the memo, so
	// that a test can run old and new side by side.
	linkMemoOff atomic.Bool
)

func (lm *linkMemo) parse(raw json.RawMessage, known bool, stored func() map[*byte]int) (*handshake.Rotation, error) {
	if len(raw) == 0 {
		if known {
			return handshake.ParseKnown(raw)
		}
		return handshake.ParseRotation(raw)
	}
	if !known && raw[0] == '"' {
		return handshake.ParseRotation(raw) // a compact known link: refused as a rotation, never from the memo
	}
	k := linkKey{p: &raw[0], n: len(raw)}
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
	if lm.misses >= linkMemoSlack {
		lm.trim(stored())
	}
	if lm.m == nil {
		lm.m = map[linkKey]linkParse{}
	}
	// ParseKnown: for a full link it is ParseRotation; a compact one only
	// comes here as known.
	r, err := handshake.ParseKnown(raw)
	lm.misses++
	linkParses.Add(1)
	lm.m[k] = linkParse{raw: raw, r: r, err: err}
	return r, err
}

// trim keeps the entries of the links still stored (first byte to length).
func (lm *linkMemo) trim(stored map[*byte]int) {
	linkTrims.Add(1)
	kept := make(map[linkKey]linkParse, len(stored))
	for k, e := range lm.m {
		if n, ok := stored[k.p]; ok && n == k.n {
			kept[k] = e
		}
	}
	lm.m, lm.misses = kept, 0
}

// knownLink is handshake.ParseKnown for a link p stores (its chain, its
// seen links, a pending answer's links).
func (p *Peer) knownLink(raw json.RawMessage) (*handshake.Rotation, error) {
	return p.links.parse(raw, true, p.storedKeys)
}

// storedRotation is handshake.ParseRotation for a link p stores.
func (p *Peer) storedRotation(raw json.RawMessage) (*handshake.Rotation, error) {
	return p.links.parse(raw, false, p.storedKeys)
}

// storedLinks is how many links p stores (one memo entry each at most).
func (p *Peer) storedLinks() int { return len(p.Chain) + len(p.Seen) + len(p.answers) }

// letGoOfAnswers refreshes p's pending answers' links after an answer
// ended, and drops the memo's entries of the links no longer stored.
func (m *Manager) letGoOfAnswers(p *Peer) {
	m.answerLinks(p) // sets p.answers
	if len(p.links.m) > 0 {
		p.links.trim(p.storedKeys())
	}
}

// storedKeys is p's stored links by first byte and length: its chain, its
// seen links, and its pending answers' links as last seen (answerLinks).
func (p *Peer) storedKeys() map[*byte]int {
	out := make(map[*byte]int, len(p.Chain)+len(p.Seen)+len(p.answers))
	for _, l := range [][]json.RawMessage{p.Chain, p.Seen, p.answers} {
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
