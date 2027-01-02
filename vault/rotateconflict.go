package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// One successor per key (VAULT-MESSAGING 0.33.0 §3.4): a valid statement
// whose old_ik a connection already followed to another new_ik means two
// copies of that vault are rotating; the receiver keeps neither, suspends
// the connection, audits identity.rotate_conflict and tells its member
// with both candidates' fingerprints, until connection.rotation.resolve.

// TypeRotationResolve is the holder's resolution (§10.4).
const TypeRotationResolve = "connection.rotation.resolve"

func fingerprint(ik []byte) string {
	h := sha256.Sum256(ik)
	return hex.EncodeToString(h[:16])
}

// rotationConflict reports (and records) whether r conflicts with a
// successor p already accepted.
func (m *Manager) rotationConflict(p *Peer, r *handshake.Rotation, now time.Time) bool {
	return m.rotationConflictRec(p, r, true, now)
}

// MaxSeen bounds Peer.Seen (review 5): a link past it is not recorded.
const MaxSeen = handshake.MaxRotations

// rotationConflictRec is rotationConflict; record says whether a link not
// yet followed or seen is recorded as seen (not for a rekey hs.init until
// it has passed rekeyPrecheck).
func (m *Manager) rotationConflictRec(p *Peer, r *handshake.Rotation, record bool, now time.Time) bool {
	if p.Kind != KindConnection || r.Verify() != nil {
		return false
	}
	for _, x := range p.Rejected {
		if suite.EqualPublic(x.OldIK, r.OldIK) && suite.EqualPublic(x.NewIK, r.NewIK) {
			// The copy the holder dropped at a resolution: refused, no
			// new suspension.
			m.audit(now, "rotation_rejected", p.ID)
			m.rotationRefusals++
			return true
		}
	}
	if p.rejected(r.OldIK) {
		// (0.100.3, §3.4.1 "Epochs at a resolve") A later link from a key
		// the holder dropped (or one reached only through it) is no second
		// successor: it is not a conflict, not kept as seen, and the message
		// is refused rejected_ik where its links are judged (Table B).
		return false
	}
	followed := false
	prior := append([]json.RawMessage(nil), p.Chain...)
	prior = append(prior, p.Seen...) // 0ee0078 rotateconflict.go:32: followed links only
	prior = append(prior, m.answerLinks(p)...)
	for _, raw := range prior {
		prev, err := p.knownLink(raw)
		if err != nil || !suite.EqualPublic(prev.OldIK, r.OldIK) || rejectedLink(p, prev) {
			continue // a link dropped at a resolution is no successor
		}
		if suite.EqualPublic(prev.NewIK, r.NewIK) {
			followed = true // the same statement again (followed or seen)
			continue
		}
		if p.Conflict == nil {
			p.Conflict = &RotationConflict{OldIK: append([]byte(nil), r.OldIK...), Statements: []json.RawMessage{raw, r.Marshal()}, At: now.UTC()}
			m.record(Activity{Kind: "identity.rotate_conflict", ConnectionID: p.ID, Audit: true, Feed: true, Priority: "high",
				Ref: candidates(p.Conflict), Key: conflictKey(p.Conflict)}, now)
			// H5: a conflict suspension abandons every open handshake with
			// the peer and revokes its tokens (review RR2-4).
			m.abandonHandshakes(p, true, true, now)
			if p.Pending != nil {
				m.abandonPending(p, "conflict", false, now)
			}
			m.dirty = true
		}
		return true
	}
	if record && !followed && seenRelevant(p, r.OldIK, m.answerLinks(p)...) && len(p.Seen) < MaxSeen {
		// 0.86.0 rule C: kept as seen, followed or not, at most one per old
		// key (another would be the conflict above); only links from the
		// current ik, an ancestor, or a key a seen link reaches, and at
		// most MaxSeen of them.
		raw := r.Marshal()
		p.Seen = append(p.Seen, raw)
		if m.acct.measured != nil {
			// §7.5: its place is asked for at the state's write
			// (settleSeen), so that a link the same message follows
			// needs none.
			p.seenHeld = append(p.seenHeld, raw)
		}
		m.dirty = true
	}
	return false
}

// seenRelevant reports whether a link from old is kept as seen: old is p's
// current ik, an ancestor, or reached through seen links or the links a
// pending answer holds (answers, §7.5: they count as kept).
func seenRelevant(p *Peer, old []byte, answers ...json.RawMessage) bool {
	if suite.EqualPublic(old, p.IK) || p.ancestor(old) {
		return true
	}
	for _, raw := range append(append([]json.RawMessage(nil), p.Seen...), answers...) {
		if s, err := p.storedRotation(raw); err == nil && suite.EqualPublic(s.NewIK, old) {
			return true
		}
	}
	return false
}

// pruneSeen keeps the seen links that are still relevant, the links p's
// pending answers hold counting (they reach keys too). It parses the chain
// once; followLinksF1 runs it once per message, not per link followed.
func (m *Manager) pruneSeen(p *Peer) {
	m.seenPrunes++
	answers := m.answerLinks(p)
	known := p.chainRotations()
	kept := p.Seen[:0]
	for _, raw := range p.Seen {
		if s, err := p.storedRotation(raw); err == nil && handshake.KnownPrefix(known, []*handshake.Rotation{s}) == 0 &&
			seenRelevant(p, s.OldIK, answers...) {
			kept = append(kept, raw)
		}
	}
	p.Seen = kept
	p.SeenTerm = min(p.SeenTerm, max(0, len(chargedSeen(p))-1)) // §7.5: those just before the newest
}

// dropSeenLink takes r, just followed, out of p's seen links and out of
// those waiting for the seen door: following it is all a link needs.
// Nothing else becomes irrelevant by following one link, so the full
// prune can wait for the end of the message.
func dropSeenLink(p *Peer, r *handshake.Rotation) {
	same := func(raw json.RawMessage) bool {
		s, err := p.storedRotation(raw)
		return err == nil && handshake.KnownPrefix([]*handshake.Rotation{r}, []*handshake.Rotation{s}) == 1
	}
	kept := p.Seen[:0]
	for _, raw := range p.Seen {
		if !same(raw) {
			kept = append(kept, raw)
		}
	}
	p.Seen = kept
	held := p.seenHeld[:0]
	for _, raw := range p.seenHeld {
		if !same(raw) {
			held = append(held, raw)
		}
	}
	p.seenHeld = held
	p.SeenTerm = min(p.SeenTerm, max(0, len(chargedSeen(p))-1))
}

// heldSeen reports whether raw is one of p's seen links not yet through
// the seen door.
func heldSeen(p *Peer, raw json.RawMessage) bool {
	for _, h := range p.seenHeld {
		if bytes.Equal(h, raw) {
			return true
		}
	}
	return false
}

// answerLinks is the identity links p's pending answers hold, followed at
// their hs.fin: a rekey's (Links) and a reconnect's (Reconnect.Rotations).
// Rule C counts them as kept (§7.5): a link an answer holds needs no
// place as seen until the answer ends without its hs.fin.
func (m *Manager) answerLinks(p *Peer) []json.RawMessage {
	var out []json.RawMessage
	for _, id := range sortedKeys(m.st.Awaiting) { // the same order every run
		if aw := m.st.Awaiting[id]; aw == nil || aw.PeerID != p.ID {
			continue
		}
		aw := m.st.Awaiting[id]
		out = append(out, aw.Links...)
		if aw.Reconnect != nil {
			out = append(out, aw.Reconnect.Rotations...)
		}
	}
	p.answers = out // the memo keeps their entries (linkmemo.go)
	return out
}

// keepAnswerLinks keeps as seen the links of an answer that ends (§7.5),
// as rule C keeps a link not followed: not those followed by then, nor
// those already seen, rejected or not relevant (seenRelevant). The seen
// door is asked at the write (settleSeen), where a link another pending
// answer still holds needs none.
func (m *Manager) keepAnswerLinks(aw *AwaitingHS) {
	p := m.peer(aw.PeerID)
	if p == nil || p.Kind != KindConnection {
		return
	}
	links := aw.Links
	if aw.Reconnect != nil {
		links = append(append([]json.RawMessage(nil), links...), aw.Reconnect.Rotations...)
	}
	known := p.chainRotations()
	for _, raw := range links {
		r, err := handshake.ParseRotation(raw)
		if err != nil || r.Verify() != nil || handshake.KnownPrefix(known, []*handshake.Rotation{r}) == 1 ||
			rejectedLink(p, r) || p.rejected(r.OldIK) || !seenRelevant(p, r.OldIK, m.answerLinks(p)...) || len(p.Seen) >= MaxSeen {
			continue
		}
		dup := false
		for _, s := range p.Seen {
			if prev, err := p.storedRotation(s); err == nil && bytes.Equal(prev.OldIK, r.OldIK) {
				dup = true // one per old key (a different one was a conflict)
			}
		}
		if dup {
			continue
		}
		raw = r.Marshal()
		p.Seen = append(p.Seen, raw)
		if m.acct.measured != nil {
			p.seenHeld = append(p.seenHeld, raw)
		}
		m.dirty = true
	}
}

// chargedSeen is p's seen links that have been through the seen door: the
// ones the accounts hold (§7.5).
func chargedSeen(p *Peer) []json.RawMessage {
	if len(p.seenHeld) == 0 {
		return p.Seen
	}
	var out []json.RawMessage
	for _, raw := range p.Seen {
		if !heldSeen(p, raw) {
			out = append(out, raw)
		}
	}
	return out
}

// settleSeen asks the seen door (§7.5) for each link kept as seen since
// the last write that is still seen: not followed since, nor dropped. In
// the order they were kept; the first that finds no room is not kept, and
// the connection is paused: since it could be what shows a second
// successor later, it is fail secure. Those after it are not kept. It runs
// before every state write, so that what is stored has been through the
// door.
func (m *Manager) settleSeen(now time.Time) {
	// Again while a pause it caused keeps more (the links of the answers it
	// abandoned): a write stores none held.
	for m.settleSeenOnce(now) {
	}
}

// settleSeenOnce is one pass of settleSeen; it reports whether it paused a
// contact that then holds links again.
func (m *Manager) settleSeenOnce(now time.Time) bool {
	again := false
	for _, l := range []map[string]*Peer{m.st.Connections, m.st.Devices} {
		for _, id := range slices.Sorted(maps.Keys(l)) { // the same order every run
			p := l[id]
			if len(p.seenHeld) == 0 {
				continue
			}
			var held, rest []json.RawMessage
			inAnswer := m.answerLinks(p)
			for _, raw := range p.Seen {
				switch {
				case !heldSeen(p, raw):
					rest = append(rest, raw)
				case slices.ContainsFunc(inAnswer, func(x json.RawMessage) bool { return bytes.Equal(x, raw) }):
					// Held by a pending answer, followed at its hs.fin:
					// kept there, and as seen only if it lapses
					// (forgetAwaiting).
				default:
					held = append(held, raw)
				}
			}
			p.Seen, p.seenHeld = rest, nil
			for _, raw := range held {
				if !m.seenRoom(p) {
					m.suspendStorage(p, now) // held[i:] are not kept
					again = again || len(p.seenHeld) > 0
					break
				}
				p.Seen = append(p.Seen, raw)
			}
			m.dirty = true
		}
	}
	return again
}

func rejectedLink(p *Peer, r *handshake.Rotation) bool {
	for _, l := range [][]RejectedSuccessor{p.Rejected, p.RejectedLine} {
		for _, x := range l {
			if suite.EqualPublic(x.OldIK, r.OldIK) && suite.EqualPublic(x.NewIK, r.NewIK) {
				return true
			}
		}
	}
	return false
}

// hRotationResolve keeps one successor of a connection's identity key
// after out-of-band verification (the holder only).
func (m *Manager) hRotationResolve(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	if s.from.Kind != KindApp {
		return nil, errForbiddenH
	}
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return nil, errBadRequest
	}
	id, err := o.String("connection_id")
	if err != nil {
		return nil, errBadRequest
	}
	want, err := o.Base64("new_ik", 32)
	if err != nil {
		return nil, errBadRequest
	}
	p := m.st.Connections[id]
	if p == nil || p.Conflict == nil || p.RelayFork != nil {
		// §3.4.1 rule C: while a relay fork is recorded there is nothing
		// to resolve, also with an identity conflict recorded too.
		return nil, errNotFound
	}
	for _, raw := range p.Conflict.Statements {
		r, err := handshake.ParseKnown(raw)
		if err != nil || !suite.EqualPublic(r.NewIK, want) {
			continue
		}
		// (0.100.5) §3.4 "Order": build and check the proposed kept chain
		// and classify the keys, writing nothing (step 1); refused when it
		// is not admissible (step 3); otherwise one commit (step 4).
		plan := proposeKept(p, p.Conflict.OldIK, raw, r)
		if relayProvRejected(p, plan) {
			// (0.100.3) §3.4.1 "Epochs at a resolve": Q cannot tell which
			// mailbox is P's. One write: a relay fork recorded (its feed
			// item replaces the conflict's), nothing else changed; the
			// exit is a new invitation.
			m.suspendRelayFork(p, s.now)
			return nil, errNotFound
		}
		if plan.reason != "" {
			// One write: the audit (ref the chosen key's fingerprint and
			// the reason) and the feed item, with the conflict item's two
			// candidates, replacing it (or an earlier refusal's) in place.
			// The suspension and the conflict stay; nothing else changes.
			const refused = "identity.rotate_resolve_refused"
			m.record(Activity{Kind: refused, ConnectionID: p.ID, Ref: fingerprint(want) + ":" + plan.reason, Audit: true}, s.now)
			m.record(Activity{Kind: refused, ConnectionID: p.ID, Ref: candidates(p.Conflict), Feed: true, Priority: "high",
				Replace: "identity.rotate_conflict", Key: conflictKey(p.Conflict)}, s.now)
			m.dirty = true
			return nil, errNotFound
		}
		p.Rejected = append(p.Rejected, plan.dropped...)
		p.RejectedLine = append(p.RejectedLine, plan.line...)
		p.Chain = plan.chain
		compactChain(p)
		if plan.tip != nil {
			p.IK, p.KEM = append([]byte(nil), plan.tip.NewIK...), plan.tip.NewKEM.Bytes()
		}
		dropSeen(p, append(plan.path, raw)) // now followed
		dropRejectedSeen(p, plan.dropped)   // a dropped statement, a seen link from a rejected key: in the commit only
		split := p.Conflict.OldIK
		p.Conflict = nil
		m.dirty = true
		m.record(Activity{Kind: "identity.rotate_resolved", ConnectionID: p.ID, Ref: fingerprint(r.NewIK), Audit: true}, s.now)
		held := m.epochsAtResolve(p, split, s.now)
		m.staleAfterSuspendedS1(p, s.now)
		if held {
			// Q sends as after a demotion of its current epoch: a reconnect
			// naming the newest epoch neither demoted, destroyed nor
			// rejected (none when the resolve made the connection stale).
			m.tickDemoted(p, s.now)
		}
		return json.RawMessage(`{}`), nil
	}
	return nil, errNotFound
}

// relayProvRejected is the relay-provenance check of §3.4.1 "Epochs at a
// resolve" (0.100.3), against the plan's classification: the relay key on
// record was followed (it has a provenance, or earlier keys it passed are
// kept) and its provenance is missing, names another key, or has a signer
// or reached ik this resolve rejects (a dropped key, or one reached only
// through it). The key taken at connect has no follow and passes.
// Residual: a key followed before 0.100.3 whose earlier keys are all pruned
// cannot be told from the one taken at connect.
func relayProvRejected(p *Peer, plan keptPlan) bool {
	pv := p.RelayProv
	if pv == nil && len(p.EarlierRelays) == 0 {
		return false
	}
	if pv == nil || !suite.EqualPublic(pv.PK, p.Relay.PK) || len(pv.Signer) == 0 || len(pv.IK) == 0 {
		return true
	}
	for _, l := range [][]RejectedSuccessor{plan.dropped, plan.line} {
		for _, x := range l {
			if suite.EqualPublic(x.NewIK, pv.Signer) || suite.EqualPublic(x.NewIK, pv.IK) {
				return true
			}
		}
	}
	return false
}

// candidates is a conflict feed item's ref: its two candidates' key
// fingerprints, the first statement's first.
func candidates(c *RotationConflict) string {
	var fps []string
	for _, raw := range c.Statements {
		if r, err := handshake.ParseKnown(raw); err == nil {
			fps = append(fps, fingerprint(r.NewIK))
		}
	}
	return strings.Join(fps, "/")
}

// conflictKey is a conflict's feed match key (Activity.Key): its old_ik
// and its two candidates, so that it names this conflict alone.
func conflictKey(c *RotationConflict) string {
	return fingerprint(c.OldIK) + ":" + candidates(c)
}

// keptPlan is a resolve's proposed kept chain and its classification of
// keys (0.100.5 §3.4 "The proposed kept chain", "Transitive rejection"),
// built without changing the connection.
type keptPlan struct {
	chain   []json.RawMessage
	tip     *handshake.Rotation // nil: Q followed the chosen statement; p.IK and p.KEM stay
	path    []json.RawMessage   // the seen path added (Q followed neither statement)
	dropped []RejectedSuccessor // the dropped statements
	line    []RejectedSuccessor // the keys newly rejected through them
	reason  string              // not admissible: no_path, fork, repeat or rejected
}

// rotEdge is one link Q holds: followed (the chain) or seen.
type rotEdge struct{ old, new []byte }

func edgesOf(p *Peer) []rotEdge {
	var out []rotEdge
	for _, l := range [][]json.RawMessage{p.Chain, p.Seen} {
		for _, raw := range l {
			if r, err := p.knownLink(raw); err == nil {
				out = append(out, rotEdge{r.OldIK, r.NewIK})
			}
		}
	}
	return out
}

type keySet [][]byte

func (k keySet) has(ik []byte) bool {
	for _, x := range k {
		if suite.EqualPublic(x, ik) {
			return true
		}
	}
	return false
}

// reach is the keys reachable from roots over edges, never entering a key
// in stop (roots in stop are not walked from).
func reach(edges []rotEdge, roots, stop keySet) keySet {
	var out keySet
	queue := append(keySet(nil), roots...)
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if out.has(k) || stop.has(k) {
			continue
		}
		out = append(out, k)
		for _, e := range edges {
			if suite.EqualPublic(e.old, k) && !out.has(e.new) {
				queue = append(queue, e.new)
			}
		}
	}
	return out
}

// proposeKept builds the chain a resolve keeping raw (r) for oldIK would
// keep, classifies the keys, and judges the chain admissible:
//   - Q followed the chosen statement: Q's chain as it is;
//   - Q followed the other one: Q's chain through oldIK, then raw (the
//     links Q followed after oldIK continue the dropped line);
//   - Q followed neither: Q's chain, the verified seen path from p.IK to
//     oldIK (one admissible successor at each step: not a dropped key, not
//     rejected by an earlier resolve; identical copies count once), raw.
//
// Transitive rejection: the dropped keys are rejected, and a key reachable
// from them over Q's followed and seen links is newly rejected only when
// it is not reachable independently from the kept line (Q's chain through
// oldIK, all of it when Q followed neither; the seen path as far as it
// got; the chosen key), over links that pass through no key rejected by an
// earlier resolve nor a dropped key. The chain is admissible when its links
// join, no key occurs twice, and no key on it is rejected, before or by
// this resolve; the reason is the first failing step's.
func proposeKept(p *Peer, oldIK []byte, raw json.RawMessage, r *handshake.Rotation) keptPlan {
	var pl keptPlan
	var droppedKeys keySet
	for _, c := range p.Conflict.Statements {
		if o, err := handshake.ParseKnown(c); err == nil && !suite.EqualPublic(o.NewIK, r.NewIK) {
			pl.dropped = append(pl.dropped, RejectedSuccessor{OldIK: o.OldIK, NewIK: o.NewIK})
			droppedKeys = append(droppedKeys, o.NewIK)
		}
	}
	var earlier keySet
	for _, l := range [][]RejectedSuccessor{p.Rejected, p.RejectedLine} {
		for _, x := range l {
			earlier = append(earlier, x.NewIK)
		}
	}
	i := -1
	for j, c := range p.Chain {
		if prev, err := handshake.ParseKnown(c); err == nil && suite.EqualPublic(prev.OldIK, oldIK) {
			i = j
			break
		}
	}
	var keptLine keySet // the kept line's roots
	addKeys := func(links []json.RawMessage) {
		for _, l := range links {
			if x, err := handshake.ParseKnown(l); err == nil {
				keptLine = append(keptLine, x.OldIK, x.NewIK)
			}
		}
	}
	prefix := p.Chain // Q's links kept before the statement (and the path)
	switch {
	case i >= 0:
		prefix = p.Chain[:i]
		followed, _ := handshake.ParseKnown(p.Chain[i])
		addKeys(p.Chain[:i])
		keptLine = append(keptLine, oldIK)
		if followed != nil && suite.EqualPublic(followed.NewIK, r.NewIK) {
			pl.chain = p.Chain // Q followed the chosen statement
		} else {
			pl.chain = append(append([]json.RawMessage(nil), p.Chain[:i]...), raw)
			pl.tip = r
			// Every followed link after oldIK continues the dropped line;
			// should one reach the chosen new_ik, the chain fails repeat.
			for _, c := range p.Chain[i:] {
				if x, err := handshake.ParseKnown(c); err == nil && suite.EqualPublic(x.NewIK, r.NewIK) {
					pl.reason = "repeat"
				}
			}
		}
	default:
		addKeys(p.Chain)
		keptLine = append(keptLine, p.IK)
		cur := p.IK
		for !suite.EqualPublic(cur, oldIK) && pl.reason == "" {
			var next json.RawMessage
			var nr *handshake.Rotation
			for _, s := range p.Seen {
				x, err := handshake.ParseRotation(s)
				if err != nil || !suite.EqualPublic(x.OldIK, cur) || droppedKeys.has(x.NewIK) || earlier.has(x.NewIK) {
					continue
				}
				if nr != nil && !suite.EqualPublic(nr.NewIK, x.NewIK) {
					pl.reason = "fork"
					break
				}
				next, nr = s, x
			}
			switch {
			case pl.reason != "":
			case nr == nil:
				pl.reason = "no_path"
			case keptLine.has(nr.NewIK):
				pl.reason = "repeat" // a key already on the chain: a cycle
			default:
				pl.path = append(pl.path, next)
				keptLine = append(keptLine, nr.NewIK)
				cur = nr.NewIK
			}
		}
		pl.chain = append(append(append([]json.RawMessage(nil), p.Chain...), pl.path...), raw)
		pl.tip = r
	}
	keptLine = append(keptLine, r.NewIK)
	edges := edgesOf(p)
	stop := append(append(keySet(nil), earlier...), droppedKeys...)
	independent := reach(edges, keptLine, stop)
	fromDropped := reach(edges, droppedKeys, nil) // every retained link: no dependence on what was pruned
	rejected := append(append(keySet(nil), earlier...), droppedKeys...)
	for _, k := range fromDropped {
		if droppedKeys.has(k) || independent.has(k) || earlier.has(k) {
			continue
		}
		rejected = append(rejected, k)
		for _, e := range edges {
			if suite.EqualPublic(e.new, k) && fromDropped.has(e.old) {
				pl.line = append(pl.line, RejectedSuccessor{OldIK: e.old, NewIK: k})
				break
			}
		}
	}
	// The reason of the first failing step in chain order: Q's own links
	// before the conflict first, then the path walk or the followed
	// repeat, then the whole chain.
	pre := admissible(prefix, rejected)
	if start := p.IK; pre == "" && len(prefix) == 0 {
		// No followed link before: the start key itself (Q's ik, or the
		// conflict's old_ik when the chain starts there) is checked first.
		if i >= 0 {
			start = oldIK
		}
		if rejected.has(start) {
			pre = "rejected"
		}
	}
	if pre != "" {
		pl.reason = pre
	} else if pl.reason == "" {
		pl.reason = admissible(pl.chain, rejected)
	}
	return pl
}

// admissible is "" when chain's links join, no key occurs on it twice and
// no key on it is in rejected; else the first failing step's reason.
func admissible(chain []json.RawMessage, rejected keySet) string {
	var on keySet
	var prev []byte
	for _, raw := range chain {
		r, err := handshake.ParseKnown(raw)
		if err != nil {
			return "no_path"
		}
		if prev != nil && !suite.EqualPublic(r.OldIK, prev) {
			return "no_path"
		}
		if prev == nil {
			if rejected.has(r.OldIK) {
				return "rejected"
			}
			on = append(on, r.OldIK)
		}
		if on.has(r.NewIK) {
			return "repeat"
		}
		if rejected.has(r.NewIK) {
			return "rejected"
		}
		on = append(on, r.NewIK)
		prev = r.NewIK
	}
	return ""
}

// dropSeen removes the links now followed from p.Seen.
func dropSeen(p *Peer, links []json.RawMessage) {
	if len(links) == 0 {
		return
	}
	keep := p.Seen[:0]
	for _, s := range p.Seen {
		gone := false
		for _, l := range links {
			gone = gone || bytes.Equal(s, l)
		}
		if !gone {
			keep = append(keep, s)
		}
	}
	for i := len(keep); i < len(p.Seen); i++ {
		p.Seen[i] = nil
	}
	p.Seen = keep
}

// dropRejectedSeen removes from p.Seen every link whose old_ik is
// rejected, and every copy of a dropped statement (recorded in p.Rejected,
// so it need not take a seen slot): 0.100.5, in the successful commit only.
func dropRejectedSeen(p *Peer, dropped []RejectedSuccessor) {
	var gone []json.RawMessage
	for _, raw := range p.Seen {
		r, err := handshake.ParseRotation(raw)
		if err != nil {
			continue
		}
		drop := p.rejected(r.OldIK)
		for _, d := range dropped {
			drop = drop || suite.EqualPublic(d.OldIK, r.OldIK) && suite.EqualPublic(d.NewIK, r.NewIK)
		}
		if drop {
			gone = append(gone, raw)
		}
	}
	dropSeen(p, gone)
}

// epochsAtResolve is §3.4.1 "Epochs at a resolve" (0.100.3), in the
// resolve's write, once p.Rejected, the chain and p.IK hold the member's
// choice. Every epoch record of p whose signer is rejected is marked
// rejected at resolve (whatever else it is: current, earlier, pending,
// abandoned, demoted, destroyed or history); the current epoch, if it is
// from before the split (signed by the conflict's old_ik, split, or an
// ancestor of it, which the copy holding the dropped key holds too), is
// unseated. Every epoch from before the split is marked so, for the
// kept-line cut-off (keptLine). An epoch signed by a kept key after the
// split is neither. When the
// current epoch is now either, the outbox entries not yet answered 201
// are held again, as after a demotion, and it reports true: the caller
// starts the reconnect after a demotion.
func (m *Manager) epochsAtResolve(p *Peer, split []byte, now time.Time) bool {
	var cur []byte
	kr := m.sessions[p.ID]
	if kr != nil && kr.Current() != nil {
		id := kr.Current().ID()
		cur = id[:]
	}
	for i := range p.Epochs {
		e := &p.Epochs[i]
		switch {
		case len(e.Signer) == 0:
		case p.rejected(e.Signer):
			e.Rejected = true
		case p.signedAtOrBefore(e.Signer, split):
			e.PreSplit = true
			if bytes.Equal(e.ID, cur) {
				e.Unseated = true
			}
		}
	}
	m.historyAtResolve(p)
	m.dirty = true
	m.dropHeldVolatile(p)
	if e := m.demotedMeta(p); e == nil || (!e.Rejected && !e.Unseated) {
		return false
	}
	m.supersedeConfirms(p, kr.Current())
	m.rehold(p, kr.Current(), now)
	m.note(now, "epoch_rejected_at_resolve", p.ID)
	return true
}

// supersedeConfirms ends, unsent, p's hs.confirm entries sealed under ep
// (rejected or unseated at a resolve): ep is never confirmed again, and
// rehold would otherwise hold one to be sealed under the next epoch with the
// token of ep's handshake, as a key change supersedes it (reholdOpened).
func (m *Manager) supersedeConfirms(p *Peer, ep *handshake.Epoch) {
	for _, e := range m.st.Outbox {
		if e.Done || !e.Confirm || e.PeerID != p.ID || e.Op != OpDeposit || e.Held != nil || len(e.Payload) == 0 {
			continue
		}
		env, err := envelope.Parse(e.Payload)
		if err != nil {
			continue
		}
		if in, err := ep.OpenSent(env); err == nil {
			wipeInner(in)
			e.Done, m.dirty = true, true
		}
	}
}
