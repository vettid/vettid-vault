package vault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	for _, raw := range prior {
		prev, err := handshake.ParseRotation(raw)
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
				Ref: fingerprint(prev.NewIK) + "/" + fingerprint(r.NewIK)}, now)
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
	if record && !followed && seenRelevant(p, r.OldIK) && len(p.Seen) < MaxSeen {
		// 0.86.0 rule C: kept as seen, followed or not, at most one per old
		// key (another would be the conflict above); only links from the
		// current ik, an ancestor, or a key a seen link reaches, and at
		// most MaxSeen of them.
		p.Seen = append(p.Seen, r.Marshal())
		m.dirty = true
	}
	return false
}

// seenRelevant reports whether a link from old is kept as seen: old is p's
// current ik, an ancestor, or reached through seen links.
func seenRelevant(p *Peer, old []byte) bool {
	if suite.EqualPublic(old, p.IK) || p.ancestor(old) {
		return true
	}
	for _, raw := range p.Seen {
		if s, err := handshake.ParseRotation(raw); err == nil && suite.EqualPublic(s.NewIK, old) {
			return true
		}
	}
	return false
}

// pruneSeen keeps the seen links that are still relevant.
func pruneSeen(p *Peer) {
	kept := p.Seen[:0]
	for _, raw := range p.Seen {
		if s, err := handshake.ParseRotation(raw); err == nil && handshake.KnownPrefix(parseRotations(p.Chain), []*handshake.Rotation{s}) == 0 &&
			seenRelevant(p, s.OldIK) {
			kept = append(kept, raw)
		}
	}
	p.Seen = kept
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
		r, err := handshake.ParseRotation(raw)
		if err != nil || !suite.EqualPublic(r.NewIK, want) {
			continue
		}
		// The kept chain first, before anything changes: when the vault
		// has not followed up to the conflict's old_ik, the seen links from
		// p.IK to it are spliced in; with no such path the resolve is
		// refused and the suspension kept (fail closed).
		chain, tip, spliced, ok := keptChain(p, p.Conflict.OldIK, raw, r)
		var dropped []RejectedSuccessor
		for _, c := range p.Conflict.Statements {
			if o, err := handshake.ParseRotation(c); err == nil && !suite.EqualPublic(o.NewIK, want) {
				dropped = append(dropped, RejectedSuccessor{OldIK: o.OldIK, NewIK: o.NewIK})
			}
		}
		// (0.100.3) Terms: an ik reached only through the dropped key is
		// rejected too. Q reached such keys only by following links on from
		// the dropped successor: the chain's links after it (read with the
		// dropped successor counted as rejected, before anything is written).
		saved := p.Rejected
		p.Rejected = append(append([]RejectedSuccessor(nil), saved...), dropped...)
		line := droppedLine(p, p.Conflict.OldIK, want)
		p.Rejected = saved
		// Only what the resolve adds is checked: keeping the successor Q
		// already followed (tip nil) changes no link, and always resolves.
		if !ok || tip != nil && !chainSound(chain, p.Rejected, p.RejectedLine, dropped, line) {
			// No continuous kept chain, a rollback, or a rejected key on it:
			// refused, the suspension kept, nothing changed (fail closed).
			m.audit(s.now, "rotation_resolve_gap", p.ID)
			return nil, errNotFound
		}
		p.Rejected = append(p.Rejected, dropped...)
		p.RejectedLine = append(p.RejectedLine, line...)
		p.Chain = chain
		if tip != nil {
			p.IK, p.KEM = append([]byte(nil), tip.NewIK...), tip.NewKEM.Bytes()
		}
		dropSeen(p, append(spliced, raw)) // now followed
		rejectSeenLine(p)                 // the seen links on from a rejected key: rejected too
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

// droppedLine is the rest of the line the holder dropped at a resolve of
// the conflict on oldIK, keeping want: when Q had followed the dropped
// successor, every link of p's chain after it (each reached only through
// it), up to a link that comes back to the kept line (to want or to a key
// before the split; an honest P never signs one, but no key the member
// kept is ever rejected). It is read before the resolve rewrites the chain,
// with p.Rejected already holding the dropped successor.
func droppedLine(p *Peer, oldIK, want []byte) []RejectedSuccessor {
	kept := [][]byte{want, oldIK}
	var out []RejectedSuccessor
	on := false
	for _, raw := range p.Chain {
		r, err := handshake.ParseRotation(raw)
		if err != nil {
			continue
		}
		if !on {
			if suite.EqualPublic(r.OldIK, oldIK) {
				on = !suite.EqualPublic(r.NewIK, want) && p.rejected(r.NewIK) // the chain followed the dropped successor
			} else {
				kept = append(kept, r.OldIK) // before the split
			}
			continue
		}
		for _, k := range kept {
			if suite.EqualPublic(r.NewIK, k) {
				return out // back on the kept line: nothing after it is the dropped line's
			}
		}
		out = append(out, RejectedSuccessor{OldIK: r.OldIK, NewIK: r.NewIK})
	}
	return out
}

// keptChain is the chain that follows the kept statement raw (r) for
// oldIK, its tip (nil: p.IK and p.KEM stay), and the seen links it splices in; ok false when it cannot
// be built. When the chain already follows the kept statement, it is the
// chain as it is (its later links included, nothing rolled back). When the
// chain had followed the dropped successor, it is cut at that link and the
// kept one appended, with any later links of the chain that go on from the
// kept key. When no link of the chain is for oldIK (the conflict was of
// seen links), the whole chain is kept, the seen links from p.IK to oldIK
// are appended (the one path the vault has seen; none, or a fork on it,
// and ok is false), then the kept link: the chain stays continuous, so
// that every key before the split stays an ancestor.
func keptChain(p *Peer, oldIK []byte, raw json.RawMessage, r *handshake.Rotation) (chain []json.RawMessage, tip *handshake.Rotation, spliced []json.RawMessage, ok bool) {
	i := -1
	for j, c := range p.Chain {
		if prev, err := handshake.ParseRotation(c); err == nil && suite.EqualPublic(prev.OldIK, oldIK) {
			if suite.EqualPublic(prev.NewIK, r.NewIK) {
				return p.Chain, nil, nil, true // already followed: the chain, p.IK and p.KEM stay (tip nil)
			}
			i = j
			break
		}
	}
	if i < 0 {
		path, found := seenPath(p, p.IK, oldIK)
		if !found {
			return nil, nil, nil, false
		}
		chain = append(append(append([]json.RawMessage(nil), p.Chain...), path...), raw)
		return chain, r, path, true
	}
	var rest []json.RawMessage
	for j := i + 1; j < len(p.Chain); j++ {
		if next, err := handshake.ParseRotation(p.Chain[j]); err == nil && suite.EqualPublic(next.OldIK, r.NewIK) {
			rest = append(rest, p.Chain[j:]...)
			break
		}
	}
	chain = append(append(append([]json.RawMessage(nil), p.Chain[:i]...), raw), rest...)
	tip = r
	if len(rest) > 0 {
		if last, err := handshake.ParseRotation(rest[len(rest)-1]); err == nil {
			tip = last
		}
	}
	return chain, tip, nil, true
}

// chainSound reports whether chain, the chain a resolve would keep, is
// continuous (each link from the key the one before it reached), never
// comes back to a key it already passed (a rollback), and reaches no key in
// any of the rejected lists (those already recorded and the ones this
// resolve records).
func chainSound(chain []json.RawMessage, lists ...[]RejectedSuccessor) bool {
	var seen [][]byte
	var prev []byte
	for _, raw := range chain {
		r, err := handshake.ParseRotation(raw)
		if err != nil {
			return false
		}
		if prev != nil && !suite.EqualPublic(r.OldIK, prev) {
			return false
		}
		if prev == nil {
			seen = append(seen, r.OldIK)
		}
		for _, k := range seen {
			if suite.EqualPublic(k, r.NewIK) {
				return false
			}
		}
		for _, l := range lists {
			for _, x := range l {
				if suite.EqualPublic(x.NewIK, r.NewIK) {
					return false
				}
			}
		}
		seen = append(seen, r.NewIK)
		prev = r.NewIK
	}
	return true
}

// seenPath is the path of seen links from ik from to ik to: at each key one
// seen successor, not rejected; found false when there is none, or more
// than one (a fork the vault cannot choose in).
func seenPath(p *Peer, from, to []byte) ([]json.RawMessage, bool) {
	var path []json.RawMessage
	cur := from
	for steps := 0; !suite.EqualPublic(cur, to); steps++ {
		if steps > len(p.Seen) {
			return nil, false
		}
		var next json.RawMessage
		var nr *handshake.Rotation
		for _, raw := range p.Seen {
			s, err := handshake.ParseRotation(raw)
			if err != nil || !suite.EqualPublic(s.OldIK, cur) || p.rejected(s.NewIK) {
				continue
			}
			if nr != nil && !suite.EqualPublic(nr.NewIK, s.NewIK) {
				return nil, false // a fork on the path
			}
			next, nr = raw, s
		}
		if nr == nil {
			return nil, false
		}
		path = append(path, next)
		cur = nr.NewIK
	}
	return path, true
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

// rejectSeenLine is the seen half of 0.100.3 Terms ("an ik reached only
// through the dropped key"), in the resolve's write once the chain holds
// the kept line: every seen link on from a rejected key, transitively,
// joins the dropped line (RejectedLine) and leaves p.Seen, so that its
// keys are refused rejected_ik and can never make a conflict of their own.
// It stops at a key on the kept line: no key the member kept is rejected.
func rejectSeenLine(p *Peer) {
	kept := [][]byte{p.IK}
	for _, raw := range p.Chain {
		if r, err := handshake.ParseRotation(raw); err == nil {
			kept = append(kept, r.OldIK, r.NewIK)
		}
	}
	isKept := func(ik []byte) bool {
		for _, k := range kept {
			if suite.EqualPublic(k, ik) {
				return true
			}
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		var gone []json.RawMessage
		for _, raw := range p.Seen {
			s, err := handshake.ParseRotation(raw)
			if err != nil || !p.rejected(s.OldIK) || isKept(s.NewIK) {
				continue
			}
			gone = append(gone, raw)
			if !p.rejected(s.NewIK) {
				p.RejectedLine = append(p.RejectedLine, RejectedSuccessor{OldIK: s.OldIK, NewIK: s.NewIK})
				changed = true
			}
		}
		dropSeen(p, gone)
	}
}

// epochsAtResolve is §3.4.1 "Epochs at a resolve" (0.100.3), in the
// resolve's write, once p.Rejected, the chain and p.IK hold the member's
// choice. Every epoch record of p whose signer is rejected is marked
// rejected at resolve (whatever else it is: current, earlier, pending,
// abandoned, demoted, destroyed or history); the current epoch, if it is
// from before the split (signed by the conflict's old_ik, split, or an
// ancestor of it, which the copy holding the dropped key holds too), is
// unseated. An epoch signed by a kept key after the split is neither. When the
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
		case bytes.Equal(e.ID, cur) && p.signedAtOrBefore(e.Signer, split):
			e.Unseated = true
		}
	}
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
