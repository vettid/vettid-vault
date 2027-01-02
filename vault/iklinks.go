package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The identity-key parts of VAULT-MESSAGING §3.4.1 that 0.86.0 changed
// (and that apply without relay-key rotation, which this release does not
// build): Table B for identity.rotate with the whole chain (S8), "Epochs
// after an ik link" (strict F1 demotion, F2 fork evidence by the confirmed
// epoch), H5 with pending epochs, S5 at the vault's own rotation and the
// identity.rotate resend.

// ancestor reports whether ik is an ancestor of p's current ik: the old_ik
// of a followed link (§3.4.1 "Terms").
func (p *Peer) ancestor(ik []byte) bool {
	if len(ik) == 0 || bytes.Equal(ik, p.IK) {
		return false
	}
	for _, r := range parseRotations(p.Chain) {
		if bytes.Equal(r.OldIK, ik) {
			return true
		}
	}
	return false
}

// signedAtOrBefore reports whether signer is the link's oldIK or an
// ancestor of it: the old_ik of a followed link before the one from oldIK
// (§3.4.1 "that link's old_ik or an ancestor").
func (p *Peer) signedAtOrBefore(signer, oldIK []byte) bool {
	if len(signer) == 0 {
		return false
	}
	if bytes.Equal(signer, oldIK) {
		return true
	}
	for _, r := range parseRotations(p.Chain) {
		if bytes.Equal(r.OldIK, oldIK) {
			return false
		}
		if bytes.Equal(r.OldIK, signer) {
			return true
		}
	}
	return false
}

// signedByLinks reports whether signer is the old_ik of one of links, or
// an ancestor of one.
func (p *Peer) signedByLinks(signer []byte, links []*handshake.Rotation) bool {
	for _, r := range links {
		if p.signedAtOrBefore(signer, r.OldIK) {
			return true
		}
	}
	return false
}

// linksRefused is §3.4.1 Table B for the links p has not followed that an
// hs.init, hs.resp or hs.fin carries, from p.IK to final (the key they lead
// to): rejected_ik when final is a key the member rejected or the links
// pass through one (an old_ik or a new_ik rejected: §3.4.1 Terms, a key
// reached only through a rejected one is Rejected), ik_rollback when a link
// reaches an ancestor or comes back to a key the chain has left; ""
// otherwise. (An ancestor final is refused by the callers' own ancestor_ik
// row.)
func (p *Peer) linksRefused(final []byte, links []*handshake.Rotation) string {
	if r := p.rejectedLinks(final, links); r != "" {
		return r
	}
	if p.linksGoBack(links) {
		return "ik_rollback"
	}
	return ""
}

// linksGoBack reports whether links, followed from p's current ik, reach
// a key the chain has left (§3.4.1 Table B, ik_rollback): an ancestor, the
// current ik, or a new_ik of an earlier link among them.
func (p *Peer) linksGoBack(links []*handshake.Rotation) bool {
	before := [][]byte{p.IK} // the iks these links leave behind
	for _, r := range links {
		if p.ancestor(r.NewIK) {
			return true
		}
		for _, b := range before {
			if bytes.Equal(b, r.NewIK) {
				return true
			}
		}
		before = append(before, r.NewIK)
	}
	return false
}

// initRefused is §3.4.1 Table B's hs.init column for a rekey or reconnect
// hs.init from p whose from.ik is from and whose carried links are links:
// rejected_ik (the Rejected row, rejectedLinks), then ancestor_ik when from
// is an ancestor of p's current ik, with or without links leading back to
// it; "" else. (The Unknown row is respondReconnect's and rekeyPrecheck's,
// knownIK.)
// It is judged after the init's links are recorded as seen
// (§3.4.1 rule C) and before features are noted or anything is minted or
// sent (tokens, an epoch, an awaiting answer, the hs.resp): an old copy at
// an ancestor ik is answered nothing. Its backward links otherwise are judged at its
// hs.fin, or by §6.6 "The links of a refused reconnect".
func (p *Peer) initRefused(from []byte, links []*handshake.Rotation) string {
	if r := p.rejectedLinks(from, links); r != "" {
		return r
	}
	if p.ancestor(from) {
		return "ancestor_ik"
	}
	return ""
}

// knownIK reports whether ik is p's current ik, or the ik p's current one
// reaches through links (Table B's Current and Reached rows). It judges as
// the responder library does (ResolveChainKnown), on the ik alone: a bad
// chain under the stored ik, or a bad KEM, is left to the library's
// checks, so a known ik is never taken as unknown.
func (p *Peer) knownIK(ik []byte, links []*handshake.Rotation) bool {
	if len(ik) == ed25519.PublicKeySize && bytes.Equal(ik, p.IK) {
		return true
	}
	if len(links) == 0 {
		return false
	}
	final, _, _, err := handshake.ResolveChainKnown(p.IK, parseRotations(p.Chain), links)
	return err == nil && bytes.Equal(final, ik)
}

// rejectedLinks is linksRefused's Rejected row alone (initRefused's first
// check): rejected_ik when final is a key the member rejected or a link
// passes through one; "" else.
func (p *Peer) rejectedLinks(final []byte, links []*handshake.Rotation) string {
	if p.rejected(final) {
		return "rejected_ik"
	}
	for _, r := range links {
		if p.rejected(r.NewIK) || p.rejected(r.OldIK) {
			return "rejected_ik"
		}
	}
	return ""
}

// rejected reports whether ik was dropped at connection.rotation.resolve.
func (p *Peer) rejected(ik []byte) bool {
	for _, l := range [][]RejectedSuccessor{p.Rejected, p.RejectedLine} {
		for _, x := range l {
			if bytes.Equal(x.NewIK, ik) {
				return true
			}
		}
	}
	return false
}

// rotateLinks reads an identity.rotate body: `rotations` (S8, 0.86.0: the
// whole chain since the epoch's signer) when present, else `rotation`
// alone (rotateIdentity's fallback when identityRotateBody has no chain).
func rotateLinks(body []byte) ([]*handshake.Rotation, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBadRequest
	}
	raw, ok := o["rotation"]
	if !ok {
		return nil, errBadRequest
	}
	last, err := handshake.ParseRotation(raw)
	if err != nil {
		return nil, errBadRequest
	}
	arr, present, err := o.OptArray("rotations")
	if err != nil || len(arr) > handshake.MaxRotations {
		return nil, errBadRequest
	}
	if !present || len(arr) == 0 {
		return []*handshake.Rotation{last}, nil
	}
	var links []*handshake.Rotation
	for _, x := range arr {
		r, err := handshake.ParseRotation(x)
		if err != nil {
			return nil, errBadRequest
		}
		links = append(links, r)
	}
	if !bytes.Equal(links[len(links)-1].Marshal(), last.Marshal()) {
		return nil, errBadRequest // `rotation` is the chain's last link
	}
	return links, nil
}

// hIdentityRotate is Table B's identity.rotate column (§3.4.1): the links
// already followed are skipped (all followed: ignore); the first one not
// followed must start at the current ik (an ancestor ik: unexpected; a
// rejected ik: rejected_ik; any other: unknown_ik); the chain must verify and no new
// ik may be rejected or come back to a key the chain has left
// (ik_rollback). Following applies
// "Epochs after an ik link" and H5.
func (m *Manager) hIdentityRotate(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	links, err := rotateLinks(in.Body)
	if err != nil {
		return nil, err
	}
	var ep []byte
	if s.epoch != nil {
		id := s.epoch.ID()
		ep = id[:]
	}
	m.idPassed = m.applyIDLinks(s.peer, links, ep, s.now)
	return nil, nil
}

// applyIDLinks applies identity links from p carried by a message under
// epoch ep, as Table B's identity.rotate column says (hIdentityRotate; for
// a relay.address.update, §3.4.2 RK5). It reports whether the links passed:
// false when rule C found a conflict, the record is suspended, or Table B
// refused one (audited with its reason).
func (m *Manager) applyIDLinks(p *Peer, links []*handshake.Rotation, ep []byte, now time.Time) bool {
	for _, r := range links {
		if m.rotationConflict(p, r, now) {
			return false
		}
	}
	if p.suspended() {
		return false
	}
	known := parseRotations(p.Chain)
	i := handshake.KnownPrefix(known, links)
	if i == len(links) {
		m.k9(p, links, ep, now) // every link already followed: ignore, R29-K9 still judged
		return true
	}
	switch first := links[i].OldIK; {
	case bytes.Equal(first, p.IK):
	case p.rejected(first):
		m.refusePeerKey(p, "rejected_ik", now)
		return false
	case p.ancestor(first):
		// Table B: an ancestor ik in identity.rotate is only "every link
		// already followed: ignore"; any other case cannot occur ("—"),
		// so refuse (unexpected).
		m.refusePeerKey(p, "unexpected", now)
		return false
	default:
		m.refusePeerKey(p, "unknown_ik", now)
		return false
	}
	app := links[i:]
	if _, _, err := handshake.ResolveChain(p.IK, app); err != nil {
		m.audit(now, "bad_rotation", p.ID)
		m.rotationRefusals++
		return false
	}
	if p.linksGoBack(app) || slices.ContainsFunc(app, func(r *handshake.Rotation) bool { return p.rejected(r.NewIK) }) {
		m.refusePeerKey(p, "ik_rollback", now)
		return false
	}
	m.followLinks(p, app, ep, now)
	m.k9(p, links, ep, now)
	return true
}

// k9 is §3.4.1 "Epochs abandoned while pending, at P's identity.rotate"
// (R29-K9), in the write that follows or ignores an identity.rotate from
// P under epoch msgEpoch (E): for each of its links, every epoch of P that
// the vault began and abandoned while pending (never confirmed), later
// than E in establishing order, whose sig_R was made by the link's old_ik
// or an ancestor, was never activated by P. With its received flag set a
// copy used it: suspended (ref epoch, the neutral feed item). Otherwise it
// is ended (connection.fork_suspected, ref epoch, no feed item): a later
// message under it is fork evidence, and a reconnect ctx naming it is
// refused. One this message's link just abandoned is ended, not demoted.
// It is not judged at an hs.resp or hs.fin.
func (m *Manager) k9(p *Peer, links []*handshake.Rotation, msgEpoch []byte, now time.Time) {
	ie := p.epochIndex(msgEpoch)
	if p.Kind != KindConnection || ie < 0 || p.suspended() {
		return
	}
	var judged []*EpochMeta
	for i := ie + 1; i < len(p.Epochs); i++ {
		e := &p.Epochs[i]
		if !e.Mine || !e.Abandoned || e.Ended {
			continue
		}
		for _, r := range links {
			if p.signedAtOrBefore(e.Signer, r.OldIK) {
				judged = append(judged, e)
				break
			}
		}
	}
	for _, e := range judged {
		if e.GotFromPeer {
			m.suspendForkRef(p, "epoch", now)
			return
		}
	}
	for _, e := range judged {
		e.Ended = true
		e.Demoted, e.DemotedAt, e.DemotedMsg = false, time.Time{}, ""
		m.record(Activity{Kind: "connection.fork_suspected", ConnectionID: connID(p), DeviceID: devID(p), Ref: "epoch", Audit: true}, now)
		m.dirty = true
	}
}

// evidenceFirst is acceptFrom step 3 (§3.4.1): every identity link a
// message carries is checked by rule C before anything refuses it (a
// demoted or destroyed epoch, Table B), so that a second successor is
// recorded whatever epoch it travels under. It reports whether the
// connection is (now) suspended by a conflict.
func (m *Manager) evidenceFirst(p *Peer, in *envelope.Inner, now time.Time) bool {
	if p.Kind != KindConnection {
		return false
	}
	var links []*handshake.Rotation
	switch in.Type {
	case "identity.rotate":
		links, _ = rotateLinks(in.Body)
	case peerwire.TypeRelayAddressUpdate:
		// §3.4.2 RK5: the update's identity links are checked by rule C at
		// step 3 too (a body that does not parse carries none).
		if m.opt.RelayKeyRotation {
			if u, err := peerwire.ParseAddressUpdate(in.Body); err == nil {
				links = u.Rotations
			}
		}
	case handshake.TypeInit:
		// A rekey's links are checked here and recorded as seen only once
		// it has passed rekeyPrecheck (handleRekeyInit, review 5).
		if b, err := handshake.ParseInit(in.Body); err == nil {
			// Before the purpose is checked: an app hs.init sent in session
			// mode would carry its secrets this far.
			defer dropParsedInit(b)
			for _, r := range b.Rotations {
				if m.rotationConflictRec(p, r, false, now) {
					return p.Conflict != nil
				}
			}
		}
		return false
	}
	for _, r := range links {
		if m.rotationConflict(p, r, now) {
			return p.Conflict != nil
		}
	}
	return false
}

// followLinks follows identity links at the position of the message being
// handled, which traveled under epoch msgEpoch (nil: a handshake), with
// "Epochs after an ik link" and H5; strict F1 takes msgEpoch as E.
func (m *Manager) followLinks(p *Peer, app []*handshake.Rotation, msgEpoch []byte, now time.Time) {
	m.followLinksF1(p, app, msgEpoch, msgEpoch, now)
}

// followLinksF1 is followLinks for links applied at a handshake's last
// message (msgEpoch nil: it opened under no epoch Q keeps, so "Pending
// epochs at a link" makes no exception) where strict F1 still has an E
// (owner decision 2026-11-12, §3.4.1 invariant I3): f1Epoch is the epoch
// the rekey hs.init traveled under, or the epoch the reconnect hs.init
// named. Every hs.fin that applies links passes one, except for an answer
// recorded before the epoch was kept (a rekey answer without InitEpoch, a
// reconnect answer without Named): nil then runs no strict F1, as before.
// The demotion is by position, x being the message handled (the hs.fin),
// so the epoch that message establishes, recorded only after, is never
// among those demoted.
//
// R29-K9 is deliberately not run here. An old copy's epoch that Q began
// and abandoned while pending (for example Q's rekey answered by the copy,
// abandoned as later_rekey, with the link then applied at P's hs.fin) is
// left until P's identity.rotate arrives: the window §3.4.1 accepts while
// K9 has not yet judged. K9 at a reconnect's hs.fin was tried and
// suspends honest pairs (TestR29T1Seeds on 2 seeds, TestR30NoteLossSeeds
// on 1). At a rekey's hs.fin it broke no test, but §3.4.1 runs K9 only at
// the identity.rotate, which P seals under its own current epoch.
func (m *Manager) followLinksF1(p *Peer, app []*handshake.Rotation, msgEpoch, f1Epoch []byte, now time.Time) {
	if len(app) == 0 {
		return
	}
	// §7.5: each link that verifies is followed in turn while there is
	// room for it. The first that finds none is the refused link: kept as
	// seen (the seen door, at the write), those after it not kept, and the
	// connection is paused on the last key followed. All in this write.
	n := 0
	for ; n < len(app); n++ {
		if !m.linkRoom(p, app[n:n+1]) {
			break
		}
		r := app[n]
		p.IK, p.KEM = append([]byte(nil), r.NewIK...), r.NewKEM.Bytes()
		p.Chain = append(p.Chain, r.Marshal())
		compactChain(p)    // the one before it is kept compact (§7.5)
		dropSeenLink(p, r) // a followed link is no longer only seen, before the next door measures
	}
	m.pruneSeen(p) // irrelevant ones go, once for the message
	m.dirty = true
	if n < len(app) {
		m.keepRefusedLink(p, app[n:])
		m.suspendStorage(p, now)
		return
	}
	// Following a link abandons the pending epoch whose sig_R the link's
	// old_ik made (the peer dropped that answer at its rotation, S5),
	// unless the message traveled under it (it has just confirmed it).
	restart := ""
	if pe := p.Pending; pe != nil && !bytes.Equal(pe.ID, msgEpoch) {
		if e := p.epochMeta(pe.ID); e != nil && p.signedByLinks(e.Signer, app) {
			m.abandonPending(p, "link", false, now)
			restart = string(pe.Purpose) // started again under the current ik, as H5 says
		}
	}
	if m.noLinkRestart {
		restart = ""
	}
	defer func() {
		switch handshake.Purpose(restart) {
		case handshake.PurposeReconnect:
			m.startReconnect(p, now)
		case handshake.PurposeRekey:
			m.startRekey(p, now)
		}
	}()
	byPosition := func(e *EpochMeta) bool {
		return !e.Demoted && !e.Pending && p.signedByLinks(e.Signer, app) && !e.EstAt.IsZero() && posAfter(e.EstAt, e.EstMsg, m.relayAt, m.msgID)
	}
	for i := range p.Epochs {
		if e := &p.Epochs[i]; byPosition(e) && e.GotFromPeer {
			// §3.4.1 "Epochs after an ik link" (R29-K4): its received flag
			// is set, so P's side used it after the rotation: a copy did.
			m.suspendForkRef(p, "epoch", now)
			return
		}
	}
	demotedCurrent := false
	for i := range p.Epochs {
		e := &p.Epochs[i]
		// An epoch signed by an old ik, established by a message deposited
		// after the link: an old copy's. It stops being current.
		if byPosition(e) {
			e.Demoted, e.DemotedAt, e.DemotedMsg = true, m.relayAt, m.msgID
			// S8 (0.86.6): a demotion by position is audited as a fork
			// sign (ref epoch), without a feed item or a suspension.
			m.record(Activity{Kind: "connection.fork_suspected", ConnectionID: connID(p), DeviceID: devID(p), Ref: "epoch", Audit: true}, now)
			if bytes.Equal(e.ID, p.LastEpochID) {
				demotedCurrent = true
				if kr := m.sessions[p.ID]; kr != nil {
					m.rehold(p, kr.Current(), now)
				}
			}
			m.note(now, "epoch_demoted", p.ID)
		}
	}
	m.f1Demote(p, app, f1Epoch, now)
	if demotedCurrent && !m.noLinkRestart {
		m.restartAfterDemotion(p, now) // not beside the caller's own handshake
	}
	m.h5(p, now)
}

// f1Demote is §3.4.1 "Strict F1, a link under an earlier epoch": a link
// carried under an epoch E of P, while Q's current epoch is later than E
// and signed by the link's old_ik, shows that P never activated the epochs
// after E signed by that key, or that a copy did. Q takes together every
// epoch of P after E whose P-side signer is the link's old_ik or an
// ancestor: if any has its received flag set, Q suspends (ref epoch);
// otherwise it demotes them all and reconnects naming E (a device:
// rekeys), which P accepts as its last.
func (m *Manager) f1Demote(p *Peer, app []*handshake.Rotation, msgEpoch []byte, now time.Time) {
	if msgEpoch == nil || bytes.Equal(msgEpoch, p.LastEpochID) || !p.newer(p.LastEpochID, msgEpoch) {
		return
	}
	cur := p.epochMeta(p.LastEpochID)
	ie := p.epochIndex(msgEpoch)
	if cur == nil || ie < 0 {
		return
	}
	for _, r := range app {
		if !bytes.Equal(cur.Signer, r.OldIK) {
			continue
		}
		var later []*EpochMeta
		for i := ie + 1; i < len(p.Epochs); i++ {
			e := &p.Epochs[i]
			if e.Pending || e.Abandoned || e.Destroyed {
				continue // pending and abandoned ones: "Pending epochs at a link", K9
			}
			if p.signedAtOrBefore(e.Signer, r.OldIK) {
				later = append(later, e)
			}
		}
		for _, e := range later {
			if e.GotFromPeer {
				// P's side used it after the rotation: a copy did.
				m.suspendForkRef(p, "epoch", now)
				return
			}
		}
		for _, e := range later {
			if !e.Demoted {
				// Demoted at the link's position x: messages under it
				// deposited after x are refused (ancestor_ik); one deposited
				// before x is accepted, and one that would set its flag
				// suspends ("The flag is judged whenever it is set").
				e.Demoted, e.DemotedAt, e.DemotedMsg = true, m.relayAt, m.msgID
			}
		}
		// Audited as a fork sign (ref epoch), without a feed item or a
		// suspension, as a demotion by position is.
		m.record(Activity{Kind: "connection.fork_suspected", ConnectionID: connID(p), DeviceID: devID(p), Ref: "epoch", Audit: true}, now)
		m.note(now, "epoch_demoted_f1", p.ID)
		kr := m.sessions[p.ID]
		if kr != nil {
			m.rehold(p, kr.Current(), now)
		}
		for _, id := range sortedKeys(m.st.Outgoing) {
			og, sortedOK := m.st.Outgoing[id]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if og.New == nil && og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey {
				m.abandonOutgoing(id, now)
			}
		}
		switch {
		case m.noLinkRestart:
			// Not beside the caller's own handshake, which establishes
			// the next epoch.
		case p.Kind == KindConnection:
			m.reconnectNaming(p, msgEpoch, "f1", now)
		default:
			m.startRekey(p, now)
		}
		return
	}
}

// Held messages (§3.4.1 "Epochs after an ik link", 0.86.2/0.86.3 draft):
// while p's current epoch is demoted, a durable message to p waits
// unsealed in its place in the outbox and is sealed, with a new ts and the
// same inner id (receivers dedupe by it), under the next current epoch;
// one whose exp passes first is discarded; an ephemeral one is not sent.

// holdDemoted queues a message made while p's current epoch is demoted. Only a connection's: a message to a device
// is sealed to it when queued and never held unsealed (VAULT-MESSAGING §10.10, 0.90.15: the answer to call.start
// and the call.offer to a device carry a TURN credential). Links demote connection epochs only, so a device's
// current epoch is never demoted; should one be, its message is not sent rather than kept in the clear.
func (m *Manager) holdDemoted(p *Peer, in *envelope.Inner, wake string) bool {
	if te := m.registry[in.Type]; te != nil && te.spec.Ephemeral {
		return false // ephemeral: not sent
	}
	if p.Kind != KindConnection {
		m.note(m.now(), "device_message_not_held", p.ID)
		return false
	}
	return m.holdInner(p, in, wake)
}

// holdInner queues in, unsealed, as a held entry for p.
func (m *Manager) holdInner(p *Peer, in *envelope.Inner, wake string) bool {
	c := *in
	c.Seq, c.Features = 0, nil
	j, err := c.Marshal(envelope.ModeSealed)
	if err != nil {
		return false
	}
	return m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Held: j, HeldExp: in.Exp, Wake: wake, InnerID: in.ID,
		MessageID: deliverMessageID(in),
		Type:      in.Type}, m.now())
}

// rehold turns p's outbox entries sealed under the epoch ep (the current
// epoch, just demoted) and not yet deposited back into held ones: the
// vault reads each back with ep's send key. Handshake messages and
// entries already deposited are left as they are.
func (m *Manager) rehold(p *Peer, ep *handshake.Epoch, now time.Time) { m.reholdAt(p, ep, false, now) }

// resealAtKeyChange is 0.88.7 §8.3 "Re-sealed at a key change" (owner
// decision b, GC #7213 Q2): just before connection p's current epoch is
// replaced (activate, confirmPending), every durable entry to p still
// waiting in the outbox goes back to held, and sealHeld seals it under the
// new epoch, in its place, with the same inner id and (unless an earlier
// copy may have reached the relay) a fresh ts. Before 0.88.7 such an entry
// kept the bytes sealed at queue time and, deposited after a long wait,
// was refused by the peer (unknown_kid, stale_or_future) after the relay
// accepted it: lost silently (GC #7160 cause 2). A device's entries are
// left as they are.
func (m *Manager) resealAtKeyChange(p *Peer, kr *handshake.Keyring) {
	if p.Kind != KindConnection || kr == nil {
		return
	}
	m.reholdAt(p, kr.Current(), true, m.now())
}

// reholdAt is rehold; at a key change (keyChange) an entry sealed in
// session mode that ep cannot read back (sealed under an epoch whose send
// key is gone: an entry from before 0.88.7 that already waited across a key
// change) cannot be re-sealed and is not delivered (notDelivered), an
// hs.confirm excepted (as it is); an ephemeral entry stays as it is, and an
// hs.confirm under ep is superseded (done).
func (m *Manager) reholdAt(p *Peer, ep *handshake.Epoch, keyChange bool, now time.Time) {
	if ep == nil || p.Kind != KindConnection {
		return // a device's entries stay sealed (holdDemoted)
	}
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != p.ID || e.Op != OpDeposit || e.Held != nil || e.Handshake || len(e.Payload) == 0 {
			continue
		}
		if e.Unopened != nil {
			continue // 0.100.4 §8.3: a queued notice is not sealed again (its check at deposit drops it)
		}
		if keyChange && e.Ephemeral {
			// 0.88.7: an ephemeral entry (§8.5) ends silently at a key change:
			// it is never told, and the peer may not open it later.
			e.Done, m.dirty = true, true
			continue
		}
		env, err := envelope.Parse(e.Payload)
		if err != nil {
			continue
		}
		in, err := ep.OpenSent(env)
		if err != nil {
			if keyChange && memberDeposit(e) && env.Mode() == envelope.ModeSession {
				m.notDelivered(e, "undelivered_unreadable", now) // 0.88.7 §8.3: not safe to re-seal
			}
			continue // sealed under another epoch: as it is
		}
		m.reholdOpened(e, in, keyChange, true, now)
	}
}

// reholdOpened holds an outbox entry reheld under reholdAt once it is
// opened, and wipes the opened plaintext: what is kept is e.Held, a copy.
// holdResend: a resend stays held until an epoch is eligible (reholdAt: a
// key change, a demotion, a resolve); a follow's re-address does not.
func (m *Manager) reholdOpened(e *OutboxEntry, in *envelope.Inner, keyChange, holdResend bool, now time.Time) {
	defer wipeInner(in)
	if te := m.registry[in.Type]; te != nil && te.spec.Ephemeral {
		e.Done, m.dirty = true, true // ephemeral: not sent (one queued before 0.88.7 recorded Ephemeral)
		return
	}
	if keyChange && e.Confirm {
		// An hs.confirm for the epoch being replaced is superseded: the
		// new epoch's own follows (queueConfirm) or is not needed.
		e.Done, m.dirty = true, true
		return
	}
	in.Seq, in.Features = 0, nil
	j, err := marshalHeld(in)
	if err != nil {
		if memberDeposit(e) {
			m.notDelivered(e, "undelivered_unreadable", now) // 0.88.7: it cannot be held to be sealed again
		}
		return
	}
	e.Payload, e.Held, e.HeldExp = nil, j, in.Exp
	// 0.100.4 §8.3: a resend reheld at a key change, a demotion or a
	// resolve is not sealed again until an epoch becomes eligible ("A held
	// resend is never released under an ineligible epoch"); re-addressed at
	// a follow (fresh), it is sealed as any held entry.
	e.ResendHeld = e.ResendHeld || holdResend && e.Resend
	if e.InnerID == "" {
		e.InnerID = in.ID
	}
	m.markUnstored(e) // changed in place: not sent before a write stores it
	m.dirty = true
}

// sealHeld seals p's held messages under its current epoch, once that is
// not demoted, each in its place in the outbox: the same inner id, a new
// ts (the durable ts window is 16 days; a hold can last up to B); one
// whose exp has passed is discarded.
//
// 0.88.7 §8.3 "Re-sealed at a key change": an entry an earlier deposit of
// which may have reached the relay (Tried: a lost answer) keeps its ts, so
// that the peer's ts window (16 days) refuses it no later than the peer's
// inner-id dedupe (also 16 days) forgets the first copy: a fresh ts could
// make the peer run it twice. Kept, and already past the window, it is not
// delivered (notDelivered).
func (m *Manager) sealHeld(p *Peer) {
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil {
		return
	}
	now := m.now()
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != p.ID || e.Held == nil {
			continue
		}
		if e.ResendHeld {
			continue // 0.100.4 §8.3: released only when an epoch becomes eligible (releaseHeldResends)
		}
		if !e.HeldExp.IsZero() && !now.Before(e.HeldExp) {
			if e.InnerID == "" {
				e.InnerID = heldID(e.Held)
			}
			suite.Wipe(e.Held)
			e.Done, e.Held = true, nil
			m.quotaRefreshEnded(e)                           // a quota refresh's: no answer can come
			m.auditRef(now, "held_expired", p.ID, e.InnerID) // S12 (0.88.7: ref = its inner id)
			m.resentSettled(p, e.InnerID)
			m.dirty = true
			continue
		}
		in, err := envelope.ParseInner(e.Held, envelope.ModeSealed)
		if err != nil {
			// Unreadable: dropped and audited (§3.4.1 "After a demotion":
			// no held message goes silently).
			m.notDelivered(e, "held_unsealable", now)
			continue
		}
		var carries []string
		remade := in.Type == peerwire.TypeRelayAddressUpdate
		if remade {
			var ok bool
			if carries, ok = m.remakeUpdate(p, in, now); !ok {
				remade = false
			}
		}
		if in.Type == peerwire.TypeRelayAddressUpdate && !remade {
			// §3.4.2 RK5 "Sealed afresh": one no longer owed is not sent (its
			// inner id was kept when it was held, reholdOpened).
			wipeInner(in)
			suite.Wipe(e.Held)
			e.Done, e.Held, m.dirty = true, nil, true
			continue
		}
		if !e.Tried {
			in.TS = now
			if e.Resend {
				e.ResendTS = now.UTC() // (0.100.4 §8.3) case 2 is judged from the ts it goes with
			}
		} else if now.Sub(in.TS) > envelope.MaxDurableAge {
			wipeInner(in)
			m.notDelivered(e, "undelivered_window", now) // 0.88.7 §8.3: kept ts, past §8.4's window
			continue
		}
		raw, err := m.sealFor(p, kr.Current(), in)
		wipeInner(in) // a parsed copy: sealed (raw) or not, it is not read again
		if errors.Is(err, errDemoted) {
			return // still demoted: the rest wait too, in order
		}
		if err != nil {
			// It cannot be sealed at all (review M1): dropped, audited, so
			// that it does not hold the mailbox's queue for good.
			m.notDelivered(e, "held_unsealable", now) // drop.held_unsealable
			continue
		}
		suite.Wipe(e.Held) // sealed in its place: the held plaintext goes
		e.Payload, e.Held, e.HeldExp = raw, nil, time.Time{}
		m.remadeCarries(e, carries, remade)
		e.RelayURL, e.Mailbox = p.Relay.URL, p.Relay.Mailbox
		m.markUnstored(e) // sealed in place: not sent before a write stores it (0.88.7)
		m.dirty = true
	}
}

// marshalHeld writes an inner read back for holding (sealed-mode JSON);
// a variable so that a test can make it fail.
var marshalHeld = func(in *envelope.Inner) ([]byte, error) { return in.Marshal(envelope.ModeSealed) }

// heldID is a held entry's inner id ("" if none or unreadable).
func heldID(held []byte) string {
	if held == nil {
		return ""
	}
	if in, err := envelope.ParseInner(held, envelope.ModeSealed); err == nil {
		wipeInner(in) // only its id is read; strings are not wiped
		return in.ID
	}
	return ""
}

// The member's notice of 0.88.7 §8.3 "Not delivered" (card GC #6875,
// owner decision a, GC #7711): one feed item per connection per hour, with
// a count. NoticeNotDelivered for every case but undelivered_window, whose
// message may already have reached the peer (NoticeUnconfirmed: "may not
// have been delivered").
const (
	NoticeNotDelivered = "message.not_delivered"
	NoticeUnconfirmed  = "message.delivery_unconfirmed"
	NoticeWindow       = time.Hour
)

// NoticeOwnRemoval is whether the member is told of messages to a
// connection that they removed themselves: not (the owner's a, GC #7806:
// they chose to end it; the drop is still audited). Removals by the peer,
// a replacement and a gone mailbox are told.
const NoticeOwnRemoval = false

// upkeepTypes are the vault's own messages to a connection, which recover
// by themselves and are not the member's to be told about: profile and
// identity upkeep, the held notice, (0.98.0) call.update (§8.3: kept for
// re-deposit, audited, never told); with upkeepPrefixes, the relay's
// tokens (relay.token.refresh, relay.token.issued, and the answers to the
// peer's own, which carry the request's type) and attachment transfers.
var (
	upkeepTypes    = map[string]bool{"profile.update": true, "identity.rotate": true, "vault.held": true, "call.update": true}
	upkeepPrefixes = []string{"relay.", "att."}
)

// memberMessage reports whether an entry is the member's own message
// (sent or answered): not a quota refresh or upkeep. One whose type can't
// be read is taken as the member's (told rather than silent).
//
// A re-deposit or a resend sent back by a notice of a receipt or an
// attachment status is audited only, never told (§3.4.2 RK14 step 3 "Told
// or audited", §8.3 "Told when it cannot be opened").
func memberMessage(e *OutboxEntry, typ string) bool {
	if e.QuotaRefresh || upkeepTypes[typ] || redepositEntry(e) && keepReceiptType(typ) {
		return false
	}
	for _, p := range upkeepPrefixes {
		if strings.HasPrefix(typ, p) {
			return false
		}
	}
	return true
}

// entryType is e's inner type: recorded at queue time, or read back from
// a held entry or from its payload under the current epoch ("" if none).
func (m *Manager) entryType(e *OutboxEntry) string {
	if e.Type != "" {
		return e.Type
	}
	if e.Held != nil {
		if in, err := envelope.ParseInner(e.Held, envelope.ModeSealed); err == nil {
			wipeInner(in) // a parsed copy; e.Held stays
			return in.Type
		}
		return ""
	}
	if kr := m.sessions[e.PeerID]; kr != nil && kr.Current() != nil && len(e.Payload) > 0 {
		if env, err := envelope.Parse(e.Payload); err == nil {
			if in, err := kr.Current().OpenSent(env); err == nil {
				wipeInner(in) // only its type is read; strings are not wiped
				return in.Type
			}
		}
	}
	return ""
}

// notDelivered is the seam of 0.88.7 §8.3 "Not delivered": a durable
// entry to a connection that the vault will not deposit (it cannot be
// re-sealed safely, or its connection ended: removed, replaced, its
// mailbox unknown, suspended, refused) ends here, never silently: it
// audits drop.<reason>, and for the member's own messages (card GC #6875)
// records the member's notice.
func (m *Manager) notDelivered(e *OutboxEntry, reason string, now time.Time) {
	ref := e.InnerID
	if ref == "" {
		ref = heldID(e.Held)
	}
	typ := m.entryType(e)
	suite.Wipe(e.Held) // the held plaintext, if any, goes with the entry
	e.Done, e.Held, e.Payload = true, nil, nil
	m.quotaRefreshEnded(e)                 // a quota refresh's (#216): no answer can come
	m.auditRef(now, reason, e.PeerID, ref) // ref: the message's inner id
	m.dirty = true
	// The member's own removal is audited, not told (#7806). One told at
	// its late deposit that it may not have been delivered: any end since
	// is audited, not told again; "couldn't be delivered" would overstate
	// it, as it may have arrived (lead, #7906).
	quiet := reason == "undelivered_removed" && m.removingOwn && !NoticeOwnRemoval || e.Unconfirmed
	kind := NoticeNotDelivered
	if reason == "undelivered_window" || e.Resend || e.RelayHeld && e.Tried {
		// (0.100.4 §8.3) An entry sent back by the peer's notice is told
		// only that it may not have been delivered, whatever ends it;
		// (0.100.32, RK14 "Deposits sent again") so is a held entry
		// already tried, which an earlier attempt may have delivered.
		kind = NoticeUnconfirmed
	}
	var tell *outcomeNotice
	if !quiet {
		tell = m.tellFor(e, typ, kind, ref)
	}
	// 0.101.4 §8.3 "Each message's outcome": a text message's outcome and
	// notice are decided in one place (outcomeSettle); an ended connection
	// stores only an untried one's not_delivered.
	if m.outcomeEndTell(e, reason == "undelivered_removed", tell) || quiet {
		return
	}
	m.notice(e, typ, kind, ref, now)
}

// unconfirmedLate tells the member, once, that e may not have been
// delivered: it goes as it is with a ts older than RestampAfter, and the
// relay's hold may take it past the peer's 16 days (the late window, lead
// a #7901). It is audited (unconfirmed_late) and still deposited. Only the
// member's own messages are told or audited (not upkeep).
//
// Once per stored state: Unconfirmed is stored by the drain's write after
// the deposit; a crash before it can tell the member again after the
// restart (told twice, never not at all).
func (m *Manager) unconfirmedLate(e *OutboxEntry, now time.Time) {
	if e.Unconfirmed {
		return
	}
	e.Unconfirmed, m.dirty = true, true
	typ := m.entryType(e)
	if !memberMessage(e, typ) {
		return
	}
	m.auditRef(now, "unconfirmed_late", e.PeerID, e.InnerID)
	if m.outcomeUnconfirmed(e, typ, now) {
		return // 0.101.4 §8.3: a text message's outcome and notice, in one place
	}
	m.notice(e, typ, NoticeUnconfirmed, e.InnerID, now)
}

// notice records the member's feed item for e, if it is the member's own
// message to a connection (or one gone).
func (m *Manager) notice(e *OutboxEntry, typ, kind, ref string, now time.Time) {
	m.noticeAs(e, typ, kind, ref, ref, now)
}

// noticeAs is notice, shown under ref, with the rule of one telling per
// inner id applied to once (none when once is empty). A drop record's ref
// names its batch (its first dropped message), not each message in it.
func (m *Manager) noticeAs(e *OutboxEntry, typ, kind, ref, once string, now time.Time) {
	m.noticeAsNamed(e, typ, kind, ref, once, noticeName(m.peer(e.PeerID)), now)
}

// noticeAsNamed is noticeAs with the connection's name as noted earlier
// (its record may be gone by now: a removal).
func (m *Manager) noticeAsNamed(e *OutboxEntry, typ, kind, ref, once, name string, now time.Time) {
	p := m.peer(e.PeerID)
	if (p != nil && p.Kind != KindConnection) || !memberMessage(e, typ) {
		return
	}
	if m.deletedRedeposit(p, e) {
		if once != "" {
			m.resentSettled(p, once) // and so does every other copy of it
		}
		return // §3.4.2 RK14 step 3, §8.3: a deleted message's re-deposit stays out of the notice, however it ends
	}
	if p != nil && once != "" {
		var ok bool
		if kind, ok = m.resentNotice(p, once, kind); !ok {
			return // (0.100.4 §8.3) told already, by another copy of the same inner id
		}
	}
	// The connection's name as noted (its display name, else its first and
	// last name: noticeName), so that the app can name a connection that is
	// gone (vault-local: the feed only).
	m.record(Activity{Kind: kind, ConnectionID: e.PeerID, Name: name, Ref: ref, Feed: true, Batch: NoticeWindow}, now)
}

// reconnectFailed counts a failed try of a reconnect to p naming epoch
// named (§3.4.1 "The reconnect bound": a try fails only when its handshake
// expires unanswered; a refusal is silent and not counted): at the third
// for the same named epoch the connection goes stale (with
// connection.stale and its feed item). Every reconnect counts, whatever
// started it. Each expired one's tokens were revoked already.
func (m *Manager) reconnectFailed(p *Peer, named []byte, now time.Time) {
	if p.Kind != KindConnection {
		return
	}
	if p.RC == nil || !bytes.Equal(p.RC.Epoch, named) {
		p.RC = &ReconnectCount{Epoch: append([]byte(nil), named...)}
	}
	p.RC.Tries++
	m.dirty = true
	if p.RC.Tries >= ReconnectTries {
		m.markStale(p, now)
	}
}

// tickDemoted: while the current epoch is demoted and no handshake that
// would replace it is open (the last one expired, its tokens revoked), a
// new one is started (§3.4.1: Q sends nothing until a new epoch is
// established, so it keeps trying to establish one; one at a time, each
// bounded by the handshake lifetime).
func (m *Manager) tickDemoted(p *Peer, now time.Time) {
	if p.Kind != KindConnection || p.State != PeerActive || p.suspended() || p.Pending != nil ||
		m.hasOutgoing(p.ID, handshake.PurposeReconnect) || !m.currentDemoted(p) || m.rk10Waits(p, now) {
		return // (§3.4.2 RK10: the next try waits, lead #20889)
	}
	if !m.canReconnect(p, now) {
		if noReconnectToken(p, now) && !m.relayAwaitsRC(p, p.LastEpochID, now) && !m.noRCWait(p, now) {
			m.markStale(p, now) // no reconnect token left: no way back (review RR2-3)
		}
		return // until something changes (an answer settles): no-op
	}
	m.restartAfterDemotion(p, now)
}

// restartAfterDemotion: the current epoch was demoted (an old copy's):
// nothing more is sent in it, and a new epoch is made (a reconnect naming
// the newest epoch not demoted; a device: none can be made from it, so the
// device pairs again, as §6.7).
//
// 0.86.5 (vettid.org #548): the epoch named is the newest of P's that has
// been current here and is neither demoted nor destroyed (an abandoned
// pending epoch never was current); with none, the connection goes stale.
// (0.100.3) Nor rejected at a resolve; one unseated at a resolve (from
// before the split) may be named.
func (m *Manager) restartAfterDemotion(p *Peer, now time.Time) {
	if p.Kind != KindConnection {
		return
	}
	for i := len(p.Epochs) - 1; i >= 0; i-- {
		e := p.Epochs[i]
		if !e.Demoted && !e.Rejected && !e.Pending && !e.Abandoned && !e.Destroyed {
			m.reconnectNaming(p, e.ID, "demoted", now)
			return
		}
	}
	m.markStale(p, now)
}

// demotedMeta is the record of the epoch current in p's keyring if it is
// held (demoted, or rejected or unseated at a resolve), or nil (the keyring's current epoch, review RR2-1).
func (m *Manager) demotedMeta(p *Peer) *EpochMeta {
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil {
		return nil
	}
	id := kr.Current().ID()
	if e := p.epochMeta(id[:]); e != nil && e.held() {
		return e
	}
	return nil
}

func (m *Manager) currentDemoted(p *Peer) bool { return m.demotedMeta(p) != nil }

// canReconnect reports whether a reconnect to p could start now: a valid
// reconnect token, no answer of ours to its reconnect awaiting hs.fin
// (between persons), its kem readable.
func (m *Manager) canReconnect(p *Peer, now time.Time) bool {
	if p.Kind != KindConnection || noReconnectToken(p, now) {
		return false
	}
	if !p.isService() && len(m.answeredReconnects(p)) > 0 {
		return false
	}
	_, err := suite.ParsePublicKey(p.KEM)
	return err == nil
}

// h5 (§3.4.1 H5, 0.86.0): whenever the current ik for p changes, the
// vault's open handshakes with p pinned to an ik no longer current are
// abandoned and started again (a pending epoch included), and its
// answers awaiting hs.fin whose pinned ik is no longer current are
// dropped.
func (m *Manager) h5(p *Peer, now time.Time) {
	rekey, reconnect := false, false
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New != nil || og.PeerID != p.ID || og.Replaced || bytes.Equal(og.Init.ResponderIK, p.IK) {
			continue
		}
		rekey = rekey || og.Purpose == handshake.PurposeRekey
		reconnect = reconnect || og.Purpose == handshake.PurposeReconnect
		m.abandonOutgoing(id, now)
	}
	if pe := p.Pending; pe != nil {
		if e := p.epochMeta(pe.ID); e != nil && !bytes.Equal(e.Signer, p.IK) {
			m.abandonPending(p, "h5", false, now)
			if pe.Purpose == handshake.PurposeReconnect {
				reconnect = true // its tokens were revoked: a reconnect brings fresh ones
			} else {
				rekey = true
			}
		}
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.New == nil && aw.PeerID == p.ID && aw.Signer != nil && !bytes.Equal(aw.Signer, p.IK) &&
			(aw.Reconnect == nil || !aw.Reconnect.Fork) {
			m.abandonAwaiting(id, now)
		}
	}
	if m.noLinkRestart {
		return // the caller's own handshake establishes the next epoch
	}
	switch {
	case reconnect:
		m.startReconnect(p, now)
	case rekey:
		m.startRekey(p, now)
	}
}

// forkEpoch is §3.4.1 "Fork by ctx" for a rekey or reconnect from P whose
// ctx names epoch ctx: the current or confirmed epoch is ordinary; one
// older than the confirmed epoch, where an epoch after it up to the
// confirmed one has an ancestor of P's ik as its signer, is fork
// evidence. There is no exception for an epoch the vault began that
// became current; one it began and abandoned while pending, and one
// demoted with its received flag clear, are skipped (0.88.2, owner
// decisions a).
//
// The ancestors are those of the ik the message reaches (Table B,
// reached included): the stored chain's and the old_ik of every link the
// message carries that Q has not yet followed (reached, from reachedLinks).
func (p *Peer) forkEpoch(ctx []byte, reached []*handshake.Rotation) bool {
	if bytes.Equal(ctx, p.LastEpochID) || bytes.Equal(ctx, p.confirmedID()) {
		return false
	}
	ic, ik := p.epochIndex(ctx), p.epochIndex(p.confirmedID())
	if ic < 0 || ik <= ic {
		return false
	}
	for _, e := range p.Epochs[ic+1 : ik+1] {
		if e.Rejected {
			// (0.100.3) rejected at a resolve: never fork evidence.
			continue
		}
		if e.Mine && e.Abandoned {
			// (0.88.2, owner decision a) an epoch the vault began and
			// abandoned while pending never became current: P may never
			// have activated it, so it is no evidence.
			continue
		}
		if e.Demoted && !e.GotFromPeer {
			// (0.88.2 at c91810f, owner decision a) an epoch demoted (K4,
			// K7) with its received flag clear is no evidence either; one
			// with its flag set suspended at its demotion.
			continue
		}
		if p.ancestor(e.Signer) {
			return true
		}
		for _, r := range reached {
			if bytes.Equal(r.OldIK, e.Signer) {
				return true
			}
		}
	}
	return false
}

// reachedLinks returns the links of rots (a handshake's rotations) that
// the vault has not yet followed, when the chain resolves from p's stored
// ik (Table B "reached"); nil otherwise.
func (p *Peer) reachedLinks(rots []*handshake.Rotation) []*handshake.Rotation {
	if len(rots) == 0 {
		return nil
	}
	_, _, n, err := handshake.ResolveChainKnown(p.IK, parseRotations(p.Chain), rots)
	if err != nil {
		return nil
	}
	return rots[n:]
}

// rekeyOtherEpoch judges a rekey hs.init under an epoch that is neither
// current nor the confirmed one, once the hs.init has passed
// rekeyPrecheck: fork evidence (§3.4.1 "Fork by ctx") suspends. The
// hs.init is not answered either way.
func (m *Manager) rekeyOtherEpoch(p *Peer, ep *handshake.Epoch, rots []*handshake.Rotation, now time.Time) {
	if p.Kind != KindConnection {
		return
	}
	id := ep.ID()
	if p.forkEpoch(id[:], p.reachedLinks(rots)) {
		m.suspendForkRef(p, "epoch", now)
	}
}

// errPeerKeyRefused is a rekey hs.init refused by §3.4.1 Table B's
// Rejected or Ancestor row: already audited as drop.peer_key
// (refusePeerKey), so not also rekey_rejected, and its features are not
// taken.
var errPeerKeyRefused = errors.New("vault: peer key refused")

// errPeerKeyUnknown is a rekey hs.init refused by Table B's Unknown row
// (unknown_ik, owner decision a, GC #26790): already audited as
// drop.peer_key, so not also rekey_rejected. A rekey is authenticated
// under its epoch, so its features are still taken (§10.8).
var errPeerKeyUnknown = errors.New("vault: peer key unknown")

// peerKeyAudited reports whether a rekeyPrecheck error was already
// audited as drop.peer_key.
func peerKeyAudited(err error) bool {
	return errors.Is(err, errPeerKeyRefused) || errors.Is(err, errPeerKeyUnknown)
}

// rekeyPrecheck applies, before anything is changed, every check of a
// rekey hs.init that does not depend on the outcome (what AcceptRekey and
// the responder's initiator check would refuse): it parses, is a rekey,
// names the epoch it travels under, is within the durable ts window,
// comes from the relay key on record (= from.relay.pk), and its from.ik
// is the stored ik or reached through the links it carries (Table B's
// Unknown row else: unknown_ik, judged as a reconnect's, knownIK).
func (m *Manager) rekeyPrecheck(p *Peer, in *envelope.Inner, ep *handshake.Epoch, sender []byte, now time.Time) error {
	body, err := handshake.ParseInit(in.Body)
	if err != nil {
		return err
	}
	defer dropParsedInit(body)
	if body.Purpose != handshake.PurposeRekey || body.Ctx != handshake.EpochCtx(ep.ID()) {
		return handshake.ErrCtx
	}
	if err := in.CheckTime(now, true); err != nil {
		return err
	}
	if !bytes.Equal(sender, m.recordRelayKey(p, sender)) || !bytes.Equal(sender, body.From.Relay.PK) {
		return handshake.ErrSender
	}
	// §3.4.1 Table B, the hs.init column (initRefused): the Rejected row,
	// from a key the member rejected, or one its carried links reach only
	// through a rejected key, whatever those links (none, or ones that do
	// not resolve from p.IK, as the rejected copy's own rekeys carry); then
	// the Ancestor row, from.ik an ancestor, also with links leading back
	// to it. Both before the identity checks below would refuse it unnamed
	// or (with a back-link) accept it, and before its features are noted.
	if reason := p.initRefused(body.From.IK, body.Rotations); reason != "" {
		m.refusePeerKey(p, reason, now)
		return errPeerKeyRefused
	}
	// The Unknown row: from.ik neither the stored ik nor reached from it
	// through the carried links. A known ik whose links do not resolve is
	// left to the identity checks below (rekey_rejected).
	if !p.knownIK(body.From.IK, body.Rotations) {
		m.refusePeerKey(p, "unknown_ik", now)
		return errPeerKeyUnknown
	}
	if len(body.Rotations) == 0 {
		return nil // knownIK: the stored ik
	}
	final, _, _, err := handshake.ResolveChainKnown(p.IK, parseRotations(p.Chain), body.Rotations)
	if err != nil || !bytes.Equal(final, body.From.IK) {
		return handshake.ErrIdentity
	}
	// Links that lead to a rejected key or pass through one were refused
	// above (every carried link is judged there).
	return nil
}

// --- the rotating side ---

// identityRotateBody is identity.rotate to p (S8, 0.86.0): `rotation`, the
// newest link, and `rotations`, the whole chain since the signer of the
// epoch it travels in.
func (m *Manager) identityRotateBody(p *Peer) []byte {
	links := m.ownRotationsSince(p.OwnChainAtEpoch)
	if len(links) == 0 { // 0ee0078 core.go:744: `rotation` only
		return nil
	}
	last := links[len(links)-1]
	arr := []byte{'['}
	for i, r := range links {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, r.Marshal()...)
	}
	return strictjson.NewBuilder().Raw("rotation", last.Marshal()).Raw("rotations", append(arr, ']')).Bytes()
}

// s5 is the vault's own rotation's step for p (S5, 0.86.0): its own open
// rekeys and reconnects and its pending epoch are abandoned (started again
// after identity.rotate); its answers awaiting hs.fin are dropped (their
// epochs would be signed by the superseded ik).
func (m *Manager) s5(p *Peer, now time.Time) (reconnect bool) {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New != nil || og.PeerID != p.ID || og.Replaced {
			continue
		}
		reconnect = reconnect || og.Purpose == handshake.PurposeReconnect
		m.abandonOutgoing(id, now)
	}
	if pe := p.Pending; pe != nil {
		reconnect = reconnect || pe.Purpose == handshake.PurposeReconnect
		m.abandonPending(p, "s5", false, now)
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.New == nil && aw.PeerID == p.ID {
			m.abandonAwaiting(id, now)
		}
	}
	return reconnect
}

// idResend is S5's resend (0.86.0): a session message from p under an
// epoch whose own-side signer is an ancestor of the vault's ik, with an
// inner ts more than 1 hour after the vault's rotation, means p missed
// it: identity.rotate goes again with the whole chain, at most 3 times
// per peer per rotation and once an hour.
func (m *Manager) idResend(p *Peer, ep *handshake.Epoch, in *envelope.Inner, now time.Time) {
	if p.Kind != KindConnection || ep == nil || len(m.st.Rotations) == 0 || m.st.RotatedAt.IsZero() {
		return
	}
	id := ep.ID()
	e := p.epochMeta(id[:])
	if e == nil || e.OwnChain >= len(m.st.Rotations) || !in.TS.After(m.st.RotatedAt.Add(time.Hour)) {
		return
	}
	r := p.IDResend
	if r == nil || r.Rotation != len(m.st.Rotations) {
		r = &IDResend{Rotation: len(m.st.Rotations)}
		p.IDResend = r
	}
	if r.N >= 3 || now.Sub(r.At) < time.Hour {
		return
	}
	links := m.ownRotationsSince(e.OwnChain)
	if len(links) == 0 {
		return
	}
	arr := []byte{'['}
	for i, l := range links {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, l.Marshal()...)
	}
	body := strictjson.NewBuilder().Raw("rotation", links[len(links)-1].Marshal()).Raw("rotations", append(arr, ']')).Bytes()
	if m.sendTo(p, "identity.rotate", body, now) != "" {
		r.N++
		r.At = now
		m.dirty = true
	}
}

// noticeName is the name a "not delivered" notice carries (owner a, GC
// #7862): the connection's display name, or else the first and last name
// its profile always shares (§6.2); "" when neither can be read. A display
// name of only spaces counts as none.
func noticeName(p *Peer) string {
	if p == nil {
		return ""
	}
	if n := strings.TrimSpace(p.Name); n != "" {
		return n
	}
	if len(p.Profile) == 0 {
		return ""
	}
	o, err := strictjson.ParseObject(p.Profile)
	if err != nil {
		return ""
	}
	var parts []string
	for _, k := range []string{"first_name", "last_name"} {
		if v, _, _ := o.OptString(k); strings.TrimSpace(v) != "" {
			parts = append(parts, strings.TrimSpace(v))
		}
	}
	// Trimmed again after the cut, which may end on a space.
	return strings.TrimSpace(truncateUTF8(strings.Join(parts, " "), 128))
}

// keepRefusedLink keeps refused[0], the first link no room was found to
// follow (§7.5), as seen, as rule C keeps a link not followed; the seen
// door is asked at the write (settleSeen). The links after it are not
// kept: those kept since the last write go.
func (m *Manager) keepRefusedLink(p *Peer, refused []*handshake.Rotation) {
	first := refused[0].Marshal()
	have := false
	for _, raw := range p.Seen {
		have = have || bytes.Equal(raw, first)
	}
	if !have && seenRelevant(p, refused[0].OldIK, m.answerLinks(p)...) && len(p.Seen) < MaxSeen {
		p.Seen = append(p.Seen, first)
		if m.acct.measured != nil {
			p.seenHeld = append(p.seenHeld, first)
		}
	}
	for _, r := range refused[1:] {
		raw := r.Marshal()
		if !heldSeen(p, raw) {
			continue // through the door in an earlier write: it stays
		}
		p.Seen = slices.DeleteFunc(p.Seen, func(x json.RawMessage) bool { return bytes.Equal(x, raw) })
		p.seenHeld = slices.DeleteFunc(p.seenHeld, func(x json.RawMessage) bool { return bytes.Equal(x, raw) })
	}
}
