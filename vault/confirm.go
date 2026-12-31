package vault

import (
	"bytes"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Activation on confirmation (VAULT-MESSAGING 0.86.0, §6.3.1, owner
// decision R1 of 2026-11-05), for purposes rekey and reconnect.
//
// Both halves apply toward every peer (0.87.1: release 29 talks only to
// release 29). The responder half: R activates at a verified hs.fin and
// queues hs.confirm in the same write; its confirmed epoch (the newest in
// which the peer sent anything but hs.fin) keeps its rk and receive keys
// while not current, a rekey or reconnect naming it is accepted as if
// current, and at such a handshake's hs.fin rule E destroys the epochs
// after it. The initiator half: a pending epoch becomes current only when
// a message from the peer opens under it, and the bound B.
//
// Every change below is made in memory within one batch; the batch's one
// state write stores it with the outbox entries it queued (queue: nothing
// leaves before that write), so each step and its effects land together.

// Lifetimes (§6.3.1 "Lifetimes"; T is the relay TTL, 14 days).
const (
	// PendingLife is B: an initiator's pending epoch awaiting
	// confirmation, from hs.fin (L + T + 2 days), judged only after the
	// first collect after an unlock that returned fewer than max messages.
	PendingLife = 32 * 24 * time.Hour
	// ConfirmedKeysFor is how long a responder's confirmed epoch keeps its
	// keys while not current, from the first activation that superseded
	// it.
	ConfirmedKeysFor = 48 * 24 * time.Hour
)

// --- positions and epoch records ---

// posAfter reports whether position (at, id) is after (at2, id2): later
// deposited_at, or the same with a later msg_id (§3.4.1 "Cut-off"; the
// vault has one mailbox, so msg_id order is the relay's order). A shorter
// msg_id sorts first, so that counters compare as numbers.
func posAfter(at time.Time, id string, at2 time.Time, id2 string) bool {
	if !at.Equal(at2) {
		return at.After(at2)
	}
	if len(id) != len(id2) {
		return len(id) > len(id2)
	}
	return id > id2
}

func (p *Peer) epochMeta(id []byte) *EpochMeta {
	for i := range p.Epochs {
		if bytes.Equal(p.Epochs[i].ID, id) {
			return &p.Epochs[i]
		}
	}
	return nil
}

func (p *Peer) epochIndex(id []byte) int {
	for i := range p.Epochs {
		if bytes.Equal(p.Epochs[i].ID, id) {
			return i
		}
	}
	return -1
}

// confirmedID is the confirmed epoch (§6.3.1 "Responder"), recorded from
// the peer's first epoch.
func (p *Peer) confirmedID() []byte { return p.Confirmed }

// newer reports whether epoch a was recorded after epoch b (b unknown or
// nil: whether a is recorded at all). Pending and destroyed epochs are not
// newer than anything.
func (p *Peer) newer(a, b []byte) bool {
	ia, ib := p.epochIndex(a), p.epochIndex(b)
	if ia < 0 || p.Epochs[ia].Pending || p.Epochs[ia].Abandoned || p.Epochs[ia].Destroyed {
		return false
	}
	return ia > ib
}

// actOpts says how activate installs an epoch and what it records.
type actOpts struct {
	how      int // actNormal, actKeepRK, actInstalled
	until    time.Time
	signer   []byte // the peer's ik that signed it; nil: the stored ik
	mine     bool   // the vault began it
	ownChain int    // set by activate
}

const (
	actNormal    = iota
	actKeepRK    // the previous epoch is the confirmed one: it keeps its rk (§6.3.1)
	actInstalled // already current (a confirmed pending epoch)
)

// recordActivated records the epoch id as current: the previous current
// epoch is superseded now.
func (m *Manager) recordActivated(p *Peer, id []byte, o actOpts, now time.Time) {
	for i := range p.Epochs {
		e := &p.Epochs[i]
		if e.Superseded.IsZero() && !e.Pending && !bytes.Equal(e.ID, id) {
			e.Superseded = now
		}
	}
	if e := p.epochMeta(id); e != nil {
		e.Pending, e.Superseded = false, time.Time{}
		return
	}
	signer := o.signer
	if signer == nil {
		signer = p.IK
	}
	p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id...), Signer: append([]byte(nil), signer...),
		Mine: o.mine, EstAt: m.relayAt, EstMsg: m.msgID, OwnChain: o.ownChain})
	if p.Confirmed == nil {
		p.Confirmed = append([]byte(nil), id...) // a new peer's first epoch
	}
}

// setConfirmed moves the confirmed epoch to id if id is newer (it never
// moves back). The epoch it leaves, if not current, keeps its keys 16
// days from now, as any previous epoch's (§6.3.1 table).
func (m *Manager) setConfirmed(p *Peer, id []byte, now time.Time) {
	old := p.confirmedID()
	if len(p.LastEpochID) == 0 || bytes.Equal(old, id) || (old != nil && !p.newer(id, old)) {
		return // a record without its epoch's id (built by hand) has nothing to confirm
	}
	p.Confirmed = append([]byte(nil), id...)
	p.Abandoned = nil // a newer epoch is confirmed (§6.3.1 "Initiator")
	m.dirty = true
	// 0.88.2 (R29-T1): the responder adopts the tokens of the epoch its
	// confirmed epoch now reaches, before the message's handler runs.
	m.adoptReached(p, id, now)
	if old != nil && !bytes.Equal(old, p.LastEpochID) {
		if kr := m.sessions[p.ID]; kr != nil {
			kr.Release(epochIDOf(old), now.Add(handshake.ReceiveKeyRetention))
		}
	}
}

// pruneEpochs drops the records nothing needs any more: superseded more
// than ConfirmedKeysFor + 16 days ago and neither current, confirmed,
// pending nor abandoned-but-accepted. Time only, no count cap.
func (m *Manager) pruneEpochs(p *Peer, now time.Time) {
	keep := p.Epochs[:0]
	for _, e := range p.Epochs {
		needed := e.Superseded.IsZero() || e.Pending || bytes.Equal(e.ID, p.Confirmed) || bytes.Equal(e.ID, p.LastEpochID) ||
			now.Sub(e.Superseded) < ConfirmedKeysFor+handshake.ReceiveKeyRetention
		for _, a := range p.Abandoned {
			needed = needed || bytes.Equal(a, e.ID)
		}
		if needed {
			keep = append(keep, e)
		}
	}
	for i := len(keep); i < len(p.Epochs); i++ {
		p.Epochs[i] = EpochMeta{}
	}
	p.Epochs = keep
	m.slimEpochs(p)
}

// maxEpochRecords is the most epoch records a peer keeps (§7.5): past it
// the oldest superseded record goes, never one still named.
const maxEpochRecords = 32

// slimEpochs slims and caps p's epoch records (§7.5). A superseded record
// whose keys are gone keeps its id, flags, signer and position (the order
// between two ids), not the details of a destruction or demotion, which
// only judge a message opened under it. Past maxEpochRecords the
// oldest superseded one goes, never one still named: the current, the
// confirmed, a pending or abandoned-but-accepted one, one an open
// handshake names, the newest usable one.
func (m *Manager) slimEpochs(p *Peer) {
	defer func() {
		if p.dropUnnamedCuts() { // a cut-off no record names any more
			m.dirty = true
		}
	}()
	kr := m.sessions[p.ID]
	named := map[string]bool{string(p.LastEpochID): true, string(p.Confirmed): true}
	for _, a := range p.Abandoned {
		named[string(a)] = true
	}
	for _, og := range m.st.Outgoing {
		if og.PeerID == p.ID {
			named[string(og.Named)] = true
		}
	}
	for _, aw := range m.st.Awaiting { // the contact's open answers name epochs too
		if aw.PeerID != p.ID || aw.New != nil {
			continue
		}
		named[string(aw.InitEpoch)] = true
		if aw.Reconnect != nil {
			named[string(aw.Reconnect.Named)] = true
		}
	}
	newestUsable := -1
	for i := range p.Epochs {
		e := &p.Epochs[i]
		if e.Pending {
			named[string(e.ID)] = true
		}
		if !e.Demoted && !e.Rejected && !e.Destroyed && !e.Pending && !e.Abandoned {
			newestUsable = i
		}
		if e.Superseded.IsZero() || named[string(e.ID)] || len(e.ID) != suite.EpochIDSize {
			continue
		}
		if kr != nil && kr.Find(epochIDOf(e.ID)) != nil {
			named[string(e.ID)] = true // its keys are held: it may judge a message under it, kept whole
			continue
		}
		// Its signer stays: a resolve classifies every record by it (§3.4.1).
		// With its keys gone no message opens under it, so its kept-line
		// mark and cut-off go together (never the cut-off alone).
		e.DestroyTS, e.DemotedMsg, e.DemotedAt = time.Time{}, "", time.Time{}
		e.PreSplit, e.Cut = false, 0
	}
	if newestUsable >= 0 {
		named[string(p.Epochs[newestUsable].ID)] = true
	}
	for over := len(p.Epochs) - maxEpochRecords; over > 0; over-- {
		drop := -1
		for i, e := range p.Epochs {
			if !e.Superseded.IsZero() && !named[string(e.ID)] && (drop < 0 || e.Superseded.Before(p.Epochs[drop].Superseded)) {
				drop = i
			}
		}
		if drop < 0 {
			return
		}
		p.Epochs = append(p.Epochs[:drop], p.Epochs[drop+1:]...)
	}
}

// --- the initiator half ---

// makePending records the vault's own verified rekey or reconnect epoch as
// pending (§6.3.1 "Initiator"): established, its signer recorded, not
// current. The caller has queued hs.fin.
func (m *Manager) makePending(p *Peer, og *OutgoingHS, res *handshake.Result, now time.Time) {
	kr := m.sessions[p.ID]
	if kr == nil {
		kr = &handshake.Keyring{}
		m.sessions[p.ID] = kr
	}
	if p.Pending != nil {
		m.abandonPending(p, "replaced", false, now)
	}
	kr.SetPending(res.Epoch, now)
	if og.Purpose == handshake.PurposeReconnect {
		m.supersedeCarried(p) // 0.88.2: this reconnect supersedes earlier carried tokens
	}
	id := res.Epoch.ID()
	p.Pending = &PendingEpoch{ID: id[:], Purpose: og.Purpose, FinAt: now, RespTS: res.Inner.TS, Issued: og.Issued,
		OwnChain: chainOr(og.OwnChain, len(m.st.Rotations))}
	p.Epochs = append(p.Epochs, EpochMeta{ID: id[:], Signer: append([]byte(nil), res.ResponderIK...), Mine: true, Pending: true,
		EstAt: m.relayAt, EstMsg: m.msgID, OwnChain: p.Pending.OwnChain})
	m.dirty = true
}

// confirmPending makes p's pending epoch current: a message from the peer
// opened under it and passed acceptFrom steps 1-4. It takes effect before
// anything else is done with the message.
func (m *Manager) confirmPending(p *Peer, now time.Time) {
	pe := p.Pending
	kr := m.sessions[p.ID]
	if pe == nil || kr == nil {
		return
	}
	if kr.Pending() != nil {
		// 0.88.7 §8.3 "Re-sealed at a key change" (GC #7160 cause 2): the
		// entries waiting under the epoch this confirmation replaces are
		// sealed again under the confirmed one (activate's sealHeld).
		m.resealAtKeyChange(p, kr)
	}
	ep := kr.ConfirmPending(now)
	p.Pending = nil
	if ep == nil {
		return
	}
	m.activate(p, ep, pe.Purpose, pe.Issued, "", pe.OwnChain, actOpts{how: actInstalled, mine: true}, now)
	// 0.88.2 (R29-T1): the tokens the peer's hs.resp carried are adopted
	// in this write, never before; first, so that nothing setConfirmed does
	// judges the connection by the tokens they replace (review L1/F3).
	m.adoptCarried(p, pe.Carried)
	m.setConfirmed(p, pe.ID, now)
	if pe.Purpose == handshake.PurposeRekey {
		// (0.88.2, §6.3.1 Initiator "I's open reconnects end at its rekey's
		// confirmation"; the final review's F1) I's open reconnects named the
		// epoch that was current when they started, which has just moved on.
		// One completed later would make R's rule E destroy the epoch I now
		// sends under: a false fork. They are abandoned here, their tokens
		// revoked and an hs.init not yet deposited not sent. Mirrors "I's
		// rekeys end at its reconnect's hs.resp".
		for _, oid := range sortedKeys(m.st.Outgoing) {
			og, sortedOK := m.st.Outgoing[oid]
			if !sortedOK || og.New != nil || og.PeerID != p.ID || og.Purpose != handshake.PurposeReconnect {
				continue
			}
			if !bytes.Equal(og.Named, p.LastEpochID) {
				m.note(now, "reconnect_stale_at_confirm", p.ID)
				m.abandonOutgoing(oid, now)
			}
		}
	}
	if pe.Purpose == handshake.PurposeReconnect {
		p.RC = nil // the reconnect succeeded: its tries start again
		if p.Kind == KindConnection {
			// §6.3.1 "The prompt to adopt" (owner decision a, GC
			// 01M70MBJ82KFZ0C7GX0M6VCR3S; §6.6 "Re-minted after every
			// successful reconnect"): fresh tokens under the new epoch,
			// which move the responder's confirmed epoch.
			m.issueToMarked(p, TokStanding, true, now)
			m.issueToMarked(p, TokReconnect, true, now)
		}
	}
	m.dirty = true
}

// abandonPending abandons p's pending epoch (B passed, H5, S5, a crossing
// rekey, token_expired, the peer's own handshake activating): its receive
// keys are kept 16 days as a previous epoch's, and nothing under it
// confirms any more. Its id stays acceptable as a reconnect ctx until a
// newer epoch is confirmed. With restart, the vault reconnects naming its
// current epoch (a device: rekeys).
func (m *Manager) abandonPending(p *Peer, why string, restart bool, now time.Time) {
	pe := p.Pending
	if pe == nil {
		return
	}
	if kr := m.sessions[p.ID]; kr != nil {
		kr.AbandonPending(now)
	}
	if e := p.epochMeta(pe.ID); e != nil {
		e.Pending, e.Abandoned, e.Superseded = false, true, now
		if why == "link" {
			// 0.86.6 S3: abandoned by a link (old-copy suspicion): messages
			// under it are refused (ancestor_ik). Every other abandon keeps
			// its receive keys and processes authenticated messages under
			// it without confirming it.
			e.Demoted, e.DemotedAt, e.DemotedMsg = true, time.Time{}, ""
		}
	}
	for _, t := range pe.Issued {
		// The tokens its hs.init carried (a reconnect's standing and
		// reconnect tokens) are revoked in this write, as an abandoned
		// handshake's are (§6.6): otherwise the peer, or an old copy of it
		// holding its relay key and kem, could still deposit with them. A
		// peer that did activate the epoch gets fresh ones in the
		// reconnect that follows (B, token_expired, H5 and S5 restart a
		// reconnect for an abandoned reconnect).
		m.revokeIssued(t, p.ID, now)
	}
	// Its own hs.fin, if the relay has not accepted it (for example
	// refused token_expired and waiting for a token), is dropped with its
	// outbox entry: an hs.fin for an epoch I abandoned is never sent (as
	// rule E's at R). Sent later, after a newer epoch was established at R,
	// its rule E would destroy that epoch while I sends under it: a false
	// fork. (One the relay accepted is dealt with at R: finishReconnect
	// drops R's open rekey answers to I.)
	m.dropFin(p, pe.ID)
	p.Abandoned = append(p.Abandoned, append([]byte(nil), pe.ID...))
	p.Pending = nil
	m.note(now, "pending_abandoned_"+why, p.ID)
	m.dirty = true
	if why == "b_passed" && p.Kind != KindConnection {
		m.deviceUpdateNeeded(p, now) // R29-D4: B passed toward a device without hs_confirm
	}
	if pe.Purpose == handshake.PurposeReconnect && why == "b_passed" && p.Kind == KindConnection {
		// §6.3.1, §3.4.1 "The reconnect bound": a pending reconnect that
		// reaches B makes the connection stale at once.
		m.markStale(p, now)
		return
	}
	if !restart || p.State != PeerActive || p.suspended() {
		return
	}
	switch {
	case p.Kind != KindConnection:
		m.startRekey(p, now)
	case m.currentDemoted(p):
		m.restartAfterDemotion(p, now) // never naming the demoted epoch
	default:
		m.startReconnect(p, now)
	}
}

// bPassed reports whether B is judged and has passed for p's pending
// epoch (§6.3.1): judged only once the unlock's drain is complete (0.100.6
// §12.2).
func (m *Manager) bPassed(p *Peer, now time.Time) bool {
	return p.Pending != nil && m.judging() && now.Sub(p.Pending.FinAt) > PendingLife
}

// bWaitsFor reports whether p's pending epoch is past B and the batch
// carries a message under it: B waits for the batch's messages
// (tickPendingB), and until then nothing else of the batch's housekeeping
// ends the epoch.
func (m *Manager) bWaitsFor(p *Peer, now time.Time) bool {
	return m.bWaits[p.ID] && m.bPassed(p, now)
}

// pendingUnderIn marks the peers past B whose pending epoch a message of
// msgs is addressed to (its recipient kid, read without opening it): such
// a message, if it opens, confirms the epoch (§6.3.1), so B waits for it.
// A kid that does not open gains nothing beyond this batch: B is judged
// at its end.
func (m *Manager) pendingUnderIn(msgs []Message, now time.Time) map[string]bool {
	var waits map[string]bool
	for _, p := range m.allPeers() {
		kr := m.sessions[p.ID]
		if kr == nil || !m.bPassed(p, now) {
			continue
		}
		pe := kr.Pending()
		if pe == nil {
			continue
		}
		for _, msg := range msgs {
			env, err := envelope.Parse(msg.Payload)
			if err == nil && env.Mode() == envelope.ModeSession && env.RecipientKid().Equal(pe.RecvKid()) {
				if waits == nil {
					waits = map[string]bool{}
				}
				waits[p.ID] = true
				break
			}
		}
	}
	return waits
}

// tickPending applies B (§6.3.1): judged only once the unlock's drain is
// complete (0.100.6 §12.2); (0.90.13) where the batch
// carries a message under the pending epoch, after the batch's messages
// instead (tickPendingB). A pending rekey is also abandoned when the vault
// holds no valid standing token for the peer (§6.3.1 "Initiator", R29-I6;
// a pending reconnect is not: it ends at B). Afterwards a connection
// reconnects, a device gets a rekey from the current epoch.
func (m *Manager) tickPending(p *Peer, now time.Time) {
	pe := p.Pending
	switch {
	case pe == nil:
	case m.bPassed(p, now):
		m.abandonPending(p, "b_passed", true, now)
	case pe.Purpose == handshake.PurposeRekey && (p.Standing.Token == "" || !now.Before(p.Standing.Exp)) && !m.carriedWait(p, now) && !m.rk11Wait(p, now):
		m.abandonPending(p, "no_token", true, now) // 0.88.2: not while carried tokens wait (review F4), nor during §3.4.2 RK11
	}
}

// tickPendingB applies B after the batch's messages to the peers whose B
// waited for them (bWaitsFor).
func (m *Manager) tickPendingB(p *Peer, now time.Time) {
	if m.bWaitsFor(p, now) {
		m.abandonPending(p, "b_passed", true, now)
	}
}

// dropFin drops p's hs.fin for epoch id that the relay has not accepted,
// with its outbox entry (rule E at R; an abandoned pending epoch at I).
func (m *Manager) dropFin(p *Peer, id []byte) {
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && bytes.Equal(o.FinEpoch, id) {
			o.Done = true
			m.dirty = true
		}
	}
}

// --- the responder half ---

// queueConfirm queues hs.confirm to p under its current epoch (body {},
// durable, not a request).
func (m *Manager) queueConfirm(p *Peer, now time.Time) {
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil || p.suspended() {
		return
	}
	in := &envelope.Inner{ID: m.newID(now), Type: handshake.TypeConfirm, TS: now, Body: []byte(`{}`)}
	raw, err := m.sealFor(p, kr.Current(), in)
	if err != nil {
		return
	}
	// §7.5: in the contact's reservation (reserveConfirm), as its answers.
	e := &OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: raw, Confirm: true, Acct: AcctContent, For: p.ID}
	cid := kr.Current().ID()
	if c := p.carriedFor(cid[:]); c != nil && !c.Discarded && c.Standing.Token != "" {
		// 0.88.2 §6.3.1: on the standing token the handshake carried.
		e.Token, e.CarriedTok = c.Standing.Token, true
	}
	if !m.queueReserved(p, e, now) {
		m.audit(now, "confirm_not_taken", p.ID) // tried again at its next message under the epoch before, or at 12 days (tickConfirm)
		return
	}
	p.ConfirmAt = now
	m.dirty = true
}

// ConfirmResend is how long after the last hs.confirm it queued a
// responder queues one again while its epoch is unconfirmed (§6.3.1
// "Responder", vettid.org #554): 12 days, so that one is in the relay
// when the initiator collects after a lock of up to T. Not scaled.
const ConfirmResend = 12 * 24 * time.Hour

// tickConfirm: while p's current epoch is one the vault activated as
// responder and its confirmed epoch is neither that epoch nor a later
// one, hs.confirm is queued again ConfirmResend after the last one,
// unless one is still in the outbox; not while the epoch is demoted or
// the connection suspended.
func (m *Manager) tickConfirm(p *Peer, now time.Time) {
	if p.State != PeerActive || p.suspended() {
		return
	}
	cur := p.epochMeta(p.LastEpochID)
	if cur == nil || cur.Mine || cur.held() || cur.Destroyed || cur.Pending {
		return
	}
	if ci := p.epochIndex(p.confirmedID()); ci >= p.epochIndex(p.LastEpochID) {
		return
	}
	if now.Sub(p.ConfirmAt) < ConfirmResend || m.confirmQueued(p) || p.confirmStopped() {
		return // 0.88.2: also once the epoch's carried tokens are discarded
	}
	m.queueConfirm(p, now)
}

// confirmQueued reports whether an hs.confirm to p is still in the outbox.
func (m *Manager) confirmQueued(p *Peer) bool {
	for _, e := range m.st.Outbox {
		if e.PeerID == p.ID && e.Confirm && !e.Done {
			return true
		}
	}
	return false
}

// reconfirmAll queues hs.confirm again for each peer the batch marked.
func (m *Manager) reconfirmAll(now time.Time) {
	for _, id := range sortedKeys(m.reconfirm) {
		if p := m.peer(id); p != nil && p.State == PeerActive && !m.confirmQueued(p) {
			m.queueConfirm(p, now)
		}
	}
	m.reconfirm = nil
}

// ruleE destroys every epoch with p later than the confirmed one (§6.3.1
// rule E), in the write that establishes an epoch at the verified hs.fin
// of a handshake that named the confirmed epoch, recording the accepted
// hs.init's inner ts. An hs.fin of the vault's own for a destroyed epoch
// not yet sent is dropped with its outbox entry. Their receive keys are
// kept as a previous epoch's, so that a later message under one is still
// authenticated (fork evidence or a refusal).
func (m *Manager) ruleE(p *Peer, initTS time.Time, now time.Time) {
	ci := p.epochIndex(p.confirmedID())
	if ci < 0 {
		return
	}
	kr := m.sessions[p.ID]
	for i := ci + 1; i < len(p.Epochs); i++ {
		e := &p.Epochs[i]
		if e.Destroyed || e.Pending || e.Mine && e.Abandoned {
			// Rule E's destroyed set does not include an epoch the vault
			// began and abandoned while pending (§6.3.1 rule E).
			continue
		}
		e.Destroyed, e.DestroyTS = true, initTS
		if e.Superseded.IsZero() {
			e.Superseded = now
		}
		if kr != nil && !bytes.Equal(e.ID, p.LastEpochID) {
			kr.Release(epochIDOf(e.ID), now.Add(handshake.ReceiveKeyRetention))
		}
		m.dropFin(p, e.ID) // its hs.fin, not yet sent, is dropped (rule E)
		m.note(now, "epoch_destroyed", p.ID)
	}
	m.dirty = true
}

// responderActivation is how a responder installs an epoch established at
// a verified hs.fin: the confirmed epoch, if it is the current one, keeps
// its rk and receive keys while not current, up to 48 days from now (the
// first activation that superseded it).
func (m *Manager) responderActivation(p *Peer, signer []byte, now time.Time) actOpts {
	o := actOpts{how: actNormal, signer: signer}
	if len(p.LastEpochID) > 0 && bytes.Equal(p.confirmedID(), p.LastEpochID) {
		o.how, o.until = actKeepRK, now.Add(ConfirmedKeysFor)
	}
	return o
}

// --- receiving: before a session message is accepted ---

// beforeAccept applies §6.3.1 to a session-mode message from p that opened
// under ep, before anything else is done with it: a destroyed or demoted
// epoch's refusals (and rule E's evidence), the confirmation of a pending epoch and the confirmed epoch's
// bookkeeping. It reports whether the message was dealt with (acked and
// dropped) here.
func (m *Manager) beforeAccept(p *Peer, ep *handshake.Epoch, in *envelope.Inner, now time.Time) bool {
	if p.suspended() || ep == nil {
		return false
	}
	id := ep.ID()
	meta := p.epochMeta(id[:])
	if meta != nil && meta.Destroyed {
		m.destroyedEpochMessage(p, meta, in, now)
		return true
	}
	if meta != nil && meta.Ended {
		// §3.4.1 R29-K9: an epoch ended at P's identity.rotate; links
		// already checked by rule C (evidenceFirst).
		m.suspendForkRef(p, "epoch", now)
		return true
	}
	if meta != nil && meta.Demoted && posAfter(m.relayAt, m.msgID, meta.DemotedAt, meta.DemotedMsg) {
		// §3.4.1 "Epochs after an ik link": deposited after the link.
		m.refusePeerKey(p, "ancestor_ik", now)
		return true
	}
	fin := in.Type == handshake.TypeFin
	if meta != nil && meta.Demoted && !fin {
		// (0.88.2, owner decision a) §3.4.1 "The flag is judged whenever it
		// is set": a message accepted under an epoch demoted with its flag
		// clear (deposited before the link), that would set the flag, is
		// P's side using it after the rotation: a copy. Q suspends.
		m.suspendForkRef(p, "epoch", now)
		return true
	}
	if m.keptLine(p, meta, in) {
		// §3.4.1 "Epochs at a resolve", after a demotion's checks: under an
		// epoch from before the split, deposited after the kept-line
		// cut-off. Not fork evidence.
		m.refusePeerKey(p, "superseded_epoch", now)
		return true
	}
	if meta != nil && !meta.GotFromPeer && !fin {
		// §6.3.1 "The received flag": set by any message from P that opens
		// under this epoch and passes acceptFrom steps 1-4, except hs.fin;
		// written with this batch.
		meta.GotFromPeer = true
		m.dirty = true
	}
	if pe := p.Pending; pe != nil && !fin && bytes.Equal(pe.ID, id[:]) {
		m.confirmPending(p, now)
	}
	if !fin {
		m.setConfirmed(p, id[:], now)
		if c := p.confirmedID(); len(p.LastEpochID) > 0 && !bytes.Equal(c, p.LastEpochID) && bytes.Equal(c, id[:]) {
			if m.reconfirm == nil {
				m.reconfirm = map[string]bool{}
			}
			m.reconfirm[p.ID] = true
		}
		m.dropStaleReconnectAnswers(p, id[:], in.TS, now)
		m.unopenedEvidence(p, id[:], now) // 0.100.4 §8.3 "Eligible epoch"
	}
	return false
}

// keptLine is §3.4.1 "Epochs at a resolve", the kept-line cut-off, for a
// message in from p under the epoch meta that passed the earlier checks
// (rule C, a demotion's position, R29-K9, rule E, §6.6 "Fork detection").
// Under an epoch from before the split with its cut-off fixed, a message
// deposited after it, other than an hs.fin, is refused: it reports true.
// Handshake messages (hs.init, hs.resp, hs.fin) never fix it. Under a kept-line epoch
// (signed by the current ik or an ancestor of it, neither from before the
// split nor rejected), the message fixes the cut-off of every epoch from
// before the split that has none, in the write that accepts it.
func (m *Manager) keptLine(p *Peer, meta *EpochMeta, in *envelope.Inner) bool {
	if meta == nil || p.Kind != KindConnection {
		return false
	}
	mailbox := m.collectedFrom()
	if meta.PreSplit {
		// Every message under it is met, a rekey's hs.init and hs.resp
		// included (the dropped copy holds its keys); only an hs.fin goes
		// on to its own checks, as at a demotion.
		c := p.keptCut(meta.Cut)
		return in.Type != handshake.TypeFin && c != nil && c.after(m.relayAt, m.msgID, mailbox)
	}
	switch in.Type {
	case handshake.TypeInit, handshake.TypeResp, handshake.TypeFin:
		return false // the handshake that establishes an epoch fixes nothing
	}
	if meta.Rejected || len(meta.Signer) == 0 || !bytes.Equal(meta.Signer, p.IK) && !p.ancestor(meta.Signer) {
		return false
	}
	var n uint32 // one cut-off for every epoch this message fixes
	for i := range p.Epochs {
		if e := &p.Epochs[i]; e.PreSplit && p.keptCut(e.Cut) == nil {
			if n == 0 {
				n = m.newKeptCut(p, KeptCut{Mailbox: mailbox, Msg: m.msgID, At: m.relayAt})
			}
			e.Cut = n
			m.dirty, m.keptFixed = true, true
		}
	}
	return false
}

// newKeptCut adds c to p's cut-offs, each kept once, and returns its
// number: one past the highest held, so a number is not used again while
// an epoch may still name it. No bound of their own: an epoch record
// names at most one, so the epoch records bound them (maxEpochRecords),
// and past the flat upkeep they are content (§7.5).
func (m *Manager) newKeptCut(p *Peer, c KeptCut) uint32 {
	for _, k := range p.KeptCuts {
		c.N = max(c.N, k.N)
	}
	c.N++ // one per resolve
	p.KeptCuts = append(p.KeptCuts, c)
	return c.N
}

// dropStaleReconnectAnswers is §3.4.1's fix for "A stale reconnect answer
// after a rekey's confirmation" (GC #6647): a message from p that opens
// under an epoch newer than the one an open reconnect answer's hs.init
// named, with a later inner ts than that hs.init, shows that p moved on
// after sending it; p ended that reconnect (§6.3.1 Initiator "I's open
// reconnects end at its rekey's confirmation", or "A verified hs.fin comes
// first") and will send no hs.fin for it. The answer is abandoned (its
// tokens revoked, an hs.resp not yet deposited not sent), so that it holds
// back neither the vault's rekeys nor, between two persons, its reconnects
// until L. hs.fin is not such a message (the caller): a pending rekey's
// hs.fin is made under the newer epoch while I's reconnect is still open
// (§6.5 "A verified hs.fin comes first" then decides). A restore's answer
// (Older) is kept, and so is a fork sign's (Fork: a reconnect naming a
// replaced line's epoch, §6.6 "Fork detection", or an epoch older than the
// confirmed one, §3.4.1 "Fork by ctx"), judged at its hs.fin; the named
// epoch must be one of p's epochs, so that "newer" compares two of them.
// "Newer" is p.newer: an epoch established, not pending, abandoned or
// destroyed, later in establishing order.
func (m *Manager) dropStaleReconnectAnswers(p *Peer, msgEpoch []byte, ts time.Time, now time.Time) {
	if p.Kind != KindConnection {
		return
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw := m.st.Awaiting[id]
		if aw == nil || aw.New != nil || aw.PeerID != p.ID || aw.Purpose != handshake.PurposeReconnect {
			continue
		}
		rc := aw.Reconnect
		if rc == nil || rc.Older || rc.Fork || p.epochIndex(rc.Named) < 0 || !ts.After(rc.TS) || !p.newer(msgEpoch, rc.Named) {
			continue
		}
		m.abandonAwaiting(id, now)
		m.note(now, "answer_ended_stale", p.ID)
	}
}

// destroyedEpochMessage is an authenticated message under an epoch rule E
// destroyed: with a later inner ts it is fork evidence (ref epoch); an
// earlier ts is refused (superseded_epoch).
func (m *Manager) destroyedEpochMessage(p *Peer, meta *EpochMeta, in *envelope.Inner, now time.Time) {
	if !in.TS.After(meta.DestroyTS) {
		m.refusePeerKey(p, "superseded_epoch", now)
		return
	}
	if p.Kind != KindConnection {
		m.refusePeerKey(p, "superseded_epoch", now)
		return
	}
	m.suspendForkRef(p, "epoch", now)
}

// refuseRepeated is refusePeerKey for a refusal that leaves no mark, so
// that its copies are refused again: audited at the 1st, then the 4th,
// 8th, 16th ... of a peer's for that reason in this unlock (one copy a
// lost ack brings again is not audited again, a flood only thinly).
func (m *Manager) refuseRepeated(p *Peer, reason string, now time.Time) {
	if !m.auditThinned(p.ID + "|" + reason) {
		m.peerKeyRefusals++
		return
	}
	m.refusePeerKey(p, reason, now)
}

// auditThinned counts one more of what k names in this unlock and reports
// whether it is audited: the 1st, then the 4th, 8th, 16th ...
func (m *Manager) auditThinned(k string) bool {
	if m.refuseCounts == nil {
		m.refuseCounts = map[string]int{}
	}
	m.refuseCounts[k]++
	n := m.refuseCounts[k]
	return n == 1 || n >= 4 && n&(n-1) == 0
}

// refusePeerKey refuses a message under §3.4.1 (acked, dropped, audited
// drop.peer_key with the reason).
func (m *Manager) refusePeerKey(p *Peer, reason string, now time.Time) {
	m.peerKeyRefusals++
	m.record(Activity{Kind: "drop.peer_key", ConnectionID: connID(p), DeviceID: devID(p), Ref: reason, Audit: true}, now)
}

func connID(p *Peer) string {
	if p.Kind == KindConnection {
		return p.ID
	}
	return ""
}

func devID(p *Peer) string {
	if p.Kind != KindConnection {
		return p.ID
	}
	return ""
}

// --- crossing and the rekey block (§6.5) ---

// answerAwaitingFin reports whether one of the vault's answers to p awaits
// hs.fin.
func (m *Manager) answerAwaitingFin(p *Peer) bool {
	for _, sortedK := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		// A rekey answer marked replaced at a restore's reconnect is kept
		// only as evidence (markRekeysReplaced): it holds no rekey back.
		if aw.New == nil && aw.PeerID == p.ID && !aw.Replaced {
			return true
		}
	}
	return false
}

// rekeyBlocked: a side starts no rekey with a peer while one of its
// answers to that peer awaits hs.fin or while its own new epoch awaits
// confirmation (§6.5, §6.3.1, S5).
func (m *Manager) rekeyBlocked(p *Peer) bool {
	return p.Pending != nil || m.answerAwaitingFin(p)
}

// crossingRekeyLoses applies the lower-th1 rule to a peer's rekey hs.init
// crossing the vault's own open handshakes with p (§6.5; 0.86.0: any two
// crossing handshakes, whatever their purposes). Against an own rekey with
// the lower th1 the peer's rekey loses (it is not answered, as before);
// an own handshake with the higher th1 is abandoned; an own reconnect with
// the lower th1 is kept and the rekey answered too (the answer is dropped
// when the reconnect completes, as between two reconnects of persons).
func (m *Manager) crossingRekeyLoses(p *Peer, theirs [32]byte, now time.Time) bool {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New != nil || og.PeerID != p.ID || og.Replaced || len(og.Th1) != 32 {
			continue
		}
		var ours [32]byte
		copy(ours[:], og.Th1)
		if handshake.SimultaneousRekeyWinner(ours, theirs) {
			if og.Purpose == handshake.PurposeRekey {
				return true
			}
			continue
		}
		m.note(now, "crossing_abandoned", p.ID)
		m.abandonOutgoing(id, now)
	}
	return false
}

// classifyCtx086 is what 0.86.0 adds to "Accepting ctx" (§6.6, §6.3.1):
// with the vault's own reconnect pending, only its pending epoch is
// accepted ("a side which has sent hs.fin for its own reconnect refuses
// its earlier epoch"); otherwise also its pending epoch, its confirmed
// epoch while not current (namedConf: rule E at hs.fin), and an abandoned
// pending epoch until a newer one is confirmed. An older epoch of the
// connection is judged by §3.4.1 F2: fork evidence (forkEp, judged at
// hs.fin; §3.4.1 "Fork by ctx": no exception for an epoch the vault
// began; the ancestors are those of the ik the hs.init reaches, with
// reached its links not yet followed). named is nil when the classic
// rules (classifyCtx) decide.
func (m *Manager) classifyCtx086(p *Peer, ctx string, reached []*handshake.Rotation) (named []byte, namedConf, forkEp, refuse bool) {
	is := func(id []byte) bool { return len(id) == 16 && ctx == handshake.EpochCtx(epochIDOf(id)) }
	for _, e := range p.Epochs {
		if is(e.ID) && e.Rejected {
			// (0.100.3, §3.4.1 "Epochs at a resolve") never a reconnect's
			// ctx, and no fork evidence.
			return nil, false, false, true
		}
	}
	if pe := p.Pending; pe != nil && pe.Purpose == handshake.PurposeReconnect {
		if is(pe.ID) {
			return pe.ID, false, false, false
		}
		return nil, false, false, true
	}
	if is(p.LastEpochID) {
		return nil, false, false, false
	}
	if pe := p.Pending; pe != nil && is(pe.ID) {
		return pe.ID, false, false, false
	}
	if c := p.confirmedID(); is(c) {
		return c, true, false, false
	}
	for _, e := range p.Epochs {
		if is(e.ID) && e.Ended {
			return nil, false, false, true // R29-K9: no longer kept; not fork evidence
		}
	}
	for _, a := range p.Abandoned {
		if is(a) {
			return a, false, false, false
		}
	}
	for _, e := range p.Epochs {
		if !is(e.ID) || e.Destroyed || e.Pending {
			continue
		}
		if p.forkEpoch(e.ID, reached) {
			return e.ID, false, true, false
		}
	}
	return nil, false, false, false
}

// pendingReconnectHold reports whether deposits to peer wait because the
// vault's own reconnect epoch with it is pending (§6.3.1).
func (m *Manager) pendingReconnectHold(peer string) bool {
	p := m.peer(peer)
	return p != nil && p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect
}
