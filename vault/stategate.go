package vault

import (
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (0.101.3): one admission point for everything that comes in, of
// every kind and from every sender, before anything is stored for it: no
// mark, no hold, no held copy, no handler, no notice. Each inbound type,
// for each kind of sender that may send it, has an entry in the table
// below (TestStateGateCoversTheRegistry); what a type has no entry for is
// not admitted past the limit, and leaves nothing.
type gateClass int

const (
	// gateNormal: admitted within the limit and the sender's quarter;
	// past either, refused (a request answered limit from memory, any
	// other message dropped), nothing left.
	gateNormal gateClass = iota
	// gateRead: a pure read, volatile (no mark, no kept answer): always
	// admitted, counted; past the limit its answer is sent from memory.
	gateRead
	// gateReserve: admitted past the quarter and the limit within the
	// sender's reserve (stateConnReserve past its quarter; stateAllReserve
	// past the limit for all senders together); past it, as gateNormal.
	gateReserve
	// gateKeep: the member's safety (a device's delete, lock, owner check,
	// PIN, recovery, removals; a connection's connection.removed): always
	// admitted. Past the quarter or the limit its marks are bounded per sender
	// (gateKeepMarks), the oldest going first: each of these requests is
	// safe to run twice (gateKeepWhy).
	gateKeep
	// gateWithdraw: a contact's withdrawal. One that matches something
	// stored (WithdrawMatcher) is gateKeep: what only removes is bounded by
	// what is there, and a second run finds nothing. One that matches
	// nothing is dropped and leaves nothing: no mark, no audit row.
	gateWithdraw
)

// gateKeepMarks: the marks of keep requests a sender holds past its
// quarter or the limit, at most.
const gateKeepMarks = 32

// gateConn is a connection's types (§7.5).
var gateConn = map[string]gateClass{
	"connection.removed": gateKeep,
	// Calls, receipts and the connection's upkeep: within the reserve.
	"call.answer": gateReserve, "call.end": gateReserve, "call.ice": gateReserve, "call.offer": gateReserve,
	"call.ringing": gateReserve, "call.update": gateReserve, "message.receipt": gateReserve,
	"identity.rotate": gateReserve, "connection.approved": gateReserve,
	"relay.address.update": gateReserve, "relay.deposit.unopened": gateReserve, "relay.mailbox.closed": gateReserve,
	"relay.token.issued": gateReserve, "relay.token.refresh": gateReserve,
	"presence.ping": gateReserve, "presence.pong": gateReserve,
	// What a peer sends the member: within the limit and its quarter.
	"message.deliver": gateNormal, "message.attachment.deliver": gateNormal, "message.attachment.status": gateNormal,
	"action.invocation": gateNormal, "action.offered": gateNormal, "action.result": gateNormal,
	"connection.authenticate.challenge": gateNormal, "connection.authenticate.response": gateNormal,
	"connection.authenticate.rotated": gateNormal, "connection.authenticate.withdraw": gateWithdraw,
	"critical-secret.result": gateNormal, "critical-secret.use": gateNormal,
	"data.catalog.get": gateNormal, "data.catalog": gateNormal, "data.decided": gateNormal, "data.fetch": gateNormal,
	"data.request": gateNormal, "data.revoked": gateWithdraw, "data.shared": gateNormal, "data.value": gateNormal,
	"intro.answer": gateNormal, "intro.closed": gateWithdraw, "intro.connect": gateNormal, "intro.invite": gateNormal,
	"intro.link": gateNormal, "intro.offer": gateNormal,
	"location.requested": gateNormal, "location.shared": gateNormal, "location.snapshot": gateNormal,
	"location.stopped": gateWithdraw, "location.update": gateNormal,
	"profile.update": gateNormal, "vote.closed": gateReserve, "vote.extended": gateNormal, "vote.proposal": gateNormal,
}

// gateAgent is an agent's types: its reads, its session and upkeep within
// the reserve, its requests within the limit and its quarter.
var gateAgent = map[string]gateClass{
	"leash.grant.list": gateRead, "leash.status.get": gateRead, "vault.status": gateRead,
	"device.session.request": gateReserve, "device.session.end": gateKeep, "relay.token.refresh": gateReserve,
	"relay.address.update": gateReserve, "relay.token.issued": gateReserve, "device.features": gateReserve,
	"agent.request": gateNormal,
}

// gateDeviceEvent is a device's messages that are not requests: within the
// reserve (they keep calls, location and the device's upkeep working).
var gateDeviceEvent = map[string]gateClass{
	"call.answer": gateReserve, "call.end": gateReserve, "call.ice": gateReserve, "call.keepalive": gateReserve,
	"call.ringing": gateReserve, "location.update": gateReserve, "device.features": gateReserve,
	"relay.address.update": gateReserve, "relay.token.issued": gateReserve,
}

// gateKeepWhy: a device's keep requests, and why a second run of each does
// no harm (§7.5: past the reserve, their marks are bounded, so a copy of
// one long done may run again).
var gateKeepWhy = map[string]string{
	"message.delete":             "a message gone answers not_found; a conversation deletes up to through, the newest message seen, and with it gone answers not_found",
	"item.delete":                "deleting what is gone answers not_found",
	"feed.delete":                "deleting what is gone answers not_found",
	"location.history.delete":    "it deletes only samples up to through, the newest one listed (a late one with an older time can go)",
	"connection.remove":          "a removed connection answers not_found",
	"device.unlink":              "an unlinked device answers not_found",
	"leash.grant.revoke":         "a revoked grant answers not_found",
	"vault.lock":                 "the safe side: a late copy at most locks the vault again, which the member unlocks",
	TypeOwnerCheck:               "it spends a UTK: a second run is refused utk_invalid",
	"pin.change":                 "it spends a UTK: a second run is refused utk_invalid",
	"credential.password.change": "it spends a UTK: a second run is refused utk_invalid",
	"credential.lock":            "the safe side: a late copy at most ends the unlock window again",
	"credential.unlock":          "it spends a UTK: a second run is refused utk_invalid",
	"credential.recover":         "always refused here: recovery completes in the open (§11.11)",
	"credential.reset":           "it spends a UTK: a second run is refused utk_invalid",
	"vault.delete":               "it spends a UTK: a second run is refused utk_invalid",
	"location.share.stop":        "a stopped share is gone: a second run finds nothing",
	"grant.revoke":               "a revoked grant stays revoked: a second run changes nothing",
	"block.add":                  "a blocked identity answers exists; a removed connection or request answers not_found",
	"device.session.end":         "ending is the safe side: a second run at most ends a later session, asked for again",
	"device.session.deny":        "a denied request is gone: a second run answers not_found",
	"connection.decline":         "a declined request is gone: a second run answers not_found",
	"approval.decide":            "a decided approval is gone: a second run answers not_found",
	// The UTK steps (B1): so that the owner check, a PIN change and an
	// unlock never depend on a reserve.
	"credential.utk.get":       "it tops the device's pool up to 20: a second run issues only what is missing; a resync at most once in its window",
	"credential.get":           "it reads the stored credential: a second run reads it again",
	"credential.ack":           "it acks a named version: a second run acks it again or answers stale",
	"credential.rotate":        "it spends a UTK: a second run is refused utk_invalid",
	"credential.alarm.confirm": "it confirms the alarm it names: a second run finds it confirmed",
}

// gateClassOf is the table's entry for a message of type typ from a sender
// of kind kind (answer: it answers one of the vault's own requests, which
// bounds it). found: the table has an entry.
func gateClassOf(kind, typ string, answer, req bool) (c gateClass, found bool) {
	if answer {
		return gateReserve, true // it matches one of the vault's own requests, which bound it
	}
	switch kind {
	case KindConnection:
		c, found = gateConn[typ]
	case KindAgent:
		c, found = gateAgent[typ]
	default: // an app or a desktop
		if !req {
			c, found = gateDeviceEvent[typ]
			break
		}
		switch {
		case stateReadOnly[typ]:
			c, found = gateRead, true
		case gateKeepWhy[typ] != "":
			c, found = gateKeep, true
		default:
			var pass bool
			pass, found = stateLimitList[typ]
			if pass {
				c = gateReserve
			} else {
				c = gateNormal
			}
		}
	}
	return c, found
}

// gateVerdict is what the gate decided.
type gateVerdict int

const (
	gateAdmit  gateVerdict = iota
	gateLater              // only what was taken in since the last write refuses: left open, it comes again
	gateRefuse             // past the limit or the quarter: refused, nothing left
)

// stateGate is the one admission point (§7.5). It counts what it admits
// in the sender's part.
func (m *Manager) stateGate(p *Peer, in *envelope.Inner, raw []byte, req, answer bool) (v gateVerdict, class gateClass, convFull bool) {
	m.gateKeepPast, m.gateKeepNoMark = false, false // this message's, whatever came before
	class = m.gateClassFor(p, in, answer, req)      // no entry: gateNormal
	if class == gateWithdraw {
		class = gateKeep // gateIn has dropped one that matches nothing
	}
	n := m.stateInCost(raw)
	if te := m.registry[in.Type]; p.Kind == KindConnection && keptRecord && (te == nil || !te.spec.Ephemeral) {
		kc := keptClassOf(in.Type, class)
		m.gateKept, m.gateKeptSet = kc, true // its kept id gets the class decided here
		n += m.keptCostOf(in.ID, kc)         // §3.4.2 RK14 step 2: its kept id, at its largest, through the door its message passes
	}
	if in.Type == "message.send" {
		n += OutcomeMessageBytes // (0.101.4 §8.3) what its outcome adds later is counted now
	}
	switch class {
	case gateRead:
		m.stateCharge(n)
		m.gateChargeGrownOnly = true
		if !m.stateFits(0) {
			m.stateNoCache = true
		}
		m.gateCharge = n // what the gate took for it (holdRoom counts only the rest)
		return gateAdmit, class, false
	case gateKeep:
		// Within the quarter and the limit as any request. Past them, in
		// the reserves while they have room (the shared one, the app's
		// own), its mark one of the bounded keep marks; past the reserves
		// too, it runs without a mark (§7.5: each is safe to run twice), so
		// that what stands past L stays within the two bounds.
		if ok, _, _ := m.stateRoomLater(p.ID, n); !ok {
			if ok, _, _ := m.stateRoomReserve(p.ID, n); ok {
				m.gateKeepPast = true // its mark is one of the bounded keep marks; charged in its part, as the reserve's
			} else {
				m.stateCharge(n)
				m.gateKeepNoMark = true
				m.gateChargeGrownOnly = true // charged in the whole only
			}
			m.stateNoCache = true
		}
		m.tryWriteFor(p) // a delete, a lock, the owner check, PIN, recovery: the write is tried at once
		m.gateCharge = n // what the gate took for it (holdRoom counts only the rest)
		return gateAdmit, class, false
	case gateReserve:
		ok, conv, later := m.stateRoomReserve(p.ID, n)
		switch {
		case ok:
			if p.Kind != KindConnection && !m.stateFits(0) {
				m.stateNoCache = true
			}
			if gateStateFrees(in.Type) {
				m.tryWriteFor(p)
			}
			m.gateCharge = n // what the gate took for it (holdRoom counts only the rest)
			return gateAdmit, class, false
		case later:
			return gateLater, class, conv
		}
		return gateRefuse, class, conv
	}
	ok, conv, later := m.stateRoomLater(p.ID, n)
	switch {
	case ok:
		m.gateCharge = n // what the gate took for it (holdRoom counts only the rest)
		return gateAdmit, class, false
	case later:
		return gateLater, class, conv
	}
	return gateRefuse, class, conv
}

// gateClassFor is gateClassIn for p's message, with a desktop's step-up
// (a request held for the app's approval) judged as the hold it becomes:
// on the reserve (§7.5).
func (m *Manager) gateClassFor(p *Peer, in *envelope.Inner, answer, req bool) gateClass {
	c := gateClassIn(p.Kind, in, answer, req)
	if c == gateNormal && p.Kind == KindDesktop && req && in.Re == "" {
		if te := m.registry[in.Type]; te != nil && te.spec.DesktopApproval {
			return gateReserve
		}
	}
	return c
}

// gateClassIn is the class of in from a sender of kind kind: a message with
// a re that names none of the vault's requests to that sender is
// gateNormal whatever its type (§7.5).
func gateClassIn(kind string, in *envelope.Inner, answer, req bool) gateClass {
	if in.Re != "" && !answer {
		return gateNormal
	}
	c, _ := gateClassOf(kind, in.Type, answer, req)
	return c
}

// tryWriteOthers: during the write's backoff, a write is tried at once for
// the member's own app or desktop; for another sender (a contact, an
// agent) at most this often (§7.5).
const tryWriteOthers = 15 * time.Second

// tryWriteFor asks for the batch's write to be tried at once, for p.
func (m *Manager) tryWriteFor(p *Peer) {
	if p.Kind == KindApp || p.Kind == KindDesktop {
		m.stateTryWrite = true
		return
	}
	if now := m.now(); m.lastOtherTry.IsZero() || now.Sub(m.lastOtherTry) >= tryWriteOthers {
		m.stateTryWrite = true
		m.lastOtherTry = now
	}
}

// heldBackFor: how long a sender's later messages wait behind one held
// back: the relay's lease (60 s), when it comes again, and a margin.
const heldBackFor = 90 * time.Second

// heldBackEntry is a sender's message held back (§7.5).
type heldBackEntry struct {
	id    string
	until time.Time
}

// heldBackMark records in, of p, as held back.
func (m *Manager) heldBackMark(p *Peer, in *envelope.Inner, now time.Time) {
	if m.heldBack == nil {
		m.heldBack = map[string]heldBackEntry{}
	}
	if e, ok := m.heldBack[p.ID]; ok && e.id != in.ID && now.Before(e.until) {
		return // an earlier one still waits: it stays first
	}
	m.heldBack[p.ID] = heldBackEntry{id: in.ID, until: now.Add(heldBackFor)}
}

// heldBackActive reports whether in, of p, waits behind one held back.
func (m *Manager) heldBackActive(p *Peer, in *envelope.Inner, now time.Time) bool {
	e, ok := m.heldBack[p.ID]
	if !ok {
		return false
	}
	if !now.Before(e.until) {
		delete(m.heldBack, p.ID)
		return false
	}
	return e.id != in.ID
}

// withdrawMatches reports whether a contact's withdrawal names something a
// feature still holds for it (§7.5).
func (m *Manager) withdrawMatches(p *Peer, in *envelope.Inner, now time.Time) (match bool, ref string) {
	s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), now: now, inner: in}
	for _, f := range m.features {
		if w, ok := f.(WithdrawMatcher); ok {
			if ref, is, match := w.Withdraws(s, in.Type, in.Body); is {
				return match, ref
			}
		}
	}
	return false, ""
}

// answerExpected reports whether re names one of the vault's own requests
// to p (a feature's, a tracked one, a quota refresh): only such an answer
// is bounded by them (§7.5); any other is gateNormal.
func (m *Manager) answerExpected(p *Peer, re string) bool {
	if re == "" {
		return false
	}
	if fr, ok := m.featureReqs[re]; ok && fr.peer == p.ID {
		return true
	}
	if peer, ok := m.requests[re]; ok && peer == p.ID {
		return true
	}
	return quotaRequest(p, re)
}

// gateStateFrees: a request that may free room tries the write at once.
func gateStateFrees(typ string) bool { return stateFrees[typ] }

// gateKeepMark records the mark of a keep request admitted past the
// reserve, and drops the sender's oldest past gateKeepMarks (§7.5: each is
// safe to run twice).
func wipeKept(cr CachedResponse) { suite.Wipe(cr.Inner) }

func (m *Manager) gateKeepMark(peer, key string) {
	if m.st.KeepMarks == nil {
		m.st.KeepMarks = map[string][]string{}
	}
	ks := append(m.st.KeepMarks[peer], key)
	for len(ks) > gateKeepMarks {
		delete(m.st.SeenInner, ks[0])
		if c, id, ok := strings.Cut(ks[0], "|"); ok && m.st.Connections[c] != nil {
			delete(m.st.Connections[c].DedupeKept, id) // §3.4.2 RK14 step 2: within the same bound (safe to run twice)
		}
		if cr, ok := m.st.Responses[ks[0]]; ok {
			wipeKept(cr)
			delete(m.st.Responses, ks[0])
		}
		ks = ks[1:]
	}
	m.st.KeepMarks[peer] = ks
}

// gateIn runs the gate for a message about to be taken in (§7.5) and, if
// it is not admitted, ends it: done with the disposition to return.
func (m *Manager) gateIn(p *Peer, in *envelope.Inner, te *typeEntry, raw []byte, eph bool, now time.Time) (d disposition, done bool) {
	req := te != nil && te.request(p.Kind) && in.Re == ""
	answer := m.answerExpected(p, in.Re)
	class := m.gateClassFor(p, in, answer, req)
	ack := ackAfterFlush
	if eph {
		ack = ackNow
	}
	if class == gateWithdraw {
		match, ref := m.withdrawMatches(p, in, now)
		if !match && m.heldBackActive(p, in, now) && !eph {
			// What it withdraws may be the message held back before it:
			// it waits behind it, in order.
			if p.Kind == KindConnection {
				m.bucketRefund(p.ID, in.Type, inboundUpkeep(in.Type, te != nil))
			}
			return openBehindHeld, true
		}
		if !match {
			// §7.5: a withdrawal of nothing stored is dropped and leaves
			// nothing but (§8.4) its take-back mark: what it names may
			// still come, and then arrives already taken back.
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID)
			}
			if p.Kind == KindConnection {
				m.markTakenBack(p, in.Type, ref, now)
			}
			return ack, true
		}
		class = gateKeep
	}
	if !eph && class != gateKeep && class != gateRead && m.heldBackActive(p, in, now) {
		// §7.5: a message of this sender was held back: the later ones
		// wait behind it, in order.
		if p.Kind == KindConnection && !eph {
			m.bucketRefund(p.ID, in.Type, inboundUpkeep(in.Type, te != nil))
		}
		return openBehindHeld, true
	}
	v, _, conv := m.stateGate(p, in, raw, req, answer)
	estimate := false // refused on the estimate alone: the measured part has room
	if v == gateLater && (eph || m.openTooLong(m.collectedFrom())) {
		// §8.2 "Why a message is left open": an ephemeral message is never
		// held back for room (it has no outcome to tell, and its sender
		// sends again if it still matters); nor, past "A mailbox held
		// open"'s limit, any other (§3.4.2 RK14 step 1): refused for room
		// now, its sender told. The measured part has room: no "full"
		// notice, and none at all for an ephemeral one.
		v, estimate = gateRefuse, true
	}
	if e, ok := m.heldBack[p.ID]; ok && e.id == in.ID && v != gateLater {
		delete(m.heldBack, p.ID) // the one held back is decided: in, or refused
	}
	switch v {
	case gateAdmit:
		return 0, false
	case gateLater:
		if p.Kind == KindConnection && !eph {
			m.bucketRefund(p.ID, in.Type, inboundUpkeep(in.Type, te != nil)) // it comes again; its token was not used
		}
		if !eph {
			m.heldBackMark(p, in, now) // a durable one: the later ones wait behind it
		}
		return openForRoom, true
	}
	if m.stateBehind {
		// While writes fail, a drop is acked only after a write has
		// stored what it left (its audit row, a notice).
		ack = ackAfterFlush
	}
	switch {
	case p.Kind == KindConnection:
		if !eph {
			m.sendRefused(p, in, now) // 0.101.4 §8.3: the sender's vault is told
		}
		if estimate {
			// Not full: only what this write took says no. No mark, a
			// thinned drop.full row, no "full" notice (§7.5).
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID)
			}
			if m.auditThinned(p.ID + "|full_estimate") {
				m.auditRef(now, "full", p.ID, in.ID)
			}
			break
		}
		if m.stateFull(p, in.ID, in.TS, conv, now) {
			return ackAfterFlush, true // a new notice: acked after the write that holds it
		}
	case req:
		if m.msgID != "" {
			delete(m.st.SeenMsgIDs, m.msgID) // refused: no mark
		}
		m.stateNoCache = true // its answer from memory, never kept (§7.5)
		if in.Type == "message.send" {
			// A final refusal deletes the send's uploaded blob, as any
			// refused send does (§10.5.1); one held back keeps it.
			m.attRefusedSendBody(in.Body)
		}
		m.respondErrorBody(p, in, "", "limit", "", limitBody("storage", m.stateLimit(), -1), now)
	default:
		if m.msgID != "" {
			delete(m.st.SeenMsgIDs, m.msgID)
		}
		m.auditRef(now, "full", p.ID, in.ID)
	}
	return ack, true
}

// StateGateHasEntry reports whether the gate's table has an entry for a
// message of type typ from a sender of kind kind (a request, or not):
// TestStateGateCoversTheRegistry (vault and features/all).
func StateGateHasEntry(kind, typ string, req bool) bool {
	_, found := gateClassOf(kind, typ, false, req)
	return found
}
