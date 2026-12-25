package vault

import (
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (0.101.2): one admission point for everything that comes in, of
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
	"message.delete":             "a message gone answers not_found; a conversation deletes only what was there by the request's ts",
	"item.delete":                "deleting what is gone answers not_found",
	"feed.delete":                "deleting what is gone answers not_found",
	"location.history.delete":    "it deletes only points recorded by the request's ts",
	"connection.remove":          "a removed connection answers not_found",
	"device.unlink":              "an unlinked device answers not_found",
	"leash.grant.revoke":         "a revoked grant answers not_found",
	"vault.lock":                 "a locked vault does not take it",
	TypeOwnerCheck:               "it spends a UTK: a second run is refused utk_invalid",
	"pin.change":                 "it spends a UTK: a second run is refused utk_invalid",
	"credential.password.change": "it spends a UTK: a second run is refused utk_invalid",
	"credential.lock":            "it ends the unlock window: a second run ends nothing more",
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
	gateLater              // only what was taken in since the last write refuses: noAck, it comes again
	gateRefuse             // past the limit or the quarter: refused, nothing left
)

// stateGate is the one admission point (§7.5). It counts what it admits
// in the sender's part.
func (m *Manager) stateGate(p *Peer, in *envelope.Inner, raw []byte, req, answer bool) (v gateVerdict, class gateClass, convFull bool) {
	class = gateClassIn(p.Kind, in, answer, req) // no entry: gateNormal
	if class == gateWithdraw {
		class = gateKeep // gateIn has dropped one that matches nothing
	}
	n := m.stateInCost(raw)
	switch class {
	case gateRead:
		m.stateCharge(n)
		if !m.stateFits(0) {
			m.stateNoCache = true
		}
		return gateAdmit, class, false
	case gateKeep:
		// Within the quarter and the limit as any request; past them,
		// never in the reserve: its mark is one of the bounded keep marks.
		if ok, _, _ := m.stateRoomLater(p.ID, n); !ok {
			m.stateCharge(n)
			m.gateKeepPast = true // its mark is one of the bounded keep marks
			m.stateNoCache = true
		}
		m.stateTryWrite = true // a delete, a lock, the owner check, PIN, recovery: the write is tried at once
		return gateAdmit, class, false
	case gateReserve:
		ok, conv, later := m.stateRoomReserve(p.ID, n)
		switch {
		case ok:
			if p.Kind != KindConnection && !m.stateFits(0) {
				m.stateNoCache = true
			}
			if gateStateFrees(in.Type) {
				m.stateTryWrite = true
			}
			return gateAdmit, class, false
		case later:
			return gateLater, class, conv
		}
		return gateRefuse, class, conv
	}
	ok, conv, later := m.stateRoomLater(p.ID, n)
	switch {
	case ok:
		return gateAdmit, class, false
	case later:
		return gateLater, class, conv
	}
	return gateRefuse, class, conv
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

// withdrawMatches reports whether a contact's withdrawal names something a
// feature still holds for it (§7.5).
func (m *Manager) withdrawMatches(p *Peer, in *envelope.Inner, now time.Time) bool {
	s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), now: now, inner: in}
	for _, f := range m.features {
		if w, ok := f.(WithdrawMatcher); ok {
			if is, match := w.Withdraws(s, in.Type, in.Body); is {
				return match
			}
		}
	}
	return false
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
	class := gateClassIn(p.Kind, in, answer, req)
	ack := ackAfterFlush
	if eph {
		ack = ackNow
	}
	if class == gateWithdraw {
		if !m.withdrawMatches(p, in, now) && m.batchHeldBack[p.ID] && !eph {
			// What it withdraws may be the message held back before it:
			// it waits behind it, in order.
			if p.Kind == KindConnection {
				m.rateRefund(p.ID)
			}
			return noAck, true
		}
		if !m.withdrawMatches(p, in, now) {
			// §7.5: a withdrawal of nothing stored is dropped and leaves
			// nothing.
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID)
			}
			return ack, true
		}
		class = gateKeep
	}
	if m.batchHeldBack[p.ID] && !eph && class != gateKeep && class != gateRead {
		// §7.5: a message of this sender was held back in this batch: the
		// later ones wait behind it, in order.
		if p.Kind == KindConnection && !eph {
			m.rateRefund(p.ID)
		}
		return noAck, true
	}
	v, _, conv := m.stateGate(p, in, raw, req, answer)
	switch v {
	case gateAdmit:
		return 0, false
	case gateLater:
		if p.Kind == KindConnection && !eph {
			m.rateRefund(p.ID) // it comes again; its token was not used
		}
		if m.batchHeldBack == nil {
			m.batchHeldBack = map[string]bool{}
		}
		m.batchHeldBack[p.ID] = true
		return noAck, true
	}
	if m.stateBehind {
		// While writes fail, a drop is acked only after a write has
		// stored what it left (its audit row, a notice).
		ack = ackAfterFlush
	}
	switch {
	case p.Kind == KindConnection:
		if m.stateFull(p, in.ID, in.TS, conv, now) {
			return ackAfterFlush, true // a new notice: acked after the write that holds it
		}
	case req:
		if m.msgID != "" {
			delete(m.st.SeenMsgIDs, m.msgID) // refused: no mark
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
