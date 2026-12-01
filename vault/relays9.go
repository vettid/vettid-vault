package vault

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// RK14 steps 2 and 4 to 6: the telling, both sides (VAULT-MESSAGING
// §3.4.2 RK14 "The telling"). P, the vault whose old mailbox ended, sends
// each connection relay.mailbox.closed{mailbox, last_msg_id} and keeps the
// dedupe of what it processed from that mailbox above last_msg_id for 76
// days. Q, the vault that followed P away from that mailbox, deposits
// again what P never got and tells the member of what it could not.

// TellDedupeWindow is how long P keeps the dedupe of a mailbox's ids above
// its last_msg_id after the relay's 201 to a connection's telling (step 2:
// 76 days, real time, on P's own clock; not scaled).
const TellDedupeWindow = 76 * 24 * time.Hour

// TellHold is one connection's dedupe of the inner ids P processed from
// one of its ended mailboxes above that mailbox's last_msg_id (step 2
// "Dedupe after the telling"). Telling is the inner id of the
// relay.mailbox.closed sent to the connection for that mailbox; Until is
// when the dedupe ends (zero: the telling has had no 201 yet); TriedAt is
// the last attempt of the telling that may have reached the relay (no
// answer, or a 5xx), the base of Until if no attempt is ever accepted.
type TellHold struct {
	Mailbox string    `json:"mailbox"`
	Telling string    `json:"telling,omitempty"`
	IDs     []string  `json:"ids"`
	Until   time.Time `json:"until,omitzero"`
	TriedAt time.Time `json:"tried_at,omitzero"`
}

// noteAbove records, for the dedupe after the telling, the dedupe key of
// the durable message being handled under the msg_id it was collected as,
// in its mailbox's record, while that msg_id is above the mailbox's
// last_msg_id (only those can be deposited again, step 2). The record is
// pruned as last_msg_id passes it (advance) and when §8.2 forgets the key
// (pruneAbove).
func (m *Manager) noteAbove(key string) {
	if !m.relayRotation() || m.st == nil || m.msgID == "" {
		return
	}
	r := m.collectRec(m.collectedFrom())
	if r == nil || !r.Stopped.IsZero() {
		return // a mailbox no longer collected: nothing more is processed from it
	}
	if r.LastMsgID != "" && !msgIDBefore(r.LastMsgID, m.msgID) {
		return // at or below last_msg_id: never deposited again
	}
	if r.Above == nil {
		r.Above = map[string]string{}
	}
	r.Above[m.msgID] = key
	m.dirty = true
}

// pruneAbove drops from every mailbox record the keys §8.2 has forgotten:
// "It needs no id §8.2 has already forgotten" (step 2).
func (m *Manager) pruneAbove() {
	prune := func(r *MailboxCollect) {
		for id, key := range r.Above {
			if _, ok := m.st.SeenInner[key]; !ok {
				delete(r.Above, id)
				m.dirty = true
			}
		}
	}
	prune(&m.st.Relay.Collect)
	for i := range m.st.Relay.Old {
		prune(&m.st.Relay.Old[i].Collect)
	}
}

// queueTellings is step 2 for every old mailbox whose telling is due: one
// durable relay.mailbox.closed{mailbox, last_msg_id} to each connection,
// under its then-current epoch (held like any durable message while there
// is none; not on S1's list, so it waits for S2), and each connection's
// dedupe of the ids processed from that mailbox above last_msg_id. The
// telling is then no longer due, so the old key can go (§3.4 "When the old
// key is deleted"). It is called in the run that records the stop, before
// that run's write (step 1 "The telling is queued no earlier than the
// second write": the callers are the second write and the stops after it).
func (m *Manager) queueTellings(now time.Time) {
	if !m.relayRotation() || m.st == nil {
		return
	}
	for i := range m.st.Relay.Old {
		o := &m.st.Relay.Old[i]
		if !o.Collect.TellingDue {
			continue
		}
		body, err := (&peerwire.MailboxClosed{Mailbox: o.Mailbox, LastMsgID: o.Collect.LastMsgID}).Marshal()
		if err != nil {
			// A mailbox or last_msg_id that does not read: nothing is sent
			// (fail closed); the peers' pins end at step 6 instead.
			m.note(now, "telling_unsendable", "")
		}
		for _, id := range sortedPeerIDs(m.st.Connections) {
			p := m.st.Connections[id]
			if p == nil || p.Kind != KindConnection {
				continue
			}
			telling := ""
			if err == nil {
				telling = m.sendTo(p, peerwire.TypeRelayMailboxClosed, json.RawMessage(body), now)
			}
			if ids := aboveFor(&o.Collect, p.ID, m.st.SeenInner); len(ids) > 0 {
				h := TellHold{Mailbox: o.Mailbox, Telling: telling, IDs: ids}
				if telling == "" {
					// Nothing queued (no epoch can be made, suspended): no
					// attempt can reach the relay, so the dedupe ends with it
					// at the next tick, as step 2 says for a telling that
					// ends unsent.
					h.Telling = "-"
				}
				p.TellDedupe = append(p.TellDedupe, h)
			}
		}
		o.Collect.TellingDue, o.Collect.Above = false, nil
		m.dirty = true
	}
}

// aboveFor is the inner ids of r's record above last_msg_id that peer
// sent and §8.2 still remembers, sorted.
func aboveFor(r *MailboxCollect, peerID string, seen map[string]time.Time) []string {
	var ids []string
	for _, key := range r.Above {
		inner, ok := strings.CutPrefix(key, peerID+"|")
		if !ok {
			continue
		}
		if _, still := seen[key]; still {
			ids = append(ids, inner)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// tellingAttempt is a deposit attempt of a relay.mailbox.closed outbox
// entry e to p: accepted (201), the dedupe of its mailbox runs 76 days
// from now; with no answer or a 5xx (it may have reached the relay), the
// attempt's time is kept as the base if none is ever accepted.
func (m *Manager) tellingAttempt(p *Peer, e *OutboxEntry, accepted, mayHaveStored bool, now time.Time) {
	if p == nil || e.Type != peerwire.TypeRelayMailboxClosed || e.InnerID == "" {
		return
	}
	for i := range p.TellDedupe {
		h := &p.TellDedupe[i]
		if h.Telling != e.InnerID {
			continue
		}
		switch {
		case accepted:
			h.Until = now.UTC().Add(TellDedupeWindow)
		case mayHaveStored:
			h.TriedAt = now.UTC()
		}
		m.dirty = true
	}
}

// tellTick (housekeeping) settles p's dedupe holds: one whose telling has
// left the outbox without a 201 runs 76 days from its last attempt that
// may have reached the relay, or ends with it if there was none; one past
// Until ends.
func (m *Manager) tellTick(p *Peer, now time.Time) {
	if len(p.TellDedupe) == 0 {
		return
	}
	keep := p.TellDedupe[:0]
	for _, h := range p.TellDedupe {
		if h.Until.IsZero() {
			if h.Telling != "-" && m.inOutbox(p.ID, h.Telling) {
				keep = append(keep, h) // the telling still goes
				continue
			}
			if h.TriedAt.IsZero() {
				m.dirty = true
				continue // it ended with no attempt that may have reached the relay
			}
			h.Until = h.TriedAt.Add(TellDedupeWindow)
			m.dirty = true
		}
		if !now.Before(h.Until) {
			m.dirty = true
			continue
		}
		keep = append(keep, h)
	}
	p.TellDedupe = keep
	if len(p.TellDedupe) == 0 {
		p.TellDedupe = nil
	}
}

// tellDeduped reports whether inner id id from p is held by a dedupe
// after a telling of P's (step 2): a copy Q deposited again of a message
// P had processed.
func (m *Manager) tellDeduped(p *Peer, id string, now time.Time) bool {
	for _, h := range p.TellDedupe {
		if (h.Until.IsZero() || now.Before(h.Until)) && slices.Contains(h.IDs, id) {
			return true
		}
	}
	return false
}

// tellTicks runs tellTick for every connection, and prunes the records of
// ids above last_msg_id that §8.2 has forgotten.
func (m *Manager) tellTicks(now time.Time) {
	for _, id := range sortedPeerIDs(m.st.Connections) {
		if p := m.st.Connections[id]; p != nil {
			m.tellTick(p, now)
		}
	}
	if m.relayRotation() {
		m.pruneAbove()
	}
}

// --- Q: steps 4 to 6 ---

// hMailboxClosed is relay.mailbox.closed from a connection (step 4): with
// the rotation switch off, or from anything but a connection, it is acked
// and ignored, as a body that does not read (audited).
func (m *Manager) hMailboxClosed(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	p := s.peer
	if !m.opt.RelayKeyRotation || p == nil || p.Kind != KindConnection {
		return nil, nil
	}
	c, err := peerwire.ParseMailboxClosed(in.Body)
	if err != nil {
		m.auditRef(s.now, "telling_malformed", p.ID, in.ID)
		return nil, nil
	}
	m.tellingReceived(p, c, s.relayAt, s.now)
	return nil, nil
}

// tellingReceived is steps 4 and 5 for P's relay.mailbox.closed c,
// deposited at depositedAt (the relay's time; a zero or later time than
// the vault's clock is taken as now, so that a relay's value can never
// move a cutoff later):
//   - only for a mailbox Q has followed P away from (a pin), never P's
//     current one; otherwise acked and ignored (step 4);
//   - every pinned entry above last_msg_id (all with a null last_msg_id)
//     is deposited again to P's current mailbox, within its cutoff: the
//     telling's deposited_at plus KeepWindow, or the cutoff of the first
//     telling that covered it (step 5); an entry with no inner (the
//     marker of one that cannot be read back) is told (a member message)
//     or audited instead, never deposited; the rest are dropped;
//   - the mailbox's drop record is told if last_msg_id is below its
//     highest msg_id (step 3 "When it tells"), and the pin ends.
func (m *Manager) tellingReceived(p *Peer, c *peerwire.MailboxClosed, depositedAt, now time.Time) {
	k := p.Keep
	if c.Mailbox == p.Relay.Mailbox || k == nil {
		m.audit(now, "telling_ignored", p.ID)
		return
	}
	if _, pinned := k.Pins[c.Mailbox]; !pinned {
		m.audit(now, "telling_ignored", p.ID)
		return
	}
	base := depositedAt
	if base.IsZero() || base.After(now) {
		base = now
	}
	cutoff := base.UTC().Add(KeepWindow)
	above := func(msgID string) bool { return c.LastMsgID == "" || msgIDBefore(c.LastMsgID, msgID) }
	k.Entries = slices.DeleteFunc(k.Entries, func(e KeptEntry) bool {
		if e.Mailbox != c.Mailbox {
			return false
		}
		if !above(e.MsgID) {
			wipeBytes(e.Inner) // P processed it: dropped
			return true
		}
		if len(e.Inner) == 0 {
			m.keepUnconfirmed(p, &e, now) // a marker: told or audited, never deposited
			return true
		}
		if !e.Exp.IsZero() && !now.Before(e.Exp) {
			m.auditRef(now, "held_expired", p.ID, e.InnerID)
			wipeBytes(e.Inner)
			return true
		}
		return false
	})
	for i := range k.Entries {
		e := &k.Entries[i]
		if e.Mailbox != c.Mailbox {
			continue
		}
		if e.Cutoff.IsZero() {
			e.Cutoff = cutoff // the first telling that covered it: never moved after
		}
		m.redeposit(p, e, now)
	}
	k.Dropped = slices.DeleteFunc(k.Dropped, func(r KeepDropRecord) bool {
		if r.Mailbox != c.Mailbox {
			return false
		}
		if above(r.MaxMsgID) {
			m.keepRecordUnconfirmed(p, &r, now)
		}
		return true
	})
	delete(k.Pins, c.Mailbox)
	m.dirty = true
}

// redeposit queues kept entry e to p's current mailbox (step 5, "Deposits
// sent again"): sealed again under the current epoch, with the same inner
// id, a fresh ts and a new seq (its msg_id is above last_msg_id), within
// e.Cutoff. A message.attachment.deliver goes without blob and expires_at
// (the blob was in the ended mailbox; P's missing is then answered by
// attMissing, §10.5.1; the fresh upload first is PR 9b, before the
// switch-on, GC #21717). Until its 201 the kept entry has no mailbox, so
// no pin takes it; the 201 keeps it again (keepAdd), with its first 201
// and its cutoff.
func (m *Manager) redeposit(p *Peer, e *KeptEntry, now time.Time) {
	in, err := envelope.ParseInner(e.Inner, envelope.ModeSealed)
	if err != nil {
		m.keepUnconfirmed(p, e, now) // cannot be read back: told or audited, as a marker
		e.Mailbox = ""
		return
	}
	defer wipeInner(in)
	if in.Type == TypeAttDeliver {
		in.Body = withoutMembers(in.Body, "blob", "expires_at")
	}
	in.TS, in.Seq = now.UTC(), 0
	id := m.sealAndQueueWake(p, in, m.wakeClass(p, in.Type, in.Body))
	e.Mailbox = ""
	if id == "" {
		// Nothing could be queued now (no epoch, suspended): told or
		// audited at once, as at the cutoff (it cannot be deposited).
		m.cutoffTold(p, e.InnerID, e.Type, e.Deleted, now)
		return
	}
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && (o.InnerID == id || heldID(o.Held) == id) {
			o.Cutoff, o.Tried = e.Cutoff, false
		}
	}
	m.auditRef(now, "redeposit", p.ID, e.InnerID)
}

// withoutMembers is JSON object body without the named members; a body
// that is not an object is returned as it is.
func withoutMembers(body json.RawMessage, names ...string) json.RawMessage {
	var o map[string]json.RawMessage
	if json.Unmarshal(body, &o) != nil {
		return body
	}
	for _, n := range names {
		delete(o, n)
	}
	out, err := json.Marshal(o)
	if err != nil {
		return body
	}
	return out
}

// cutoffEnded ends outbox entry e at its cutoff (step 5 "The cutoff binds
// every attempt"): no attempt is made after it, whatever the entry waits
// for; it is told message.delivery_unconfirmed (a member message, not a
// receipt or attachment status, not deleted locally) or audited.
func (m *Manager) cutoffEnded(e *OutboxEntry, now time.Time) {
	ref := e.InnerID
	if ref == "" {
		ref = heldID(e.Held)
	}
	typ := m.entryType(e)
	suite.Wipe(e.Held)
	e.Done, e.Held, e.Payload = true, nil, nil
	m.dirty = true
	p := m.peer(e.PeerID)
	deleted := false
	if p != nil && p.Keep != nil {
		for _, k := range p.Keep.Entries {
			if k.InnerID == ref && k.Deleted {
				deleted = true
			}
		}
	}
	if p == nil {
		return
	}
	m.cutoffTold(p, ref, typ, deleted, now)
}

// cutoffTold tells or audits an entry that cannot be deposited again
// within its cutoff.
func (m *Manager) cutoffTold(p *Peer, ref, typ string, deleted bool, now time.Time) {
	m.auditRef(now, "undelivered_cutoff", p.ID, ref)
	k := KeptEntry{InnerID: ref, Type: typ, Deleted: deleted}
	if keepTold(&k) {
		m.notice(&OutboxEntry{PeerID: p.ID, Type: typ}, typ, NoticeUnconfirmed, ref, now)
	}
}

// cutoffTicks (housekeeping) ends every waiting entry past its cutoff:
// held, waiting for a token, behind a demotion or a lock.
func (m *Manager) cutoffTicks(now time.Time) {
	for _, e := range m.st.Outbox {
		if !e.Done && !e.Cutoff.IsZero() && !now.Before(e.Cutoff) {
			m.cutoffEnded(e, now)
		}
	}
}

// endRedeposit ends p's re-deposit of inner id id still waiting in the
// outbox, audited only (a deleted message leaving the keep).
func (m *Manager) endRedeposit(p *Peer, id string, now time.Time) {
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && !o.Cutoff.IsZero() && (o.InnerID == id || heldID(o.Held) == id) {
			suite.Wipe(o.Held)
			o.Done, o.Held, o.Payload = true, nil, nil
			m.auditRef(now, "keep_deleted_ended", p.ID, id)
			m.dirty = true
		}
	}
}
