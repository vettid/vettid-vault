package vault

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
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

// TellHold is one connection's telling for one of P's ended mailboxes and
// the dedupe after it (step 2 "Dedupe after the telling"): the mailbox,
// the last_msg_id it told (frozen when the telling is queued), the inner
// ids P processed from that mailbox above it, the telling's inner id
// (empty: owed, not yet queued, since Owed), Until (when the dedupe ends;
// zero: the telling has had no 201 yet) and TriedAt (the last attempt that
// may have reached the relay, the base of Until if none is accepted).
type TellHold struct {
	Mailbox   string    `json:"mailbox"`
	LastMsgID string    `json:"last_msg_id,omitempty"`
	Telling   string    `json:"telling,omitempty"`
	Owed      time.Time `json:"owed,omitzero"`
	IDs       []string  `json:"ids,omitempty"`
	Until     time.Time `json:"until,omitzero"`
	TriedAt   time.Time `json:"tried_at,omitzero"`
}

// noteAbove records, for the dedupe after the telling, the dedupe key of
// the durable message being handled under the msg_id it was collected as,
// while that msg_id is above the mailbox's last_msg_id (only those can be
// deposited again, step 2):
//   - before the telling is queued, in the mailbox's record (pruned as
//     last_msg_id passes it, advance, and when §8.2 forgets the key,
//     pruneAbove);
//   - after it (a batch already collected when the collects stopped, or
//     held back by the order of processing, is processed as usual, step 1),
//     straight into the sending connection's hold for that mailbox, against
//     the last_msg_id that was told.
func (m *Manager) noteAbove(key string) {
	if !m.relayRotation() || m.st == nil || m.msgID == "" {
		return
	}
	mb := m.collectedFrom()
	r := m.collectRec(mb)
	if r == nil {
		return
	}
	if r.Told {
		peerID, inner, ok := strings.Cut(key, "|")
		p := m.st.Connections[peerID]
		if !ok || p == nil {
			return
		}
		for i := range p.TellDedupe {
			h := &p.TellDedupe[i]
			if h.Mailbox == mb && (h.LastMsgID == "" || msgIDBefore(h.LastMsgID, m.msgID)) && !slices.Contains(h.IDs, inner) {
				h.IDs = append(h.IDs, inner)
				slices.Sort(h.IDs)
				m.dirty = true
			}
		}
		return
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
// is none; not on S1's list, so it waits for S2), service connections
// included, and each connection's hold with its dedupe of the ids
// processed from that mailbox above last_msg_id. A telling that cannot be
// queued now (suspended, no session yet) is owed and queued by a later
// tick (tellTick). The telling is then no longer due, so the old key can
// go (§3.4 "When the old key is deleted"). It is called in the run that
// records the stop, before that run's write (step 1 "The telling is queued
// no earlier than the second write": the callers are the second write and
// the stops after it).
func (m *Manager) queueTellings(now time.Time) {
	if !m.relayRotation() || m.st == nil {
		return
	}
	for i := range m.st.Relay.Old {
		o := &m.st.Relay.Old[i]
		if !o.Collect.TellingDue {
			continue
		}
		// The relay's msg_id in one form, upper case, as Q compares it (GC #21801).
		last := strings.ToUpper(o.Collect.LastMsgID)
		body, err := (&peerwire.MailboxClosed{Mailbox: o.Mailbox, LastMsgID: last}).Marshal()
		if err != nil {
			// A mailbox or last_msg_id that does not read: nothing is sent
			// (fail closed); the peers' pins end at step 6 instead.
			m.note(now, "telling_unsendable", "")
		}
		for _, id := range sortedPeerIDs(m.st.Connections) {
			p := m.st.Connections[id]
			if p == nil || p.Kind != KindConnection || err != nil {
				continue
			}
			h := TellHold{Mailbox: o.Mailbox, LastMsgID: last, IDs: aboveFor(&o.Collect, p.ID, m.st.SeenInner)}
			if h.Telling = m.sendTo(p, peerwire.TypeRelayMailboxClosed, json.RawMessage(body), now); h.Telling == "" {
				h.Owed = now.UTC()
				m.note(now, "telling_owed", p.ID)
			}
			p.TellDedupe = append(p.TellDedupe, h)
		}
		o.Collect.TellingDue, o.Collect.Told, o.Collect.Above = false, err == nil, nil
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

// tellTick (housekeeping) settles p's holds:
//   - an owed telling is queued once it can be; one still owed
//     TellDedupeWindow (76 days) after the stop that made it due ends: Q's
//     pin runs from its own follow, which can come later than the stop
//     (the lead's ruling GC #21801);
//   - one whose telling has left the outbox without a 201 runs 76 days
//     from its last attempt that may have reached the relay, or ends with
//     it if there was none;
//   - one past Until ends.
func (m *Manager) tellTick(p *Peer, now time.Time) {
	if len(p.TellDedupe) == 0 {
		return
	}
	keep := p.TellDedupe[:0]
	for _, h := range p.TellDedupe {
		if h.Telling == "" {
			if !now.Before(h.Owed.Add(TellDedupeWindow)) {
				m.auditRef(now, "telling_owed_ended", p.ID, h.Mailbox)
				m.dirty = true
				continue
			}
			if body, err := (&peerwire.MailboxClosed{Mailbox: h.Mailbox, LastMsgID: h.LastMsgID}).Marshal(); err == nil {
				h.Telling = m.sendTo(p, peerwire.TypeRelayMailboxClosed, json.RawMessage(body), now)
				m.dirty = m.dirty || h.Telling != ""
			}
			keep = append(keep, h) // owed: still deduped, as while it waits
			continue
		}
		if h.Until.IsZero() {
			if m.inOutbox(p.ID, h.Telling) {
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
// and ignored; a body that does not read is acked and audited
// (telling_malformed).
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
			m.outcomeProcessed(p.ID, e.MessageID)
			return true
		}
		if len(e.Inner) == 0 {
			m.keepUnconfirmed(p, &e, now) // a marker: told or audited, never deposited
			return true
		}
		if !e.Exp.IsZero() && !now.Before(e.Exp) {
			m.auditRef(now, "held_expired", p.ID, e.InnerID)
			m.resentSettled(p, e.InnerID)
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
	if k.Told == nil {
		k.Told = map[string]ToldMailbox{}
	}
	k.Told[c.Mailbox] = ToldMailbox{LastMsgID: c.LastMsgID, Cutoff: cutoff, At: now.UTC()}
	m.dirty = true
}

// redeposit queues kept entry e to p's current mailbox (step 5, "Deposits
// sent again"): sealed again under the current epoch, with the same inner
// id, a fresh ts and a new seq (its msg_id is above last_msg_id), within
// e.Cutoff. A message.attachment.deliver whose attachment still qualifies
// under §10.5.1 owes a fresh upload to p's current mailbox first, and goes
// with the new blob once it is made (uploadFirst); otherwise it goes
// without blob and expires_at, and P's missing is answered by attMissing.
// Until its 201 the kept entry has no mailbox, so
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
	if in.Type == TypeAttDeliver && !p.suspended() && p.RelayConflict == nil && hasAttachmentBlob(in.Body) &&
		m.uploadFirst(p, e, now) {
		e.Mailbox = ""
		m.auditRef(now, "redeposit_upload", p.ID, e.InnerID)
		return
	}
	if in.Type == TypeAttDeliver {
		if out, ok := withoutAttachmentBlob(in.Body); ok {
			wipeBytes(in.Body)
			in.Body = out
		}
	}
	in.TS, in.Seq = now.UTC(), 0
	id := ""
	// Toward a suspended connection (a rotation conflict, fork evidence, a
	// relay conflict) nothing is deposited: each entry is told or audited
	// now, as it could not be deposited within its cutoff (GC #21801 F7).
	if !p.suspended() && p.RelayConflict == nil {
		id = m.sealAndQueueWake(p, in, m.wakeClass(p, in.Type, in.Body))
	}
	e.Mailbox = ""
	if id == "" {
		// Nothing could be queued now (no epoch, suspended): told or
		// audited at once, as at the cutoff (it cannot be deposited).
		m.cutoffToldMsg(p, e.InnerID, e.Type, e.MessageID, e.Deleted, e.UnoTold, now)
		return
	}
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && (o.InnerID == id || heldID(o.Held) == id) {
			o.Cutoff, o.Tried, o.MessageID, o.KeepFirst = e.Cutoff, false, e.MessageID, e.First
			redepositMarks(o, e)
			if o.Resend {
				o.ResendTS, o.ResendExp = in.TS, in.Exp // (0.100.4 §8.3) a re-deposit of the resend: its fresh ts, its exp
			}
		}
	}
	m.auditRef(now, "redeposit", p.ID, e.InnerID)
}

// withoutAttachmentBlob is a message.attachment.deliver's body with its
// attachment's blob and expires_at taken out (the peer view of §10.5.1:
// {message_id, text?, sent_at, attachment: {blob, kind, size, width,
// height, thumb, expires_at}}), and true; for a body that does not read
// so, nil and false. The copies it decoded are wiped (the blob carries the
// blob's key).
func withoutAttachmentBlob(body json.RawMessage) (json.RawMessage, bool) {
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, false
	}
	defer func() {
		for _, v := range top {
			wipeBytes(v)
		}
	}()
	var att map[string]json.RawMessage
	if json.Unmarshal(top["attachment"], &att) != nil || att == nil {
		return nil, false
	}
	defer func() {
		for _, v := range att {
			wipeBytes(v)
		}
	}()
	for _, n := range []string{"blob", "expires_at"} {
		wipeBytes(att[n])
		delete(att, n)
	}
	a, err := json.Marshal(att)
	if err != nil {
		return nil, false
	}
	wipeBytes(top["attachment"]) // the old view, with the blob's key
	top["attachment"] = a
	out, err := json.Marshal(top)
	if err != nil {
		return nil, false
	}
	return out, true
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
		if _, ok := p.Keep.Deleted[e.MessageID]; ok && e.MessageID != "" {
			deleted = true // deleted after its kept entry left the keep
		}
	}
	if p == nil {
		return
	}
	// One told message.delivery_unconfirmed at a late deposit is not told
	// again (§8.3 "once per inner id").
	m.cutoffToldMsg(p, ref, typ, e.MessageID, deleted, e.Unconfirmed, now)
}

// cutoffTold tells or audits an entry that cannot be deposited again
// within its cutoff.
func (m *Manager) cutoffTold(p *Peer, ref, typ string, deleted bool, now time.Time) {
	m.cutoffToldMsg(p, ref, typ, "", deleted, false, now)
}

// cutoffToldMsg is cutoffTold for message msgID; quiet: told already (a
// late deposit's). (0.101.3 §8.3) A text message's outcome and notice are
// decided in one place (outcomeSettle).
func (m *Manager) cutoffToldMsg(p *Peer, ref, typ, msgID string, deleted, quiet bool, now time.Time) {
	m.auditRef(now, "undelivered_cutoff", p.ID, ref)
	k := KeptEntry{InnerID: ref, Type: typ, Deleted: deleted || quiet}
	var tell *outcomeNotice
	if keepTold(&k) {
		tell = m.tellFor(&OutboxEntry{PeerID: p.ID, Type: typ}, typ, NoticeUnconfirmed, ref)
	}
	if !deleted && msgID != "" && m.outcomeEndTell(&OutboxEntry{PeerID: p.ID, Type: typ, MessageID: msgID}, false, tell) {
		return
	}
	if tell != nil {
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
	m.endRedepositAs(p, id, "keep_deleted_ended", now)
	m.resentSettled(p, id) // the member's delete: no copy tells it (§8.3)
}

// endRedepositAs is endRedeposit audited as event.
func (m *Manager) endRedepositAs(p *Peer, id, event string, now time.Time) {
	if id == "" {
		return // (GC #21924 item 3) never every re-deposit of the peer
	}
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && redepositEntry(o) && (o.InnerID == id || heldID(o.Held) == id) {
			suite.Wipe(o.Held)
			o.Done, o.Held, o.Payload = true, nil, nil
			m.auditRef(now, event, p.ID, id)
			m.dirty = true
		}
	}
}

// deletedRedepositTicks (housekeeping) ends a deleted message's re-deposit
// still waiting 60 days after its first 201, its kept entry gone (step 3
// "A local delete"), audited only.
func (m *Manager) deletedRedepositTicks(now time.Time) {
	for _, o := range m.st.Outbox {
		if o.Done || !redepositEntry(o) || o.KeepFirst.IsZero() || now.Before(o.KeepFirst.Add(KeepWindow)) {
			continue
		}
		if p := m.peer(o.PeerID); p != nil && m.deletedRedeposit(p, o) {
			id := o.InnerID
			if id == "" {
				id = heldID(o.Held)
			}
			m.endRedeposit(p, id, now)
		}
	}
}

// deliverMessageID is the message_id of a message.deliver or
// message.attachment.deliver, recorded with its outbox entry; "" for any
// other type or a body that does not read.
func deliverMessageID(in *envelope.Inner) string {
	if !keptDeliver(in.Type) {
		return ""
	}
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return ""
	}
	id, _ := o.String("message_id")
	return id
}

// deletedRedeposit reports whether e is a re-deposit (step 5) of a message
// the member deleted locally: it stays out of the member's notice however
// it ends (§3.4.2 RK14 step 3, §8.3 "A local delete").
func (m *Manager) deletedRedeposit(p *Peer, e *OutboxEntry) bool {
	if !redepositEntry(e) || p == nil || p.Keep == nil {
		return false
	}
	if _, ok := p.Keep.Deleted[e.MessageID]; ok && e.MessageID != "" {
		return true
	}
	ref := e.InnerID
	if ref == "" {
		ref = heldID(e.Held)
	}
	for _, k := range p.Keep.Entries {
		if k.InnerID == ref && k.Deleted {
			return true
		}
	}
	return false
}

// uploadFirst is step 5's "Attachments" for kept message.attachment.deliver
// e: when §10.5.1's conditions for answering a missing hold (the attachment
// sending or failed unconfirmed, within missing_window, its blob stored,
// attachment_reoffers and peer_reuploads allowing one more), a fresh upload
// to P's current mailbox is owed first, and the message goes again with the
// new blob and expires_at once it is made (redepositAttachment). It reports
// whether it did so; otherwise the message goes without blob.
func (m *Manager) uploadFirst(p *Peer, e *KeptEntry, now time.Time) bool {
	if e.MessageID == "" || m.st.Attach == nil {
		return false
	}
	for _, a := range m.st.Attach.Entries {
		if a.Dir != DirOut || a.Conn != p.ID || a.Msg != e.MessageID || a.Erasing {
			continue
		}
		if a.Redeposit == e.InnerID {
			return true // already owed
		}
		sending := a.State == AttSending || a.State == AttFailed && a.Reason == ReasonUnconfirmed
		if !sending || !a.CW || now.Sub(a.SentAt) > attwire.MissingWindow || a.Reoffers >= m.attLim().Reoffers ||
			!m.redepositBudget(a, now) || a.Redeposit != "" {
			return false
		}
		if a.State == AttFailed {
			m.attSet(a, AttSending, "", now)
		}
		a.Owed, a.Redeposit, a.RedepositCutoff = true, e.InnerID, e.Cutoff
		a.NotBefore, a.Attempts, a.Stopped = time.Time{}, 0, false
		m.dirty = true
		m.attWake()
		return true
	}
	return false
}

// redepositBudget is attReuploadBudget with the uploads already owed for
// re-deposits to a's peer counted as made (GC #21960 item 1): one telling
// owes no more uploads than peer_reuploads allows; the rest go without
// blob at once.
func (m *Manager) redepositBudget(a *AttEntry, now time.Time) bool {
	at := m.st.attach()
	var n int
	var b int64
	at.Reuploads[a.Conn], n, b = pruneStamps(at.Reuploads[a.Conn], now)
	for _, o := range at.Entries {
		// (GC #22011 item 4) Every upload still to be made for the peer: a
		// re-deposit's, and one owed for its missing (running ones included).
		if o.Conn == a.Conn && (o.Redeposit != "" || o.Owed) && o != a {
			n++
			b += int64(o.Size)
		}
	}
	lim := m.attLim()
	return n < lim.PeerReuploads && b+int64(a.Size) <= lim.PeerReuploadBytes
}

// redepositAttachment deposits again attachment a's kept message to p with
// its attachment's view replaced by view (the fresh upload's blob and
// expires_at, or none): the same inner id, a fresh ts, its cutoff, first
// 201 and message_id (step 5, "Deposits sent again"). It returns the inner
// id, or "" when the kept message is gone (left the keep, deleted) or its
// cutoff has passed, audited.
func (m *Manager) redepositAttachment(p *Peer, a *AttEntry, view []byte, now time.Time) string {
	var k *KeptEntry
	if p.Keep != nil {
		for i := range p.Keep.Entries {
			if p.Keep.Entries[i].InnerID == a.Redeposit && len(p.Keep.Entries[i].Inner) > 0 {
				k = &p.Keep.Entries[i]
			}
		}
	}
	if k == nil {
		// Every path out of the keep ends the owed upload first
		// (keptLeaving), so this is not expected.
		m.auditRef(now, "redeposit_upload_gone", p.ID, a.Redeposit)
		return ""
	}
	return m.redepositKeptAtt(p, a, k, view, now)
}

// keptLeaving ends the upload owed for kept entry e as it leaves the keep
// (its window, the cap, its exp): an expired or deleted message is only
// audited (step 5, step 3 "A local delete"); otherwise the message goes
// now without blob and expires_at, while its inner is still kept, so it is
// never left neither deposited nor told.
func (m *Manager) keptLeaving(p *Peer, e *KeptEntry, now time.Time) {
	if m.st.Attach == nil || e.InnerID == "" {
		return
	}
	for _, a := range m.st.Attach.Entries {
		if a.Conn != p.ID || a.Redeposit != e.InnerID {
			continue
		}
		if e.Deleted || !e.Exp.IsZero() && !now.Before(e.Exp) {
			m.auditRef(now, "redeposit_upload_ended", p.ID, e.InnerID)
		} else {
			m.redepositKeptAtt(p, a, e, nil, now)
		}
		a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
		m.dirty = true
	}
}

// redepositKeptAtt is redepositAttachment for kept entry k.
func (m *Manager) redepositKeptAtt(p *Peer, a *AttEntry, k *KeptEntry, view []byte, now time.Time) string {
	if !a.RedepositCutoff.IsZero() && !now.Before(a.RedepositCutoff) || p.suspended() || p.RelayConflict != nil {
		m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now) // cannot be deposited within its cutoff
		return ""
	}
	in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
	if err != nil {
		m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now) // cannot be read back: as a marker
		return ""
	}
	defer wipeInner(in)
	var top map[string]json.RawMessage
	if json.Unmarshal(in.Body, &top) != nil {
		m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now)
		return ""
	}
	if view == nil {
		// Without the upload: the kept view with its blob and expires_at taken out.
		out, ok := withoutAttachmentBlob(in.Body)
		var stripped map[string]json.RawMessage
		if !ok || json.Unmarshal(out, &stripped) != nil {
			// No silent failure (GC #21960 item 7). Not reached by a test: a
			// kept inner that reads but whose attachment view does not; the
			// vault never keeps one (it made the body), so only corruption.
			wipeBytes(out)
			m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now)
			return ""
		}
		wipeBytes(out)
		view = stripped["attachment"]
		for n, v := range stripped {
			if n != "attachment" {
				wipeBytes(v)
			}
		}
	}
	wipeBytes(top["attachment"]) // the old view, with the ended blob's key
	top["attachment"] = view
	body, err := json.Marshal(top)
	for n, v := range top {
		if n != "attachment" {
			wipeBytes(v)
		}
	}
	if err != nil {
		// Not reached by a test: marshalling a map of raw JSON the vault just
		// read cannot fail short of memory; told all the same.
		m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now)
		return ""
	}
	wipeBytes(in.Body)
	in.Body, in.TS, in.Seq = body, now.UTC(), 0
	id := m.sealAndQueueWake(p, in, m.wakeClass(p, in.Type, in.Body))
	if id == "" {
		m.cutoffTold(p, k.InnerID, k.Type, k.Deleted || k.UnoTold, now)
		return ""
	}
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && (o.InnerID == id || heldID(o.Held) == id) {
			o.Cutoff, o.Tried, o.MessageID, o.KeepFirst = k.Cutoff, false, k.MessageID, k.First
			redepositMarks(o, k)
			if o.Resend {
				o.ResendTS, o.ResendExp = in.TS, in.Exp // (0.100.4 §8.3) a re-deposit of the resend: its fresh ts, its exp
			}
		}
	}
	m.auditRef(now, "redeposit", p.ID, k.InnerID)
	return id
}

// redepositWithoutUpload sends a's kept message again without blob and
// expires_at, its owed upload ended without one (step 5's "otherwise").
func (m *Manager) redepositWithoutUpload(a *AttEntry, now time.Time) {
	if p := m.peer(a.Conn); p != nil {
		m.redepositAttachment(p, a, nil, now)
	}
	a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
	m.dirty = true
}

// redepositUploadTicks (housekeeping) ends a re-deposit's owed upload
// still waiting at its cutoff (the budget, a token, a lock): the kept
// message is told (a member message) or audited, as at any cutoff.
func (m *Manager) redepositUploadTicks(now time.Time) {
	if m.st.Attach == nil {
		return
	}
	for _, a := range m.st.Attach.Entries {
		if a.Redeposit == "" || a.RedepositCutoff.IsZero() || now.Before(a.RedepositCutoff) {
			continue
		}
		if p := m.peer(a.Conn); p != nil {
			deleted := false
			if p.Keep != nil {
				_, deleted = p.Keep.Deleted[a.Msg]
				// (GC #22011 item 5) Or the kept entry's own mark.
				for _, k := range p.Keep.Entries {
					deleted = deleted || k.InnerID == a.Redeposit && (k.Deleted || k.UnoTold) // or told already
				}
			}
			m.cutoffTold(p, a.Redeposit, TypeAttDeliver, deleted, now)
		}
		a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
		m.dirty = true
	}
}

// hasAttachmentBlob reports whether a message.attachment.deliver body's
// attachment names a blob: step 5's upload is for one "whose blob was in
// the ended mailbox", never for one first sent without (after a quota).
func hasAttachmentBlob(body json.RawMessage) bool {
	var top struct {
		Attachment struct {
			Blob json.RawMessage `json:"blob"`
		} `json:"attachment"`
	}
	if json.Unmarshal(body, &top) != nil {
		return false
	}
	defer wipeBytes(top.Attachment.Blob)
	return len(top.Attachment.Blob) > 0 && string(top.Attachment.Blob) != "null"
}

// redepositMarks gives a re-deposit (step 5) of kept entry k the marks of
// 0.100.4 §8.3: a re-deposit of the notice resend is one too (a notice
// naming it ends the entry, case 10, and whatever ends it is told
// unconfirmed), and an entry already told unconfirmed is not told again.
func redepositMarks(o *OutboxEntry, k *KeptEntry) {
	o.Unconfirmed = o.Unconfirmed || k.UnoTold
	deps := keptDeposits(k)
	for i := len(deps) - 1; i >= 0; i-- {
		if deps[i].MsgID == k.MsgID {
			o.Resend = deps[i].Resend
			return
		}
	}
	if len(deps) > 0 {
		o.Resend = deps[len(deps)-1].Resend
	}
}
