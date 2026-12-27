package vault

import (
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// RK14 step 3: Q keeps its recent deposits (VAULT-MESSAGING §3.4.2 RK14
// "The telling" step 3, step 6, §8.3 "A local delete"). Since 0.100.4 the
// keep also serves §8.3 "Told when it cannot be opened", which needs no
// relay-key rotation, so it covers every connection (keepApplies); what a
// follow does with it (pins, the telling, re-deposits) stays only with
// Options.RelayKeyRotation toward a peer that advertises relay_follow (as
// the hold, holdApplies; the lead's reading, GC #20134 (C)). The telling
// itself (steps 2, 4 and 5) is relays9.go.

const (
	// KeepWindow is how long an accepted deposit is kept after its 201,
	// and how long a pin lasts after the follow (60 days, real time: it
	// covers the relay's handling of the peer's old mailbox, not scaled).
	KeepWindow = 60 * 24 * time.Hour
	// KeepEntries and KeepBytes are the cap per peer (keep_entries,
	// keep_bytes, §7.3): sizes, not scaled.
	KeepEntries = 2000
	KeepBytes   = 8 << 20
)

// RelayKeep is Peer.Keep: the kept deposits to a peer, the records of
// those dropped at the cap, and the pins of the mailboxes the vault has
// followed the peer away from.
type RelayKeep struct {
	Entries []KeptEntry          `json:"entries,omitempty"`
	Dropped []KeepDropRecord     `json:"dropped,omitempty"`
	Pins    map[string]time.Time `json:"pins,omitempty"` // mailbox → the follow away from it
	// Deleted are the messaging message_ids the member deleted locally,
	// with the time: one deleted before its deposit's 201 is kept as
	// deleted when the 201 comes. Dropped after KeepWindow.
	Deleted map[string]time.Time `json:"deleted,omitempty"`
	// Told are the mailboxes P has told (relay.mailbox.closed, step 5),
	// kept KeepWindow: a 201 still to come at one of them is judged
	// against its last_msg_id, never pinned again.
	Told map[string]ToldMailbox `json:"told,omitempty"`
}

// ToldMailbox is a mailbox P told: its last_msg_id, the cutoff its
// telling set, and when it came.
type ToldMailbox struct {
	LastMsgID string    `json:"last_msg_id,omitempty"`
	Cutoff    time.Time `json:"cutoff"`
	At        time.Time `json:"at"`
}

// KeptEntry is one kept deposit: its inner message (sealed-mode JSON, no
// seq), to be sealed again under the current epoch, with its inner id,
// the relay's msg_id and the time of its 201 (First: the first 201, which
// a re-deposit does not move), the mailbox it went to, its type, its exp,
// the messaging message_id of a message.deliver or
// message.attachment.deliver (for its receipts and a local delete), and
// whether the member deleted it locally.
type KeptEntry struct {
	InnerID   string    `json:"inner_id"`
	MsgID     string    `json:"msg_id"`
	At        time.Time `json:"at"`
	First     time.Time `json:"first"`
	Mailbox   string    `json:"mailbox"`
	Type      string    `json:"type"`
	Inner     []byte    `json:"inner"`
	Exp       time.Time `json:"exp,omitzero"`
	MessageID string    `json:"message_id,omitempty"`
	Deleted   bool      `json:"deleted,omitempty"`
	// Cutoff is the cutoff of the first telling that covered the entry
	// (step 5): a re-deposit keeps it, and a later telling does not move it.
	Cutoff time.Time `json:"cutoff,omitzero"`
	// (0.100.4 §8.3 "Told when it cannot be opened") Deposits are the
	// entry's deposits the relay accepted, each with its mailbox and epoch;
	// ResendUsed: its one notice resend is used; UnoTold: the member was
	// told it may not have been delivered.
	Deposits   []KeptDeposit `json:"deposits,omitempty"`
	ResendUsed bool          `json:"resend_used,omitempty"`
	UnoTold    bool          `json:"uno_told,omitempty"`
}

// KeepDropRecord is the record of a mailbox's member messages dropped at
// the cap: their count, the highest msg_id among them, the inner id of
// the first counted (the notice's ref), and the end of the last one's
// window.
type KeepDropRecord struct {
	Mailbox  string    `json:"mailbox"`
	Count    int       `json:"count"`
	MaxMsgID string    `json:"max_msg_id"`
	Ref      string    `json:"ref"`
	Until    time.Time `json:"until"`
	// Reserved (0.100.4 §8.3) are the inner ids of the dropped messages
	// whose resend was reserved: not in Count, each told under the rule of
	// one telling per inner id (resentNotice), so that the record and the
	// resend, settled in either order, tell such a message once.
	Reserved []string `json:"reserved,omitempty"`
}

// notKeptTypes are the durable types not kept, each with its own recovery
// (step 3 "Not kept").
var notKeptTypes = map[string]bool{
	peerwire.TypeTokenIssued:        true,
	"relay.token.refresh":           true,
	"identity.rotate":               true,
	peerwire.TypeRelayAddressUpdate: true,
	peerwire.TypeConnectionRemoved:  true,
	"connection.declined":           true,
	"sync.since":                    true,
	unopenedType:                    true, // 0.100.4 §8.3: not kept for the telling
}

// keepReceiptTypes are kept for re-deposit but audited only, never told,
// and the first dropped at the cap.
func keepReceiptType(typ string) bool { return typ == "message.receipt" || typ == TypeAttStatus }

// keptDeliver reports whether typ carries a messaging message_id that its
// receipts and a local delete name.
func keptDeliver(typ string) bool { return typ == "message.deliver" || typ == TypeAttDeliver }

// keepable reports whether outbox entry e, of inner type typ, is kept.
func keepable(e *OutboxEntry, typ string) bool {
	return keepableEntry(e) && !notKeptTypes[typ]
}

// keepableEntry is keepable's check of the entry alone, before its inner
// is read: a handshake message, an hs.confirm, an ephemeral or in-memory
// call message and a quota refresh are never kept.
func keepableEntry(e *OutboxEntry) bool {
	return e.Op == OpDeposit && !e.Handshake && !e.Confirm && !e.Ephemeral && !e.CallHeld && !e.QuotaRefresh && e.PeerID != ""
}

// keepTold reports whether a kept entry is told (a member message, not a
// receipt or attachment status, not deleted) rather than audited.
func keepTold(k *KeptEntry) bool {
	// (0.100.4 §8.3) An entry already told delivery_unconfirmed (UnoTold)
	// is not told again, once per inner id.
	return !k.Deleted && !k.UnoTold && !keepReceiptType(k.Type) && memberMessage(&OutboxEntry{}, k.Type)
}

// keepDeposit keeps outbox entry e to p after the relay accepted it (201)
// as msgID: its inner message, read back with the current epoch's send
// key. One kept already (a deposit retried) takes the new msg_id and 201
// and keeps its first.
func (m *Manager) keepDeposit(p *Peer, e *OutboxEntry, msgID string, now time.Time) {
	if !keepApplies(p) || len(e.Payload) == 0 || !keepableEntry(e) {
		return
	}
	if envelope.ValidULID(strings.ToUpper(msgID)) {
		msgID = strings.ToUpper(msgID) // one form, so that msg_ids order as strings (step 5)
	}
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil {
		return
	}
	env, err := envelope.Parse(e.Payload)
	if err != nil {
		return
	}
	if env.Mode() != envelope.ModeSession {
		return // not a session message (a sealed-mode first contact): not kept
	}
	in, err := kr.Current().OpenSent(env)
	if err != nil {
		// Sealed under an epoch a key change left it on (reholdAt leaves
		// such an entry as it is): its inner cannot be read back, so it
		// cannot be deposited again. A marker is kept instead (its inner id,
		// msg_id and type, no inner), so that step 6 can still tell the
		// member it may not have been delivered.
		m.note(now, "keep_unreadable", p.ID)
		if e.InnerID == "" {
			// No inner id to tell it by, nor to keep it apart from
			// another marker: audited only.
			m.note(now, "keep_unreadable_no_id", p.ID)
			return
		}
		if e.Type != "" && keepable(e, e.Type) {
			m.keepAdd(p, KeptEntry{InnerID: e.InnerID, MsgID: msgID, At: now.UTC(), First: firstOf(e, now), Mailbox: e.Mailbox, Type: e.Type,
				MessageID: e.MessageID, Cutoff: e.Cutoff, Deposits: []KeptDeposit{{MsgID: msgID, Mailbox: e.Mailbox, Resend: e.Resend}},
				ResendUsed: e.Resend, UnoTold: e.Unconfirmed}, e, now)
		}
		return
	}
	// Wiped directly, not through wipeInner's test hook: this runs on every
	// accepted deposit, also from the attachment runner's background drain.
	defer in.Wipe()
	if te := m.registry[in.Type]; !keepable(e, in.Type) || te != nil && te.spec.Ephemeral {
		return
	}
	in.Seq, in.Features = 0, nil
	j, err := marshalHeld(in)
	if err != nil {
		return
	}
	ep := kr.Current().ID()
	k := KeptEntry{InnerID: in.ID, MsgID: msgID, At: now.UTC(), First: firstOf(e, now), Mailbox: e.Mailbox, Type: in.Type, Inner: j, Exp: in.Exp, Cutoff: e.Cutoff,
		Deposits:   []KeptDeposit{{MsgID: msgID, Mailbox: e.Mailbox, Epoch: slices.Clone(ep[:]), Resend: e.Resend}},
		ResendUsed: e.Resend, UnoTold: e.Unconfirmed}
	if keptDeliver(in.Type) {
		if o, err := strictjson.ParseObject(in.Body); err == nil {
			k.MessageID, _ = o.String("message_id")
		}
	}
	m.keepAdd(p, k, e, now)
}

// keepAdd adds kept entry k (of outbox entry e) to p's keep: one kept
// already (a deposit retried) takes the new msg_id and 201 and keeps its
// first and whether it was deleted; then the cap.
func (m *Manager) keepAdd(p *Peer, k KeptEntry, e *OutboxEntry, now time.Time) {
	if p.Keep == nil {
		p.Keep = &RelayKeep{}
	}
	if mk, ok := p.Resent[k.InnerID]; ok && k.InnerID != "" {
		// (0.100.4 §8.3) The inner id's marks, whichever copy this is.
		k.ResendUsed, k.UnoTold = true, k.UnoTold || mk.Told
	}
	if _, ok := p.Keep.Deleted[k.MessageID]; ok && k.MessageID != "" {
		k.Deleted = true // deleted locally before its 201
	}
	if t, told := p.Keep.Told[e.Mailbox]; told && e.Mailbox != p.Relay.Mailbox {
		// A 201 still to come at a mailbox P has already told (step 5):
		// judged against its last_msg_id at once, never pinned again. One
		// kept already (a re-deposit's entry, waiting with no mailbox)
		// gives its first 201, its delete and its cutoff, and is replaced.
		if i := slices.IndexFunc(p.Keep.Entries, func(x KeptEntry) bool { return x.InnerID == k.InnerID && k.InnerID != "" }); i >= 0 {
			k = keepReplacing(p.Keep.Entries[i], k)
			p.Keep.Entries = slices.Delete(p.Keep.Entries, i, i+1)
			m.dirty = true
		}
		if t.LastMsgID != "" && !msgIDBefore(t.LastMsgID, k.MsgID) {
			wipeBytes(k.Inner) // P processed it
			return
		}
		if k.Cutoff.IsZero() {
			k.Cutoff = t.Cutoff
		}
		k.Mailbox = e.Mailbox
		p.Keep.Entries = append(p.Keep.Entries, k)
		m.dirty = true
		last := &p.Keep.Entries[len(p.Keep.Entries)-1]
		if len(last.Inner) == 0 {
			m.keepUnconfirmed(p, last, now)
			p.Keep.Entries = p.Keep.Entries[:len(p.Keep.Entries)-1]
			return
		}
		m.redeposit(p, last, now)
		m.keepCap(p, now)
		return
	}
	if e.Mailbox != p.Relay.Mailbox && m.holdApplies(p) {
		// A 201 at a mailbox the vault has since followed the peer away
		// from: pinned from that follow (only with the hold, as keepPin).
		m.pinMailbox(p, e.Mailbox, m.followedAt(p, e.Mailbox, now))
	}
	if i := slices.IndexFunc(p.Keep.Entries, func(x KeptEntry) bool { return x.InnerID == k.InnerID && k.InnerID != "" }); i >= 0 {
		p.Keep.Entries[i] = keepReplacing(p.Keep.Entries[i], k)
	} else {
		p.Keep.Entries = append(p.Keep.Entries, k)
	}
	m.dirty = true
	m.keepCap(p, now)
}

// keepReplacing is new entry k for the same inner id as kept entry old (a
// re-deposit's 201): it takes old's first 201, its delete and its cutoff
// (its first telling's cutoff stays), and, when k's inner could not be
// read back, old's readable inner and message_id, never a marker for a
// readable entry (GC #21857 item 5). The inner not kept is wiped.
func keepReplacing(old, k KeptEntry) KeptEntry {
	k.First, k.Deleted = old.First, old.Deleted || k.Deleted
	k.ResendUsed, k.UnoTold = old.ResendUsed || k.ResendUsed, old.UnoTold || k.UnoTold // (0.100.4) the entry's marks
	k.Deposits = append(slices.Clone(keptDeposits(&old)), k.Deposits...)
	if !old.Cutoff.IsZero() {
		k.Cutoff = old.Cutoff
	}
	if len(k.Inner) == 0 && len(old.Inner) > 0 {
		k.Inner, old.Inner = old.Inner, nil
		if k.MessageID == "" {
			k.MessageID = old.MessageID
		}
		if k.Exp.IsZero() {
			k.Exp = old.Exp // the readable entry's exp still bounds it (GC #21924 item 1)
		}
		if k.Type == "" {
			k.Type = old.Type
		}
	}
	wipeBytes(old.Inner)
	return k
}

// firstOf is the first 201 of the deposit e is: a re-deposit carries its
// entry's (step 3 "A local delete": a re-deposit's 201 does not extend
// the 60 days), any other deposit is its own first.
func firstOf(e *OutboxEntry, now time.Time) time.Time {
	if !e.KeepFirst.IsZero() {
		return e.KeepFirst
	}
	return now.UTC()
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// keepCap enforces the cap on p's keep: past it, the oldest receipts and
// attachment statuses go first, then the oldest of the rest. A dropped
// member message that is told is recorded per mailbox; anything else is
// audited at the drop.
func (m *Manager) keepCap(p *Peer, now time.Time) {
	k := p.Keep
	size := 0
	for _, e := range k.Entries {
		size += keptSize(&e)
	}
	for len(k.Entries) > KeepEntries || size > KeepBytes {
		i := slices.IndexFunc(k.Entries, func(x KeptEntry) bool { return keepReceiptType(x.Type) })
		if i < 0 {
			i = 0
		}
		e := k.Entries[i]
		size -= keptSize(&e)
		m.keepDrop(p, &e, now)
		wipeBytes(e.Inner)
		k.Entries = slices.Delete(k.Entries, i, i+1)
		m.dirty = true
	}
}

// keptSize is what kept entry e counts toward keep_bytes: its inner, and
// (0.100.4 §8.3) the record of its deposits.
func keptSize(e *KeptEntry) int {
	n := len(e.Inner)
	for _, d := range e.Deposits {
		n += len(d.MsgID) + len(d.Mailbox) + len(d.Epoch)
	}
	return n
}

// keepDrop records or audits a kept entry dropped at the cap.
func (m *Manager) keepDrop(p *Peer, e *KeptEntry, now time.Time) {
	m.keptLeaving(p, e, now) // an upload still owed for it ends: deposited now, or audited
	if e.Deleted {
		m.endRedeposit(p, e.InnerID, now) // a deleted message leaving the keep takes its re-deposit with it
	}
	if e.Mailbox == "" {
		// Its re-deposit is on its way (step 5), with its cutoff: that
		// carries it, so no record is made for it.
		m.auditRef(now, "keep_dropped", p.ID, e.InnerID)
		return
	}
	if !keepTold(e) {
		m.auditRef(now, "keep_dropped", p.ID, e.InnerID)
		return
	}
	k := p.Keep
	i := slices.IndexFunc(k.Dropped, func(r KeepDropRecord) bool { return r.Mailbox == e.Mailbox })
	if i < 0 {
		k.Dropped = append(k.Dropped, KeepDropRecord{Mailbox: e.Mailbox})
		i = len(k.Dropped) - 1
	}
	r := &k.Dropped[i]
	if r.Ref == "" {
		r.Ref = e.InnerID // the batch's ref: its first dropped message, whichever kind (§3.4.2 RK14 step 3)
	}
	if _, reserved := p.Resent[e.InnerID]; reserved && e.InnerID != "" {
		if !slices.Contains(r.Reserved, e.InnerID) {
			r.Reserved = append(r.Reserved, e.InnerID)
		}
	} else {
		r.Count++
	}
	if e.MsgID > r.MaxMsgID {
		r.MaxMsgID = e.MsgID
	}
	if end := e.At.Add(KeepWindow); end.After(r.Until) {
		r.Until = end
	}
}

// keepReceipt is a message.receipt from p: a delivered or read receipt
// ends the keep of the message.deliver or message.attachment.deliver it
// names.
func (m *Manager) keepReceipt(p *Peer, body []byte) {
	if p == nil {
		return
	}
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return
	}
	id, err1 := o.String("message_id")
	kind, err2 := o.String("receipt")
	if err1 != nil || err2 != nil || id == "" || kind != "delivered" && kind != "read" {
		return
	}
	m.endKeptCopies(p, id, "redeposit_receipt_ended", m.now())
}

// endKeptCopies ends p's kept copies of the message message_id, a
// re-deposit or resend of it still waiting and an upload owed for such a
// re-deposit, silently (audited as audit): the contact has the message
// (a delivered or read receipt), or refused it for room (0.101.4).
func (m *Manager) endKeptCopies(p *Peer, id, audit string, now time.Time) {
	if p.Keep != nil {
		m.keepRemove(p, func(e *KeptEntry) bool {
			if keptDeliver(e.Type) && e.MessageID == id {
				m.resentSettled(p, e.InnerID) // delivered or read: no copy tells it (§8.3)
				return true
			}
			return false
		})
	}
	// A re-deposit or resend still waiting ends whether or not anything is
	// kept for p any longer (the keep empties at housekeeping once a
	// notice took its last entry: the resend waits on). (GC #21857 item 1) P has the message: a re-deposit of it still
	// waiting ends too, silently (audited), never told at its cutoff.
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && redepositEntry(o) && o.MessageID == id {
			m.endRedepositAs(p, o.InnerID, audit, now)
			m.resentSettled(p, o.InnerID) // delivered or read: no copy tells it (§8.3)
		}
	}
	// (PR 9b) An upload owed for such a re-deposit is no longer owed.
	if m.st.Attach != nil {
		for _, a := range m.st.Attach.Entries {
			if a.Conn == p.ID && a.Msg == id && a.Redeposit != "" {
				m.auditRef(now, audit, p.ID, a.Redeposit)
				a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
				m.dirty = true
			}
		}
	}
}

// keepRemove ends the keep of p's entries for which match holds, silently.
func (m *Manager) keepRemove(p *Peer, match func(*KeptEntry) bool) {
	k := p.Keep
	n := len(k.Entries)
	k.Entries = slices.DeleteFunc(k.Entries, func(e KeptEntry) bool {
		if match(&e) {
			wipeBytes(e.Inner)
			return true
		}
		return false
	})
	if len(k.Entries) != n {
		m.dirty = true
	}
}

// deletedSettled marks the inner id of each copy of the message message_id
// the vault still holds for p (a kept entry, a re-deposit or resend still
// waiting) settled: once deleted, no copy and no drop record tells it,
// whichever ends last (§8.3 "A local delete").
func (m *Manager) deletedSettled(p *Peer, messageID string) {
	if p.Keep != nil {
		for _, e := range p.Keep.Entries {
			if keptDeliver(e.Type) && e.MessageID == messageID {
				m.resentSettled(p, e.InnerID)
			}
		}
	}
	for _, o := range m.st.Outbox {
		if !o.Done && o.PeerID == p.ID && o.MessageID == messageID {
			id := o.InnerID
			if id == "" {
				id = heldID(o.Held)
			}
			m.resentSettled(p, id)
		}
	}
}

// keepDeleted is the member's local delete of the message message_id to
// connection conn (§8.3 "A local delete"): its kept entries stay, to be
// deposited again if needed, but are audited only, never told.
func (m *Manager) keepDeleted(conn, messageID string) {
	p := m.st.Connections[conn]
	if p == nil || messageID == "" {
		return
	}
	m.deletedSettled(p, messageID)
	if keepApplies(p) {
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		if p.Keep.Deleted == nil {
			p.Keep.Deleted = map[string]time.Time{}
		}
		p.Keep.Deleted[messageID] = m.now().UTC() // for a 201 still to come
		m.dirty = true
	}
	if p.Keep == nil {
		return // whatever the switch says now, kept entries are marked below
	}
	found := false
	for i := range p.Keep.Entries {
		if e := &p.Keep.Entries[i]; keptDeliver(e.Type) && e.MessageID == messageID {
			found = true
			if !e.Deleted {
				e.Deleted, m.dirty = true, true
			}
		}
	}
	if !found {
		// Its kept entry has left the keep: a re-deposit still waiting goes
		// on until 60 days after its first 201 (KeepFirst), as its entry
		// would have, and ends then (deletedRedepositTicks); one past that,
		// or with no first 201 recorded, ends now, so that a deleted
		// message's content never outlives its bound (step 3 "A local
		// delete").
		now := m.now()
		for _, o := range m.st.Outbox {
			if !o.Done && o.PeerID == p.ID && redepositEntry(o) && o.MessageID == messageID &&
				(o.KeepFirst.IsZero() || !now.Before(o.KeepFirst.Add(KeepWindow)) ||
					!m.holdApplies(p) && !o.Resend) { // (0.100.4) a resend needs no hold: it goes on
				m.endRedeposit(p, o.InnerID, now)
			}
		}
	}
}

// keepPin pins p's kept entries for every mailbox the vault has followed p
// away from (all but its current one), at a follow (rule U or RK8): they
// are kept until P's relay.mailbox.closed for that mailbox or KeepWindow
// after the follow. The drop record of such a mailbox is pinned with it.
// The mailboxes this follow passed are pinned at now (the vault's clock)
// even with nothing kept for them yet, so that a 201 still to come at one
// of them joins this pin and never reads the relay's time.
func (m *Manager) keepPin(p *Peer, passed []string, now time.Time) {
	if !m.holdApplies(p) {
		// (0.100.4) Kept without rotation too, for §8.3; but a pin is the
		// follow's, and without the hold no telling ends one: none is made.
		return
	}
	if p.Keep == nil {
		p.Keep = &RelayKeep{}
	}
	for _, mb := range passed {
		m.pinMailbox(p, mb, now)
	}
	k := p.Keep
	for _, e := range k.Entries {
		m.pinMailbox(p, e.Mailbox, now)
	}
	for _, r := range k.Dropped {
		m.pinMailbox(p, r.Mailbox, now)
	}
}

func (m *Manager) pinMailbox(p *Peer, mb string, now time.Time) {
	if mb == p.Relay.Mailbox || mb == "" {
		return
	}
	k := p.Keep
	if _, ok := k.Pins[mb]; ok {
		return
	}
	if k.Pins == nil {
		k.Pins = map[string]time.Time{}
	}
	k.Pins[mb] = now.UTC()
	m.dirty = true
}

// keepTick (housekeeping) ends what leaves p's keep:
//   - an entry whose exp passed: audited drop.held_expired if pinned,
//     else silently;
//   - an entry not pinned at the end of its window (KeepWindow after its
//     first 201), silently, and a deleted one then even if pinned;
//   - at a pin's end (KeepWindow after the follow) with no telling
//     (step 6): each entry still pinned is told
//     message.delivery_unconfirmed (a member message) or audited, and so
//     is the mailbox's drop record (its count, its ref);
//   - a drop record not pinned at its last entry's window, silently.
func (m *Manager) keepTick(p *Peer, now time.Time) {
	k := p.Keep
	if k == nil {
		return
	}
	pinEnded := func(mb string) bool {
		at, ok := k.Pins[mb]
		return ok && !now.Before(at.Add(KeepWindow))
	}
	n := len(k.Entries)
	k.Entries = slices.DeleteFunc(k.Entries, func(e KeptEntry) bool {
		_, pinned := k.Pins[e.Mailbox]
		gone := false
		switch {
		case !e.Exp.IsZero() && !now.Before(e.Exp):
			if pinned {
				m.auditRef(now, "held_expired", p.ID, e.InnerID)
			}
			m.resentSettled(p, e.InnerID) // expired: no copy tells it, pinned or not (§8.3)
			gone = true
		case pinned && pinEnded(e.Mailbox):
			m.keepUnconfirmed(p, &e, now)
			gone = true
		case !now.Before(keepBase(&e).Add(KeepWindow)) && (!pinned || e.Deleted):
			if pinned {
				m.auditRef(now, "keep_deleted_ended", p.ID, e.InnerID) // deleted, pinned: audited only
			}
			if e.Deleted {
				// Leaving the keep also takes it out of a re-deposit still
				// waiting (step 3 "A local delete"), audited only.
				m.endRedeposit(p, e.InnerID, now)
			}
			gone = true
		}
		if gone {
			m.keptLeaving(p, &e, now)
			wipeBytes(e.Inner)
		}
		return gone
	})
	nd := len(k.Dropped)
	k.Dropped = slices.DeleteFunc(k.Dropped, func(r KeepDropRecord) bool {
		if _, pinned := k.Pins[r.Mailbox]; pinned {
			if !pinEnded(r.Mailbox) {
				return false
			}
			m.keepRecordUnconfirmed(p, &r, now)
			return true
		}
		return !now.Before(r.Until)
	})
	for mb := range k.Pins {
		if pinEnded(mb) {
			delete(k.Pins, mb)
		}
	}
	for id, at := range k.Deleted {
		if !now.Before(at.Add(KeepWindow)) {
			delete(k.Deleted, id)
			m.dirty = true
		}
	}
	for mb, t := range k.Told {
		if !now.Before(t.At.Add(KeepWindow)) {
			delete(k.Told, mb)
			m.dirty = true
		}
	}
	if len(k.Entries) != n || len(k.Dropped) != nd {
		m.dirty = true
	}
	if len(k.Entries) == 0 && len(k.Dropped) == 0 && len(k.Pins) == 0 && len(k.Deleted) == 0 && len(k.Told) == 0 {
		p.Keep, m.dirty = nil, true
	}
}

// keepUnconfirmed is step 6 for one entry: told
// message.delivery_unconfirmed (a member message), else audited.
func (m *Manager) keepUnconfirmed(p *Peer, e *KeptEntry, now time.Time) {
	m.auditRef(now, "keep_unconfirmed", p.ID, e.InnerID)
	oe := &OutboxEntry{PeerID: p.ID, Type: e.Type, MessageID: e.MessageID}
	var tell *outcomeNotice
	if keepTold(e) {
		tell = m.tellFor(&OutboxEntry{PeerID: p.ID, Type: e.Type}, e.Type, NoticeUnconfirmed, e.InnerID)
	}
	if !e.Deleted && m.outcomeEndTell(oe, false, tell) {
		return // 0.101.4: RK14's end without a telling, decided in one place
	}
	if tell != nil {
		m.notice(&OutboxEntry{PeerID: p.ID, Type: e.Type}, e.Type, NoticeUnconfirmed, e.InnerID, now)
	}
}

// expiredCopiesEnd ends each of p's copies waiting in the outbox whose exp
// has passed, as housekeeping and the drain would: a resend at its own exp
// (resendExpired), any other held copy at its held exp; drop.held_expired,
// never told, its inner id settled.
func (m *Manager) expiredCopiesEnd(p *Peer, now time.Time) {
	for _, e := range m.st.Outbox {
		switch {
		case e.Done || e.PeerID != p.ID:
		case e.Resend:
			m.resendExpired(e, now)
		case e.Op == OpDeposit && e.Held != nil && !e.HeldExp.IsZero() && !now.Before(e.HeldExp):
			if e.InnerID == "" {
				e.InnerID = heldID(e.Held)
			}
			suite.Wipe(e.Held)
			e.Done, e.Held, e.Payload = true, nil, nil
			m.quotaRefreshEnded(e) // unsent: no answer can come
			m.auditRef(now, "held_expired", p.ID, e.InnerID)
			m.resentSettled(p, e.InnerID)
			m.dirty = true
		}
	}
}

// keepRecordUnconfirmed is step 6 for a mailbox's drop record: its
// messages are told message.delivery_unconfirmed, with their count (the
// notice's batch) and the record's ref.
func (m *Manager) keepRecordUnconfirmed(p *Peer, r *KeepDropRecord, now time.Time) {
	// A copy past its exp that housekeeping has not ended yet (it ends a
	// record's pin before its resends, and a telling comes at any time)
	// ends now, untold and settled, so the record does not tell it.
	m.expiredCopiesEnd(p, now)
	// A message whose resend was reserved and not yet told by another copy
	// is told here; one told already, or settled untold (§8.3), is not.
	var reserved []string
	for _, id := range r.Reserved {
		if mk, ok := p.Resent[id]; !ok || !mk.Told && !mk.Settled {
			reserved = append(reserved, id)
		}
	}
	if r.Count+len(reserved) > 0 {
		m.auditRef(now, "keep_unconfirmed", p.ID, r.Ref)
	}
	// Every notice of the record is shown under its ref. The rule of one
	// telling per inner id (resentNotice) does not apply to the batch's
	// count, and applies to each reserved message under its own inner id,
	// so it is told once whichever of its copies settles first.
	for i := 0; i < r.Count; i++ {
		m.noticeAs(&OutboxEntry{PeerID: p.ID, Type: "message.deliver"}, "message.deliver", NoticeUnconfirmed, r.Ref, "", now)
	}
	for _, id := range reserved {
		m.noticeAs(&OutboxEntry{PeerID: p.ID, Type: "message.deliver"}, "message.deliver", NoticeUnconfirmed, r.Ref, id, now)
	}
}

// keepBase is when an entry's window starts: its latest 201, or for an
// entry the member deleted locally its first (§8.3 "A local delete": a
// re-deposit's 201 does not extend it).
func keepBase(e *KeptEntry) time.Time {
	if e.Deleted {
		return e.First
	}
	return e.At
}

// followedAt is when the vault followed p away from mailbox mb, for a 201
// at a passed mailbox that has no pin (a follow made before the hold
// applied): the position of the message that made the follow, which is the
// relay's time, so never later than now (a zero time is now).
func (m *Manager) followedAt(p *Peer, mb string, now time.Time) time.Time {
	for _, r := range p.EarlierRelays {
		if r.Relay.Mailbox == mb && !r.CutAt.IsZero() && r.CutAt.Before(now) {
			return r.CutAt
		}
	}
	return now
}

// keepClear deletes p's keep (its removal or a block, §7.4), wiping the
// kept inners.
func (m *Manager) keepClear(p *Peer) {
	if p.Keep == nil {
		return
	}
	for _, e := range p.Keep.Entries {
		wipeBytes(e.Inner)
	}
	p.Keep, m.dirty = nil, true
}

// keepTicks runs keepTick for every connection with a keep.
func (m *Manager) keepTicks(now time.Time) {
	for _, id := range sortedPeerIDs(m.st.Connections) {
		if p := m.st.Connections[id]; p.Keep != nil {
			m.keepTick(p, now)
		}
	}
}
