package vault

import (
	"slices"
	"sort"
	"strings"
	"time"
)

// The dedupe after a telling (VAULT-MESSAGING §3.4.2 RK14 step 2 "Dedupe
// after the telling", 0.100.32). For each connection and each of its own
// mailboxes, the vault keeps for dedupe (§8.2) the inner ids from that
// connection that can still reach it again from that mailbox, whatever
// §8.2's 16 days say:
//   - every id §8.2 held for the connection when the mailbox's last settled
//     collect began, and every one processed since (before the first
//     settled one, every one: the record began with this release);
//   - every id processed above the mailbox's last_msg_id, or dropped there
//     as a copy, under its msg_id.
//
// They are recorded from the processing on, with relay-key rotation on or
// off, in the write of the batch that processed them, and no prune of §8.2
// drops one. A device's messages are not recorded. Each is dropped only:
//   - at a settled collect that begins after its 16 days (and 5 minutes),
//     for one not above last_msg_id, while the mailbox has no stop;
//   - when last_msg_id passes its msg_id, for one kept only for that;
//   - while the mailbox has no anchor, KeptNoAnchor after it was processed
//     or a copy of it last dropped;
//   - from the anchor, for no age until the connection's telling for the
//     mailbox is queued, then as its TellHold ends (tellTick);
//   - with the connection (removal, a block: the Peer goes);
//   - past DedupeKeptMax, counting only those past §8.2's own window.
//
// An id held for two mailboxes counts once, and goes only when no mailbox
// keeps it.

const (
	// KeptNoAnchor is how long a mailbox with no anchor keeps an id after
	// it was processed, or a copy of it last dropped (step 2: Q keeps an
	// entry 60 days after its 201, which can come up to 16 days after the
	// processing, and 2 days for the clocks). Real time; not scaled.
	KeptNoAnchor = 78 * 24 * time.Hour
	// DedupeKeptMax is §7.3's dedupe_kept: the ids kept past §8.2's own
	// window, per connection over all of the vault's mailboxes. Not scaled.
	DedupeKeptMax = 4000
)

// Kept classes, in the order the cap drops them (step 2 "past the cap").
const (
	keptRest    = 0 // anything else: dropped last
	keptCheap   = 1 // message.receipt, message.attachment.status, message.deliver
	keptNotKept = 2 // a type step 3 does not keep: dropped first
)

// KeptID is one inner id of DedupeKept: when it was processed, when a
// copy of it was last dropped, the class of its type, and the msg_ids it
// came under that were above their mailbox's last_msg_id.
type KeptID struct {
	At    time.Time `json:"at"`
	Copy  time.Time `json:"copy,omitzero"`
	Class int       `json:"class,omitempty"`
	In    []KeptIn  `json:"in,omitempty"`
}

// KeptIn is a msg_id (upper case) an id came under from one of the
// vault's mailboxes.
type KeptIn struct {
	Mailbox string `json:"mailbox"`
	MsgID   string `json:"msg_id"`
}

// keptRecord turns RK14 step 2's record on; a variable so that a test can
// show what Q's rule alone does.
var keptRecord = true

// keptClass is the class of inner type typ.
func keptClass(typ string) int {
	switch {
	case notKeptTypes[typ]:
		return keptNotKept
	case keepReceiptType(typ) || typ == "message.deliver":
		return keptCheap
	}
	return keptRest
}

// noteKept records inner id id of type typ from p, processed (asCopy:
// dropped as a copy) now, under the msg_id the message being handled was
// collected as. Only a connection's.
func (m *Manager) noteKept(p *Peer, id, typ string, asCopy bool, now time.Time) {
	if m.st == nil || p == nil || p.Kind != KindConnection || id == "" || !keptRecord {
		return
	}
	k := p.DedupeKept[id]
	if k == nil {
		if asCopy {
			// A copy of an id processed before the record began: kept from
			// when §8.2 saw it, else from now.
			at, ok := m.st.SeenInner[p.ID+"|"+id]
			if !ok {
				at = now
			}
			k = &KeptID{At: keptAt(at), Class: keptClass(typ)}
		} else {
			k = &KeptID{At: keptAt(now), Class: keptClass(typ)}
		}
		if p.DedupeKept == nil {
			p.DedupeKept = map[string]*KeptID{}
		}
		p.DedupeKept[id] = k
	}
	if asCopy {
		k.Copy = keptAt(now)
	}
	if m.msgID != "" {
		mb := m.collectedFrom()
		if r := m.collectRec(mb); r != nil && aboveLast(r.LastMsgID, m.msgID) {
			k.addIn(mb, m.msgID)
		}
	}
	m.dirty = true
}

// keptAt is t in whole seconds, rounded up: an id is then kept no shorter
// than its own time says, and its record is short.
func keptAt(t time.Time) time.Time {
	u := t.UTC()
	if r := u.Truncate(time.Second); !r.Equal(u) {
		return r.Add(time.Second)
	}
	return u
}

// aboveLast reports whether msgID is above last ("" : none processed).
func aboveLast(last, msgID string) bool {
	return last == "" || msgIDBefore(strings.ToUpper(last), strings.ToUpper(msgID))
}

// addIn records that k came under msgID from mailbox: one msg_id per
// mailbox, the highest (a mailbox keeps k while any of its msg_ids there is
// above last_msg_id, so while the highest is), so that copies do not grow
// the record.
func (k *KeptID) addIn(mailbox, msgID string) {
	msgID = strings.ToUpper(msgID)
	for i := range k.In {
		if k.In[i].Mailbox == mailbox {
			if msgIDBefore(k.In[i].MsgID, msgID) {
				k.In[i].MsgID = msgID
			}
			return
		}
	}
	k.In = append(k.In, KeptIn{Mailbox: mailbox, MsgID: msgID})
}

// keptDup reports whether inner id id from p is a copy by RK14 step 2's
// dedupe: one it keeps, or one of an earlier release's TellHold.IDs.
func (m *Manager) keptDup(p *Peer, id string, now time.Time) bool {
	if p == nil {
		return false
	}
	if _, ok := p.DedupeKept[id]; ok {
		return true
	}
	return m.tellDeduped(p, id, now)
}

// seenDup is §8.2's check of key (p.ID|id) with RK14 step 2's dedupe.
func (m *Manager) seenDup(p *Peer, key, id string, now time.Time) bool {
	if _, dup := m.st.SeenInner[key]; dup {
		return true
	}
	return m.keptDup(p, id, now)
}

// markSeen records inner id id of type typ from p as processed: §8.2's
// dedupe and RK14 step 2's.
func (m *Manager) markSeen(p *Peer, key, id, typ string, now time.Time) {
	m.st.SeenInner[key] = now
	m.noteKept(p, id, typ, false, now)
}

// keptMailbox is one of the vault's mailboxes as RK14 step 2 judges what it
// keeps for a connection: its last settled collect's start, its
// last_msg_id, whether it has a stop, whether age drops it (no anchor),
// and, for a told one, the connection's TellHold (which ends it).
type keptMailbox struct {
	mailbox  string
	settled  time.Time
	last     string
	noAnchor bool
}

// keeps reports whether mailbox b keeps k at now.
func (b keptMailbox) keeps(k *KeptID, now time.Time) bool {
	if b.noAnchor && !now.Before(laterOf(k.At, k.Copy).Add(KeptNoAnchor)) {
		return false
	}
	if b.settled.IsZero() || !b.settled.After(k.At.Add(SeenInnerRetention)) {
		return true // held by §8.2 at the last settled collect, or processed since
	}
	for _, in := range k.In {
		if in.Mailbox == b.mailbox && aboveLast(b.last, in.MsgID) {
			return true
		}
	}
	return false
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// keptMailboxes is what judges p's kept ids: the current mailbox and each
// old one whose telling is not queued, from their records, and each of
// p's TellHolds for one whose telling is.
func (m *Manager) keptMailboxes(p *Peer) []keptMailbox {
	var bs []keptMailbox
	rel := &m.st.Relay
	if rel.Mailbox != "" {
		bs = append(bs, keptMailbox{mailbox: rel.Mailbox, settled: rel.Collect.Settled, last: rel.Collect.LastMsgID, noAnchor: rel.Anchor.IsZero()})
	}
	for i := range rel.Old {
		o := &rel.Old[i]
		if o.Collect.Told {
			continue // judged by p's TellHold for it
		}
		bs = append(bs, keptMailbox{mailbox: o.Mailbox, settled: o.Collect.Settled, last: o.Collect.LastMsgID, noAnchor: o.Anchor.IsZero()})
	}
	for _, h := range p.TellDedupe {
		bs = append(bs, keptMailbox{mailbox: h.Mailbox, settled: h.Settled, last: h.LastMsgID})
	}
	return bs
}

// keptTick (housekeeping) drops p's kept ids no mailbox keeps, then those
// past DedupeKeptMax, and the msg_ids no mailbox needs.
func (m *Manager) keptTick(p *Peer, now time.Time) {
	if len(p.DedupeKept) == 0 {
		p.DedupeKept = nil
		return
	}
	bs := m.keptMailboxes(p)
	for id, k := range p.DedupeKept {
		// The msg_ids no mailbox needs go first, within §8.2's window too.
		in := k.In[:0]
		for _, x := range k.In {
			if slices.ContainsFunc(bs, func(b keptMailbox) bool { return b.mailbox == x.Mailbox && aboveLast(b.last, x.MsgID) }) {
				in = append(in, x)
			}
		}
		if len(in) != len(k.In) {
			k.In, m.dirty = in, true
		}
		if len(k.In) == 0 {
			k.In = nil
		}
		if now.Sub(k.At) <= SeenInnerRetention {
			continue // within §8.2's own window
		}
		kept := false
		for _, b := range bs {
			if b.keeps(k, now) {
				kept = true
				break
			}
		}
		if !kept {
			delete(p.DedupeKept, id)
			m.dirty = true
		}
	}
	m.keptCap(p, now)
	if len(p.DedupeKept) == 0 {
		p.DedupeKept = nil
	}
}

// keptCap drops p's kept ids past DedupeKeptMax, counting only those past
// §8.2's own window: first the class step 3 does not keep, then the cheap
// one, then the rest; within each the earliest processed first, then the
// lower msg_id. Each drop is audited dedupe_cap_dropped with its id.
func (m *Manager) keptCap(p *Peer, now time.Time) {
	type past struct {
		id  string
		k   *KeptID
		low string
	}
	if len(p.DedupeKept) <= DedupeKeptMax {
		return // under the cap however many of them are past §8.2's window
	}
	var ps []past
	for id, k := range p.DedupeKept {
		if now.Sub(k.At) > SeenInnerRetention {
			low := ""
			for _, in := range k.In {
				if low == "" || msgIDBefore(in.MsgID, low) {
					low = in.MsgID
				}
			}
			ps = append(ps, past{id, k, low})
		}
	}
	over := len(ps) - DedupeKeptMax
	if over <= 0 {
		return
	}
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.k.Class != b.k.Class {
			return a.k.Class > b.k.Class
		}
		if !a.k.At.Equal(b.k.At) {
			return a.k.At.Before(b.k.At)
		}
		if a.low != b.low {
			return a.low == "" || b.low != "" && msgIDBefore(a.low, b.low) // with no msg_id, first
		}
		return a.id < b.id
	})
	for _, x := range ps[:over] {
		delete(p.DedupeKept, x.id)
		m.auditRef(now, "dedupe_cap_dropped", p.ID, x.id)
	}
	m.dirty = true
}

// keptFromAbove reads an earlier release's MailboxCollect.Above into the
// connections' DedupeKept, once, and clears it.
func (m *Manager) keptFromAbove(r *MailboxCollect, mailbox string, now time.Time) {
	if len(r.Above) == 0 {
		r.Above = nil
		return
	}
	for msgID, key := range r.Above {
		peerID, id, ok := strings.Cut(key, "|")
		p := m.st.Connections[peerID]
		if !ok || p == nil || p.Kind != KindConnection {
			continue
		}
		k := p.DedupeKept[id]
		if k == nil {
			at, seen := m.st.SeenInner[key]
			if !seen {
				at = now
			}
			k = &KeptID{At: keptAt(at)}
			if p.DedupeKept == nil {
				p.DedupeKept = map[string]*KeptID{}
			}
			p.DedupeKept[id] = k
		}
		k.addIn(mailbox, msgID)
	}
	r.Above = nil
	m.dirty = true
}

// keptBegin begins the record (step 2: "every id held ... when this
// record began"): once, every id §8.2 holds for a connection, from when it
// saw it, of no class known (the last the cap drops).
func (m *Manager) keptBegin() {
	if m.st.KeptBegun {
		return
	}
	for key, at := range m.st.SeenInner {
		peerID, id, ok := strings.Cut(key, "|")
		p := m.st.Connections[peerID]
		if !ok || p == nil || p.Kind != KindConnection {
			continue
		}
		if _, have := p.DedupeKept[id]; have {
			continue
		}
		if p.DedupeKept == nil {
			p.DedupeKept = map[string]*KeptID{}
		}
		p.DedupeKept[id] = &KeptID{At: keptAt(at)}
	}
	m.st.KeptBegun, m.dirty = true, true
}

// keptStart begins the record and reads any earlier release's records,
// once.
func (m *Manager) keptStart(now time.Time) {
	if !keptRecord {
		return // (a test: a release without the record)
	}
	m.keptBegin()
	m.keptFromAbove(&m.st.Relay.Collect, m.st.Relay.Mailbox, now)
	for i := range m.st.Relay.Old {
		m.keptFromAbove(&m.st.Relay.Old[i].Collect, m.st.Relay.Old[i].Mailbox, now)
	}
}

// keptTicks runs keptTick for every connection, after keptStart.
func (m *Manager) keptTicks(now time.Time) {
	m.keptStart(now)
	for _, id := range sortedPeerIDs(m.st.Connections) {
		if p := m.st.Connections[id]; p != nil {
			m.keptTick(p, now)
		}
	}
}

// settleCandidate notes a collect of r that started at start and gave the
// msg_ids in got, which returned fewer than its limit: it is settled once
// nothing from the mailbox is open and last_msg_id is the highest msg_id
// processed there, at or past what it gave (trySettle).
func (r *MailboxCollect) settleCandidate(start time.Time, got []string) {
	if start.IsZero() || len(got) == 0 || !r.Stopped.IsZero() {
		return
	}
	top := ""
	for _, id := range got {
		if top == "" || msgIDBefore(strings.ToUpper(top), strings.ToUpper(id)) {
			top = id
		}
	}
	r.SettleAt, r.SettleTop = start.UTC(), top
	r.trySettle()
}

// trySettle records the candidate collect as the last settled one if it
// now is: nothing from the mailbox open (nothing given unprocessed, no
// ceiling), last_msg_id the highest msg_id processed (nothing processed
// above it: neither in Done nor Top, which Done may have let go past its
// bound), and at or past the highest msg_id the collect gave. Not after
// the mailbox's stop.
func (r *MailboxCollect) trySettle() {
	if r.SettleAt.IsZero() || !r.Stopped.IsZero() {
		return
	}
	if len(r.Unprocessed) > 0 || r.Ceiling != "" || len(r.Done) > 0 || r.LastMsgID == "" || aboveLast(r.LastMsgID, r.SettleTop) ||
		r.Top != "" && aboveLast(r.LastMsgID, r.Top) {
		return
	}
	if r.SettleAt.After(r.Settled) {
		r.Settled = r.SettleAt
	}
	r.SettleAt, r.SettleTop = time.Time{}, ""
}
