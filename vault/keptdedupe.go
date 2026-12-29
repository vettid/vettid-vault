package vault

import (
	"encoding/json"
	"slices"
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
//   - for a message.receipt, past §8.2's own window: a copy of one changes
//     nothing (a receipt acts only on a change), so none is kept.
//
// The record has no cap of its own: what it holds counts in the
// connection's part, which its quarter bounds (§7.5).
//
// An id held for two mailboxes counts once, and goes only when no mailbox
// keeps it.

const (
	// KeptNoAnchor is how long a mailbox with no anchor keeps an id after
	// it was processed, or a copy of it last dropped (step 2: Q keeps an
	// entry 60 days after its 201, which can come up to 16 days after the
	// processing, and 2 days for the clocks). Real time; not scaled.
	KeptNoAnchor = 78 * 24 * time.Hour
)

// Kept classes.
const (
	keptRest = 0 // kept as the mailboxes keep it; its message passed the content door
	// keptReceipt: a message.receipt: not kept past §8.2's own window,
	// whatever its copies or msg_ids say, so it records neither. Its
	// message passed the reserve door.
	keptReceipt = 1
	// keptReserve: kept as keptRest; its message passed a door that admits
	// past the limit (the reserve's, a keep request's, a matched
	// withdrawal's), so it may stand past L by as much (§7.5).
	keptReserve = 2
)

// pastL reports whether k's message passed a door that admits past L.
func (k *KeptID) pastL() bool { return k.Class != keptRest }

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

// keptClass is the class of inner type typ, as its type alone gives it
// (an id recorded with no gate's decision: one processed before the
// record began).
func keptClass(typ string) int { return keptClassOf(typ, gateConn[typ]) }

// keptClassOf is the class of an id of inner type typ that the gate put in
// class g: a message's class is what the door decided for it (an answer's
// by its re, not only its type).
func keptClassOf(typ string, g gateClass) int {
	if typ == "message.receipt" {
		return keptReceipt
	}
	if g == gateReserve || g == gateKeep || g == gateWithdraw {
		return keptReserve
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
			class := keptClass(typ)
			if m.gateKeptSet {
				class = m.gateKept // what the door decided for this message
			}
			k = &KeptID{At: keptAt(now), Class: class}
		}
		if p.DedupeKept == nil {
			p.DedupeKept = map[string]*KeptID{}
		}
		p.DedupeKept[id] = k
	}
	if k.Class == keptReceipt {
		m.dirty = true
		return // it goes at §8.2's 16 days whatever: no copy time, no msg_id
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
	if b.settled.IsZero() || b.settled.After(now) || !b.settled.After(k.At.Add(SeenInnerRetention)) {
		return true // held by §8.2 at the last settled collect, or processed since; a settled time in the future (a clock that came back) is none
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

// keptTick (housekeeping) drops p's kept ids no mailbox keeps, its
// receipts' ids past §8.2's window, and the msg_ids no mailbox needs.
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
		if k.Class == keptReceipt {
			delete(p.DedupeKept, id) // a receipt's copy changes nothing
			m.dirty = true
			continue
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
	if len(p.DedupeKept) == 0 {
		p.DedupeKept = nil
	}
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
	// Each mailbox's open time, counted while the vault runs: rounds come
	// at least every housekeepEvery, so a longer gap is a lock or a jump.
	gap := 4 * m.housekeepEvery()
	// A message left open comes again once its lease ends: the relay's
	// visibility timeout and a long-poll after it.
	again := gap
	if vis := time.Duration(m.limits.VisibilityTimeoutSeconds) * time.Second; vis+m.housekeepEvery() > again {
		again = vis + m.housekeepEvery()
	}
	tick := func(r *MailboxCollect, mb string) {
		if r.Settled.After(now) {
			// A clock that jumped ahead and came back left it in the future:
			// none (keeps judges it so), so that the next one replaces it.
			r.Settled, m.dirty = time.Time{}, true
		}
		before := r.OpenFor
		r.openTick(now, gap, m.mailboxHeldOpen(mb, now, again))
		// Kept across a lock or a restart, but written only every
		// openWriteStep of it (and at the limit): a few minutes of the count
		// lost at a restart change nothing, a write every round would.
		if r.OpenFor/openWriteStep != before/openWriteStep || (r.OpenFor >= OpenLimit) != (before >= OpenLimit) {
			m.dirty = true
		}
	}
	tick(&m.st.Relay.Collect, m.st.Relay.Mailbox)
	for i := range m.st.Relay.Old {
		tick(&m.st.Relay.Old[i].Collect, m.st.Relay.Old[i].Mailbox)
	}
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
	r.OpenFor, r.OpenSeen = 0, time.Time{} // settled: the clock starts again
}

// openWriteStep: how much of a mailbox's open time a write waits for
// (keptTicks).
const openWriteStep = 10 * time.Minute

// OpenLimit is how long, counted while the vault runs and collects, a
// mailbox may go with messages open and without a settled collect: past
// it, nothing more of it is left open (openTooLong). Real time; not scaled.
const OpenLimit = SeenInnerRetention

// holdsOpen: the reasons a sender can make a mailbox's messages open again
// and again with no bound of their own (§8.2 "Why a message is left
// open"), which "A mailbox held open" bounds. An approved request and a
// first contact are bounded on their own. Rule T's 8 bound the deferrals
// kept at one time, not one after another, so it is counted too.
var holdsOpen = map[disposition]bool{openNewEpoch: true, openForRoom: true, openBehindHeld: true, openHoldRoom: true, openRuleT: true}

// mailboxHeldOpen reports whether a message from mailbox mb is left open
// for one of holdsOpen's reasons, its retention not run out, and given by
// the relay within again (its lease and a long-poll): the vault collects
// it again and again (a relay that refuses the collects counts nothing).
func (m *Manager) mailboxHeldOpen(mb string, now time.Time, again time.Duration) bool {
	for _, o := range m.obls {
		if !holdsOpen[o.why] || o.mailbox != mb || m.oblExpired(o, now) {
			continue
		}
		if d := now.Sub(laterOf(o.seen, o.last)); d >= 0 && d <= again {
			return true
		}
	}
	return false
}

// openTick counts the time since the last tick in r's OpenFor while open
// (mailboxHeldOpen): only the time such messages are left open counts, not
// what else holds the mailbox open (an approved request, a first
// contact). A gap longer than gap (a lock, a restart, a clock that jumped
// ahead) or a clock that went back counts nothing, so that the time is
// the vault's own running time.
func (r *MailboxCollect) openTick(now time.Time, gap time.Duration, open bool) {
	if !open {
		r.OpenSeen = time.Time{}
		return
	}
	if d := now.Sub(r.OpenSeen); !r.OpenSeen.IsZero() && d > 0 && d <= gap {
		r.OpenFor += d
	}
	r.OpenSeen = now.UTC()
}

// openTooLong reports whether mailbox mb has been held open past OpenLimit
// without settling: then a message that would be left open is acked and
// dropped instead, whoever sent it, until the mailbox settles once.
func (m *Manager) openTooLong(mb string) bool {
	r := m.collectRec(mb)
	return r != nil && r.OpenFor >= OpenLimit
}

// What a kept id can still gain once stored (§7.5: no door to pass): a
// copy's time, and a msg_id from each of the vault's mailboxes it has none
// from (a ULID, as the relay gives them; a shorter one may still be
// replaced by one). The measure counts it in the connection's part and
// its quarter as if stored, as the outcomes a sent text can still gain
// (ConnGrower), so a quarter full of ids cannot pass its bound by their
// growth.
const (
	keptCopyGrowth  = len(`,"copy":"2006-01-02T15:04:05Z"`) // keptAt: whole seconds, UTC
	keptInsGrowth   = len(`,"in":[]`) - 1                   // its first entry has no comma
	keptInGrowth    = len(`{"mailbox":"","msg_id":""}`) + 1 // and its comma
	keptMsgIDLength = 26                                    // a ULID (RELAY-PROTOCOL)
)

// keptCost is the most a kept id of inner id id and type typ can take in
// its connection's record: its key, its time and a copy's, its class, and
// a msg_id under each of the vault's mailboxes, keptMailboxesCounted at
// least; a receipt's, its time and class only (the door takes it with the
// message, §7.5).
func (m *Manager) keptCost(id, typ string) int { return m.keptCostOf(id, keptClass(typ)) }

// keptCostOf is keptCost for an id of class class.
func (m *Manager) keptCostOf(id string, class int) int {
	k := KeptID{At: keptAt(m.now()), Class: class}
	if k.Class != keptReceipt {
		k.Copy = keptAt(m.now())
		for range max(len(m.keptMailboxNames()), keptMailboxesCounted) {
			k.In = append(k.In, KeptIn{Mailbox: m.st.Relay.Mailbox, MsgID: strings.Repeat("0", keptMsgIDLength)})
		}
	}
	b, _ := json.Marshal(k)
	return len(b) + len(id) + len(`"":,`)
}

// keptMailboxesCounted is how many of the vault's mailboxes each kept id
// is counted with at least (keptGrowth): the current one and one old one,
// as during a relay-key rotation, so that a rotation does not make ids
// grow that a contact sent before it. Only a second rotation while an old
// mailbox is still live can (the member's own doing; §3.4.2 RK14 step 2).
const keptMailboxesCounted = 2

// keptGrowth is what p's kept ids can still gain, with mailboxes the
// vault's mailboxes they may still come under, and room for
// keptMailboxesCounted of them at least: an id's msg_ids under a mailbox
// no longer live (one that ended, a told one's) count toward those, so its
// room is never counted twice. A receipt's id gains nothing.
func keptGrowth(p *Peer, mailboxes []string) int {
	return keptGrowthWhere(p, mailboxes, nil)
}

// keptGrowthWhere is keptGrowth for the ids pick takes (nil: all).
func keptGrowthWhere(p *Peer, mailboxes []string, pick func(*KeptID) bool) int {
	total := 0
	for _, k := range p.DedupeKept {
		if k == nil || k.Class == keptReceipt || pick != nil && !pick(k) {
			continue
		}
		n := 0
		have := len(mailboxes)
		for _, in := range k.In {
			if !slices.Contains(mailboxes, in.Mailbox) {
				have++ // a place it already holds, past the live mailboxes
			}
		}
		spare := 0 // places not held yet, counted as one more mailbox each
		if len(mailboxes) > 0 {
			spare = max(keptMailboxesCounted-have, 0)
		}
		if k.Copy.IsZero() {
			n += keptCopyGrowth
		}
		if len(k.In) == 0 && len(mailboxes) > 0 {
			n += keptInsGrowth
		}
		for _, mb := range mailboxes {
			i := slices.IndexFunc(k.In, func(in KeptIn) bool { return in.Mailbox == mb })
			switch {
			case i < 0:
				n += keptInGrowth + len(mb) + keptMsgIDLength
			case len(k.In[i].MsgID) < keptMsgIDLength:
				n += keptMsgIDLength - len(k.In[i].MsgID)
			}
		}
		if spare > 0 {
			n += spare * (keptInGrowth + len(mailboxes[0]) + keptMsgIDLength) // a mailbox id has one length
		}
		total += n
	}
	return total
}

// keptMailboxNames are the vault's mailboxes a kept id may still come
// under: the current one and each old one.
func (m *Manager) keptMailboxNames() []string {
	var mbs []string
	if m.st.Relay.Mailbox != "" {
		mbs = append(mbs, m.st.Relay.Mailbox)
	}
	for i := range m.st.Relay.Old {
		if mb := m.st.Relay.Old[i].Mailbox; mb != "" && !slices.Contains(mbs, mb) {
			mbs = append(mbs, mb)
		}
	}
	return mbs
}
