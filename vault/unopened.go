package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/vettid/vettid-vault/vms/suite"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// 0.100.4 §8.3 "Told when it cannot be opened" (owner decision a, GC
// #25027): a session-mode deposit of the peer's that this vault (P) drops
// unknown_kid is owed to the peer (Q), which seals it again from its keep
// (§3.4.2 RK14 step 3) when P tells it with relay.deposit.unopened.

const unopenedType = "relay.deposit.unopened"

const (
	// UnopenedOwedFor: an owed id is kept at most 58 days from the relay's
	// deposited_at for it (inside Q's 60-day keep).
	UnopenedOwedFor = 58 * 24 * time.Hour
	// UnopenedOwedMax: at most 2,000 owed ids per peer (keep_entries,
	// §7.3); past that the oldest is dropped.
	UnopenedOwedMax = 2000
	// UnopenedToldFor: a told id is kept 16 days (T and 2 days).
	UnopenedToldFor = 16 * 24 * time.Hour
	// UnopenedNoticeIDs: at most 64 ids in one notice.
	UnopenedNoticeIDs = 64
	// UnopenedWindow, UnopenedPerWindow: at most 8 notices admitted to the
	// outbox per peer in any 24 hours, on the vault's own clock, not
	// divided by time_scale (STAGING-TIME-SCALE N18).
	UnopenedWindow    = 24 * time.Hour
	UnopenedPerWindow = 8
)

// Unopened is a connection's record for "Told when it cannot be opened".
type Unopened struct {
	// Owed are the ids P owes Q, oldest first; Told those it told.
	Owed []UnopenedID `json:"owed,omitempty"`
	Told []UnopenedID `json:"told,omitempty"`
	// Window holds the admission time of each notice queued in the last
	// UnopenedWindow.
	Window []time.Time `json:"window,omitempty"`
	// Drops counts the owed drops; each owed id records the count at its
	// drop (UnopenedID.Drop).
	Drops uint64 `json:"drops,omitempty"`
	// Evid is the epoch under which the peer last sent a message of a kind
	// that sets the received flag while it was the current epoch, and
	// EvidDrops the value of Drops then ("Eligible epoch").
	Evid      []byte `json:"evid,omitempty"`
	EvidDrops uint64 `json:"evid_drops,omitempty"`
}

// UnopenedID is one relay msg_id of a deposit P could not open, with the
// id of P's mailbox it was collected from.
type UnopenedID struct {
	Mailbox string `json:"mailbox"`
	MsgID   string `json:"msg_id"`
	// At: for an owed id, the relay's deposited_at; for a told one, when it
	// was told.
	At time.Time `json:"at"`
	// Drop is Unopened.Drops at the id's drop (owed ids).
	Drop uint64 `json:"drop,omitempty"`
}

// UnopenedNotice marks an outbox entry that is P's notice: the ids it
// tells and the epoch it was sealed under.
type UnopenedNotice struct {
	Mailbox string       `json:"mailbox"`
	IDs     []UnopenedID `json:"ids"`
	Epoch   []byte       `json:"epoch"`
}

// currentEpochID is p's current epoch's id, or nil.
func (m *Manager) currentEpochID(p *Peer) []byte {
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil {
		return nil
	}
	id := kr.Current().ID()
	return id[:]
}

// unopenedEligible reports whether p's current epoch is eligible ("Eligible
// epoch"): the peer sent under it, while current, a message that sets the
// received flag; at P (atP) also after the newest drop still owed.
func (m *Manager) unopenedEligible(p *Peer, atP bool) bool {
	u := p.Unopened
	cur := m.currentEpochID(p)
	if u == nil || cur == nil || !bytes.Equal(u.Evid, cur) {
		return false
	}
	if atP {
		for _, o := range u.Owed {
			if o.Drop > u.EvidDrops {
				return false
			}
		}
	}
	return true
}

// unopenedEvidence is called for each message from connection p, other
// than hs.fin, accepted under epoch id (the received flag's messages): if
// id is the current epoch it is evidence that the peer sends under it.
// Whenever the current epoch becomes eligible, the held notice ids (P) and
// the held resends (Q) are judged again in this write.
func (m *Manager) unopenedEvidence(p *Peer, id []byte, now time.Time) {
	if p.Kind != KindConnection || p.isService() {
		return
	}
	cur := m.currentEpochID(p)
	if cur == nil || !bytes.Equal(cur, id) {
		return
	}
	if p.Unopened == nil {
		p.Unopened = &Unopened{}
	}
	u := p.Unopened
	if bytes.Equal(u.Evid, id) && u.EvidDrops == u.Drops {
		return // nothing new
	}
	wasP, wasQ := m.unopenedEligible(p, true), m.unopenedEligible(p, false)
	u.Evid, u.EvidDrops = slices.Clone(id), u.Drops
	m.dirty = true
	if !wasP {
		m.judgeUnopened(p, now)
	}
	if !wasQ {
		m.releaseHeldResends(p, now)
	}
}

// oweUnopened is "What P owes Q": called at the drop unknown_kid of a
// collected session-mode message from p (the current message: m.msgID,
// m.msgJTI, m.relayAt, collected from m.collectedFrom()).
func (m *Manager) oweUnopened(p *Peer, sender []byte, now time.Time) {
	if p == nil || p.Kind != KindConnection || p.isService() || p.suspended() {
		return // toward a device, a service or a suspended connection nothing is owed
	}
	if m.msgID == "" || !m.standingIssuedTo(p, m.msgJTI) {
		return // §6.6 "Permitted use": only a standing token's deposits are session mode
	}
	if s := m.relayStateOf(p, sender); s != relayCurrent && s != relayEarlierBefore {
		return // §3.4.1 Table A refuses the deposit
	}
	mb := m.collectedFrom()
	if p.Unopened == nil {
		p.Unopened = &Unopened{}
	}
	u := p.Unopened
	has := func(l []UnopenedID) bool {
		return slices.ContainsFunc(l, func(o UnopenedID) bool { return o.Mailbox == mb && o.MsgID == m.msgID })
	}
	if has(u.Owed) || has(u.Told) {
		return
	}
	at := m.relayAt
	if at.IsZero() {
		at = now.UTC()
	}
	u.Drops++
	u.Owed = append(u.Owed, UnopenedID{Mailbox: mb, MsgID: m.msgID, At: at, Drop: u.Drops})
	for len(u.Owed) > UnopenedOwedMax {
		u.Owed = u.Owed[1:]
		m.note(now, "unopened_untold", p.ID)
	}
	m.dirty = true
}

// standingIssuedTo reports whether jti is a standing token the vault
// issued to connection p.
func (m *Manager) standingIssuedTo(p *Peer, jti string) bool {
	if jti == "" {
		return false
	}
	for _, t := range m.st.Issued {
		if t.JTI == jti {
			return t.Kind == TokStanding && t.PeerID == p.ID
		}
	}
	return false
}

// ownReconnect reports whether a reconnect of the vault's own with p is
// open or pending.
func (m *Manager) ownReconnect(p *Peer) bool {
	return m.hasOutgoing(p.ID, handshake.PurposeReconnect) || p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect
}

// windowUsed is the number of notices admitted in the last UnopenedWindow.
func (u *Unopened) windowUsed(now time.Time) int {
	n := 0
	for _, t := range u.Window {
		if now.Sub(t) < UnopenedWindow {
			n++
		}
	}
	return n
}

// judgeUnopened is "P tells Q": while its conditions hold, notices are
// queued, each of up to 64 owed ids of one mailbox, oldest first.
func (m *Manager) judgeUnopened(p *Peer, now time.Time) {
	u := p.Unopened
	for u != nil && len(u.Owed) > 0 {
		if p.State != PeerActive || p.suspended() || m.ownReconnect(p) || !m.unopenedEligible(p, true) ||
			u.windowUsed(now) >= UnopenedPerWindow {
			return
		}
		if !m.queueUnopened(p, now) {
			return
		}
	}
}

// queueUnopened moves up to 64 owed ids of the oldest owed id's mailbox to
// told, takes a slot of the window and queues the notice, sealed under the
// current epoch. It reports whether it did.
func (m *Manager) queueUnopened(p *Peer, now time.Time) bool {
	u := p.Unopened
	kr := m.sessions[p.ID]
	if u == nil || len(u.Owed) == 0 || kr == nil || kr.Current() == nil {
		return false
	}
	mb := u.Owed[0].Mailbox
	var ids []UnopenedID
	var rest []UnopenedID
	for _, o := range u.Owed {
		if o.Mailbox == mb && len(ids) < UnopenedNoticeIDs {
			ids = append(ids, o)
		} else {
			rest = append(rest, o)
		}
	}
	msgIDs := make([]string, len(ids))
	for i, o := range ids {
		msgIDs[i] = o.MsgID
	}
	list, err := json.Marshal(msgIDs)
	if err != nil {
		return false
	}
	body := strictjson.NewBuilder().String("mailbox", mb).Raw("msg_ids", list).Bytes()
	in := &envelope.Inner{ID: m.newID(now), Type: unopenedType, TS: now, Body: body}
	raw, err := m.sealFor(p, kr.Current(), in)
	if err != nil {
		return false // a demoted epoch: a notice is never held to be sealed again
	}
	ep := kr.Current().ID()
	m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: raw, InnerID: in.ID,
		Type: unopenedType, Unopened: &UnopenedNotice{Mailbox: mb, IDs: ids, Epoch: slices.Clone(ep[:])}}, now)
	u.Owed = rest
	for _, o := range ids {
		u.Told = append(u.Told, UnopenedID{Mailbox: o.Mailbox, MsgID: o.MsgID, At: now.UTC()})
	}
	u.Window = append(u.Window, now.UTC())
	m.note(now, "unopened_told", p.ID+" "+strings.Join(msgIDs, ","))
	m.dirty = true
	return true
}

// unopenedUnsent is the check before a notice's first deposit: the epoch it
// was sealed under is still current, no reconnect of the vault's own with
// p is open or pending and the connection is not stale. If not, the notice
// is dropped unsent, its ids go back to owed, the slot is not refunded and
// the owed ids are judged again. It reports whether it dropped e.
func (m *Manager) unopenedUnsent(p *Peer, e *OutboxEntry, now time.Time) bool {
	if e.Unopened == nil || e.Tried {
		return false
	}
	if p != nil && p.State == PeerActive && !m.ownReconnect(p) && bytes.Equal(m.currentEpochID(p), e.Unopened.Epoch) {
		return false
	}
	e.Done, m.dirty = true, true
	if p == nil || p.Unopened == nil {
		return true
	}
	u := p.Unopened
	back := map[string]bool{}
	for _, o := range e.Unopened.IDs {
		back[o.Mailbox+"\x00"+o.MsgID] = true
	}
	u.Told = slices.DeleteFunc(u.Told, func(o UnopenedID) bool { return back[o.Mailbox+"\x00"+o.MsgID] })
	u.Owed = append(slices.Clone(e.Unopened.IDs), u.Owed...)
	slices.SortStableFunc(u.Owed, func(a, b UnopenedID) int {
		switch {
		case a.Drop < b.Drop:
			return -1
		case a.Drop > b.Drop:
			return 1
		}
		return 0
	})
	m.note(now, "unopened_unsent", p.ID)
	m.judgeUnopened(p, now)
	return true
}

// unopenedTicks is housekeeping's part: owed ids past 58 days from their
// deposited_at are dropped untold, told ids after 16 days, window slots
// after 24 hours; then the owed ids are judged again (a slot may have
// freed, a reconnect may have ended).
func (m *Manager) unopenedTicks(now time.Time) {
	for _, p := range m.allPeers() {
		u := p.Unopened
		if u == nil {
			continue
		}
		n := len(u.Owed) + len(u.Told) + len(u.Window)
		u.Owed = slices.DeleteFunc(u.Owed, func(o UnopenedID) bool {
			if now.Sub(o.At) >= UnopenedOwedFor {
				m.note(now, "unopened_untold", p.ID)
				return true
			}
			return false
		})
		u.Told = slices.DeleteFunc(u.Told, func(o UnopenedID) bool { return now.Sub(o.At) >= UnopenedToldFor })
		u.Window = slices.DeleteFunc(u.Window, func(t time.Time) bool { return now.Sub(t) >= UnopenedWindow })
		if len(u.Owed)+len(u.Told)+len(u.Window) != n {
			m.dirty = true
		}
		m.judgeUnopened(p, now)
	}
}

// --- Q: the vault that made the deposit ---

// KeptDeposit is one deposit of a kept entry (0.100.4 §3.4.2 RK14 step 3):
// its relay msg_id, the mailbox it went to, the epoch it was sealed under
// and whether it is a deposit of the entry's notice resend (or a later
// re-deposit of it).
type KeptDeposit struct {
	MsgID   string `json:"msg_id"`
	Mailbox string `json:"mailbox"`
	Epoch   []byte `json:"epoch,omitempty"`
	Resend  bool   `json:"resend,omitempty"`
}

// keptDeposits is k's deposits; an entry kept before 0.100.4 has its one
// latest deposit only.
func keptDeposits(k *KeptEntry) []KeptDeposit {
	if len(k.Deposits) > 0 || k.MsgID == "" || k.Mailbox == "" {
		return k.Deposits
	}
	return []KeptDeposit{{MsgID: k.MsgID, Mailbox: k.Mailbox}}
}

// parseUnopened reads relay.deposit.unopened's body: mailbox and 1 to 64
// distinct msg_ids, all required.
func parseUnopened(body []byte) (string, []string, bool) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return "", nil, false
	}
	mb, err := o.String("mailbox")
	if err != nil || mb == "" {
		return "", nil, false
	}
	arr, err := o.Array("msg_ids")
	if err != nil || len(arr) == 0 || len(arr) > UnopenedNoticeIDs {
		return "", nil, false
	}
	ids := make([]string, 0, len(arr))
	for _, a := range arr {
		var s string
		if json.Unmarshal(a, &s) != nil || s == "" || slices.Contains(ids, s) {
			return "", nil, false
		}
		ids = append(ids, s)
	}
	return mb, ids, true
}

// hDepositUnopened is "Q acts on a notice": P could not open the deposits
// it names. Each that Q keeps for this connection, made to that mailbox,
// leaves the keep and is sent back once; any other id is ignored.
func (m *Manager) hDepositUnopened(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	p := s.peer
	if p == nil || p.Kind != KindConnection || p.isService() {
		return nil, nil
	}
	mb, ids, ok := parseUnopened(in.Body)
	if !ok {
		m.auditRef(s.now, "unopened_malformed", p.ID, in.ID)
		return nil, nil
	}
	for _, id := range ids {
		if envelope.ValidULID(strings.ToUpper(id)) {
			id = strings.ToUpper(id) // as keepDeposit records it
		}
		m.unopenedDeposit(p, mb, id, s.now)
	}
	return nil, nil
}

// unopenedDeposit acts on one id of P's notice.
func (m *Manager) unopenedDeposit(p *Peer, mb, msgID string, now time.Time) {
	k := p.Keep
	if k == nil {
		return
	}
	for i := range k.Entries {
		e := &k.Entries[i]
		deps := keptDeposits(e)
		j := slices.IndexFunc(deps, func(d KeptDeposit) bool { return d.MsgID == msgID && d.Mailbox == mb })
		if j < 0 {
			continue
		}
		d := deps[j]
		// The deposit leaves the keep: a replayed notice finds nothing.
		e.Deposits = slices.Delete(slices.Clone(deps), j, j+1)
		if n := len(e.Deposits); n > 0 {
			e.MsgID, e.Mailbox = e.Deposits[n-1].MsgID, e.Deposits[n-1].Mailbox
		} else {
			e.MsgID, e.Mailbox = "", ""
		}
		m.dirty = true
		switch {
		case e.ResendUsed && d.Resend:
			// Case 10: the resend itself could not be opened.
			m.unopenedEnded(p, e, "undelivered_unopened", now)
			m.keepRemoveAt(p, i)
		case e.ResendUsed:
			// A deposit made before the resend was reserved: ignored; the
			// entry goes on as it is.
			if len(e.Deposits) == 0 {
				m.keepRemoveAt(p, i)
			}
		default:
			e.ResendUsed = true
			m.reserveResend(p, e, d, now)
			if len(e.Deposits) == 0 {
				m.keepRemoveAt(p, i)
			}
		}
		return
	}
}

// keepRemoveAt removes p's kept entry i, wiping its inner.
func (m *Manager) keepRemoveAt(p *Peer, i int) {
	k := p.Keep
	wipeBytes(k.Entries[i].Inner)
	k.Entries = slices.Delete(k.Entries, i, i+1)
	m.dirty = true
}

// unopenedEnded ends a sent-back entry kept in p's keep: audited
// drop.<reason>, and told message.delivery_unconfirmed once per inner id
// (never not_delivered: the notice proves one deposit failed, not all).
func (m *Manager) unopenedEnded(p *Peer, e *KeptEntry, reason string, now time.Time) {
	m.auditRef(now, reason, p.ID, e.InnerID)
	if e.UnoTold || !keepTold(e) {
		return
	}
	e.UnoTold = true
	m.notice(&OutboxEntry{PeerID: p.ID, Type: e.Type, MessageID: e.MessageID}, e.Type, NoticeUnconfirmed, e.InnerID, now)
}

// reserveResend is "the one resend is reserved": kept entry k goes back
// into the outbox to P as a waiting durable entry marked resend, with the
// same inner id and ts, tried (At deposit judges it as one), its first
// 201, its cutoff and its told mark; held when Q has no eligible current
// epoch with P or the current epoch is the one deposit d was sealed under,
// otherwise sealed under the current epoch now.
func (m *Manager) reserveResend(p *Peer, k *KeptEntry, d KeptDeposit, now time.Time) {
	if len(k.Inner) == 0 {
		m.unopenedEnded(p, k, "undelivered_unopened", now) // a marker: it cannot be sealed again
		return
	}
	in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
	if err != nil {
		m.unopenedEnded(p, k, "held_unsealable", now)
		return
	}
	defer wipeInner(in)
	if !in.Exp.IsZero() && !now.Before(in.Exp) {
		m.auditRef(now, "held_expired", p.ID, k.InnerID)
		return
	}
	if now.Sub(in.TS) > envelope.MaxDurableAge {
		m.unopenedEnded(p, k, "undelivered_window", now) // case 2
		return
	}
	if p.suspended() || p.RelayConflict != nil || p.State != PeerActive && p.State != PeerStale {
		m.unopenedEnded(p, k, "undelivered_suspended", now)
		return
	}
	in.Seq, in.Features = 0, nil
	e := &OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, InnerID: in.ID, Type: in.Type,
		MessageID: k.MessageID, KeepFirst: k.First, Cutoff: k.Cutoff, Tried: true, Unconfirmed: k.UnoTold,
		Resend: true, ResendEpoch: slices.Clone(d.Epoch), ResendTS: in.TS, Wake: m.wakeClass(p, in.Type, in.Body)}
	cur := m.currentEpochID(p)
	var raw []byte
	if cur != nil && m.unopenedEligible(p, false) && !bytes.Equal(cur, d.Epoch) {
		raw, err = m.sealFor(p, m.sessions[p.ID].Current(), in)
		if err != nil && !errors.Is(err, errDemoted) {
			m.unopenedEnded(p, k, "held_unsealable", now)
			return
		}
	}
	if raw == nil {
		j, err := marshalHeld(in)
		if err != nil {
			m.unopenedEnded(p, k, "held_unsealable", now)
			return
		}
		e.Held, e.HeldExp, e.ResendHeld = j, in.Exp, true
	} else {
		e.Payload = raw
	}
	m.queueDeposit(e, now)
	m.auditRef(now, "unopened_resend", p.ID, k.InnerID)
}

// releaseHeldResends is "Held or sealed again": in the write that makes
// p's current epoch eligible, each held resend not sealed under that epoch
// before is sealed under it and judged by At deposit (as a tried entry).
func (m *Manager) releaseHeldResends(p *Peer, now time.Time) {
	cur := m.currentEpochID(p)
	if cur == nil || !m.unopenedEligible(p, false) {
		return
	}
	kr := m.sessions[p.ID]
	for _, e := range m.st.Outbox {
		if e.Done || e.PeerID != p.ID || !e.ResendHeld || bytes.Equal(e.ResendEpoch, cur) {
			continue
		}
		if m.resendEnds(e, now) {
			continue
		}
		in, err := envelope.ParseInner(e.Held, envelope.ModeSealed)
		if err != nil {
			m.notDelivered(e, "held_unsealable", now)
			continue
		}
		raw, err := m.sealFor(p, kr.Current(), in)
		wipeInner(in)
		if errors.Is(err, errDemoted) {
			return
		}
		if err != nil {
			m.notDelivered(e, "held_unsealable", now)
			continue
		}
		suite.Wipe(e.Held)
		e.Payload, e.Held, e.HeldExp, e.ResendHeld = raw, nil, time.Time{}, false
		e.RelayURL, e.Mailbox = p.Relay.URL, p.Relay.Mailbox
		m.markUnstored(e)
		m.dirty = true
	}
}

// resendEnds judges a held resend's exp (drop.held_expired, not told) and
// case 2 (its ts past 16 days: told delivery_unconfirmed). It reports
// whether e ended.
func (m *Manager) resendEnds(e *OutboxEntry, now time.Time) bool {
	if !e.HeldExp.IsZero() && !now.Before(e.HeldExp) {
		if e.InnerID == "" {
			e.InnerID = heldID(e.Held)
		}
		suite.Wipe(e.Held)
		e.Done, e.Held = true, nil
		m.auditRef(now, "held_expired", e.PeerID, e.InnerID)
		m.dirty = true
		return true
	}
	in, err := envelope.ParseInner(e.Held, envelope.ModeSealed)
	if err != nil {
		return false
	}
	ts := in.TS
	wipeInner(in)
	if now.Sub(ts) > envelope.MaxDurableAge {
		m.notDelivered(e, "undelivered_window", now)
		return true
	}
	return false
}

// resendTicks is housekeeping's (and the unlock's) case 2 and exp for held
// resends, and case 2 for one that waits for a token.
func (m *Manager) resendTicks(now time.Time) {
	for _, e := range m.st.Outbox {
		switch {
		case e.Done || !e.Resend:
		case e.ResendHeld:
			m.resendEnds(e, now)
		case e.AwaitToken && !e.ResendTS.IsZero() && now.Sub(e.ResendTS) > envelope.MaxDurableAge:
			m.notDelivered(e, "undelivered_window", now)
		}
	}
}

// redepositEntry reports whether outbox entry o is a re-deposit from the
// keep: a telling's (its cutoff) or a notice's resend.
func redepositEntry(o *OutboxEntry) bool { return !o.Cutoff.IsZero() || o.Resend }
