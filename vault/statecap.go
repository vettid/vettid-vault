package vault

import (
	"context"
	"errors"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/vettid/vettid-vault/vms/strictjson"
)

// One ceiling on the whole state (VAULT-MESSAGING §7.5, card GC #34225).
//
// The state, as the gate estimates it (as last measured, plus everything
// taken in since, queued work included), has one ceiling, C: the
// member's content limit, the fixed terms (the reserves, the copies for
// the devices, the strangers' requests) and the upkeep band U. Content is
// gated at the limit and at C. Work the vault starts or fans out by
// itself is stored only while the total stays within C (admit);
// otherwise the contact or device gets an owed mark, a few bytes,
// served by housekeeping while there is room. What a device can read
// again goes from memory above C. What must not be lost is stored within
// the margin M above C, and past it becomes an owed mark too.

const (
	// stateUpkeepBand (U) is what the vault's own work may use above the
	// content limit and the terms.
	stateUpkeepBand = 3 << 20
	// stateMustMargin (M) is what must not be lost may use above C.
	stateMustMargin = 3 << 20
	// stateHeardWithin: a contact heard from within this may use the whole
	// band; any other only up to C − U/2 (stateQuietShare of it), so that
	// silent contacts hold at most half the band and are still tried.
	stateHeardWithin = 3 * 24 * time.Hour
	stateQuietShare  = 2 // U / stateQuietShare is kept from the others
)

// The kinds of owed work, in Peer.Owed.
const (
	owedReconnect uint16 = 1 << iota
	owedRekey
	owedTokens
	owedRefresh
	owedIdentity
	owedWithdraw
)

// The bounds of each kind of work as stored, answers included
// (TestStateWorkCosts measures each).
const (
	costRekey     = 22 << 10
	costReconnect = 24 << 10
	costPeerHS    = 24 << 10 // a contact's own rekey or reconnect, answered here
	costTokens    = 8 << 10
	costRefresh   = 4 << 10
	costIdentity  = 34 << 10
)

// stateTerms are the fixed terms above the content limit.
func stateTerms() int {
	m := &Manager{}
	return stateAllReserve + stateAppReserve + MaxCopyDevices*(m.outboxCost(245760+64)+stateDeviceRecord) + stateUnlockHeadroom +
		MaxRequests*stateRequestCost
}

// stateCeiling is C.
func (m *Manager) stateCeiling() int {
	if m.opt.StateCeiling > 0 {
		return m.opt.StateCeiling
	}
	return m.stateLimit() + stateTerms() + stateUpkeepBand
}

// stateUsed is the state as last measured, a contact's standing upkeep
// (retired epochs, token records) counted as stateStandingCost a contact
// instead of
// its measured bytes (§7.5): it is never less than the real size, and the
// standing upkeep counts under the limit, not in the band.
func (m *Manager) stateUsed() int {
	if m.acct.measured == nil {
		return m.size.used
	}
	// §7.5: content's account, real bytes: the state less the other
	// accounts as measured.
	return m.size.used - (m.acct.measured.sum() - m.acct.measured.total[AcctContent]) + m.acct.unused
}

// stateMargin is M.
func (m *Manager) stateMargin() int {
	if m.opt.StateMargin > 0 {
		return m.opt.StateMargin
	}
	return stateMustMargin
}

// stateTotal is the gate's estimate of the whole state, as counted.
func (m *Manager) stateTotal() int { return m.stateUsed() + m.size.grown }

// admit is the one question every path asks before it stores work the
// vault starts or fans out by itself, or a contact's own rekey or
// reconnect: true, with cost taken, while the total stays within C;
// otherwise p is owed kind and nothing is stored. With m.mu held.
func (m *Manager) admit(p *Peer, kind uint16, cost int, now time.Time) bool {
	if p == nil {
		return true
	}
	if m.admitting == p.ID {
		return true // inside work already admitted for p (an identity's telling)
	}
	limit := m.accountBound(AcctOwn)
	if p.HeardAt.IsZero() || now.Sub(p.HeardAt) > stateHeardWithin {
		limit /= stateQuietShare // not heard from lately: half of own work's account
	}
	if m.acctUsed(AcctOwn)+cost <= limit {
		return true // a check: the door charges the work's real bytes as it is stored
	}
	m.oweWork(p, kind, now)
	return false
}

// heard notes that something of p's opened (§7.5), to the minute.
func (m *Manager) heard(p *Peer, now time.Time) {
	if p == nil {
		return
	}
	if t := now.UTC().Truncate(time.Minute); !t.Equal(p.HeardAt) {
		p.HeardAt = t
		m.dirty = true
	}
}

// admitted marks the work for p admitted until the returned function
// runs: within it, what the work stores for p (its tokens, its messages,
// its nested rekey or reconnect) is not judged again. Use:
//
//	if !m.admit(p, kind, cost, now) { return }
//	defer m.admitted(p)()
func (m *Manager) admitted(p *Peer) func() {
	prev, prevClass := m.admitting, m.class
	m.admitting, m.class = p.ID, msgClass{acct: AcctOwn, peer: p.ID}
	return func() { m.admitting, m.class = prev, prevClass }
}

// oweWork marks p as owed kind. With m.mu held.
func (m *Manager) oweWork(p *Peer, kind uint16, now time.Time) {
	if p.Owed&kind == kind {
		return
	}
	p.Owed |= kind
	if p.OwedAt.IsZero() {
		p.OwedAt = now.UTC()
	}
	m.dirty = true
}

// mustStore are the messages that must not be lost: stored within C + M,
// and past it owed (withdrawals) or, for a removal, stored always.
var mustStore = map[string]bool{
	"data.revoked": true, "location.stopped": true,
}

// stateRoomFor decides where a message of typ to p goes (sendWith): ""
// to store it, "memory" to send it from memory, "owe" to owe it,
// "refuse" not to send it (a feature's fan-out keeps it pending and
// tries again: its own owed mark).
func (m *Manager) stateRoomFor(p *Peer, typ string, cost int, answer bool) string {
	if m.admitting == p.ID || m.stateTotal()+cost <= m.stateCeiling() {
		return "" // within C, or part of work admitted already
	}
	switch {
	case p.Kind != KindConnection || answer:
		return "memory" // a device or an agent can read it again; an answer is sent once
	case typ == "connection.removed" && (m.st == nil || m.st.Deleting == nil):
		return "" // stored always: the removal frees more than it takes
	case (mustStore[typ] || typ == "connection.removed") && p.Kind == KindConnection:
		// A deletion's notices too: past C + M they are owed, and its
		// delivery step sends them from memory (deliverOwed).
		if m.stateTotal()+cost <= m.stateCeiling()+m.stateMargin() {
			return ""
		}
		return "owe"
	}
	return "refuse"
}

// serveOwed serves the owed marks while there is room: reconnects first,
// then the contacts heard from most recently, then the oldest marks.
// Each kind runs its own path, which asks admit again; a peer whose work
// does not fit keeps the rest owed, and the next is tried (one heard from
// may fit where a quiet one does not). With m.mu held, at housekeeping.
func (m *Manager) serveOwed(now time.Time) {
	var owed []*Peer
	for _, p := range m.allPeers() {
		if p.Owed != 0 {
			owed = append(owed, p)
		}
	}
	if len(owed) == 0 {
		return
	}
	sort.SliceStable(owed, func(i, j int) bool {
		a, b := owed[i], owed[j]
		if ra, rb := a.Owed&owedReconnect != 0, b.Owed&owedReconnect != 0; ra != rb {
			return ra
		}
		if !a.HeardAt.Equal(b.HeardAt) {
			return a.HeardAt.After(b.HeardAt) // the clock admit judges by
		}
		return a.OwedAt.Before(b.OwedAt)
	})
	for _, p := range owed {
		rest, since := p.Owed, p.OwedAt
		p.Owed, p.OwedAt, m.dirty = 0, time.Time{}, true
		for _, k := range owedOrder {
			if rest&k == 0 {
				continue
			}
			rest &^= k
			m.serveKind(p, k, now)
			if p.Owed&k != 0 {
				p.Owed |= rest // no room: this and what is left stay owed
				p.OwedAt = since
				break
			}
		}
	}
}

// owedOrder is the order in which one peer's owed kinds are served.
var owedOrder = []uint16{owedIdentity, owedReconnect, owedRekey, owedTokens, owedRefresh, owedWithdraw} // the new identity first, then the reconnect

// serveKind runs the path of one owed kind for p.
func (m *Manager) serveKind(p *Peer, k uint16, now time.Time) {
	switch k {
	case owedReconnect:
		if p.Kind == KindConnection && p.State != PeerPending {
			m.startReconnect(p, now)
		}
	case owedIdentity:
		m.tellRotation(p, false, now)
	case owedRekey:
		m.startRekey(p, now)
	case owedTokens:
		m.remintFor(p, now)
	case owedRefresh:
		m.refreshFor(p, now)
	case owedWithdraw:
		// A deletion's notice, marked: sent by its delivery step
		// (deliverOwed), never here.
		p.Owed |= owedWithdraw
	}
}

// deliverOwed is a deletion's step 2 for what is owed (§12.5, §7.5): the
// withdrawals and notices that did not fit go from memory, nothing being
// stored any more, then the outbox is drained again; within the step's
// own bound (step2Context). With m.mu held.
func (m *Manager) deliverOwed(ctx context.Context) {
	now := m.now()
	sent := false
	for _, p := range m.allPeers() {
		if p.Owed&owedWithdraw == 0 || p.Kind != KindConnection {
			continue
		}
		if m.sendWith(p, peerwire.TypeConnectionRemoved, peerwire.ConnectionRemovedBody(), SendOptions{MemoryOnly: true}, now) != "" {
			sent = true
		}
		p.Owed &^= owedWithdraw
	}
	if sent {
		m.drainOutbox(ctx)
	}
}

// tellRotation tells p of the vault's identity rotation (§3.4, S5, S8):
// identity.rotate, then a reconnect again if S5 abandoned one, then a
// rekey under the new keys, admitted together within the ceiling or owed
// (§7.5). Until p is told, its current epoch carries messages both ways
// as before: nothing toward it is signed with the new identity key, and
// its rekey waits with the mark. A rekey started under the old keys was
// dropped already (S5): one under the old keys could not finish, and
// this is what keeps a rekey from signing with the old ik after the
// rotation. A reconnect or connection handshake begun before it still
// signs its hs.fin with the old ik its hs.init named, which the responder
// verifies; that is fine. With m.mu held.
func (m *Manager) tellRotation(p *Peer, reconnect bool, now time.Time) {
	if p.State != PeerActive {
		return
	}
	if !m.admit(p, owedIdentity, costIdentity, now) {
		if reconnect {
			m.oweWork(p, owedReconnect, now)
		}
		return
	}
	defer m.admitted(p)()
	// S8 (0.86.0): `rotations` carries the whole chain since the signer of
	// the epoch it travels in, `rotation` the newest link.
	body := m.identityRotateBody(p)
	if body == nil && len(m.st.Rotations) > 0 {
		body = strictjson.NewBuilder().Raw("rotation", m.st.Rotations[len(m.st.Rotations)-1]).Bytes()
	}
	if body != nil {
		m.sendTo(p, "identity.rotate", body, now)
	}
	if reconnect {
		m.startReconnect(p, now) // again, under the new ik, after identity.rotate
	}
	m.startRekey(p, now)
}

// noteRetiredCapped counts the retired epochs the keyrings dropped at
// handshake.MaxRetired (§7.5), without naming the contact: one internal
// note per write that saw any, its count in the ref. With m.mu held.
func (m *Manager) noteRetiredCapped(now time.Time) {
	n := 0
	for _, kr := range m.sessions {
		n += kr.TakeCapped()
	}
	if n > 0 && m.st != nil {
		m.st.Audit = append(m.st.Audit, AuditEntry{At: now, Event: "retired_epoch_capped", Ref: strconv.Itoa(n)})
		if l := len(m.st.Audit); l > AuditMax {
			m.st.Audit = append([]AuditEntry(nil), m.st.Audit[l-AuditMax:]...)
		}
	}
}

// MaxIssuedPerKind is the most token records the vault keeps for one peer
// and kind (§7.5): it bounds what a peer that asks for fresh tokens as
// often as it may can make the vault keep.
const MaxIssuedPerKind = 4

// SentSpared is the most tokens of one kind sent to a peer that the cap
// spares while the peer may hold them (Peer.Sent, §7.5): the last ones
// sent whose records are live.
const SentSpared = 3

// errIssuedFull: a peer's records of a kind are all still needed; no new
// token is minted (a connection's refresh is answered too_soon, a device's
// own refresh is not answered).
var errIssuedFull = errors.New("vault: token records full")

// issuedRoom makes room for a token of kind for p (with acc, minted in the
// same step and not yet recorded), on every path (§7.5): at most
// MaxIssuedPerKind live records a peer and kind. Records that ended, and
// denied ones whose denial the relay has (none queued or owed), are
// dropped; past the cap the oldest live one is denied, never one §6.3.1
// protects (of an open handshake, of the newest handshake, the newest
// re-mint), nor the one the peer last deposited under (DepositJTI), which
// it holds, nor one the vault sent it that it may hold (Peer.Sent); the
// next oldest goes instead. Only a peer's own refresh
// (mintStrict) is refused when nothing can be denied. With m.mu held.
func (m *Manager) issuedRoom(p *Peer, kind string, acc []IssuedToken, now time.Time) bool {
	pending := map[string]bool{}
	for _, e := range m.st.Outbox {
		if e != nil && !e.Done && e.Op == OpRevoke && e.Kind == "jti" {
			pending[e.Value] = true
		}
	}
	open := map[string]bool{}
	for _, og := range m.st.Outgoing {
		for _, t := range og.Issued {
			open[t.JTI] = true
		}
	}
	for _, aw := range m.st.Awaiting {
		for _, t := range aw.Issued {
			open[t.JTI] = true
		}
	}
	kept := m.st.Issued[:0]
	for _, t := range m.st.Issued {
		gone := t.PeerID == p.ID && t.Kind == kind &&
			(!now.Before(t.Exp) && !t.RevokeOwed || t.Denied && !pending[t.JTI] && !t.RevokeOwed)
		if !gone {
			kept = append(kept, t)
		}
	}
	if len(kept) != len(m.st.Issued) {
		m.st.Issued, m.dirty = kept, true
	}
	live, newestHS, newestRemint := []int{}, -1, -1
	for i, t := range m.st.Issued {
		if t.PeerID != p.ID || t.Kind != kind || t.Denied {
			continue
		}
		live = append(live, i)
		// Newest by the cap's order (capNewer, 0.101.14).
		if t.Handshake {
			if newestHS < 0 || m.capNewer(i, newestHS) {
				newestHS = i
			}
		} else if newestRemint < 0 || m.capNewer(i, newestRemint) {
			newestRemint = i
		}
	}
	n := len(live)
	for _, t := range acc {
		if t.PeerID == p.ID && t.Kind == kind {
			n++
		}
	}
	// Oldest first by the cap's order: the last it would call newest goes
	// first.
	sort.SliceStable(live, func(a, b int) bool { return m.capNewer(live[b], live[a]) })
	spared := m.sparedSent(p, kind, now)
	for _, i := range live {
		if n < MaxIssuedPerKind {
			return true
		}
		t := m.st.Issued[i]
		if i == newestHS || i == newestRemint || open[t.JTI] {
			continue // §6.3.1 protects it
		}
		if t.JTI == p.DepositJTI {
			continue // the one the peer holds: its next deposit would be refused token_revoked
		}
		if spared[t.JTI] {
			continue // sent to the peer, which may hold it
		}
		m.denyJTI(t.JTI, now)
		n--
	}
	if n < MaxIssuedPerKind {
		return true
	}
	if m.mintStrict && (p.Kind == KindDesktop || p.Kind == KindAgent) {
		// A desktop's or an agent's own refresh with nothing else to drop
		// (§7.5): its answers may be lost, not only uncollected, and it
		// must not reach its held token's end without one. The oldest
		// listed token goes, never the newest listed nor what §6.3.1
		// protects; the held one is never listed (a deposit under a listed
		// token releases it). One still in its mailbox costs it a §8.6
		// round, which goes on to the newest. A phone gets a token at
		// each unlock and has no need of it.
		newest := ""
		for k := len(p.Sent) - 1; k >= 0; k-- {
			if p.Sent[k].Kind == kind && spared[p.Sent[k].JTI] {
				newest = p.Sent[k].JTI
				break
			}
		}
		// Nor the standing token an address update carries while the
		// update is still out (§3.4.1): a copy of it may wait uncollected.
		carried := ""
		if rec := m.st.Relay.Recipients[p.ID]; rec != nil && !rec.Ended {
			if c, ok := unverifiedClaims(rec.Standing); ok {
				carried = c.Jti
			}
		}
		droppable := func(i int) bool {
			t := m.st.Issued[i]
			return !t.Denied && spared[t.JTI] && t.JTI != newest && t.JTI != p.DepositJTI &&
				t.JTI != carried && i != newestHS && i != newestRemint && !open[t.JTI]
		}
		// Counted first: it drops nothing unless that makes room, so a
		// refresh that is refused anyway denies no token (§7.5).
		can := 0
		for _, i := range live {
			if droppable(i) {
				can++
			}
		}
		if n-can < MaxIssuedPerKind {
			for _, i := range live {
				if n < MaxIssuedPerKind {
					break
				}
				if droppable(i) {
					m.denyJTI(m.st.Issued[i].JTI, now)
					n--
				}
			}
			return true
		}
	}
	if !m.mintStrict {
		// Every record left is protected (§6.3.1's three and the one the
		// peer holds): a path that must mint (a re-mint, a handshake's
		// token, rule U's answer) goes over the cap, told by an audit. It
		// ends by itself: the next mint finds an unprotected one once the
		// open handshake ends or the peer deposits under a newer token.
		m.audit(now, "issued_over_cap", p.ID)
	}
	return !m.mintStrict
}

// mailboxRank is the age order of the vault's mailbox iss, which issued a
// record: its key's rotation number (RelayState.Seq, OldRelayKey.Seq); ""
// is the current mailbox. One no longer held ranks below every held one.
func (st *State) mailboxRank(iss string) int {
	st.Relay.seqs()
	if iss == "" || iss == st.Relay.Mailbox {
		return st.Relay.Seq
	}
	for i := range st.Relay.Old {
		if st.Relay.Old[i].Mailbox == iss {
			return st.Relay.Old[i].Seq
		}
	}
	return -1
}

// newerRecord orders registry records a and b: one issued by a later
// mailbox of the vault's before one of an earlier key (mailboxRank), then
// a later exp; for the same exp, laterPlace says whether the later place
// in the registry is the newer.
func (st *State) newerRecord(a, b int, laterPlace bool) bool {
	x, y := st.Issued[a], st.Issued[b]
	if rx, ry := st.mailboxRank(x.Iss), st.mailboxRank(y.Iss); rx != ry {
		return rx > ry
	}
	if !x.Exp.Equal(y.Exp) {
		return x.Exp.After(y.Exp)
	}
	if laterPlace {
		return a > b
	}
	return a < b
}

// capNewer reports whether registry record a is newer than b for the cap
// (§7.2, 0.101.14): one issued by a later mailbox of the vault's before
// one of an earlier key (mailboxRank), then a later exp, then for the same
// exp the earlier place: a device keeps the first of two tokens with the
// same exp, so that one is the newer it may hold (heldNewer keeps the
// later place for the mark of a deposit already seen).
func (m *Manager) capNewer(a, b int) bool { return m.st.newerRecord(a, b, false) }

// heldNewer reports whether registry record a is newer than b for the held
// token (§7.2, 0.101.14): one issued by a later mailbox of the vault's
// before one of an earlier key (mailboxRank; after a relay-key change the
// peer follows the newer key, §3.4.2 RK17), then a later exp, then a later
// place.
func (m *Manager) heldNewer(a, b int) bool { return m.st.newerRecord(a, b, true) }

// noteDepositJTI records jti as the standing token p holds (DepositJTI)
// when it is a standing token the vault issued p, and newer than the one
// recorded (heldNewer: the current mailbox's first, then a later exp, then
// a later place in the registry): a late deposit under an older token does
// not move it back.
// A recorded one that was denied, ended or is gone holds nothing, and any
// deposit under one of p's standing tokens replaces it. With m.mu held.
func (m *Manager) noteDepositJTI(p *Peer, jti string, now time.Time) {
	if p == nil || jti == "" || jti == p.DepositJTI {
		return
	}
	cur, prev := -1, -1
	for i := range m.st.Issued {
		t := &m.st.Issued[i]
		if t.PeerID != p.ID || t.Kind != TokStanding {
			continue
		}
		switch t.JTI {
		case jti:
			if t.Denied || !now.Before(t.Exp) {
				return // a deposit the relay took under a token since denied or ended holds nothing
			}
			cur = i
		case p.DepositJTI:
			if !t.Denied && now.Before(t.Exp) {
				prev = i
			}
		}
	}
	if cur < 0 {
		return
	}
	if prev >= 0 && !m.heldNewer(cur, prev) {
		return // older than the one it holds
	}
	p.DepositJTI = jti
	m.dirty = true
	m.releaseSent(p, cur)
}

// releaseSent is a deposit under p's standing token, registry record i
// (Peer.Sent): p holds it, so the standing tokens sent that are older
// (heldNewer) are no longer spared (records denied or dropped leave the
// list at its next note, noteSentTo). p cannot go back to an older one: it ignores an update whose
// relay links it has all followed (§3.4.1 rule U, a duplicate), and takes a
// standing token from relay.token.issued only with a later exp (§7.2).
// Reconnect tokens are not released by a deposit: one that came without a
// standing token may still be the one p holds. With m.mu held.
func (m *Manager) releaseSent(p *Peer, i int) {
	kept := p.Sent[:0]
	for _, s := range p.Sent {
		j := m.issuedIndex(p.ID, s.JTI)
		if s.Kind == TokStanding && j >= 0 && (j == i || !m.heldNewer(j, i)) {
			continue
		}
		kept = append(kept, s)
	}
	if len(kept) != len(p.Sent) {
		p.Sent, m.dirty = kept, true
	}
}

// releaseEarlierSent is p following the vault's current relay key (S2 at
// it): p took an update carrying tokens for that key, and by rule U it does
// not go back to an earlier one, so the tokens sent on earlier mailboxes
// are no longer spared. It only releases: nothing is denied. With m.mu
// held.
func (m *Manager) releaseEarlierSent(p *Peer) {
	cur := m.issuingMailbox()
	kept := p.Sent[:0]
	for _, s := range p.Sent {
		if j := m.issuedIndex(p.ID, s.JTI); j >= 0 {
			if iss := m.st.Issued[j].Iss; iss != "" && iss != cur {
				continue
			}
		}
		kept = append(kept, s)
	}
	if len(kept) != len(p.Sent) {
		p.Sent, m.dirty = kept, true
	}
}

// issuedIndex is the registry index of p's live record jti; -1 when it is
// denied, gone or not p's.
func (m *Manager) issuedIndex(peer, jti string) int {
	for j := range m.st.Issued {
		if t := &m.st.Issued[j]; t.JTI == jti && t.PeerID == peer && !t.Denied {
			return j
		}
	}
	return -1
}

// sparedSent is the jtis of kind the cap spares for p as sent (Peer.Sent):
// of those whose records are live, the last SentSpared sent. With m.mu
// held.
func (m *Manager) sparedSent(p *Peer, kind string, now time.Time) map[string]bool {
	out := map[string]bool{}
	for k := len(p.Sent) - 1; k >= 0 && len(out) < SentSpared; k-- {
		s := p.Sent[k]
		if s.Kind != kind {
			continue
		}
		if j := m.issuedIndex(p.ID, s.JTI); j >= 0 && now.Before(m.st.Issued[j].Exp) {
			out[s.JTI] = true
		}
	}
	return out
}

// sentHolds reports whether jti is among the tokens sent p (Peer.Sent).
func (p *Peer) sentHolds(jti string) bool {
	for _, s := range p.Sent {
		if s.JTI == jti {
			return true
		}
	}
	return false
}

// carry records on the message id to p, in the outbox, the vault's own
// tokens it carries (OutboxEntry.Carries), stored with the entry before
// any deposit of it; they join Peer.Sent when it is Tried (at load too, for
// one a crash left untold). A copy sent from memory (volatile, never
// stored) has nothing stored to be marked by, so its tokens join Peer.Sent
// at once. A token without a jti is left out. With m.mu held.
func (m *Manager) carry(p *Peer, id string, toks ...string) {
	var jtis []string
	for _, tok := range toks {
		if c, ok := unverifiedClaims(tok); ok && c.Jti != "" {
			jtis = append(jtis, c.Jti)
		}
	}
	m.carryJTIs(p, id, jtis)
}

// carryJTIs is carry with the tokens' jtis.
func (m *Manager) carryJTIs(p *Peer, id string, jtis []string) {
	if len(jtis) == 0 {
		return
	}
	for _, e := range m.st.Outbox {
		if e != nil && !e.Done && e.PeerID == p.ID && e.InnerID == id {
			e.Carries, m.dirty = append(e.Carries, jtis...), true
			return
		}
	}
	for _, e := range m.volatile {
		if e != nil && e.PeerID == p.ID && e.ID == id {
			m.noteSent(p, jtis...)
			return
		}
	}
}

// noteSent adds the tokens jtis, brought to p now, to p's sent list.
// With m.mu held.
func (m *Manager) noteSent(p *Peer, jtis ...string) {
	if m.st.noteSentTo(p, jtis, m.now()) {
		m.dirty = true
	}
}

// noteSentTok is noteSent for the token tok (its jti).
func (m *Manager) noteSentTok(p *Peer, tok string) {
	if c, ok := unverifiedClaims(tok); ok && c.Jti != "" {
		m.noteSent(p, c.Jti)
	}
}

// tried is e's deposit having possibly reached the relay (Tried): the
// tokens it carries are among those sent its peer (noteCarried).
func (m *Manager) tried(e *OutboxEntry) {
	if m.st.noteCarried(e, m.now()) {
		m.dirty = true
	}
}

// noteCarried adds the tokens e carries to those sent e's peer
// (noteSentTo). It reports whether the list changed.
func (st *State) noteCarried(e *OutboxEntry, now time.Time) bool {
	if len(e.Carries) == 0 {
		return false
	}
	p := st.Devices[e.PeerID]
	if p == nil {
		p = st.Connections[e.PeerID]
	}
	if p == nil {
		return false
	}
	return st.noteSentTo(p, e.Carries, now)
}

// noteSentTo adds jtis, the tokens of records in the registry, to p's
// sent list (Peer.Sent), last in the order. One already listed keeps its
// place (a message's retry does not move it); one already released is not
// listed again: a standing token no newer than the held one (DepositJTI,
// the held order), or a token of an earlier mailbox once p follows the
// vault's current relay key (its recipient record at the current key). The
// list keeps of each kind the last SentSpared with live records; records
// denied, ended or gone leave it. With a zero now (at load, where no time
// is known) nothing is judged ended and nothing leaves: the next note
// trims. It reports whether the list changed.
func (st *State) noteSentTo(p *Peer, jtis []string, now time.Time) bool {
	index := func(jti string) int {
		for i := range st.Issued {
			if t := &st.Issued[i]; t.JTI == jti && t.PeerID == p.ID {
				return i
			}
		}
		return -1
	}
	live := func(i int) bool {
		return i >= 0 && !st.Issued[i].Denied && (now.IsZero() || now.Before(st.Issued[i].Exp))
	}
	held := index(p.DepositJTI)
	if !live(held) {
		held = -1
	}
	followsCurrent := false
	if rec := st.Relay.Recipients[p.ID]; rec != nil && rec.KeyForSeq == st.Relay.Seq && st.Relay.Seq > 0 {
		followsCurrent = true
	}
	released := func(i int) bool {
		t := &st.Issued[i]
		if t.Kind == TokStanding && held >= 0 && !st.newerRecord(i, held, true) {
			return true
		}
		return followsCurrent && st.mailboxRank(t.Iss) < st.Relay.Seq
	}
	next := append([]SentToken(nil), p.Sent...)
	for _, j := range jtis {
		if p.sentHolds(j) {
			continue
		}
		i := index(j)
		if !live(i) || released(i) {
			continue
		}
		if k := st.Issued[i].Kind; k == TokStanding || k == TokReconnect {
			next = append(next, SentToken{JTI: j, Kind: k})
		}
	}
	if !now.IsZero() {
		// From the newest: of each kind SentSpared live ones stay; the
		// rest, and the dead, go.
		var count [2]int
		kept := make([]SentToken, 0, len(next))
		for k := len(next) - 1; k >= 0; k-- {
			s := next[k]
			if !live(index(s.JTI)) {
				continue
			}
			c := &count[0]
			if s.Kind == TokReconnect {
				c = &count[1]
			}
			if *c++; *c > SentSpared {
				continue
			}
			kept = append(kept, s)
		}
		slices.Reverse(kept)
		next = kept
	}
	if slices.Equal(next, p.Sent) {
		return false
	}
	p.Sent = next
	return true
}

// withdrawTypes are the member's withdrawals and a deletion's removal
// notices (M, §7.5). connection.approved is in the requests' term and a
// removal's notice in the removed contact's reservation, each queued
// there directly.
var withdrawTypes = map[string]bool{
	"data.revoked": true, "location.stopped": true, "connection.removed": true,
}

// classify is a message's class at the door (§7.5): a device's copy in the
// copies term; work admitted for its peer in own work; a member's
// withdrawal or removal in M; anything else to a contact or an agent in
// that peer's content.
func (m *Manager) classify(p *Peer, typ string) msgClass {
	switch {
	case p.Kind == KindApp || p.Kind == KindDesktop:
		return msgClass{acct: AcctCopies}
	case m.admitting == p.ID:
		return msgClass{acct: AcctOwn, peer: p.ID}
	case p.Kind == KindConnection && withdrawTypes[typ]:
		return msgClass{acct: AcctWithdraw, peer: p.ID}
	}
	return msgClass{acct: AcctContent, peer: p.ID}
}

// WithdrawRetrier is implemented by features that keep a "not told" mark
// on a record whose withdrawal the queue did not take (§7.5): a grant's
// revocation, a share's stop. RetryWithdrawals sends them again and
// clears each mark only once the queue took its notice.
type WithdrawRetrier interface {
	RetryWithdrawals(s *Session)
}

// retryWithdrawals asks each WithdrawRetrier to send what it owes. With
// m.mu held, at housekeeping.
func (m *Manager) retryWithdrawals(now time.Time) {
	for _, f := range m.features {
		if r, ok := f.(WithdrawRetrier); ok {
			r.RetryWithdrawals(m.session(now))
		}
	}
}
