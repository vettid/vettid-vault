package vault

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (0.101.3): the state's limit, a stopgap until conversations move
// out of the state (card GC #34239). The parent stores the state only up
// to about 64 MiB. The whole state, as stored, may hold at most
// StateLimit: every input that can grow it is checked against it before
// it is taken in (a connection's message, a device's or an agent's
// request), and one connection's own part (its conversation, dedupe
// marks, kept answers and record) at most a quarter of it. The 9 MiB
// left below the object's limit hold what can pass it (StateHeadroom).
const (
	// StateLimit is the member's content limit, L (47 MiB, the owner's, 2026-12-27:
	// 1 MiB below the earlier 48 holds the audit log's term and
	// leaves room to spare in the object).
	StateLimit = 47 << 20

	stateWarnPercent = 80
	// stateRearmPercent: a warning comes again only after the state has
	// fallen below this (hysteresis).
	stateRearmPercent = 70
	// stateMarkCost bounds what a handled message adds beside its body:
	// its dedupe marks (msg_id and inner id) and the answer kept for it.
	stateMarkCost = 1024
	// stateFeedEvery: the full notices come at most once a day.
	stateFeedEvery = 24 * time.Hour
)

// ConnSizer is a feature whose part of the state grows per connection: it
// reports each connection's stored size (the bytes its JSON encoder
// wrote) as of its last Save.
type ConnSizer interface {
	ConnSizes() map[string]int
}

// ConnGrower is a feature whose stored part can still grow per connection
// with no door to pass (§7.5): an outcome a sent text can still gain. It
// reports, as of its last Save, what each connection's part can still
// take; the measure counts it, in the contact's quarter and the limit, as
// if it were stored.
type ConnGrower interface {
	ConnGrowth() map[string]int
}

// stateSize is the state's measure: exact at the last write's encoding,
// plus an upper bound of what was taken in since.
type stateSize struct {
	used  int            // the whole state, as last encoded
	conn  map[string]int // a connection's part of them, as last encoded
	grown int            // taken in since, at most
	// residue: the retired epochs and token records as last encoded (§7.5),
	// counted as the flat stateStandingCost a peer instead (stateUsed).
	residue   int
	connGrown map[string]int
	// share: of conn, what counts for a sender's share of the shared
	// reserve (0.101.15, measureState).
	share     map[string]int
	estimated int // every estimate taken, summed across measures (tests)
	selfMark  int // the current message's own msg_id mark, in grown
}

func (m *Manager) stateLimit() int {
	if m.opt.StateLimit > 0 {
		return m.opt.StateLimit
	}
	return StateLimit
}

// measureState measures the state from pt, its encoding as just made
// (persistState): all of it; a connection's part is its conversation and
// the like (ConnSizer), its dedupe marks, the answers kept for it and its
// record.
func (m *Manager) measureState(pt []byte) {
	conn := map[string]int{}
	// share: of conn, the content that counts for the sender's share of
	// the shared reserve (0.101.15): not its audit rows, not the vault's
	// own work or withdrawals on their way to it, and of a contact's
	// record only what passes its reservation.
	share := map[string]int{}
	growth, grows := map[string]int{}, 0
	for _, f := range m.features {
		if cs, ok := f.(ConnSizer); ok {
			for c, n := range cs.ConnSizes() {
				conn[c] += n
				share[c] += n
			}
		}
		if cg, ok := f.(ConnGrower); ok {
			for c, n := range cg.ConnGrowth() {
				if _, ok := m.st.Connections[c]; !ok {
					continue // a removed connection's part gains nothing more
				}
				conn[c] += n
				share[c] += n
				growth[c] += n
				grows += n
			}
		}
	}
	// §3.4.2 RK14 step 2: what each connection's kept ids can still gain,
	// as if stored (keptGrowth), in the contact's own part, never in its
	// reservation.
	mbs := m.keptMailboxNames()
	for c, p := range m.st.Connections {
		if n := keptGrowth(p, mbs); n > 0 {
			conn[c] += n
			share[c] += n
			growth[c] += n
			grows += n
		}
	}
	// A connection's part, and (§7.5) an agent's: their marks and kept
	// answers (and their records, below).
	owned := func(id string) bool {
		if _, ok := m.st.Connections[id]; ok {
			return true
		}
		return m.st.Devices[id] != nil // (§7.5) a device's or an agent's bookkeeping counts in its part
	}
	for k := range m.st.SeenInner {
		if c, _, ok := strings.Cut(k, "|"); ok && owned(c) {
			conn[c] += seenEntrySize(k)
			share[c] += seenEntrySize(k)
		}
	}
	for k, r := range m.st.Responses {
		if c, _, ok := strings.Cut(k, "|"); ok && owned(c) {
			conn[c] += responseEntrySize(k, r)
			share[c] += responseEntrySize(k, r)
		}
	}
	// (§7.5) A device's held requests and every sender's audit rows.
	for _, h := range m.st.Held {
		if h != nil && owned(h.DeviceID) {
			conn[h.DeviceID] += base64.StdEncoding.EncodedLen(len(h.Inner)) + 256
			share[h.DeviceID] += base64.StdEncoding.EncodedLen(len(h.Inner)) + 256
		}
	}
	for k, id := range m.st.MsgIDPeer {
		if owned(id) {
			conn[id] += 2*len(k) + len(id) + 64 // the relay mark and its sender's entry
			share[id] += 2*len(k) + len(id) + 64
		}
	}
	for _, a := range m.st.Audit {
		if a.PeerID != "" && owned(a.PeerID) {
			conn[a.PeerID] += len(a.Event) + len(a.PeerID) + len(a.Ref) + 80
		}
	}
	// (§7.5) And the outbox entries to it not yet delivered.
	for _, e := range m.st.Outbox {
		// A connection's and an agent's (its answers); not an app's or a
		// desktop's copies: a device's part is bookkeeping.
		if p := m.peer(e.PeerID); !e.Done && p != nil && (p.Kind == KindConnection || p.Kind == KindAgent) {
			conn[e.PeerID] += m.outboxCost(len(e.Payload) + len(e.Held))
			if (e.Acct == AcctContent || e.Acct == "") && !e.Handshake && !e.Confirm {
				// Not a queued answer or hs.confirm: those are in its
				// reservation (reservedPart).
				share[e.PeerID] += m.outboxCost(len(e.Payload) + len(e.Held))
			}
		}
	}
	// The records' sizes as encoded in pt (stateRecordSizes), else each
	// encoded again.
	residue := 0
	if rs, ok := m.stateRecordSizes(pt); ok {
		for id, n := range rs.conns {
			conn[id] += n
			share[id] += rs.content[id] // of a contact's record, what its reservation does not hold
		}
		for id, n := range rs.agents {
			conn[id] += n // an agent's record in its part (§7.5); in copies' account, so not its share
		}
		residue = rs.residue
	} else {
		before := maps.Clone(conn)
		content := map[string]int{}
		residue = m.stateRecordSizesMarshal(conn, content)
		for id, n := range conn {
			if d := n - before[id]; d != 0 {
				if _, ok := m.st.Connections[id]; ok {
					share[id] += content[id]
				} // an agent's record: in copies' account, not its share
			}
		}
	}
	m.size = stateSize{used: len(pt), conn: conn, share: share, estimated: m.size.estimated + m.size.grown, selfMark: m.size.selfMark,
		residue: residue}
	// §7.5: the accounts, from the encoding itself; what the door took since
	// the last write is in it now.
	acc, err := m.measureAccounts(pt)
	if err != nil {
		// A field with no account (the tests fail on it): placed in content,
		// so nothing goes uncounted.
		acc = &accountsOf{total: map[Account]int{AcctContent: len(pt)}, contact: map[string]int{}}
	}
	for c, n := range growth {
		acc.contact[c] += n // §7.5: what the contact's part can still gain, as if stored
	}
	m.acct = acctState{measured: acc}
	m.acct.unused = m.reservedUnused() + grows // §7.5: content counts each contact's whole reservation, and what can still grow
	m.acct.grows = grows
	m.dropReserveMarks()
	if testAfterMeasure != nil {
		testAfterMeasure(m, pt, err)
	}
}

// testAfterMeasure, when set (tests only), sees every write's measure.
var testAfterMeasure func(m *Manager, pt []byte, err error)

// seenEntrySize bounds a dedupe mark's stored size: "key":"time", in a
// map (a time is at most 37 bytes as JSON, RFC 3339 with nanoseconds).
func seenEntrySize(k string) int { return len(k) + 37 + 4 }

// responseEntrySize bounds a kept answer's stored size, without encoding
// its plaintext: "key":{"inner":"base64","expires":"time"}.
func responseEntrySize(k string, r CachedResponse) int {
	return len(k) + 4 + base64.StdEncoding.EncodedLen(len(r.Inner)) + len(`{"inner":"","expires":}`) + 37
}

// stateRoom reports whether n more bytes fit: the state under the limit
// and, for a connection or an agent (peer not ""), its part under a
// quarter of it (convFull: that quarter is what refused). Taken, they
// count until the next write measures the state. later: only what was
// taken in since the last write refuses, not the measured size; the
// caller then leaves the message for after the batch's write (left open)
// instead of dropping it (§7.5: never drop on the estimate).
func (m *Manager) stateRoom(peer string, n int) (ok, convFull bool) {
	ok, convFull, _ = m.stateRoomLater(peer, n)
	return ok, convFull
}

func (m *Manager) stateRoomLater(peer string, n int) (ok, convFull, later bool) {
	lim := m.stateLimit()
	grown := max(m.size.grown-m.size.selfMark, 0) // not the message's own mark (§7.5: never held back by itself)
	if over := m.stateUsed() + n - lim; over > 0 {
		m.stateEvictAnswers(over, "") // §7.5: kept answers go before anything is refused, on the measured size
	}
	m.stateEvictOwn(peer, n, lim/4, lim)
	measured := m.stateUsed()+n <= lim
	if m.stateUsed()+grown+n > lim {
		return false, false, measured && (peer == "" || m.size.conn[peer]+n <= lim/4)
	}
	if peer != "" && m.size.conn[peer]+m.size.connGrown[peer]+n > lim/4 {
		return false, true, m.size.conn[peer]+n <= lim/4
	}
	m.size.grown += n
	if peer != "" {
		if m.size.connGrown == nil {
			m.size.connGrown = map[string]int{}
		}
		m.size.connGrown[peer] += n
	}
	m.acctGrow(AcctContent, peer, n) // §7.5: content's account
	return true, false, false
}

// stateInCost bounds what an input itself adds to the state, as stored,
// from raw, its sealed envelope (longer than its plaintext): its text
// escaped (at most six bytes a byte) and its marks. What its handling
// sends (an answer, a copy to each device, a profile to each connection)
// is counted where it is made: each outbox entry when it is queued, a
// kept answer when it is kept (§7.5).
func (m *Manager) stateInCost(raw []byte) int { return m.stateInCostN(len(raw)) }

func (m *Manager) stateInCostN(n int) int { return 6*n + stateMarkCost }

// outboxCost bounds an outbox entry's stored size: its payload in base64
// and its other fields.
func (m *Manager) outboxCost(payload int) int {
	return base64.StdEncoding.EncodedLen(payload) + 768
}

// stateFits reports whether n more bytes fit under the limit, and takes
// them if so.
func (m *Manager) stateFits(n int) bool {
	ok, _ := m.stateRoom("", n)
	return ok
}

// stateEvictAnswers drops kept answers (§8.2), oldest first, until about
// need bytes are freed (§7.5): they are a cache, and go before a message
// is dropped or a request refused for the whole limit. A copy of their
// request is still deduplicated, without its answer, as past 24 hours.
func (m *Manager) stateEvictAnswers(need int, peer string) {
	if len(m.st.Responses) == 0 {
		return
	}
	keys := make([]string, 0, len(m.st.Responses))
	for k := range m.st.Responses {
		if peer == "" || strings.HasPrefix(k, peer+"|") {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return m.st.Responses[keys[i]].Expires.Before(m.st.Responses[keys[j]].Expires) })
	for _, k := range keys {
		if need <= 0 {
			break
		}
		r := m.st.Responses[k]
		sz := responseEntrySize(k, r)
		suite.Wipe(r.Inner)
		delete(m.st.Responses, k)
		m.size.used -= sz
		if c, _, ok := strings.Cut(k, "|"); ok {
			if _, counted := m.size.conn[c]; counted {
				m.size.conn[c] -= sz
			}
		}
		need -= sz
		m.dirty = true
	}
}

// stateEvictOwn: before a sender is refused at its quarter q (raised by
// its reserve, for stateRoomReservePeek), its own kept answers go,
// oldest first (§7.5: a device's large reads would fill its part).
func (m *Manager) stateEvictOwn(peer string, n, q, wholeLim int) {
	if peer == "" {
		return
	}
	// Only when the quarter, on the measured size, is what refuses: not on
	// the estimate, not when the whole limit refuses anyway.
	if over := m.size.conn[peer] + n - q; over > 0 && m.stateUsed()+n <= wholeLim {
		m.stateEvictAnswers(over, peer)
	}
}

// MaxCopyDevices: at most this many apps and desktops (§7.5). Each gets a
// copy of every message (sealed, in base64: about 330 KB for one of the
// largest), so that one admitted input's copies stay within the headroom.
const MaxCopyDevices = 16

// copyDevices counts the apps and desktops, paired or being paired (an
// open pairing invitation; not one for a recovery or a transfer, which
// replaces a phone and always works).
func (m *Manager) copyDevices() int {
	n := m.pairedCopyDevices()
	now := m.now()
	for _, inv := range m.st.Invites {
		if inv == nil || inv.Transfer || inv.CreatedBy == inviteByRecovery {
			continue
		}
		if inv.Used {
			// Used: its pairing counts until it is approved (then it is a
			// paired device), declined or expires, once.
			if r, waiting := m.pairingRequest(inv.ID); r == nil && waiting == "" {
				continue
			}
		} else if !inv.Exp.IsZero() && now.After(inv.Exp) {
			continue
		}
		if inv.Kind == KindApp || inv.Kind == KindDesktop {
			n++
		}
	}
	return n
}

// pairedCopyDevices counts the apps and desktops paired.
func (m *Manager) pairedCopyDevices() int {
	n := 0
	for _, p := range m.st.Devices {
		if p.Kind == KindApp || p.Kind == KindDesktop {
			n++
		}
	}
	return n
}

// connPastQuarter reports whether a connection's part has reached its
// quarter of the limit (§7.5).
func (m *Manager) connPastQuarter(id string) bool {
	return m.size.conn[id]+m.size.connGrown[id] >= m.stateLimit()/4
}

// ConnectionRoom refuses the member's message to connection id with limit
// storage while that connection's part is at its quarter (§7.5): its
// undelivered sends count there, so that one contact cannot fill the
// vault. Nothing is queued.
func (s *Session) ConnectionRoom(id string) error {
	if s.m != nil && s.m.connPastQuarter(id) {
		return LimitError("storage", s.m.stateLimit())
	}
	return nil
}

// stateFitsMeasured is stateFits for what cannot wait for a later batch
// (an approval that runs a held request): refused only on the measured
// size, counted either way.
func (m *Manager) stateFitsMeasured(n int) bool {
	ok, _, later := m.stateRoomLater("", n)
	if !ok && later {
		m.stateCharge(n)
		return true
	}
	return ok
}

// stateCharge counts n bytes taken in whatever the limit (what still goes
// through past it).
func (m *Manager) stateCharge(n int) { m.size.grown += n }

// stateFull drops a connection's message past the limit (§7.5): acked,
// without a dedupe mark (its msg_id mark is taken back too), audited
// drop.full; the member is told at most once a day, for the vault or for
// that connection.
// It reports whether the drop made a new notice (the sender's, or a feed
// item): such a drop is acked only after the write that holds it.
func (m *Manager) stateFull(p *Peer, innerID string, dropped time.Time, convFull bool, now time.Time) (notice bool) {
	if m.msgID != "" {
		delete(m.st.SeenMsgIDs, m.msgID)
	}
	m.auditRef(now, "full", p.ID, innerID)

	if convFull { // the connection's quarter, not the vault, is full
		if m.st.StorageConvFed == nil {
			m.st.StorageConvFed = map[string]time.Time{}
		}
		if at, ok := m.st.StorageConvFed[p.ID]; !ok || now.Sub(at) >= stateFeedEvery {
			m.st.StorageConvFed[p.ID] = now
			m.record(Activity{Kind: "storage.conversation_full", ConnectionID: p.ID, Ref: p.ID, Feed: true}, now)
			notice = true
		}
		return notice
	}
	if now.Sub(m.st.StorageFullFed) >= stateFeedEvery {
		m.st.StorageFullFed = now
		m.record(Activity{Kind: "storage.full", Ref: "vault", Feed: true}, now)
		notice = true
	}
	return notice
}

// stateWarn tells the member each time the state passes 80% of the limit
// (housekeeping): again once it has fallen below and risen past it.
func (m *Manager) stateWarn(now time.Time) {
	pct := (m.stateUsed() + m.size.grown) * 100 / max(m.stateLimit(), 1)
	switch {
	case pct >= stateWarnPercent && !m.st.StorageWarned:
		m.st.StorageWarned = true
		m.record(Activity{Kind: "storage.warning", Ref: "vault", Feed: true}, now)
	case pct < stateRearmPercent && m.st.StorageWarned:
		m.st.StorageWarned = false
		m.dirty = true
	}
	// And for each connection, at 80% of its quarter.
	quarter := m.stateLimit() / 4
	for _, id := range sortedKeys(m.st.Connections) {
		cpct := (m.size.conn[id] + m.size.connGrown[id]) * 100 / max(quarter, 1)
		switch {
		case cpct >= stateWarnPercent && !m.st.StorageConvWarned[id]:
			if m.st.StorageConvWarned == nil {
				m.st.StorageConvWarned = map[string]bool{}
			}
			m.st.StorageConvWarned[id] = true
			m.record(Activity{Kind: "storage.conversation_warning", ConnectionID: id, Ref: id, Feed: true}, now)
		case cpct < stateRearmPercent && m.st.StorageConvWarned[id]:
			delete(m.st.StorageConvWarned, id)
			m.dirty = true
		}
	}
}

// stateTrimAtUnlock: at the unlock, if the state is past the limit once
// what has expired is gone, the kept answers go too (§7.5): a later copy
// is still deduplicated, without its answer, as past 24 hours.
func (m *Manager) stateTrimAtUnlock() {
	m.exportLive()
	m.prune()
	pt, err := json.Marshal(m.st)
	if err != nil {
		return
	}
	m.measureState(pt)
	suite.Wipe(pt) // the state's plaintext: wiped as persistState wipes its copy
	// §7.5: content against L (the other accounts have their own terms).
	// Only stored bytes: what can still grow is not stored, and nothing
	// dropped here makes it smaller.
	lim := m.stateLimit()
	stored := m.stateUsed() - m.acct.grows
	if stored <= lim {
		return
	}
	over := stored - lim
	for k, r := range m.st.Responses {
		over -= responseEntrySize(k, r)
		suite.Wipe(r.Inner)
	}
	m.st.Responses = map[string]CachedResponse{}
	m.dirty = true
	if over <= 0 {
		return
	}
	// The last resort: still past the limit, the dedupe marks go, oldest
	// first, until the unlock's own write fits under the limit. A copy of
	// a message handled long ago may then be handled again (§7.5 residual).
	type mark struct {
		inner bool
		key   string
		at    time.Time
	}
	var marks []mark
	for k, at := range m.st.SeenInner {
		marks = append(marks, mark{true, k, at})
	}
	for k, at := range m.st.SeenMsgIDs {
		marks = append(marks, mark{false, k, at})
	}
	sort.Slice(marks, func(i, j int) bool { return marks[i].at.Before(marks[j].at) })
	for _, mk := range marks {
		if over <= -stateUnlockHeadroom {
			break
		}
		if mk.inner {
			delete(m.st.SeenInner, mk.key)
		} else {
			delete(m.st.SeenMsgIDs, mk.key)
		}
		over -= seenEntrySize(mk.key)
	}
	m.note(m.now(), "state_marks_dropped", "") // audited: the residual took effect
}

// §7.5: a connection's calls, receipts and identity rotations keep working
// at its quarter and at the whole limit, within a reserve: up to
// stateConnReserve past its quarter for one connection, and up to
// stateAllReserve past the limit for all of them together, inside the
// headroom below the object's limit. Past it they are dropped too.
const (
	stateConnReserve = 256 << 10
	stateAllReserve  = 2 << 20
	// stateAppReserve: past the limit, beyond the shared reserve, for the
	// member's own app alone, so that no other sender can use up what the
	// member needs.
	stateAppReserve = 256 << 10
	// stateShareReserve (0.101.15): of the shared reserve, the most one
	// contact or agent takes past the limit (its share).
	stateShareReserve = 256 << 10
	// stateRequestCost bounds a stranger's pending connection request as
	// stored, at its worst, with what it adds (its names cut to 64
	// characters and the name it shows, a token of MaxTokenLen, 32
	// features of 32 bytes, its queued hs.resp, its tokens' records and a
	// feed item): 8,281 bytes measured while it waits for hs.fin, 7,909 as
	// a request; of which MaxRequests come in by themselves, at any fill
	// (TestStateRequestCost).
	stateRequestCost = 8704
	// stateFeedItemCost bounds a feed item as stored.
	stateFeedItemCost = 1 << 10
)

// StateHeadroom is what the state may hold above StateLimit, the sum in
// one place (§7.5):
//   - the shared reserve (2 MiB) and the member's app's own (256 KiB);
//   - one admitted message's copies to every app and desktop (a padded
//     inner of 245,760 bytes, sealed, in base64, and its entry's fields:
//     16 × 328,536 bytes);
//   - the room the unlock's own write needs (256 KiB);
//   - strangers' pending connection requests (128 × 8.5 KiB);
//   - the upkeep band U (3 MiB), which with the above makes the ceiling C;
//   - the margin M (3 MiB) above C for what must not be lost.
//
// The parent's object holds StateLimit and this, with 321,838 bytes to
// spare (parent.TestStateLimitFitsMaxObject fails if the parts no longer
// fit).
func StateHeadroom() int {
	return stateTerms() + stateUpkeepBand + stateMustMargin + stateFeedTerm + stateEvidenceTerm + stateSpareTerm + stateAuditTerm + stateLinkTerm
}

// stateRoomReserve is stateRoomLater with the reserve: the limit and the
// quarter raised by the reserve's amounts.
func (m *Manager) stateRoomReserve(peer string, n int) (ok, convFull, later bool) {
	ok, convFull, later = m.stateRoomReservePeek(peer, n)
	if !ok {
		return ok, convFull, later
	}
	if m.shareLimited(peer) && m.pastLimit(n) {
		if _, marked := m.st.ReserveMarks[peer]; !marked {
			// Its first message admitted past the limit: its part now is
			// the mark its share counts from (§7.5, 0.101.15).
			if m.st.ReserveMarks == nil {
				m.st.ReserveMarks = map[string]int{}
			}
			// Its part as measured: what this batch took before is in its
			// share (an estimate there could only set the mark too high).
			m.st.ReserveMarks[peer] = m.sharePart(peer)
			m.dirty = true
		}
	}
	m.size.grown += n
	if m.size.connGrown == nil {
		m.size.connGrown = map[string]int{}
	}
	m.size.connGrown[peer] += n
	return true, false, false
}

// stateRoomReservePeek is stateRoomReserve's decision, taking nothing but
// the sender's own kept answers (stateEvictOwn).
func (m *Manager) stateRoomReservePeek(peer string, n int) (ok, convFull, later bool) {
	lim := m.stateLimit() + stateAllReserve
	if d := m.st.Devices[peer]; d != nil && d.Kind == KindApp {
		lim += stateAppReserve // the member's own app: a reserve no other sender can use
	}
	q := m.stateLimit()/4 + stateConnReserve
	m.stateEvictOwn(peer, n, q, lim)
	grown := max(m.size.grown-m.size.selfMark, 0) // not the message's own mark
	measured := m.stateUsed()+n <= lim && m.size.conn[peer]+n <= q
	if m.stateUsed()+grown+n > lim {
		return false, false, measured
	}
	if m.size.conn[peer]+m.size.connGrown[peer]+n > q {
		return false, true, measured
	}
	if m.shareLimited(peer) && m.pastLimit(n) {
		// (0.101.15) Past the limit, a contact or an agent takes at most
		// stateShareReserve of the shared reserve: its part's growth over
		// its mark (its measured size at its first message admitted past
		// the limit).
		// Its first message past the limit is admitted within the shared
		// reserve whatever its size (a reserve message's estimate can be
		// past the share by itself); it sets the mark (stateRoomReserve).
		if mark, marked := m.st.ReserveMarks[peer]; marked {
			measured := m.sharePart(peer) - mark // its growth as measured
			if measured+m.size.connGrown[peer]+n > stateShareReserve {
				// One message, though its estimate alone passes what is left,
				// is admitted while nothing of the sender's was taken since
				// the last write and its measured growth is below the share:
				// it passes the share by one message at most.
				if m.size.connGrown[peer] > 0 || measured >= stateShareReserve {
					return false, false, measured < stateShareReserve
				}
			}
		}
	}
	return true, false, false
}

// sharePart is peer's part as it counts for its share (size.share; the
// part itself before any measure).
func (m *Manager) sharePart(peer string) int {
	if m.size.share != nil {
		return m.size.share[peer]
	}
	return m.size.conn[peer]
}

// shareLimited reports whether peer's use of the shared reserve is limited
// to its share (§7.5, 0.101.15): a contact or an agent, not the member's
// apps and desktops.
func (m *Manager) shareLimited(peer string) bool {
	if _, ok := m.st.Connections[peer]; ok {
		return true
	}
	d := m.st.Devices[peer]
	return d != nil && d.Kind == KindAgent
}

// pastLimit reports whether n more bytes take the state past its limit:
// into the shared reserve.
func (m *Manager) pastLimit(n int) bool {
	grown := max(m.size.grown-m.size.selfMark, 0)
	return m.stateUsed()+grown+n > m.stateLimit()
}

// dropReserveMarks drops every share's mark once the state is under its
// limit again (§7.5, 0.101.15): the next time past it starts each share
// afresh. At a measure.
func (m *Manager) dropReserveMarks() {
	if len(m.st.ReserveMarks) > 0 && m.stateUsed() <= m.stateLimit() {
		// Not marked dirty: the write that measured is done, and the stored
		// state keeps the marks until the next one; a load measures again
		// and drops them there too.
		m.st.ReserveMarks = nil
	}
}

// stateUnlockHeadroom: the room the unlock's last resort leaves below the
// limit for the unlock's own records.
const stateUnlockHeadroom = 256 << 10

// forgetPeerMarks deletes a removed connection's dedupe marks and the
// answers kept for it (§7.5): its later copies are refused anyway, and a
// new connection has a new id.
func (m *Manager) forgetPeerMarks(id string) {
	pre := id + "|"
	for k := range m.st.SeenInner {
		if strings.HasPrefix(k, pre) {
			delete(m.st.SeenInner, k)
		}
	}
	for k, cr := range m.st.Responses {
		if strings.HasPrefix(k, pre) {
			suite.Wipe(cr.Inner)
			delete(m.st.Responses, k)
		}
	}
	delete(m.size.conn, id)
	delete(m.size.connGrown, id)
	delete(m.st.StorageConvFed, id)
	delete(m.st.StorageConvWarned, id)
	delete(m.st.KeepMarks, id)
	delete(m.st.ReserveMarks, id)  // its share's mark (0.101.15)
	for k := range m.st.SeenInit { // its answered hs.inits' marks: a removed peer's are refused anyway
		if strings.HasPrefix(k, pre) || strings.Contains(k, "|"+pre) {
			delete(m.st.SeenInit, k)
		}
	}
	for k, pid := range m.st.MsgIDPeer {
		if pid == id {
			delete(m.st.SeenMsgIDs, k)
			delete(m.st.MsgIDPeer, k)
		}
	}
}

// unsavedWait is the write's backoff after a refused write (§7.5): none
// for the next batch, then 1 s, twice as long each time, at most 10
// minutes; 0 while writes succeed.
func (m *Manager) unsavedWait() time.Duration {
	m.mu.Lock()
	n := m.unsavedFails
	m.mu.Unlock()
	if n == 0 {
		return 0
	}
	return unsavedBackoff(n)
}

// unsavedBackoff: the next batch tries the write once more at once; after
// that 1 s, twice as long each time, at most 10 minutes.
func unsavedBackoff(n int) time.Duration {
	if n <= 1 {
		return 0
	}
	return min(time.Second<<min(n-2, 10), 10*time.Minute)
}

// loopWait is Run's wait after a step that failed: collectWait, and while
// writes are refused at most unsavedCollectEvery (§7.5: a lock or a
// deletion from a device gets in; the write waits for its own backoff,
// nextWriteTry, not for this).
func (m *Manager) loopWait(refused int, err error) time.Duration {
	wait := collectWait(refused, err)
	if busyRetryAfter(err) > 0 {
		return wait // the relay's busy signal stands
	}
	if m.unsavedWait() > 0 || errors.Is(err, errUnsavedWait) {
		wait = min(wait, unsavedCollectEvery)
	}
	return wait
}

// unsavedCollectEvery: while writes are refused, the vault still collects
// at most this far apart.
const unsavedCollectEvery = 15 * time.Second

// errUnsavedWait: a batch's write not tried, its backoff not over.
var errUnsavedWait = errors.New("vault: the state's write waits for its backoff")

// stateFrees are the requests that may free room (§7.5): during the
// write's backoff a batch that ran one tries its write at once.
var stateFrees = map[string]bool{
	"message.delete": true, "message.attachment.discard": true, "item.delete": true, "feed.delete": true,
	"location.history.delete": true, "share.rule.delete": true, "tag.delete": true, "connection.remove": true,
	"connection.decline": true, "block.add": true, "device.unlink": true, "grant.revoke": true,
	"leash.grant.revoke": true, "location.share.stop": true, "vote.release": true,
}

// StateLimitPasses reports whether a request of type typ goes through
// past the state's limit (§7.5): reads, every kind of delete and removal,
// and the steps that keep the vault safe (lock, owner check, recovery, a
// changed PIN or password, revoking an agent or a device, key changes).
// A type absent from stateLimitList is refused (TestStateLimitListCovers
// keeps every registered request type on the list).
func StateLimitPasses(typ string) bool { return stateLimitList[typ] }

// StateLimitListed reports whether typ is on the list either way (tests).
func StateLimitListed(typ string) bool {
	_, ok := stateLimitList[typ]
	return ok
}

// stateLimitList: true passes at the limit, false is refused. Every
// registered request type is here.
var stateLimitList = map[string]bool{
	// Reads.
	"account.get": true, "action.list": true, "audit.export": true, "audit.list": true, "block.list": true,
	"call.list": true, "call.permission.list": true, "connection.audit.list": true,
	"connection.authenticate.document": true, "connection.authenticate.list": true, "connection.get": true,
	"connection.invite.list": true, "connection.list": true, "connection.request.list": true,
	"credential.get": true, "credential.utk.get": true, "credential.version": true,
	"critical-secret-use.get": true, "critical-secret-use.list": true, "device.list": true,
	"feed.get": true, "feed.list": true, "grant.list": true, "intro.list": true, "item.get": true,
	"item.list": true, "item.reveal": true, "leash.grant.list": true, "leash.item.list": true,
	"leash.status.get": true, "location.get": true, "location.history.list": true,
	"location.share.list": true, "message.attachment.get": true, "message.get": true,
	"message.list": true, "pending.list": true, "presence.get": true, "profile.get": true,
	"settings.get": true, "share.pending.list": true, "share.rule.list": true, "tag.list": true,
	"vault.status": true, "vote.get": true, "vote.list": true, "wallet.address.list": true,
	"wallet.balance": true, "wallet.get": true, "wallet.history": true, "wallet.list": true,
	"feed.update": true, "message.read": true, // marking read
	// Deletes and removals, and what only ends or declines.
	"message.delete": true, "message.attachment.discard": true, "item.delete": true, "feed.delete": true,
	"location.history.delete": true, "share.rule.delete": true, "tag.delete": true,
	"connection.remove": true, "connection.decline": true, "connection.invite.cancel": true,
	"block.add": true, "block.remove": true, "connection.asks.mute": true,
	"device.unlink": true, "device.pair.reject": true, "device.transfer.reject": true,
	"device.session.deny": true, "device.session.end": true, "grant.revoke": true,
	"leash.grant.revoke": true, "intro.cancel": true, "intro.decline": true,
	"location.share.stop": true, "critical-secret-use.deny": true,
	"connection.authenticate.deny": true, "vote.release": true, "push.unregister": true,
	// The steps that keep the vault safe.
	"vault.lock": true, "vault.delete": true, "vault.owner-check": true, "vault.secret.renew": true,
	"vault.enroll.confirm": true, "pin.change": true, "credential.password.change": true,
	"credential.lock": true, "credential.unlock": true, "credential.recover": true,
	"credential.reset": true, "credential.rotate": true, "credential.ack": true,
	"credential.alarm.confirm": true, "approval.decide": true, "connection.rotation.resolve": true,
	"relay.token.refresh": true, "device.transfer.create": true, "device.transfer.approve": true,
	"device.session.request": true, "device.session.approve": true,
	// A replaced push registration (capped), so the member still hears;
	// decisions on what a peer asked (declines free room); settings, so
	// that the member can turn off what fills the state.
	"push.register": true, "push.confirm": true, "share.decide": true, "grant.decide": true, "call.update": true,
	"action.respond": true, "settings.set": true,
	// Refused at the limit: everything that adds.
	"account.name.set": false, "action.configure": false, "action.invoke": false,
	"agent.request": false, "call.permission.set": false, "call.start": true,
	"connection.approve": false, "connection.asks.resume": false,
	"connection.authenticate.approve": false, "connection.authenticate.request": false,
	"connection.invite.accept": false, "connection.invite.create": false, "connection.update": false,
	"credential.create": false, "critical-secret-use.approve": false, "critical-secret-use.request": false,
	"device.pair.approve": false, "device.pair.create": false, "grant.catalog": false,
	"grant.fetch": false, "grant.request": false, "guide.sync": false,
	"intro.accept": false, "intro.create": false, "item.put": false, "item.sensitivity": false,
	"item.tag": false, "leash.agent.resume": false, "leash.grant.issue": false, "leash.item.set": false,
	"location.history.share": false, "location.request": false, "location.share.start": false,
	"message.send": false, "presence.query": false, "presence.set": false, "profile.set": false,

	"share.rule.set": false, "tag.merge": false, "tag.set": false, "vote.cast": false,
	"vote.check": false, "vote.closed": false, "vote.confirm": false, "vote.evidence": false,
	"vote.extended": false, "vote.proposal": false, "vote.results.submit": false,
	"vote.site.sync": false, "wallet.address.new": false, "wallet.address.used": false,
	"wallet.caps.raise": false, "wallet.caps.set": false, "wallet.create": false,
	"wallet.psbt.inspect": false, "wallet.sign": false, "wallet.update": false,
}

// stateReadOnly are the pure reads (§7.5): requests that change nothing,
// answered as volatile ones are, whatever the state's fill. Reads that
// spend, carry a secret or record themselves (item.get, item.reveal,
// credential.get, credential.utk.get, audit.export) are not among them.
var stateReadOnly = map[string]bool{
	"account.get": true, "action.list": true, "audit.list": true, "block.list": true, "call.list": true,
	"call.permission.list": true, "connection.audit.list": true, "connection.authenticate.list": true,
	"connection.get": true, "connection.invite.list": true, "connection.list": true,
	"connection.request.list": true, "credential.version": true, "critical-secret-use.get": true,
	"critical-secret-use.list": true, "device.list": true, "feed.get": true, "feed.list": true,
	"grant.list": true, "intro.list": true, "item.list": true, "leash.grant.list": true,
	"leash.item.list": true, "leash.status.get": true, "location.get": true,
	"location.history.list": true, "location.share.list": true, "pending.list": true,
	"presence.get": true, "profile.get": true, "settings.get": true, "share.pending.list": true,
	"share.rule.list": true, "tag.list": true, "vault.status": true, "vote.get": true, "vote.list": true,
	"wallet.address.list": true, "wallet.balance": true, "wallet.get": true, "wallet.history": true,
	"wallet.list": true,
}

// stateRecordSizesMarshal adds each contact's and agent's record, encoded,
// to conn and returns the standing upkeep's residue (§7.5): the contacts'
// retired epochs and their issued tokens, as encoded.
func (m *Manager) stateRecordSizesMarshal(conn, content map[string]int) int {
	for id, p := range m.st.Connections {
		if b, err := json.Marshal(p); err == nil {
			conn[id] += len(b)
			content[id] += len(b) - reservedPart("connections", AcctContent, id, b) - linkTermBytes(b)
			suite.Wipe(b) // a record holds its epochs' keys
		}
	}
	// §7.5: the standing upkeep as encoded, counted as a flat amount a peer.
	residue := 0
	for _, p := range m.st.Connections {
		if b, err := json.Marshal(p.Sessions.Retired); err == nil {
			residue += len(b)
			suite.Wipe(b)
		}
	}
	for _, it := range m.st.Issued {
		if _, ok := m.st.Connections[it.PeerID]; ok {
			if b, err := json.Marshal(it); err == nil {
				residue += len(b) + 1 // and its comma
			}
		}
	}
	for id, p := range m.st.Devices {
		if p.Kind != KindAgent {
			continue
		}
		if b, err := json.Marshal(p); err == nil {
			conn[id] += len(b) // an agent's record in its part (§7.5)
			suite.Wipe(b)
		}
	}
	return residue
}

// recordSizes are the sizes stateRecordSizesMarshal finds, read from the
// encoding.
type recordSizes struct {
	conns, agents map[string]int
	// content: of each contact's record, what its reservation does not
	// hold (reservedPart): the share's part of it (0.101.15).
	content map[string]int
	residue int
}

// stateRecordSizes reads the records' sizes from pt, the state's encoding
// just made: each record is there as json.Marshal encodes it alone.
func (m *Manager) stateRecordSizes(pt []byte) (recordSizes, bool) {
	rs := recordSizes{conns: map[string]int{}, agents: map[string]int{}, content: map[string]int{}}
	top, err := rawFields(pt, "connections", "devices", "issued")
	if err != nil {
		return rs, false
	}
	conns, err := rawObject(orNull(top[0]))
	if err != nil || len(conns) != len(m.st.Connections) {
		return rs, false
	}
	for _, kv := range conns {
		id := rawKey(kv.key)
		p := m.st.Connections[id]
		if p == nil {
			return rs, false
		}
		rs.conns[id] += len(kv.val)
		rs.content[id] += len(kv.val) - reservedPart("connections", AcctContent, id, kv.val) - linkTermBytes(kv.val) // its links in the link term are not content
		f, err := rawFields(kv.val, "sessions")
		if err != nil {
			return rs, false
		}
		ret := []byte(nil)
		if f[0] != nil {
			g, err := rawFields(f[0], "retired")
			if err != nil {
				return rs, false
			}
			ret = g[0]
		}
		switch {
		case ret != nil:
			rs.residue += len(ret)
		case p.Sessions.Retired == nil:
			rs.residue += len("null") // omitted, as json.Marshal encodes it alone
		default:
			rs.residue += len("[]")
		}
	}
	devs, err := rawObject(orNull(top[1]))
	if err != nil {
		return rs, false
	}
	for _, kv := range devs {
		id := rawKey(kv.key)
		p := m.st.Devices[id]
		if p == nil {
			return rs, false
		}
		if p.Kind == KindAgent {
			rs.agents[id] += len(kv.val)
		}
	}
	issued, err := rawArray(top[2])
	if err != nil || len(issued) != len(m.st.Issued) {
		return rs, false
	}
	for i, it := range m.st.Issued {
		if _, ok := m.st.Connections[it.PeerID]; ok {
			rs.residue += len(issued[i]) + 1 // and its comma
		}
	}
	return rs, true
}

// orNull is v, or an empty object for a member absent or null.
func orNull(v []byte) []byte {
	if len(v) == 0 || string(v) == "null" {
		return []byte("{}")
	}
	return v
}
