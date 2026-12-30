package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The state's accounts (VAULT-MESSAGING §7.5, card GC #34225): every
// stored byte is in exactly one account, each held to a bound of its own,
// so that the sum fits by arithmetic. measureAccounts finds them in the
// encoded state itself, field by field: the accounts add up to the
// measured state, and a field this file does not place is an error (the
// tests fail on it), never a silent byte.

// Account is one of the state's accounts.
type Account string

const (
	// AcctContent is L: the member's own data and messages, everything a
	// contact causes (each contact in its quarter), each contact's
	// reservation, and the vault's own records.
	AcctContent Account = "content"
	// AcctCopies is the fixed term for one admitted message's copies to
	// the member's devices.
	AcctCopies Account = "copies"
	// AcctRequests is the fixed term for strangers' pending requests, each
	// with its answer, tokens, records and feed item.
	AcctRequests Account = "requests"
	// AcctFeed is the fixed term for the feed's items (capped by count and
	// bytes).
	AcctFeed Account = "feed"
	// AcctOwn is U: the vault's own work in flight.
	AcctOwn Account = "own"
	// AcctWithdraw is M: the member's withdrawals and removals on their way.
	AcctWithdraw Account = "withdraw"
	// AcctEvidence is the fixed term for answers that are fork evidence (a
	// contact's rekey of another line, a reconnect naming a forked epoch),
	// for all contacts: a full vault still notices a copy.
	AcctEvidence Account = "evidence"
	// AcctSpare holds one contact's newest reconnect answer past its
	// reservation, one contact at a time: a pair that nothing else could
	// bring together (content full, its tokens run out, a chain longer
	// than reserved) is not stuck until the member frees up space.
	AcctSpare Account = "spare"
	// AcctAudit is the audit log's own term: what the member looks at after
	// something went wrong, displaced by nothing else.
	AcctAudit Account = "audit"
	// AcctLinks holds a contact's further identity links followed while
	// content was full: at most maxTermLinks a contact, until there is room.
	AcctLinks Account = "links"
)

// stateLinkTerm bounds the link term (about 250 links); maxTermLinks is
// the most one contact may hold in it.
const (
	stateLinkTerm = 512 << 10
	maxTermLinks  = 4
)

// stateAuditTerm bounds the audit log in bytes; its own oldest entries go
// first (auditRoom).
const stateAuditTerm = 256 << 10

// stateDeviceRecord is a device's record at its largest with its token
// records (its bookkeeping is set without a door): the copies' term holds
// the member's devices' records as well as the copies to them.
const stateDeviceRecord = 5 << 10

// stateSpareTerm is the spare answer's bound: a reconnect answer with a
// chain of 8 rotations.
const stateSpareTerm = 64 << 10

// stateEvidenceTerm is the evidence term's bound, and the most further
// rekey answers (other lines) one contact may hold in it.
const (
	stateEvidenceTerm  = 256 << 10
	maxRekeyAnswers    = 4 // per contact, all lines
	maxOtherLineAnswer = 3 // of them, other lines than the current one
)

// accountsOf is a measured split of the encoded state: each account's
// bytes, and each contact's share of content.
type accountsOf struct {
	total   map[Account]int
	contact map[string]int // content caused by a contact (its quarter), by peer id
	// reserved is, of each contact's content, what its reservation holds:
	// its retired epochs and epoch records, its token records and its open
	// answers (§7.5).
	reserved map[string]int
	answers  map[string]int // of reserved, the open answers
}

func (a *accountsOf) add(acct Account, peer string, n int) {
	a.total[acct] += n
	if acct == AcctContent && peer != "" {
		a.contact[peer] += n
	}
}

// sum is the accounts' total.
func (a *accountsOf) sum() int {
	n := 0
	for _, v := range a.total {
		n += v
	}
	return n
}

// fieldAccount places each top-level field of the state: a whole field in
// one account (its peer, if any, is ""), or split entry by entry (split).
// The vault's own bookkeeping (its keys, its identity chain, its marks and
// counters, set without a door and never refused) is in own work's
// account; content is what the member and the contacts put there.
var fieldAccount = map[string]Account{
	"v": AcctOwn, "vault_id": AcctOwn, "user_guid": AcctOwn, "state_seq": AcctOwn,
	"messaging_release": AcctOwn, "clean_end": AcctOwn, "outbox_tried": AcctOwn, "relay": AcctOwn,
	"ik_seed": AcctOwn, "kem_seed": AcctOwn, "retired_kems": AcctOwn, "rotations": AcctOwn,
	"rotated_at": AcctOwn, "wake_seed": AcctOwn, "rotation_owed": AcctOwn, "devices": AcctCopies,
	"app_document_told": AcctContent, "app_document_pending": AcctContent, "denied_subs": AcctContent, "owed_subs": AcctContent,
	"invites": AcctContent, "requests": AcctRequests, "deferred": AcctContent, "storage_warned": AcctOwn,
	"storage_full_fed": AcctOwn, "storage_conv_fed": AcctOwn, "storage_conv_warned": AcctOwn,
	"keep_marks": AcctOwn, "deposit_times": AcctOwn, "audit": AcctAudit, "settings": AcctContent,
	"blocks": AcctContent, "access_requests": AcctContent, "held": AcctContent, "pair_code_issued": AcctOwn,
	"pair_code_seen": AcctOwn, "pair_code_attempts": AcctOwn, "transfer": AcctContent, "deleting": AcctContent,
	"sealed_release": AcctOwn, "release_move": AcctOwn, "announced_release": AcctOwn, "account": AcctContent,
	"name_request": AcctContent, "name_seq": AcctOwn, "owner_check": AcctOwn, "push": AcctOwn,
	"push_pending": AcctOwn, "push_regs": AcctOwn, "device_tokens_marked": AcctOwn, "attach": AcctContent,
	"recovery_attempts": AcctOwn, "recovery_used": AcctOwn, "recovered_generation": AcctOwn,
	"recovered_attempt": AcctOwn, "recovery_counter_notice": AcctOwn, "pending_unlink": AcctOwn,
	"held_key_rotation": AcctOwn, "recovered_signer": AcctOwn, "kept_signer": AcctOwn,
	"pending_succeed": AcctOwn, "present_pending": AcctOwn, "kept_begun": AcctOwn,
}

// splitFields are split entry by entry (accountsSplit).
var splitFields = map[string]bool{
	"connections": true, "issued": true, "outbox": true, "outgoing": true, "awaiting": true,
	"seen_msg_ids": true, "msg_id_peer": true, "seen_inner": true, "seen_init": true, "responses": true,
	"features": true,
}

// measureAccounts splits the encoded state pt into its accounts. It fails
// on a top-level field it does not place.
func (m *Manager) measureAccounts(pt []byte) (*accountsOf, error) {
	a := &accountsOf{total: map[Account]int{}, contact: map[string]int{}, reserved: map[string]int{}, answers: map[string]int{}}
	kvs, err := rawObject(pt)
	if err != nil {
		return nil, err
	}
	top := make(map[string]json.RawMessage, len(kvs))
	for _, kv := range kvs {
		top[rawKey(kv.key)] = kv.val
	}
	// The object's own framing: braces, keys, colons and commas. Each
	// value's bytes are placed below.
	frame := len(pt)
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		v := top[k]
		// A field's key, its quotes and colon, and the comma before it go
		// with the field: a field that appears is charged in full.
		own := len(k) + 3
		if i > 0 {
			own++
		}
		frame -= len(v) + own
		if splitFields[k] {
			a.add(AcctContent, "", own)
			if err := m.accountsSplit(a, k, v); err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			continue
		}
		acct, ok := fieldAccount[k]
		if !ok {
			return nil, fmt.Errorf("vault: state field %q has no account", k)
		}
		a.add(acct, "", len(v)+own)
	}
	a.add(AcctContent, "", frame)
	return a, nil
}

// accountsSplit places a split field's entries; its own framing is content.
func (m *Manager) accountsSplit(a *accountsOf, field string, v json.RawMessage) error {
	if bytes.Equal(v, []byte("null")) {
		a.add(AcctContent, "", len(v))
		return nil
	}
	used := 0
	place := func(acct Account, peer string, n int) {
		a.add(acct, peer, n)
		used += n
	}
	switch v[0] {
	case '{':
		kvs, err := rawObject(v)
		if err != nil {
			return err
		}
		first := true
		for _, kv := range kvs { // in order: the first has no comma before it
			key, e := rawKey(kv.key), json.RawMessage(kv.val)
			acct, peer := m.entryAccount(field, key, e)
			n := len(e) + len(key) + 3 // its key, quotes and colon
			if !first {
				n++ // the comma before it
			}
			first = false
			frame := n - len(e) // its key, quotes, colon and comma
			if field == "connections" {
				if t := linkTermBytes(e); t > 0 {
					place(AcctLinks, "", t) // §7.5: its links held in the term
					n -= t
				}
			}
			place(acct, peer, n)
			r := reservedPart(field, acct, peer, e)
			if r > 0 {
				r += frame // its framing with it
			}
			if field == "seen_init" && acct == AcctContent && peer != "" {
				r = n // a mark is its answer's
			}
			a.reserved[peer] += r
			if field == "awaiting" || field == "outbox" || field == "seen_init" {
				a.answers[peer] += r
			}
		}
	case '[':
		arr, err := rawArray(v)
		if err != nil {
			return err
		}
		for i, e := range arr {
			acct, peer := m.entryAccount(field, "", e)
			n := len(e)
			if i > 0 {
				n++ // the comma before it
			}
			place(acct, peer, n)
			r := reservedPart(field, acct, peer, e)
			if r > 0 {
				r += n - len(e) // its framing with it
			}
			a.reserved[peer] += r
			if field == "awaiting" || field == "outbox" {
				a.answers[peer] += r
			}
		}
	default:
		return fmt.Errorf("vault: %s is neither an object nor an array", field)
	}
	a.add(AcctContent, "", len(v)-used) // keys, brackets and commas
	return nil
}

// entryAccount places one entry of a split field (its key, for a map, and
// its encoding).
func (m *Manager) entryAccount(field, key string, e json.RawMessage) (Account, string) {
	switch field {
	case "connections":
		return AcctContent, key // the contact's record: its quarter
	case "features":
		if key == "feed" {
			return AcctFeed, ""
		}
		return AcctContent, "" // a feature's part (a conversation is the contact's: §7.5's ConnSizer)
	case "issued", "outbox", "outgoing", "awaiting":
		f, _ := rawFields(e, "acct", "for", "peer_id", "new")
		if acct := Account(rawStr(f[0])); acct != "" {
			return acct, rawStr(f[1])
		}
		if f[3] != nil && !bytes.Equal(f[3], []byte("null")) {
			return AcctRequests, "" // a stranger's handshake
		}
		peerID := rawStr(f[2])
		if field == "outgoing" && peerID != "" {
			return AcctOwn, "" // the vault's own handshake with a known peer
		}
		if _, ok := m.st.Connections[peerID]; ok {
			return AcctContent, peerID
		}
		if _, ok := m.st.Devices[peerID]; ok {
			return AcctCopies, "" // a device's: with its record (stateDeviceRecord)
		}
		return AcctContent, ""
	}
	// An answered hs.init's mark is in its answer's account (markInit).
	if field == "seen_init" {
		for _, t := range []Account{AcctSpare, AcctEvidence} {
			if strings.HasPrefix(key, string(t)+"|") {
				return t, ""
			}
		}
	}
	// Marks keyed "<peer>|...": the peer's.
	if i := bytes.IndexByte([]byte(key), '|'); i > 0 {
		if _, ok := m.st.Connections[key[:i]]; ok {
			return AcctContent, key[:i]
		}
	}
	return AcctContent, ""
}

// FeedTerm is the feed's fixed term in bytes (§7.5): the feed's whole
// part as stored, its items, guide versions and open batches. The feed
// drops items past it, the least needed and oldest first.
const FeedTerm = 1000 << 10

// stateFeedTerm is FeedTerm, the feed account's term.
const stateFeedTerm = FeedTerm

// accountBound is each account's bound; content's is L.
func (m *Manager) accountBound(a Account) int {
	switch a {
	case AcctContent:
		return m.stateLimit()
	case AcctCopies:
		if m.opt.StateCopies > 0 {
			return m.opt.StateCopies
		}
		return MaxCopyDevices * (m.outboxCost(245760+64) + stateDeviceRecord)
	case AcctRequests:
		return MaxRequests * stateRequestCost
	case AcctFeed:
		return stateFeedTerm
	case AcctOwn:
		if m.opt.StateBand > 0 {
			return m.opt.StateBand
		}
		return stateUpkeepBand
	case AcctWithdraw:
		return m.stateMargin()
	case AcctEvidence:
		if m.opt.StateEvidence > 0 {
			return m.opt.StateEvidence
		}
		return stateEvidenceTerm
	case AcctSpare:
		return stateSpareTerm
	case AcctAudit:
		if m.opt.StateAudit > 0 {
			return m.opt.StateAudit
		}
		return stateAuditTerm
	case AcctLinks:
		if m.opt.StateLinks > 0 {
			return m.opt.StateLinks
		}
		return stateLinkTerm
	}
	return 0
}

// acctState is the accounts as last measured (at the last write) and what
// the door took since, per account and per contact.
type acctState struct {
	measured *accountsOf
	unused   int // the contacts' reservations not yet used, at the write (reservedUnused), and grows
	grows    int // what the features' parts can still gain, never stored (ConnGrower), in unused
	// reservedGrown: what the door took into each contact's reservation since
	// the write (it does not grow content: unused reservation became used).
	reservedGrown map[string]int
	grown         map[Account]int
	contactGrown  map[string]int
}

// acctUsed is account a's bytes now, as far as known: measured plus taken.
func (m *Manager) acctUsed(a Account) int {
	n := m.acct.grown[a]
	if m.acct.measured != nil {
		n += m.acct.measured.total[a]
	}
	if a == AcctContent {
		n += m.acct.unused // content counts each contact's whole reservation (stateUsed)
	}
	return n
}

// acctContact is contact c's share of content now, as far as known.
func (m *Manager) acctContact(c string) int {
	n := m.acct.contactGrown[c]
	if m.acct.measured != nil {
		n += m.acct.measured.contact[c]
	}
	return n
}

// take is the door (§7.5): n bytes into account a, for contact c ("" for
// none), taken or not. Nothing is stored that was not taken.
func (m *Manager) take(a Account, c string, n int) bool {
	if m.acct.grown == nil {
		m.acct.grown, m.acct.contactGrown = map[Account]int{}, map[string]int{}
	}
	if m.acctUsed(a)+n > m.accountBound(a) {
		return false
	}
	if a == AcctContent && c != "" && m.acctContact(c)+n > m.stateLimit()/4 {
		return false
	}
	m.acctGrow(a, c, n)
	return true
}

// acctGrow notes n bytes taken into account a for contact c, past the door
// (take) or a check of its own (the gate's content).
func (m *Manager) acctGrow(a Account, c string, n int) {
	if m.acct.grown == nil {
		m.acct.grown, m.acct.contactGrown = map[Account]int{}, map[string]int{}
	}
	m.acct.grown[a] += n
	if a == AcctContent && c != "" {
		m.acct.contactGrown[c] += n
	}
}

// reservedPart is how much of a split field's entry, in a contact's
// content, its reservation holds: a contact's record's retired epochs and
// epoch records, its token records, its open answers.
func reservedPart(field string, acct Account, peer string, e json.RawMessage) int {
	if acct != AcctContent || peer == "" {
		return 0
	}
	switch field {
	case "issued", "awaiting":
		return len(e)
	case "outbox":
		if f, err := rawFields(e, "handshake", "confirm"); err == nil && (bytes.Equal(f[0], []byte("true")) || bytes.Equal(f[1], []byte("true"))) {
			return len(e) // a contact's answer, or its hs.confirm, queued: in its reservation
		}
		return 0
	case "connections":
		// The contact's record is its upkeep, all but what the contact
		// supplies (its name and profile, content in its quarter): its
		// bookkeeping (times, marks, the protocol's records) is set without
		// a door, so its reservation holds it.
		// A service's epoch history is content in its quarter too, at
		// its own door (historyRoom).
		// So are its identity links but the newest and the
		// reserveCompactLinks compact ones before it (they fit in the flat
		// amount), and the links it was seen with but the newest (their
		// doors: followLinksF1, rotationConflictRec).
		// So are its kept ids (§3.4.2 RK14 step 2), whatever their class:
		// each comes with one of its messages, through the door that
		// message passes, at its largest.
		f, err := rawFields(e, "name", "profile", "epoch_history", "chain", "seen_links", "dedupe_kept")
		if err != nil {
			return 0
		}
		links := 0
		for i, raw := range f[3:5] {
			ls, err := rawArray(raw)
			if err != nil {
				return 0
			}
			keep := 1 // the newest
			if i == 0 {
				keep += reserveCompactLinks
			}
			if n := len(ls); n > keep {
				for _, l := range ls[:n-keep] {
					links += len(l) + 1
				}
			}
		}
		return len(e) - len(f[0]) - len(f[1]) - len(f[2]) - links - len(f[5])
	}
	return 0
}

// The reserve for a contact's open answers (§7.5): what the vault would
// send it now, a rekey's and a reconnect's answer with their records,
// carrying the vault's rotations since the contact's epoch signer and one
// more (a rotation is never refused for room), and the flat amount for
// its standing upkeep (TestStateReserveMeasured measures each).
const (
	reserveRekey     = 4608             // 4,324 measured with its hs.resp queued (TestStateReserveMeasured)
	reserveReconnect = 10240            // 9,968 measured with its hs.resp queued
	reservePerRot    = 2 * (1968 + 325) // a rotation statement and a relay link, in both answers
	stateFlatUpkeep  = 27 << 10         // 27,565 measured at the caps with its record, its newest identity link, the reserveCompactLinks compact ones before it, its newest seen link, a kept-line cut-off on each epoch whose keys are held and its relay provenance (TestStateStandingFlat); the rest for its bookkeeping marks
	// reserveMarks: the replay marks of the contact's answered hs.inits
	// (16 days and 5 minutes each) beyond the two in the answers above: an
	// epoch between vaults is rekeyed daily (PolicyVaultToVault), so 17 at
	// most (TestStateMarkSize bounds a mark).
	reserveMarkMax = 144
	reserveMarks   = 17 * reserveMarkMax
	// reserveConfirm: the responder's hs.confirm, one queued at a time
	// (confirmQueued), in the contact's reservation (TestStateConfirmSize).
	reserveConfirm = 1792 // 1,682 as the door charges it
	// reserveCompactLinks: the contact's followed identity links kept
	// compact (§7.5) just before its newest, in its flat upkeep
	// (TestStateStandingFlat measures them); older ones are content, or
	// the link term's.
	reserveCompactLinks = 10
	// compactLinkSize is one compact link as stored, with its comma.
	compactLinkSize = 131
)

// reserveFor is contact p's reservation: max(upkeep, flat), its open
// answers and their marks.
//
// The reservation is fixed (§7.5): one rotation the contact has not
// followed, not as many as it has not, so that rotations in a row never
// grow content past L; nor does it grow with the answers and marks
// measured: what goes past it is content, at content's door (the quarter
// and L), or waits, or takes the spare term.
func (m *Manager) reserveFor(p *Peer, upkeep int) int {
	return max(upkeep, stateFlatUpkeep) + reserveRekey + reserveReconnect + reservePerRot + reserveMarks + reserveConfirm
}

// reservedUnused is, summed over the contacts, what their reservations
// hold but their measured bytes do not use yet: content counts it.
func (m *Manager) reservedUnused() int {
	if m.acct.measured == nil || m.st == nil {
		return 0
	}
	n := 0
	for id, p := range m.st.Connections {
		r, a := m.acct.measured.reserved[id], m.acct.measured.answers[id]
		n += max(0, m.reserveFor(p, r-a)-r) // past it: measured as content
	}
	return n
}

// takeReserved is the door for what a contact's reservation holds (its
// answers, its upkeep): taken within the reservation at any fill, since
// content counts the whole reservation already; past it, as content.
func (m *Manager) takeReserved(p *Peer, n int) bool {
	if m.acct.measured == nil {
		return m.take(AcctContent, p.ID, n)
	}
	r, a := m.acct.measured.reserved[p.ID], m.acct.measured.answers[p.ID]
	if r+m.acct.reservedGrown[p.ID]+n <= m.reserveFor(p, r-a) {
		if m.acct.reservedGrown == nil {
			m.acct.reservedGrown = map[string]int{}
		}
		m.acct.reservedGrown[p.ID] += n
		return true
	}
	return m.take(AcctContent, p.ID, n)
}

// awaitingSize is an answer record's encoded size.
func awaitingSize(aw *AwaitingHS) int {
	b, _ := json.Marshal(aw)
	n := len(b)
	for i := range b {
		b[i] = 0 // it holds the handshake's secrets
	}
	return n
}

// queueReserved queues e (a contact's answer) into p's reservation.
func (m *Manager) queueReserved(p *Peer, e *OutboxEntry, now time.Time) bool {
	n := m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL))
	if !m.takeReserved(p, n) {
		return false
	}
	if e.ID == "" {
		e.ID = m.newID(now)
	}
	e.Op, e.Created = OpDeposit, now
	if e.Op == OpDeposit && m.relayBlocked(e.PeerID) {
		return false
	}
	m.stateCharge(n)
	m.st.Outbox = append(m.st.Outbox, e)
	m.markUnstored(e)
	return true
}

// freeAnswer abandons contact p's answer id, its bytes given back to p's
// reservation (§7.5).
func (m *Manager) freeAnswer(p *Peer, id string, now time.Time) {
	aw := m.st.Awaiting[id]
	if aw == nil {
		return
	}
	n := m.answerBytes(aw)
	acct := aw.Acct
	m.abandonAwaiting(id, now) // its mark, in a term, goes with it (forgetAwaiting)
	if acct == AcctEvidence || acct == AcctSpare {
		m.acctGrow(acct, "", -n)
		return
	}
	if m.acct.reservedGrown == nil {
		m.acct.reservedGrown = map[string]int{}
	}
	m.acct.reservedGrown[p.ID] -= n
}

// freeOldestReconnectAnswer abandons p's oldest reconnect answer to make
// room for a newer one (§7.5), reporting whether there was one.
func (m *Manager) freeOldestReconnectAnswer(p *Peer, now time.Time) bool {
	oldest := ""
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw := m.st.Awaiting[id]
		if aw.New != nil || aw.PeerID != p.ID || aw.Purpose != handshake.PurposeReconnect {
			continue
		}
		if o := m.st.Awaiting[oldest]; oldest == "" || aw.Created.Before(o.Created) {
			oldest = id
		}
	}
	if oldest == "" {
		return false
	}
	m.note(now, "reconnect_answer_capped", p.ID)
	m.freeAnswer(p, oldest, now)
	return true
}

// enqueueTaken stores e, already taken by the door (its bytes charged).
func (m *Manager) enqueueTaken(e *OutboxEntry, now time.Time) bool {
	if m.relayBlocked(e.PeerID) {
		return false
	}
	if e.ID == "" {
		e.ID = m.newID(now)
	}
	e.Op, e.Created = OpDeposit, now
	m.stateCharge(m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL)))
	m.st.Outbox = append(m.st.Outbox, e)
	m.markUnstored(e)
	return true
}

// takeEvidence is the door for an answer that is fork evidence (§7.5): the
// evidence term, for all contacts. When it is full, the oldest answer of
// the contact holding the most in it goes, with an audit entry.
func (m *Manager) takeEvidence(p *Peer, n int, now time.Time) bool {
	for m.acctUsed(AcctEvidence)+n > m.accountBound(AcctEvidence) {
		// By bytes, the incoming answer counted with its contact's: one
		// contact's large answers push out its own before anyone else's.
		held := map[string]int{p.ID: n}
		for _, aw := range m.st.Awaiting {
			if aw.Acct == AcctEvidence {
				held[aw.PeerID] += m.answerBytes(aw)
			}
		}
		most := ""
		for c, b := range held {
			if most == "" || b > held[most] || b == held[most] && c < most {
				most = c
			}
		}
		oldest := ""
		for _, id := range sortedKeys(m.st.Awaiting) {
			aw := m.st.Awaiting[id]
			if aw.Acct == AcctEvidence && aw.PeerID == most {
				if o := m.st.Awaiting[oldest]; oldest == "" || aw.Created.Before(o.Created) {
					oldest = id
				}
			}
		}
		q := m.peer(most)
		if oldest == "" || q == nil {
			return false // the incoming contact holds the most and has nothing more to give
		}
		m.audit(now, "evidence_answer_dropped", most)
		m.freeAnswer(q, oldest, now)
	}
	m.acctGrow(AcctEvidence, "", n)
	return true
}

// answerBytes is what an answer holds: its record and its queued hs.resp.
func (m *Manager) answerBytes(aw *AwaitingHS) int {
	n := awaitingSize(aw)
	for _, e := range m.st.Outbox {
		if e.ID == aw.RespOutbox && !e.Done {
			n += m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL))
		}
	}
	return n
}

// takeSpare lets p's newest reconnect answer past its reservation into the
// spare term (§7.5), if no other contact's answer is there: an older one of
// p's own there gives way to it.
func (m *Manager) takeSpare(p *Peer, n int, now time.Time) bool {
	for _, id := range sortedKeys(m.st.Awaiting) {
		if aw := m.st.Awaiting[id]; aw.Acct == AcctSpare {
			if aw.PeerID != p.ID {
				return false
			}
			m.freeAnswer(p, id, now)
		}
	}
	if m.acctUsed(AcctSpare)+n > m.accountBound(AcctSpare) {
		return false
	}
	m.acctGrow(AcctSpare, "", n)
	m.audit(now, "reconnect_answer_spare", p.ID)
	return true
}

// markBytes is what an answered hs.init's mark takes in the encoding: its
// key, its time, the quotes, the colon and the comma.
func markBytes(key string, e json.RawMessage) int { return len(key) + len(e) + 4 }

// markSize is what markInit will add for p's hs.init th1, in acct.
func (m *Manager) markSize(acct Account, peer string, th1 [32]byte, now time.Time) int {
	t, _ := json.Marshal(now)
	return markBytes(markKey(acct, peer, th1), t)
}

// dropTermMark removes the replay mark of an answer leaving the evidence
// or the spare term, however it ends (§7.5, an exception to §6.6
// "Replay"), so that marks never clog a shared term: a replayed hs.init
// then gets a new answer, which only the initiator's keys can finish (a
// copy that does shows itself); an hs.fin to the dropped answer finds
// nothing; a copy older than the mark's 16 days is refused by its time.
// Only there: elsewhere a mark stays its full 16 days and 5 minutes.
func (m *Manager) dropTermMark(aw *AwaitingHS) {
	if aw == nil || aw.Acct != AcctEvidence && aw.Acct != AcctSpare || len(aw.Th1) != 32 {
		return
	}
	k := markKey(aw.Acct, aw.PeerID, [32]byte(aw.Th1))
	if t, ok := m.st.SeenInit[k]; ok {
		b, _ := json.Marshal(t)
		m.acctGrow(aw.Acct, "", -markBytes(k, b))
		delete(m.st.SeenInit, k)
		m.dirty = true
	}
}

// auditRoom is the audit log's door (§7.5): its own term, bounded in
// bytes (and at most AuditMax entries); a new entry takes its room from the
// log's own oldest entries, never from anything else.
func (m *Manager) auditRoom(e AuditEntry) {
	if m.acct.measured == nil {
		return
	}
	b, _ := json.Marshal(e)
	n := len(b) + 1
	if m.take(AcctAudit, "", n) {
		return
	}
	freed := 0
	for freed < n && len(m.st.Audit) > 0 {
		o, _ := json.Marshal(m.st.Audit[0])
		freed += len(o) + 1
		m.st.Audit[0] = AuditEntry{}
		m.st.Audit = m.st.Audit[1:]
	}
	m.acctGrow(AcctAudit, "", n-freed)
}

// contactReservation is what a new contact's reservation holds (§7.5): its
// upkeep's flat amount and room for its open answers.
const contactReservation = stateFlatUpkeep + reserveRekey + reserveReconnect + reservePerRot + reserveMarks + reserveConfirm

// roomForContact reports whether content, as counted, has room for one
// more contact's reservation (§7.5): checked where a new connection is
// committed to, before anything is kept for it.
func (m *Manager) roomForContact() bool {
	return m.acct.measured == nil || m.stateUsed()+contactReservation <= m.stateLimit()
}

// linkTermBytes is what a contact record's links in the link term take:
// the LinkTerm links just before the newest.
func linkTermBytes(e json.RawMessage) int {
	f, err := rawFields(e, "chain", "seen_links", "link_term", "seen_term")
	if err != nil {
		return 0
	}
	chain, err1 := rawArray(f[0])
	seen, err2 := rawArray(f[1])
	if err1 != nil || err2 != nil {
		return 0
	}
	return termOf(asRaw(chain), rawInt(f[2]), reserveCompactLinks) + termOf(asRaw(seen), rawInt(f[3]), 0)
}

// asRaw retypes split elements for termOf.
func asRaw(ls [][]byte) []json.RawMessage {
	out := make([]json.RawMessage, len(ls))
	for i, l := range ls {
		out[i] = l
	}
	return out
}

// termOf is what the k links just before the newest of ls take.
func termOf(ls []json.RawMessage, k, skip int) int {
	n := 0
	end := max(0, len(ls)-1-skip)
	for i := max(0, end-k); i < end; i++ {
		n += len(ls[i]) + 1
	}
	return n
}

// termLinkBytes is p's links held in the link term now: of its followed
// links, the k just before those in its reservation (the newest and the
// reserveCompactLinks before it); of its seen ones, the k before the
// newest.
func termLinkBytes(p *Peer) int {
	return termOf(p.Chain, p.LinkTerm, reserveCompactLinks) + termOf(chargedSeen(p), p.SeenTerm, 0)
}

// seenRoom is the door for a seen link about to be kept (§7.5), as
// linkRoom for a followed one: the newest is in the reservation, the one
// it pushes out is content, or with content full in the link term.
func (m *Manager) seenRoom(p *Peer) bool {
	if m.acct.measured == nil || len(p.Seen) == 0 {
		return true
	}
	m.releaseTermLinks(p)
	moved := len(p.Seen[len(p.Seen)-1]) + 1
	return m.measuredYes(func() bool {
		if m.take(AcctContent, p.ID, moved) {
			return true
		}
		if p.LinkTerm+p.SeenTerm+1 <= maxTermLinks && m.take(AcctLinks, "", moved) {
			p.SeenTerm++
			m.dirty = true
			return true
		}
		return false
	})
}

// linkRoom is the door for identity links about to be followed (§7.5): a
// link that verifies is always followed at once. The newest is in the
// contact's reservation; each one it pushes out of that place is content
// in the contact's quarter, or, with content full, in the link term (at
// most maxTermLinks a contact). Links held in the term go back to content
// first when there is room. It reports false when neither has room: the
// caller suspends the connection rather than follow.
func (m *Manager) linkRoom(p *Peer, links []*handshake.Rotation) bool {
	if m.acct.measured == nil || len(links) == 0 {
		return true
	}
	m.releaseTermLinks(p)
	// Following them makes the newest before them and all but the last of
	// them compact; those that then fall out of the reservation (the newest
	// and reserveCompactLinks before it) need room.
	out := func(n int) int { return max(0, n-1-reserveCompactLinks) }
	count := out(len(p.Chain)+len(links)) - out(len(p.Chain))
	moved := count * compactLinkSize
	if moved == 0 {
		return true
	}
	return m.measuredYes(func() bool {
		if m.take(AcctContent, p.ID, moved) {
			return true
		}
		if p.LinkTerm+p.SeenTerm+count <= maxTermLinks && m.take(AcctLinks, "", moved) {
			p.LinkTerm += count
			m.dirty = true
			return true
		}
		return false
	})
}

// measuredYes asks door; before a final no it measures the state as it
// is now (the counts since the last write are estimates) and asks again:
// a refusal that suspends a contact is never on the estimate alone (§7.5).
func (m *Manager) measuredYes(door func() bool) bool {
	if door() {
		return true
	}
	// Measured as the write will store it: a seen link not yet through
	// the seen door is left out (the write settles it first).
	restore := map[*Peer][]json.RawMessage{}
	for _, l := range []map[string]*Peer{m.st.Connections, m.st.Devices} {
		for _, p := range l {
			if len(p.seenHeld) > 0 {
				restore[p] = p.Seen
				p.Seen = chargedSeen(p)
			}
		}
	}
	pt, err := json.Marshal(m.st)
	for p, seen := range restore {
		p.Seen = seen
	}
	if err == nil {
		m.measureState(pt)
		suite.Wipe(pt) // the state's plaintext
	}
	return door()
}

// releaseTermLinks moves p's links held in the link term back to content
// when there is room (§7.5).
func (m *Manager) releaseTermLinks(p *Peer) {
	if p.LinkTerm == 0 && p.SeenTerm == 0 {
		return
	}
	n := termLinkBytes(p)
	if m.take(AcctContent, p.ID, n) {
		m.acctGrow(AcctLinks, "", -n)
		p.LinkTerm, p.SeenTerm = 0, 0
		m.dirty = true
	}
}

// outgoingAcct is the account an outgoing handshake's record is in, as
// entryAccount places it.
func (m *Manager) outgoingAcct(og *OutgoingHS) (Account, string) {
	switch {
	case og.Acct != "":
		return og.Acct, og.For
	case og.New != nil:
		return AcctRequests, "" // a stranger's handshake
	default:
		return AcctOwn, "" // the vault's own handshake with a known peer
	}
}

// outgoingCost is an outgoing handshake's record as stored, with its key's
// framing.
func outgoingCost(id string, og *OutgoingHS) int {
	b, err := json.Marshal(og)
	if err != nil {
		return 0
	}
	defer wipeBytes(b) // it holds the handshake's ephemeral secret
	return len(b) + len(id) + 4
}

// finInRecordRoom queues hs.fin in the room of the outgoing record it
// replaces (removed in this write): taken without a door, so completing a
// handshake is never refused for room. One larger than its record is
// counted (finOverRecord; the tests hold it at none).
func (m *Manager) finInRecordRoom(fin *OutboxEntry, acct Account, peer string, recordCost int, now time.Time) bool {
	m.acctGrow(acct, peer, -recordCost) // the record goes in this write
	n := m.outboxCost(len(fin.Payload)+len(fin.Held)) + 6*(len(fin.Token)+len(fin.RelayURL))
	if n > recordCost {
		finOverRecord.Add(1)
	}
	if !m.enqueueTaken(fin, now) {
		return false // a blocked relay (§3.4.1 rule C): nothing is sent
	}
	m.acctGrow(acct, peer, n)
	return true
}

// finOverRecord counts hs.fin entries larger than the record they replace.
var finOverRecord atomic.Int64
