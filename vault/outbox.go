package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Outbox retry backoff for transport errors and 5xx (§8.6: full jitter,
// 0.25 s × 2ⁿ, capped at 30 s). (0.88.7) A deposit is one relayclient
// attempt (ClientRelay.onceClients): the outbox's backoff is the retry.
const outboxMaxBackoff = 30 * time.Second

func (m *Manager) queueDeposit(e *OutboxEntry, now time.Time) bool {
	e.ID = m.newID(now)
	e.Op = OpDeposit
	e.Created = now
	return m.queue(e)
}

// queueRevoke queues a relay revocation. One the queue does not take is
// owed (§7.5): marked on its token's record (a sub: in OwedSubs) and
// queued again at housekeeping until it is (retryOwedRevokes), so a
// revocation is never dropped for room and its caller needs no answer.
func (m *Manager) queueRevoke(kind, value string, now time.Time) {
	if !m.tryRevoke(kind, value, now) {
		m.owedRevoke(kind, value, now)
	}
}

// tryRevoke queues a relay revocation if the queue takes it.
func (m *Manager) tryRevoke(kind, value string, now time.Time) bool {
	return m.queue(&OutboxEntry{ID: m.newID(now), Op: OpRevoke, Kind: kind, Value: value, Created: now, Acct: AcctOwn})
}

// queue adds e to the outbox. It is not sent before a state write stores
// it (§11.14.2 "order of writes", §8.3: nothing leaves the vault before
// the write that commits it): until then it is unstored, and a drain
// passes it over and holds back the later deposits to its mailbox. A write
// that fails leaves it unstored; the in-memory state it belongs to is
// stored by the next write that succeeds, or never (a lock or crash first).
//
// §7.5: the queue is the door. e carries its account and contact (e.Acct,
// e.For), or takes the class the code that makes it set (m.class); it is
// stored only when taken, and queue reports whether it was.
func (m *Manager) queue(e *OutboxEntry) bool {
	if e.Op == OpDeposit && m.relayBlocked(e.PeerID) {
		return false // §3.4.1 rule C: nothing more is sent to a device with two relay successors
	}
	if e.Acct == "" {
		e.Acct, e.For = m.class.acct, m.class.peer
	}
	if e.Acct == "" {
		m.unclassed++ // a path with no class: the tests fail on it; counted as content
		m.unclassedTypes = append(m.unclassedTypes, fmt.Sprintf("%s/%s/%v", e.Op, e.Type, e.Handshake))
		e.Acct, e.For = AcctContent, e.PeerID
	}
	n := m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL))
	if !m.take(e.Acct, e.For, n) {
		m.notTaken = true
		return false
	}
	m.stateCharge(n)
	m.st.Outbox = append(m.st.Outbox, e)
	m.markUnstored(e)
	return true
}

// msgClass is the account and contact what the current code queues goes
// to (queue).
type msgClass struct {
	acct Account
	peer string
}

// withClass sets the class of what fn queues.
func (m *Manager) withClass(a Account, peer string, fn func()) {
	prev := m.class
	m.class = msgClass{acct: a, peer: peer}
	defer func() { m.class = prev }()
	fn()
}

// markUnstored marks e as not yet stored: a drain passes it over (and holds
// the later deposits to its mailbox) until a write stores it. Also for an
// entry changed in place (0.88.7: re-sealed at a key change), so that a
// drain after a failed write cannot deposit bytes no write has stored.
func (m *Manager) markUnstored(e *OutboxEntry) {
	if m.unstored == nil {
		m.unstored = map[string]bool{}
	}
	m.unstored[e.ID] = true
	m.dirty = true
}

// flushThenDrain writes the state if it changed, and only then performs the
// due outbox entries (and writes their outcome): a drain sends only what a
// write stored.
func (m *Manager) flushThenDrain(ctx context.Context) error {
	if err := m.flushIfDirty(ctx); err != nil {
		return err
	}
	m.drainOutbox(ctx)
	return m.flushIfDirty(ctx)
}

// sealAndQueue seals in to p's current epoch and queues the deposit.
// It returns the inner id, or "" if p has no session.
func (m *Manager) sealAndQueue(p *Peer, in *envelope.Inner) string {
	return m.sealAndQueueWake(p, in, "")
}

// sealAndQueueWake is sealAndQueue with a push wake class (§14.2). With
// no class set by its caller, the message takes its own (§7.5, classify),
// as sendTo gives it.
func (m *Manager) sealAndQueueWake(p *Peer, in *envelope.Inner, wake string) string {
	if m.class.acct == "" {
		cls := m.classify(p, in.Type)
		var id string
		m.withClass(cls.acct, cls.peer, func() { id = m.sealAndQueueWake(p, in, wake) })
		return id
	}
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil || p.Fork != nil {
		return "" // nothing is sent to a connection suspended on fork evidence (§6.6)
	}
	raw, err := m.sealFor(p, kr.Current(), in)
	if errors.Is(err, errDemoted) {
		if !m.holdDemoted(p, in, wake) { // §3.4.1: held until a new epoch is established
			return "" // §7.5: not held (no room, or not to be held)
		}
		return in.ID
	}
	if err != nil {
		return ""
	}
	te := m.registry[in.Type]
	if !m.queueDeposit(&OutboxEntry{PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: raw, Wake: wake, InnerID: in.ID,
		Type: in.Type, Ephemeral: te != nil && te.spec.Ephemeral, MessageID: deliverMessageID(in)}, m.now()) {
		suite.Wipe(raw)
		return "" // §7.5: not taken
	}
	return in.ID
}

// sendTo sends a durable event or request to p. It returns the inner id.
func (m *Manager) sendTo(p *Peer, typ string, body json.RawMessage, now time.Time) string {
	return m.sendWith(p, typ, body, SendOptions{}, now)
}

// sendWith sends a message to p with options: an `exp`, or memory-only
// delivery (sealed now, deposited after the flush behind p's queued
// deposits, never written to state). It returns the inner id, or "".
func (m *Manager) sendWith(p *Peer, typ string, body json.RawMessage, o SendOptions, now time.Time) string {
	m.sendNoRoom = false
	if p.suspended() {
		return "" // suspended by a rotation conflict (release R, §3.4) or by fork evidence (§6.6, 0.72.0)
	}
	if p.RelayConflict != nil {
		return "" // §3.4.1 rule C: a device with two relay successors is sent nothing more
	}
	// §7.5: past its quarter, no receipts are queued to a connection;
	// (0.101.4 §8.3) a delivered receipt goes from memory instead.
	memRcpt := typ == "message.receipt" && p.Kind == KindConnection && receiptKindOf(body) == "delivered"
	if typ == "message.receipt" && p.Kind == KindConnection && !o.MemoryOnly && m.connPastQuarter(p.ID) {
		if !memRcpt {
			return ""
		}
		o.MemoryOnly, o.AfterWrite = true, true
	}
	if !serviceMayReceive(p, typ) {
		return "" // §6.4: a service connection is sent upkeep, the profile, authentication answers and votes only
	}
	if !m.holdDelivers(p, typ, body) {
		return "" // the owner check's hold (§3.6.3): no fan-out
	}
	in := &envelope.Inner{ID: m.newID(now), Type: typ, TS: now, Exp: o.Exp, Body: body}
	if o.Call != "" {
		// (0.97.0 §10.10) A V→D call.offer with a TURN credential: held in
		// memory, never stored (callheld.go).
		if p.Kind != KindApp && p.Kind != KindDesktop || !m.holdCallMsg(p, in, o.Call, true, m.wakeClass(p, typ, body), now) {
			return ""
		}
		return in.ID
	}
	if !o.MemoryOnly {
		// §7.5: the door, with the message's class. Not taken: a device's
		// copy goes from memory, a withdrawal is owed, and anything else is
		// refused (a feature's fan-out keeps it pending and sends again).
		cls := m.classify(p, typ)
		var id string
		m.notTaken = false
		m.withClass(cls.acct, cls.peer, func() { id = m.sealAndQueueWake(p, in, m.wakeClass(p, typ, body)) })
		if !m.notTaken {
			return id
		}
		switch {
		case p.Kind == KindApp || p.Kind == KindDesktop:
			// from memory, below
		case memRcpt:
			// (0.101.4 §8.3) a delivered receipt the door does not take
			// goes from memory, below, instead of not at all, after the
			// write that stores its message
			o.AfterWrite = true
		case cls.acct == AcctWithdraw:
			// §7.5: nothing is stored; the record that's there anyway (the
			// grant, the share, the request) keeps its "not told" mark and
			// its feature sends again (WithdrawRetrier). A deletion's notice
			// marks its recipient (deliverOwed).
			if m.st.Deleting != nil {
				m.oweWork(p, owedWithdraw, now)
			}
			return ""
		default:
			m.audit(now, "state_send_refused", p.ID)
			m.sendNoRoom = true
			return ""
		}
	}
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil || p.Standing.Token == "" {
		return ""
	}
	raw, err := m.sealFor(p, kr.Current(), in)
	if err != nil {
		return ""
	}
	ve := &OutboxEntry{ID: in.ID, Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL,
		Mailbox: p.Relay.Mailbox, Payload: raw, BestEffort: true, Created: now, SealedUnder: curID(kr)}
	if o.AfterWrite && m.st != nil {
		ve.afterSeq = m.st.StateSeq + 1 // the next write stores what is held now
	}
	m.volatile = append(m.volatile, ve)
	return in.ID
}

// ownerDevices returns the active owner devices that receive fan-out:
// apps, and desktops while their access session lasts (§6.8, §9.1).
// Agents receive only what their grants cover (§9.1), which until LEASH
// is nothing.
func (m *Manager) ownerDevices() []*Peer {
	var out []*Peer
	now := m.now()
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State == PeerActive && !p.Recovering && (p.Kind == KindApp || p.Kind == KindDesktop && m.hasAccess(p, now)) {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// notifyDevices makes one deposit per owner device, each under that
// device's session (§9.1), except the device `except`.
func (m *Manager) notifyDevices(typ string, body json.RawMessage, except string, now time.Time) {
	m.notifyDevicesWith(typ, body, except, SendOptions{}, now)
}

func (m *Manager) notifyDevicesWith(typ string, body json.RawMessage, except string, o SendOptions, now time.Time) {
	queued := 0
	for _, p := range m.ownerDevices() {
		if p.ID != except && (o.Kind == "" || o.Kind == p.Kind) {
			po := o
			if queued >= MaxCopyDevices && !m.stateFits(0) {
				// §7.5: a vault from before the cap with more than 16 apps
				// and desktops queues copies for 16 of them; the others get
				// theirs from memory and read the conversation again at
				// their next opening.
				po.MemoryOnly = true
			} else if !o.MemoryOnly {
				queued++
			}
			m.sendWith(p, typ, body, po, now)
		}
	}
}

func (m *Manager) notifyApps(typ string, body json.RawMessage, now time.Time) {
	for _, p := range m.ownerDevices() {
		if p.Kind == KindApp {
			m.sendTo(p, typ, body, now)
		}
	}
}

// sendLocking deposits vault.locking (ephemeral) directly to each device
// and returns the devices whose mailbox accepted it.
func (m *Manager) sendLocking(ctx context.Context) map[string]bool {
	now := m.now()
	ok := map[string]bool{}
	for _, p := range m.ownerDevices() {
		kr := m.sessions[p.ID]
		if kr == nil || kr.Current() == nil || p.Standing.Token == "" || m.outboxPending(p.ID) || m.s1Waits(p.ID, nil) {
			// vault.locking is best effort and is deposited directly; it
			// must not overtake queued messages to the device (an hs.fin
			// still in the outbox would let it arrive in an epoch the
			// device has not activated yet).
			continue
		}
		// 0.29.0, release L (§10.2 "Locks"): vault.locking names the
		// unlock it ends, for a lock from any cause.
		lb := strictjson.NewBuilder()
		if m.lockReason != "" {
			lb.String("reason", m.lockReason)
		}
		body := json.RawMessage(lb.String("unlock_id", m.unlockID).Bytes())
		in := &envelope.Inner{ID: m.newID(now), Type: "vault.locking", TS: now, Exp: now.Add(time.Minute), Body: body}
		if raw, err := m.sealFor(p, kr.Current(), in); err == nil {
			if _, err := m.relayFor(p.Standing.Token).Deposit(ctx, p.Relay.URL, p.Relay.Mailbox, p.Standing.Token, raw); err == nil {
				ok[p.ID] = true
			}
		}
	}
	return ok
}

// retryAfter is a 429's retry_after (0 for any other answer: a 5xx's,
// which the relay sends none of but a proxy may, gets the outbox's own
// backoff, at most 30 s apart).
func retryAfter(err error) time.Duration {
	var re *relayclient.Error
	if errors.As(err, &re) && re.Status == 429 {
		return relayWait(re.RetryAfter)
	}
	return 0
}

// mayHaveStored reports whether a deposit answered err may have been
// stored by the relay (0.88.7 §8.3): accepted, no answer (a transport
// error, a lost answer) or any 5xx, coded or not (the relay may have
// committed it before failing). A 4xx, 429 included, is a refusal. Any
// status outside 400–499 (600 or above, which no relay sends, or one under
// 400) is no refusal either, so it may have been stored too: the range is
// kept wide on purpose. An
// outbox deposit is one attempt (ClientRelay.Deposit), so the answer is that
// attempt's.
func mayHaveStored(err error) bool {
	if err == nil {
		return true
	}
	st, ok := statusOf(err)
	return !ok || !clientStatus(st)
}

// relayClockStaleAfter is the timestamp_stale refusal of one entry at
// which the vault notes relay_clock_stale (once per entry).
const relayClockStaleAfter = 3

// refused ends deposit e that the relay refused with a 4xx other than 429
// (0.88.7 §8.3 "Not delivered" case 8): a durable member deposit to a
// connection is not delivered (told); any other is dropped and audited
// deposit_refused, as before.
func (m *Manager) refused(p *Peer, e *OutboxEntry, now time.Time) {
	if p != nil && p.Kind == KindConnection && e.Token == "" && memberDeposit(e) {
		m.notDelivered(e, "undelivered_refused", now)
		return
	}
	m.audit(now, "deposit_refused", e.PeerID)
	e.Done = true
}

// memberDeposit reports whether e is a durable deposit to its peer that
// 0.88.7 §8.3 "Not delivered" covers: not a handshake message, an
// hs.confirm, a best-effort notice or an ephemeral message.
func memberDeposit(e *OutboxEntry) bool {
	return e.Op == OpDeposit && !e.Handshake && !e.Confirm && !e.BestEffort && !e.Ephemeral
}

// RestampAfter is how old a waiting durable message's ts may be before it
// is sealed again with a fresh one (card GC #6875, owner decision #6866 a):
// §8.4's 16 days less the relay's 14-day hold, so that a copy the relay
// holds for the full 14 days still reaches the peer within its window.
const RestampAfter = envelope.MaxDurableAge - 14*24*time.Hour

// ageCheck is card GC #6875's check at deposit of a waiting durable member
// message to a connection, sealed under its current epoch (one under
// another epoch is the key change's, §8.3 "Re-sealed at a key change"):
//   - no attempt of it may have reached the relay (not Tried), and its ts
//     is older than RestampAfter: the peer cannot have it, so it is sealed
//     again, in its place, with the same inner id and a fresh ts, and is
//     deposited only once a write stores it (unstored);
//   - an attempt may have reached the relay (Tried), and its ts is past
//     §8.4's 16 days: the peer would refuse it, and a fresh ts could make
//     it run twice, so it is not delivered (undelivered_window: it may or
//     may not have been delivered), never stamped again;
//   - the late window (lead a, #7901): Tried, or untried but it can't be
//     sealed again, with a ts older than RestampAfter and within 16 days:
//     it goes as it is, and the relay's hold may take it past the peer's
//     window, so the member is told once that it may not have been
//     delivered (unconfirmed_late, message.delivery_unconfirmed).
//
// It reports whether it changed or ended e.
func (m *Manager) ageCheck(e *OutboxEntry, now time.Time) bool {
	if !memberDeposit(e) || e.Held != nil || len(e.Payload) == 0 {
		return false
	}
	p := m.peer(e.PeerID)
	if p == nil || p.Kind != KindConnection || p.Standing.Token == "" {
		return false // no standing token: deposit waits for one, and is judged then
	}
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil {
		return false
	}
	env, err := envelope.Parse(e.Payload)
	if err != nil {
		return false
	}
	in, err := kr.Current().OpenSent(env)
	if err != nil {
		return false // under another epoch: the key change re-seals or ends it
	}
	defer wipeInner(in) // re-sealed below as a new payload, or left as it is
	age := now.Sub(in.TS)
	switch {
	case e.Tried && age > envelope.MaxDurableAge:
		if e.InnerID == "" {
			e.InnerID = in.ID
		}
		m.notDelivered(e, "undelivered_window", now)
		return true
	case e.Tried && age > RestampAfter:
		if e.InnerID == "" {
			e.InnerID = in.ID
		}
		m.unconfirmedLate(e, now) // goes as it is
		return false
	case !e.Tried && age > RestampAfter:
		var carries []string
		remade := in.Type == peerwire.TypeRelayAddressUpdate
		if remade {
			var ok bool
			if carries, ok = m.remakeUpdate(p, in, now); !ok {
				remade = false
			}
		}
		if in.Type == peerwire.TypeRelayAddressUpdate && !remade {
			// RK5 "Sealed afresh": an update no longer owed is not sent.
			if e.InnerID == "" {
				e.InnerID = in.ID
			}
			e.Done, m.dirty = true, true
			return true
		}
		in.TS, in.Seq, in.Features = now, 0, nil
		var raw []byte
		if h := m.opt.Hooks.RestampFail; h != nil {
			err = h(e)
		}
		if err == nil {
			raw, err = m.sealFor(p, kr.Current(), in)
		}
		if errors.Is(err, errDemoted) {
			// Demoted since: the demotion's rehold holds it; until then it
			// waits here (its old bytes are not sent under a demoted epoch).
			return true
		}
		if err != nil {
			if age <= envelope.MaxDurableAge {
				// Still within the peer's window: as it is, told (the late window).
				if e.InnerID == "" {
					e.InnerID = in.ID
				}
				m.unconfirmedLate(e, now)
				return false
			}
			if e.InnerID == "" {
				e.InnerID = in.ID
			}
			m.notDelivered(e, "held_unsealable", now) // §8.3 case 3: it can't be sealed again
			return true
		}
		if e.InnerID == "" {
			e.InnerID = in.ID
		}
		e.Payload = raw
		m.remadeCarries(e, carries, remade)
		if e.Resend {
			e.ResendTS = in.TS // (0.100.4 §8.3) case 2 is judged from the ts it goes with
		}
		m.markUnstored(e) // sealed in place: deposited only once stored
		m.dirty = true
		return true
	}
	return false
}

// outboxPending reports whether deposits to peer are still queued.
func (m *Manager) outboxPending(peer string) bool {
	for _, e := range m.st.Outbox {
		if e.PeerID == peer && !e.Done && e.Op == OpDeposit {
			return true
		}
	}
	return false
}

// tokenQuota reports whether a deposit's quota_exceeded is its standing
// token's (§8.6): `quota: token`; with no `quota` (a relay before 0.9.2),
// the token's the first time, and the mailbox's for an entry refused
// before and now tried under a fresh token, and for any entry under a
// token the peer's quota was already read as the mailbox's under
// (Peer.QuotaMailbox, persisted: it never reverts under that token).
func (m *Manager) tokenQuota(err error, e *OutboxEntry, p *Peer) bool {
	switch RelayQuota(err) {
	case "token":
		return true
	case "":
		tag := tokenTag(p.Standing.Token)
		if p.QuotaMailbox == tag {
			return false
		}
		if e.QuotaTok != "" && e.QuotaTok != tag {
			p.QuotaMailbox, m.dirty = tag, true
			return false
		}
		return true
	}
	return false
}

// tokenTag names a token without holding it: the first 8 bytes of its
// SHA-256, in hex.
func tokenTag(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:8])
}

// quotaAsk is what the vault knows of its quota refreshes to one peer, in
// memory only: after a restart the waiting entries ask again when due.
type quotaAsk struct {
	at    time.Time // when askQuotaRefresh last asked
	after time.Time // the peer's too_soon allowed_after to a quota refresh (§7.2)
}

// quotaReqsMax bounds Peer.QuotaReqs: a day of hourly asks.
const quotaReqsMax = 24

func (m *Manager) quotaFor(peer string) *quotaAsk {
	if m.quotaAsk == nil {
		m.quotaAsk = map[string]*quotaAsk{}
	}
	q := m.quotaAsk[peer]
	if q == nil {
		q = &quotaAsk{}
		m.quotaAsk[peer] = q
	}
	return q
}

// quotaAskEvery bounds askQuotaRefresh: a refresh lost on its way or
// unanswered is asked again when the waiting entries are next due, no
// sooner.
const quotaAskEvery = time.Hour

// quotaNext is when a deposit waiting for a fresh token for p's quota is
// next due: the next ask (not before a too_soon allowed_after), but no
// later than the standing token's exp (then it is tried, and
// token_expired reconnects, §6.6); an hour on once that exp has passed.
func (m *Manager) quotaNext(p *Peer, now time.Time) time.Time {
	t := now.Add(quotaAskEvery)
	if q := m.quotaAsk[p.ID]; q != nil && q.after.After(t) && !nearEnd(p, now) {
		t = q.after
	}
	if ne := p.Standing.Exp.Add(-HolderRefreshBelow); now.Before(ne) && ne.Before(t) {
		t = ne // the issuer grants a refresh hourly from then on (§7.2): a too_soon no longer holds
	}
	if now.Before(p.Standing.Exp) && p.Standing.Exp.Before(t) {
		t = p.Standing.Exp
	}
	return t
}

// nearEnd: p's standing token has under HolderRefreshBelow left, when the
// issuer grants a refresh hourly (§7.2): a quota too_soon no longer holds.
func nearEnd(p *Peer, now time.Time) bool {
	return p.Standing.Exp.Sub(now) <= HolderRefreshBelow
}

// askQuotaRefresh asks p for a fresh standing token after a quota refusal
// (§7.2): not while an earlier one is still queued (it goes first), at
// most once an hour, and not before the peer's too_soon allowed_after
// (except near the token's end). The earlier ones still unanswered stay
// open (Peer.QuotaReqs): the issuer grants the first and answers the
// later ones too_soon, so the first one's answer must still be taken. The
// refresh is the one deposit under the standing token that passes the
// quota wait (QuotaRefresh): it is small, and changes no epoch.
func (m *Manager) askQuotaRefresh(p *Peer, now time.Time) {
	q := m.quotaFor(p.ID)
	if !q.at.IsZero() && now.Sub(q.at) < quotaAskEvery || now.Before(q.after) && !nearEnd(p, now) {
		return
	}
	if p.Standing.Token == "" {
		return // none held: nothing to ask under (the open ones stay, quotaRequest)
	}
	tag := tokenTag(p.Standing.Token)
	for _, e := range m.st.Outbox {
		if e.PeerID == p.ID && e.QuotaRefresh && e.QuotaTok == tag && !e.Done {
			return
		}
	}
	if p.QuotaReqTok != tag {
		m.dropQuotaRequests(p)
		p.QuotaReqTok = tag
	}
	if len(p.QuotaReqs) >= quotaReqsMax {
		// A day of asks open: the first (the one the issuer grants, if
		// it ever got it) is kept, the next oldest makes room.
		m.forgetRequest(p, p.QuotaReqs[1])
	}
	n := len(m.st.Outbox)
	id := m.sendTo(p, tokenRefreshType, peerwire.TokenRefreshBody(), now)
	if id == "" {
		return
	}
	q.at = now
	p.QuotaReqs, m.dirty = append(p.QuotaReqs, id), true
	for _, e := range m.st.Outbox[n:] {
		e.QuotaRefresh, e.QuotaTok, e.QuotaReq = true, tag, id
	}
}

// quotaWaits reports whether a deposit to peer waits for a fresh token for
// its quota (QuotaWait).
func (m *Manager) quotaWaits(peer string) bool {
	for _, e := range m.st.Outbox {
		if e.PeerID == peer && e.QuotaWait && !e.Done {
			return true
		}
	}
	return false
}

// quotaRequest reports whether re is one of p's open quota refreshes,
// asked under the standing token p holds, or under one since dropped with
// none held now (revoked between the grant and its collect: the grant is
// still taken, or the connection could go stale). They are not in m.requests
// (so they never hold requestPending, the near-end refresh's and an
// attachment's), and handleResponse takes their answers from here.
func quotaRequest(p *Peer, re string) bool {
	if re == "" || p.QuotaReqTok == "" || p.Standing.Token != "" && p.QuotaReqTok != tokenTag(p.Standing.Token) {
		return false
	}
	return slices.Contains(p.QuotaReqs, re)
}

// forgetRequest drops one of p's quota refreshes (answered, ended unsent,
// or the oldest beyond quotaReqsMax).
func (m *Manager) forgetRequest(p *Peer, id string) {
	p.QuotaReqs = slices.DeleteFunc(p.QuotaReqs, func(x string) bool { return x == id })
	if len(p.QuotaReqs) == 0 {
		p.QuotaReqs = nil
	}
	m.dirty = true
}

// dropQuotaRequests forgets p's open quota refreshes once another standing
// token is held, so that requestPending (the near-end refresh, an
// attachment's token) is not held by them.
func (m *Manager) dropQuotaRequests(p *Peer) {
	if p.QuotaReqs != nil || p.QuotaReqTok != "" {
		p.QuotaReqs, p.QuotaReqTok, m.dirty = nil, "", true
	}
}

// quotaRefreshEnded drops a quota refresh's request when its deposit ends
// unsent (refused, or its wait over): no answer can come.
func (m *Manager) quotaRefreshEnded(e *OutboxEntry) {
	if p := m.peer(e.PeerID); p != nil && quotaRequest(p, e.QuotaReq) {
		m.forgetRequest(p, e.QuotaReq)
	}
}

// quotaTooSoon records the too_soon answer to a quota refresh (§7.2):
// asked again after allowed_after, bounded by the issuer's own period. A
// near-end refresh's too_soon (RenewEvery) is not one.
func (m *Manager) quotaTooSoon(p *Peer, re string, body []byte, now time.Time) {
	if !quotaRequest(p, re) {
		return
	}
	m.forgetRequest(p, re)
	t, err := peerwire.ParseTooSoon(body)
	if err != nil {
		return
	}
	if lim := now.Add(peerwire.QuotaRefreshEvery + time.Minute); t.After(lim) {
		t = lim
	}
	m.quotaFor(p.ID).after = t
}

// quotaReconnect starts a reconnect for a connection whose standing token
// cannot be refreshed (owner decision of 2026-11-10, GC #6840): its
// refresh was itself refused for the token's quota, or the token's exp
// passed with a quota refusal still answered. At once (§8.6 0.88.6), also
// while an own rekey's epoch is pending: unlike token_expired's clock-skew
// guard (rule J), a pending rekey changes nothing here (its hs.fin may be
// the very deposit refused), and the reconnect abandons it
// (startReconnectCtx). A rekey whose hs.fin the relay already took is
// then the abandon rules' case (§6.3.1), as after token_revoked. Not while carried tokens wait. Before the exp, not
// without a reconnect token (that would make the connection stale,
// §3.4.1, while the issuer's re-mint may still come). The reconnect's
// hs.init carries its own token and passes the wait.
func (m *Manager) quotaReconnect(p *Peer, now time.Time) {
	if now.Before(p.Standing.Exp) && noReconnectToken(p, now) {
		return
	}
	m.noStandingReconnect(p, now)
}

// retryPeer makes p's waiting entries eligible again (after a token
// refresh or reconnect).
func (m *Manager) retryPeer(peer string) {
	if p := m.peer(peer); p != nil && p.QuotaReqTok != "" && p.Standing.Token != "" && p.QuotaReqTok != tokenTag(p.Standing.Token) {
		m.dropQuotaRequests(p) // another standing token is held: the quota refreshes still open are not needed
	}
	for _, e := range m.st.Outbox {
		if e.PeerID == peer && !e.Done {
			e.NotBefore, e.AwaitToken = time.Time{}, false
		}
	}
}

// drainOutbox performs due outbox entries (§8.3 step 5). An entry is
// marked done when the relay accepted it and removed at the next flush.
// Deposits to one mailbox stay in order: once an entry for a mailbox is
// not delivered (waiting for a retry, or failed now), later deposits to
// that mailbox wait too, so that a message never overtakes an earlier one
// (an hs.fin, in particular, must precede traffic in its new epoch).
// A deposit waiting for a fresh standing token (AwaitToken) holds back
// only the later deposits on the peer's standing token, not one with a
// token of its own: the reconnect's hs.init that brings the fresh token
// (§6.6) must not wait behind it.
func (m *Manager) drainOutbox(ctx context.Context) {
	if m.st == nil || m.Panicked() {
		return // zeroized (a split brain at the settled write below), or a panic: nothing is sent
	}
	if m.holdForMark() {
		return
	}
	if m.st.loadedClean {
		// Review M1 (#218): loaded from a clean end, and no write since, so
		// the store still says clean: a deposit now, and a write failing
		// until a crash, would leave its Tried lost and unseen. The first
		// successful write lifts it (Start's comes before its drain).
		return
	}
	now := m.now()
	m.sweepCallMsgs(now) // (0.97.0 §10.10) a held call message that may no longer go ends here
	blocked := map[string]bool{}
	awaiting := map[string]bool{}
	held := map[string]bool{}       // held for a pending reconnect (§6.3.1)
	relayHeld := map[string]bool{}  // a mailbox with a deposit held by §3.4.2 RK14: its later non-handshake deposits wait
	unanswered := map[string]bool{} // a deposit may have reached the relay, with no definite answer (S1)
	var prev *OutboxEntry
	for _, e := range m.st.Outbox {
		if prev != nil && prev.Op == OpDeposit && prev.Tried && !prev.Done && prev.PeerID != "" && !m.s1Waits(prev.PeerID, prev) {
			// One S1 holds is not waited for: it goes again with the new
			// key after the recipient's token (S2), which needs the update.
			unanswered[prev.PeerID] = true
		}
		prev = e
		if e.Done {
			continue
		}
		key := e.RelayURL + "|" + e.Mailbox
		if m.unstored[e.ID] {
			if e.Op == OpDeposit {
				blocked[key] = true
			}
			continue // not stored yet (queue)
		}
		if e.CallHeld && m.stateBehind {
			// (0.97.0 §10.10) Sealed at drain time: not while the last write
			// failed, so that it never goes under an epoch, or with a seq,
			// that no write has stored. It waits, in order, for the next.
			blocked[key] = true
			continue
		}
		if e.Op == OpDeposit && (blocked[key] || awaiting[key] && e.Token == "" && !e.QuotaRefresh || e.PeerID != "" && held[e.PeerID] && !e.Handshake) {
			continue
		}
		if e.Op == OpDeposit && e.RelayHeld && m.releaseHeld(e, now) {
			// Moved to the mailbox the vault follows (sealed again, unstored):
			// the later deposits to that mailbox wait behind it, in order.
			blocked[e.RelayURL+"|"+e.Mailbox] = true
			continue
		}
		if e.Op == OpDeposit && e.RelayHeld {
			// §3.4.2 RK14: held for mailbox_unknown until a follow; the
			// later deposits to that mailbox wait behind it, in order, but
			// not handshake messages, which are never held.
			relayHeld[key] = true
			continue
		}
		if e.Op == OpDeposit && relayHeld[key] && !e.Handshake && !e.Confirm {
			continue
		}
		if e.Op == OpDeposit && e.Held != nil && !e.HeldExp.IsZero() && !now.Before(e.HeldExp) {
			if e.InnerID == "" {
				e.InnerID = heldID(e.Held)
			}
			suite.Wipe(e.Held)
			e.Done, e.Held, m.dirty = true, nil, true // held past its exp: discarded (§3.4.1)
			if e.QuotaRefresh {
				m.quotaRefreshEnded(e) // unsent: no answer can come
			}
			m.auditRef(now, "held_expired", e.PeerID, e.InnerID) // S12: counted and audited (0.88.7: ref)
			m.resentSettled(m.peer(e.PeerID), e.InnerID)
			continue
		}
		if e.Op == OpDeposit && e.Held != nil {
			// Waiting, unsealed, for an epoch that is not demoted (§3.4.1);
			// the peer's later deposits wait behind it (by peer, not by
			// mailbox: a new invitation's first contact to the same
			// mailbox is not held, review 2), the handshake excepted.
			held[e.PeerID] = true
			continue
		}
		if e.Op == OpDeposit && m.s1Waits(e.PeerID, e) {
			// §3.4.1 S1: the vault's key for the recipient is not its
			// current key; only S1's list goes, the rest waits in order.
			continue
		}
		if e.Op == OpDeposit && e.Type == peerwire.TypeRelayAddressUpdate && unanswered[e.PeerID] {
			// §3.4.1 S1: an update goes only once every earlier deposit
			// to the recipient has had a definite answer.
			continue
		}
		if e.Op == OpDeposit && !e.Handshake && m.pendingReconnectHold(e.PeerID) {
			// §6.3.1: while a reconnect's epoch is pending, nothing but the
			// handshake goes to the peer; the rest waits in order, and the
			// handshake's messages pass it.
			held[e.PeerID] = true
			continue
		}
		if !e.NotAfter.IsZero() && !now.Before(e.NotAfter) {
			e.Done, m.dirty = true, true // past its retries (0.10.5)
			continue
		}
		if now.Before(e.NotBefore) {
			if e.Op == OpDeposit && (e.AwaitToken || e.QuotaWait) {
				awaiting[key] = true
			} else if e.Op == OpDeposit {
				blocked[key] = true
			}
			continue
		}
		if e.Op == OpDeposit && m.resendExpired(e, m.now()) {
			// (0.100.4 §8.3) A resend past its exp ends untold, before
			// any age rule could tell it: judged at this entry's turn, not
			// at the drain's start (an earlier deposit may have taken a
			// while).
			continue
		}
		if e.Op == OpDeposit && m.ageCheck(e, now) {
			// Re-stamped (not stored yet: the mailbox's later deposits wait
			// behind it, in order), or ended (not delivered).
			if !e.Done {
				blocked[key] = true
			}
			continue
		}
		var err error
		switch e.Op {
		case OpDeposit:
			if e.CallHeld {
				err = m.depositCallMsg(ctx, e, now) // (0.97.0 §10.10) sealed from memory
			} else {
				err = m.deposit(ctx, e, now)
			}
			if err == nil && !e.Done {
				m.pushDeposited(e.PeerID, e.Wake) // §14.2: after the relay accepted it
			}
			if e.Unlink != "" {
				m.unlinkOutcome(e, err, now) // §11.14.10: the notice settled, or not
			}
		case OpRevoke:
			err = m.revoke(ctx, e.Kind, e.Value) // §3.4.1 S7: to the issuing mailbox
		case OpDeleteClaim:
			// Through the key of the mailbox that put the claim: the relay
			// deletes a claim by the signing mailbox (§3.4.1 S7's rule).
			if r := m.claimRelay(e.ByMailbox); r != nil {
				err = r.DeleteClaim(ctx, e.Value)
				if RelayCode(err) == CodeClaimUnknown || m.oldMailboxGone(e.ByMailbox, err) {
					err = nil
				}
			}
		case OpDeletePairCode:
			// Idempotent at the relay; a relay without code claims has
			// none to delete.
			if pc, ok := m.claimRelay(e.ByMailbox).(PairCodeRelay); ok {
				err = pc.DeletePairCode(ctx, e.Value)
				if m.oldMailboxGone(e.ByMailbox, err) {
					err = nil
				}
			}
		}
		m.dirty = true
		if err != nil && e.Done && e.QuotaRefresh {
			m.quotaRefreshEnded(e) // refused: no answer can come
		}
		if err != nil && e.Op == OpDeposit && e.RelayHeld {
			// §3.4.2 RK14: refused at a mailbox the vault has followed the peer
			// away from, it waits for the next pass to be moved (releaseHeld):
			// the later deposits to the peer's current mailbox wait behind it.
			if p := m.peer(e.PeerID); p != nil && e.Mailbox != p.Relay.Mailbox {
				blocked[p.Relay.URL+"|"+p.Relay.Mailbox] = true
			}
		}
		if err == nil || e.BestEffort {
			e.Done = true
			continue
		}
		if e.Op == OpDeposit && !e.Done && (e.AwaitToken || e.QuotaWait) {
			awaiting[key] = true
		} else if e.Op == OpDeposit && !e.Done {
			blocked[key] = true
		}
		if e.Done || e.NotBefore.After(now) {
			continue // finished, or the error handler scheduled the retry
		}
		if ctx.Err() != nil {
			continue // interrupted (lock, shutdown): not an attempt
		}
		e.Attempts++
		d := time.Duration(250*(1<<min(e.Attempts, 7))) * time.Millisecond
		e.NotBefore = now.Add(min(d, outboxMaxBackoff))
		if ra := retryAfter(err); now.Add(ra).After(e.NotBefore) {
			e.NotBefore = now.Add(ra) // a 429's retry_after is honoured (§8.6)
		}
	}
	// Volatile deposits go after everything durable to the same mailbox
	// (so a response never overtakes an hs.fin); one attempt each.
	vol := m.volatile
	m.volatile = nil
	// A deposit still waiting for a fresh token for its quota (whatever
	// held it back in this pass): a volatile one to that mailbox does not
	// pass it.
	quotaWaiting := map[string]bool{}
	for _, e := range m.st.Outbox {
		if e.Op == OpDeposit && e.QuotaWait && !e.Done {
			quotaWaiting[e.RelayURL+"|"+e.Mailbox] = true
		}
	}
	// (0.97.0 §10.10 "Order") A held call message still undelivered to a
	// mailbox: the memory-only deposits to it wait behind it, kept for a
	// later drain rather than lost.
	callWaiting := map[string]bool{}
	for _, e := range m.st.Outbox {
		if e.CallHeld && !e.Done {
			callWaiting[e.RelayURL+"|"+e.Mailbox] = true
		}
	}
	var kept []*OutboxEntry
	for _, e := range vol {
		if m.volatileHeld(e) {
			suite.Wipe(e.Payload) // sealed under an epoch now held: never sent
			continue
		}
		if p := m.peer(e.PeerID); p != nil && p.suspended() {
			suite.Wipe(e.Payload) // §3.4: nothing is sent to a suspended contact, from memory either
			continue
		}
		forWrite := e.afterSeq > m.writtenSeq
		if forWrite {
			e.waitFrom = now // (0.101.5 §8.3) its age runs from the write that releases it
		}
		if forWrite || callWaiting[e.RelayURL+"|"+e.Mailbox] || m.s1Waits(e.PeerID, nil) || m.pendingReconnectHold(e.PeerID) {
			// Behind a held call message, the write that stores its message
			// or a pending reconnect (§6.3.1): kept within the bounds, else lost;
			// never deposited ahead of it, whatever holds the marker (a
			// marker waiting for a fresh token does not block the mailbox).
			// So too while S1 holds the recipient's deposits (§3.4.1: they
			// wait until its token for the current key arrives).
			if ctx.Err() == nil && now.Sub(laterOfTimes(e.Created, e.waitFrom)) < keptMaxAge && len(kept) < keptMax {
				kept = append(kept, e)
			} else {
				suite.Wipe(e.Payload)
			}
			continue
		}
		if blocked[e.RelayURL+"|"+e.Mailbox] || quotaWaiting[e.RelayURL+"|"+e.Mailbox] || ctx.Err() != nil {
			suite.Wipe(e.Payload)
			continue // lost: the requester retransmits, which re-executes
		}
		if p := m.peer(e.PeerID); p != nil && p.Standing.Token != "" {
			_, _ = m.relayFor(p.Standing.Token).Deposit(ctx, e.RelayURL, e.Mailbox, p.Standing.Token, e.Payload)
		}
		suite.Wipe(e.Payload)
	}
	m.volatile = append(kept, m.volatile...)
	if m.settledWrite {
		// The rotation made when the relay settled a transfer's notice
		// (unlinkOutcome): its state write, then its notices.
		m.settledWrite = false
		if ctx.Err() != nil {
			return // the state stays dirty: the next flush writes it
		}
		switch err := m.persist(ctx, false); {
		case err == nil:
			m.drainOutbox(ctx)
		case errors.Is(err, ErrSplitBrain):
			// Another copy wrote the state: this one is zeroized and
			// locked. It sends nothing more: the caller's flushIfDirty
			// returns ErrSplitBrain, and a later drain returns at once.
		default:
			// Not written: the state stays dirty, and the rotation's
			// notices wait (unstored) for the next flush and drain.
		}
	}
}

// keptMaxAge and keptMax bound the memory-only deposits kept behind a held
// call message (0.97.0 §10.10 "Order"): older ones, or those past the
// count, are lost as before, as a volatile deposit to a blocked mailbox is.
// A minute is longer than a call's ephemeral messages live (30 s).
const (
	keptMaxAge = time.Minute
	keptMax    = 256
)

// deposit performs one deposit and applies the §8.6 error table.
func (m *Manager) deposit(ctx context.Context, e *OutboxEntry, now time.Time) error {
	return m.depositPayload(ctx, e, e.Payload, now)
}

// depositPayload is deposit with the sealed bytes given apart from e (a held
// call message's, sealed from memory: never on its marker, 0.97.0 §10.10).
func (m *Manager) depositPayload(ctx context.Context, e *OutboxEntry, payload []byte, now time.Time) error {
	if !e.Cutoff.IsZero() && !now.Before(e.Cutoff) {
		m.cutoffEnded(e, now) // §3.4.2 RK14 step 5: no attempt after the cutoff
		return nil
	}
	tok := e.Token
	p := m.peer(e.PeerID)
	if tok == "" {
		if p == nil {
			e.Done = true // the principal is gone (§7.4: its outbox entries are deleted)
			return nil
		}
		tok = p.Standing.Token
		if tok == "" && p.Kind == KindConnection {
			// No standing token held (0.88.2 §8.6: one revoked): the entry
			// waits for a valid one; the no-token path is already taken.
			e.NotBefore, e.AwaitToken = now.Add(time.Hour), true
			return errNoStandingToken
		}
		if e.QuotaRefresh && tokenTag(tok) != e.QuotaTok {
			// Asked under a token since replaced: the wait it was for is
			// over, and under the new one it would only spend the daily
			// quota refresh (§7.2).
			e.Done = true
			m.quotaRefreshEnded(e)
			return nil
		}
		if e.QuotaWait && tokenTag(tok) == e.QuotaTok {
			// RELAY-PROTOCOL §7.1: not retried unchanged under the token
			// refused for its quota; only a fresh one cures it. Asked
			// again (askQuotaRefresh's bounds); from the token's exp on,
			// a reconnect (as token_expired's, §6.6).
			if now.Before(p.Standing.Exp) {
				m.askQuotaRefresh(p, now)
			} else {
				m.quotaReconnect(p, now)
			}
			e.NotBefore = m.quotaNext(p, now)
			return errQuotaWait
		}
		e.QuotaWait = false // under a fresh token (or the exp): the wait is over
	}
	if e.Token == "" && m.standingBehindKeyFor(p) {
		// (0.100.2 §3.4.2 RK17) S2 moved at a reconnect token while the
		// standing token for that key is still outstanding: the held one
		// names an older key, and S1 deposits to p only with the key for
		// p. The entry waits for the standing token (its adoption retries
		// it); "no valid standing token" is not judged on that alone.
		e.NotBefore, e.AwaitToken = now.Add(time.Hour), true
		return errStandingBehind
	}
	if m.updateKeyWrong(p, e, tok, now) {
		return nil // §3.4.1 S1: an update only on a token naming the key for the recipient
	}
	if m.carriedKeyGone(p, e, tok, now) {
		return nil // §3.4.2 RK3: dropped, with its handshake
	}
	if m.depositKeyGone(p, e, tok, now) {
		return nil // fail closed: never signed with another key than the one the token names
	}
	if m.unopenedUnsent(p, e, now) {
		return nil // 0.100.4 §8.3: a notice's check before its first deposit
	}
	if m.resendExpired(e, m.now()) {
		return nil // 0.100.4 §8.3: a resend past its exp is not deposited (the time now, not the drain's start)
	}
	if h := m.opt.Hooks.DropDeposit; h != nil && h(e) {
		e.Done = true
		return nil
	}
	// Signed with the key the token was issued to: an old relay key while
	// the recipient holds none for the current one (§3.4 (a)).
	msgID, err := m.relayFor(tok).Deposit(ctx, e.RelayURL, e.Mailbox, tok, payload)
	if mayHaveStored(err) && !e.Tried {
		e.Tried = true // 0.88.7 §8.3: it may have reached the relay
		m.tried(e)     // §7.5: listed once; a retry moves nothing
	}
	m.outcomeDeposit(e, err, now)                               // 0.101.4 §8.3: the message's fact, and a 201's deadline
	m.tellingAttempt(p, e, err == nil, mayHaveStored(err), now) // §3.4.2 RK14 step 2: the dedupe's 76 days
	if err == nil {
		m.recordDepositTime(e, msgID, now)
		m.initAccepted(e, m.now()) // 0.100.4 §6.3.1: a rekey's 48 hours run from this 201, read when the relay answered (not the drain's start)
		m.keepForS2(e, tok)
		m.keepDeposit(p, e, msgID, now) // §3.4.2 RK14 step 3
		return nil
	}
	if m.rotationRefused(e, err, now) {
		return err // §3.4.2 RK9, RK10: a reconnect's hs.init refused, tied to rotation
	}
	switch RelayCode(err) {
	case CodeTokenExpired:
		m.addressUpdateRefused(e, tok) // §3.4 (b): ends the resends to it
		if p != nil && e.Token == "" {
			// 0.86.6 S5: with an epoch pending, token_expired abandons it
			// only if the token's exp has passed on the vault's own clock
			// (as rule J); a device is rekeyed, never reconnected (S7).
			if p.Kind == KindConnection && (p.Pending == nil || !now.Before(p.Standing.Exp)) {
				m.noStandingReconnect(p, now) // §6.6 "When to use it"; 0.88.2: not while carried tokens wait
			} else if p.Kind != KindConnection && p.Pending != nil && !now.Before(p.Standing.Exp) {
				m.abandonPending(p, "token_expired", true, now) // a device: rekeyed from the current epoch
			}
			if e.Done {
				return err // this entry was an abandoned epoch's own hs.fin, withdrawn with it
			}
			e.NotBefore = now.Add(time.Hour) // retried when a fresh token arrives
			e.AwaitToken = true
			e.Attempts++
			return err
		}
		e.Done = true
	case CodeTokenRevoked, CodeMailboxUnknown:
		if RelayCode(err) == CodeMailboxUnknown && m.muRefused(p, e, tok, now) {
			return err // §3.4.2 RK14: held (replacing §3.4 (b)'s end of the resends), or ended as it says
		}
		m.addressUpdateRefused(e, tok) // §3.4 (b): ends the resends to it
		if RelayCode(err) == CodeTokenRevoked && m.tokenRevoked(p, e, tok, now) {
			return err // 0.88.2 §8.6: between two vaults, that token only
		}
		// Terminal: stop sending to that mailbox.
		if p != nil && e.Token == "" {
			p.State = PeerStale
			m.audit(now, "peer_stale", p.ID)
			for _, o := range m.st.Outbox {
				if o.PeerID == p.ID && !o.Done && p.Kind == KindConnection && memberDeposit(o) {
					m.notDelivered(o, "undelivered_mailbox_unknown", now) // 0.88.7 §8.3: never silently
				} else if o.PeerID == p.ID {
					o.Done = true
				}
			}
			if p.Kind == KindConnection {
				m.notifyDevices("connection.event", connEvent(p.ID, "stale"), "", now)
				m.record(Activity{Kind: "connection.stale", ConnectionID: p.ID, Audit: true, Feed: true}, now)
			}
		}
		e.Done = true
	case CodeQuotaExceeded:
		// §3.4.1 "The reconnect bound": a relay refusing a reconnect's
		// hs.init for the reconnect token's own quota (`quota` = `token`,
		// RELAY-PROTOCOL §7.1) makes the connection stale, whatever started
		// the reconnect. (A reconnect's hs.init carries its own token and no
		// peer id.) A refusal that names no quota is read as the token's,
		// as §8.6 reads it the first time (a reconnect token never gets a
		// fresh one). Another quota (the mailbox's, filled by anyone who may
		// deposit there) is no proof the token is spent: the hs.init is
		// tried again with the back-off below, and the reconnect bound's
		// other rules decide.
		if q := RelayQuota(err); q == relayclient.QuotaToken || q == "" {
			for _, sortedK := range sortedKeys(m.st.Outgoing) {
				og, sortedOK := m.st.Outgoing[sortedK]
				if !sortedOK {
					continue // removed earlier in this loop
				}
				if og.InitOutbox == e.ID && og.New == nil && og.Purpose == handshake.PurposeReconnect {
					if op := m.peer(og.PeerID); op != nil {
						m.markStale(op, now)
					}
					e.Done = true
					return err
				}
			}
		} // not the token's own quota: retried below
		if p != nil && e.Token == "" && p.Kind == KindConnection && m.tokenQuota(err, e, p) {
			tag := tokenTag(p.Standing.Token)
			if e.QuotaRefresh {
				// The refresh itself refused for the token's quota (its
				// msgs are spent): no refresh can be asked under it, and
				// the issuer's re-mint may come only after the waiting
				// messages are too old (MaxDurableAge). Reconnect at once
				// (owner decision of 2026-11-10, GC #6840). Without
				// `quota` it may be the mailbox's: asked again in an hour.
				m.note(now, "quota_refresh_refused", p.ID)
				e.Done = true
				m.quotaRefreshEnded(e)
				if RelayQuota(err) == "token" {
					m.quotaReconnect(p, now)
				}
				return err
			}
			// §8.6 quota_exceeded `token` (RELAY-PROTOCOL §7.1: never
			// retried unchanged): ask for a fresh standing token (§7.2)
			// and try once more with it (retryPeer when it arrives).
			e.QuotaWait, e.QuotaTok = true, tag
			e.Attempts++
			if !now.Before(p.Standing.Exp) {
				// Refused for its quota past the token's exp (the relay's
				// clock behind ours): no refresh, reconnect (§6.6).
				m.quotaReconnect(p, now)
			} else {
				m.askQuotaRefresh(p, now)
			}
			e.NotBefore = m.quotaNext(p, now)
			return err
		}
		// Any other deposit (the mailbox's quota, or a reconnect token's
		// elsewhere): as before 0.86.6, a 429 is retried with the
		// backoff, another 4xx ends it.
		// (fdcc746 ended every one, dropping e.g. an att.deliver: the
		// e2e TestAttachmentMaliciousPeer failure on CI.)
		if st, ok := statusOf(err); ok && clientStatus(st) && st != 429 {
			m.refused(p, e, now)
		}
	case CodeTokenInvalid:
		if m.reconnectRefused(e, CodeTokenInvalid, now) {
			return err
		}
		if st, ok := statusOf(err); ok && clientStatus(st) && st != 429 {
			m.refused(p, e, now)
		}
	case CodeTokenUsed:
		m.audit(now, "open_token_used", e.PeerID)
		e.Done = true
	case "":
		return err // transport or 5xx after relayclient's own retries
	case CodeTimestampStale, CodeReplayDetected:
		// 0.88.7: about this attempt's signature, not the message (a clock
		// step, a nonce): retried with the backoff, freshly signed (one
		// attempt per deposit), never ended for it. A replay means an earlier
		// copy of the request reached the relay: possibly stored (Tried). A
		// clock the relay keeps refusing is noted once per entry, at its
		// relayClockStaleAfter-th refusal, so that it is visible.
		if RelayCode(err) == CodeReplayDetected {
			if !e.Tried {
				e.Tried = true
				m.tried(e) // §7.5: listed once; a retry moves nothing
			}
		} else if e.Attempts+1 == relayClockStaleAfter {
			m.note(now, "relay_clock_stale", e.PeerID)
		}
		return err
	default:
		if st, ok := statusOf(err); ok && clientStatus(st) && st != 429 {
			m.refused(p, e, now)
		}
	}
	return err
}

func (m *Manager) flushIfDirty(ctx context.Context) error {
	if m.splitBrained {
		return ErrSplitBrain // a drain's settled write lost to another copy
	}
	if !m.dirty {
		return nil
	}
	return m.persist(ctx, false)
}

// housekeeping runs before each batch: expire invites, pairings and
// handshakes, rekey due sessions, refresh tokens.
func (m *Manager) housekeeping(now time.Time) {
	m.endRemovalNotices(now) // §7.4: a removal notice's end
	m.serveOwed(now)         // §7.5: what is owed, while there is room
	m.retryWithdrawals(now)  // §7.5: withdrawals whose record says "not told"
	m.retryOwedRevokes(now)  // §7.5: denials whose record says "not taken"
	m.stateWarn(now)         // §7.5: each time the state passes 80% of its limit
	for _, id := range sortedKeys(m.st.Invites) {
		inv, sortedOK := m.st.Invites[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if inv.CreatedBy == inviteByRecovery {
			// The recovered phone's: kept until it pairs or a later
			// recovery replaces it; its unlock renews it (§11.14.6, a
			// lost ok; owner decision of 2026-10-16).
			continue
		}
		if !inv.Used && !now.Before(inv.Exp) {
			if inv.OpenJTI != "" {
				m.denyJTI(inv.OpenJTI, now)
			}
			m.queueDeleteInviteClaim(inv, now)
			delete(m.st.Invites, id)
		} else if inv.Used && now.Sub(inv.Exp) > 24*time.Hour {
			delete(m.st.Invites, id)
		}
	}
	m.expireTransfer(now)
	m.recoveryHousekeeping(context.Background(), now)
	m.expirePendingUnlink(now) // release R: the presence retry, the counter notice
	m.expireRequests(now)
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if aw.New == nil && now.Sub(aw.Created) > HandshakeTTL {
			m.abandonAwaiting(id, now) // its tokens are denylisted too (§6.6)
		}
	}
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.New == nil && now.Sub(og.Created) > HandshakeTTL && !m.fallbackOwns(og) {
			m.abandonOutgoing(id, now) // its tokens are revoked too (§6.6, review M3)
			p := m.peer(og.PeerID)
			switch {
			case p == nil:
			case og.Purpose == handshake.PurposeReconnect:
				m.reconnectFailed(p, og.Named, now)
			}
		}
	}
	rekeys := []*Peer{}
	for _, p := range m.allPeers() {
		m.tickDemoted(p, now)
		m.tickFallback(p, now) // 0.100.4 §6.3.1: a deferred fallback, once its hold ends
		m.tickStale(p, now)
		if m.bWaitsFor(p, now) {
			// B waits for the batch's messages (tickPendingB): nothing
			// else of this peer's housekeeping ends the epoch before it.
			// The rest of it (sweepCarried, tickConfirm, pruneEpochs, the
			// rekey at NeedsRekey) waits for the next batch.
			continue
		}
		m.tickPending(p, now)
		if p.Kind == KindConnection {
			m.releaseTermLinks(p) // §7.5: the link term's links back to content once there is room
		}
		m.sweepCarried(p, now) // 0.88.2 §6.3.1: the carried tokens' bound
		m.tickConfirm(p, now)
		m.pruneEpochs(p, now)
		if p.State != PeerActive {
			continue
		}
		if kr := m.sessions[p.ID]; kr != nil && kr.Current() != nil && kr.Current().NeedsRekey(now) {
			rekeys = append(rekeys, p)
		}
	}
	// §7.5: each is admitted within the ceiling or owed: the contacts heard
	// from most recently first (they answer and free the room soonest),
	// among equals the longest overdue. Reconnects first (a contact whose
	// token ended cannot be reached; one waiting for a rekey still can),
	// then the rekeys.
	m.refreshHeld(now)
	sort.SliceStable(rekeys, func(i, j int) bool {
		a, b := rekeys[i], rekeys[j]
		if !a.LastActiveAt.Equal(b.LastActiveAt) {
			return a.LastActiveAt.After(b.LastActiveAt)
		}
		return m.sessions[a.ID].Current().Created().Before(m.sessions[b.ID].Current().Created())
	})
	for _, p := range rekeys {
		if p.Kind == KindConnection && (p.Standing.Token == "" || !now.Before(p.Standing.Exp)) {
			continue // its reconnect makes the new epoch
		}
		m.startRekey(p, now) // §7.5: admitted there, or owed
	}
	if !m.holdAnswers {
		m.sendHeldAnswers(now) // §10.4.1: the neutral answers that are due
	}
	m.expireAccess(now)
	m.ownerCheckTick(now)
	m.attHousekeeping(m.attNow())
	m.remintIssued(now)
	m.pruneHistories(now)
	m.pruneTakenBackAll(now) // §8.4: marks past their life
	m.pruneIssued(now)
	m.pruneEarlierRelays(now) // §3.4.1: an earlier relay key ends with the last token issued to it
	m.pruneRetiredKEMs(now)
	if m.opt.RelayKeyRotation {
		// §3.4.2 RK14 step 1: the timed stops, written by this batch.
		m.stopOldCollects(now)
		m.pruneDeferred(now) // §3.4.1 rule T's deferrals whose message is gone
		m.rk6Ticks(now)      // §3.4.2 RK6: owed restarts
		m.rk10Ticks(now)     // §3.4.2 RK10: refused reconnects' next tries
	}
	m.rk14Ticks(now) // §3.4.2 RK14: the hold's limit; with rotation off, an episode left from before ends
	// §3.4.2 RK14 step 3: a deleted message's re-deposit ends 60 days after
	// its first 201, before the keep's ticks let its delete record go.
	m.deletedRedepositTicks(now)
	m.keepTicks(now) // §3.4.2 RK14 step 3: the keep's windows, exp and pins (also with rotation off: a pin left still tells)
	m.tellTicks(now) // §3.4.2 RK14 step 2: the dedupes after the tellings
	// 0.100.4 §8.3: held resends' case 2 and exp, before their cutoff: a
	// resend past both ends as expired, never told.
	m.resendTicks(now)
	m.cutoffTicks(now) // §3.4.2 RK14 step 5: a re-deposit still waiting at its cutoff ends
	m.redepositUploadTicks(now)
	m.resentTicks()      // 0.100.4 §8.3: an inner id's record goes with its last copy
	m.unopenedTicks(now) // 0.100.4 §8.3 "Told when it cannot be opened": bounds, the window, judged again
	for id, fr := range m.featureReqs {
		if now.Sub(fr.at) > featureReqTTL {
			delete(m.featureReqs, id)
		}
	}
	m.tickFeatures(now)
}

// unlockKey ordering keeps the sealed header deterministic.
func sortUnlockKeys(k []UnlockKey) {
	sort.Slice(k, func(i, j int) bool { return k[i].DeviceID < k[j].DeviceID })
}

func statusOf(err error) (int, bool) {
	var e *relayclient.Error
	if errors.As(err, &e) {
		return e.Status, true
	}
	return 0, false
}

// clientStatus reports an HTTP 4xx (400–499): the relay's (or a proxy's)
// refusal. A status of 600 or above is no HTTP status class and no relay
// sends one, nor is a status relayclient returned as an error for a
// Register answered with neither 200 nor 201 (a success status, or 0 for
// a status line of 000): neither is a 4xx or a 5xx.
func clientStatus(st int) bool { return st >= 400 && st <= 499 }

// serverStatus reports an HTTP 5xx (500–599).
func serverStatus(st int) bool { return st >= 500 && st <= 599 }

// batchEndFeatures runs the clock work that follows a batch's messages
// (BatchEndObserver).
func (m *Manager) batchEndFeatures(now time.Time) {
	m.syncAppFeatures(now)
	m.syncRelayWaiting(now)
	m.s1Tick(now) // §3.4.2 RK13, §3.4 "When the old key is deleted"
	for _, f := range m.features {
		if o, ok := f.(BatchEndObserver); ok {
			o.BatchEnd(m.session(now))
		}
	}
}

// tickFeatures runs the work features have due by the clock (TickObserver).
func (m *Manager) tickFeatures(now time.Time) {
	for _, f := range m.features {
		if o, ok := f.(TickObserver); ok {
			o.Tick(m.session(now))
		}
	}
}

// errNoStandingToken: a deposit to a connection waits, the vault holding
// no standing token for it.
var errNoStandingToken = errors.New("vault: no standing token held for the peer")

// errStandingBehind: a deposit to a connection waits, the held standing
// token naming a relay key of the vault's older than its key for the peer
// (§3.4.2 RK17: S2 moved at the reconnect token first).
var errStandingBehind = errors.New("vault: the held standing token names a key older than the key for the peer")

// errQuotaWait: a deposit refused for its standing token's quota waits for
// a fresh token (QuotaWait), not sent again under that one.
var errQuotaWait = errors.New("vault: waiting for a fresh standing token (quota)")

// tokenRevoked is §8.6's token_revoked between two vaults (0.88.2, owner
// decision a, GC 01M6SRQ1B7NM0Q00G0CEGHFES8): for a deposit to a
// connection with a standing token (held, or carried by an hs.init or
// hs.resp) the answer ends that token only, not the connection. The
// token is dropped and never used again (a later offer of it is refused,
// heldToken); the entry waits for a valid token; with no other valid
// standing token held, the vault takes the "no valid standing token" path
// (a pending rekey abandoned, §6.3.1; a reconnect, §6.6, bounded by the
// reconnect bound). A reconnect's own hs.init answered token_revoked is a
// failed try. It reports whether it handled the answer; a device's path
// (toward a device's own vault) is unchanged.
func (m *Manager) tokenRevoked(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if m.reconnectRefused(e, CodeTokenRevoked, now) {
		return true
	}
	if p == nil || p.Kind != KindConnection {
		return false
	}
	if m.carriedRevoked(p, e, tok, now) {
		return true // 0.88.2 §6.3.1 "A carried token refused"
	}
	if m.s9Start(p, e, tok, now) {
		return true // §3.4.1 S9: waits for the token for the current key
	}
	m.dropHeldToken(p, tok, now)
	m.audit(now, "standing_token_revoked", p.ID)
	e.Token = "" // from now on the held standing token, once a valid one is held
	e.NotBefore, e.AwaitToken = now.Add(time.Hour), true
	e.Attempts++
	if (p.Standing.Token == "" || !now.Before(p.Standing.Exp)) && !m.carriedWait(p, now) {
		m.noStandingToken(p, now)
	}
	m.dirty = true
	return true
}

// reconnectRefused: a reconnect's own hs.init, deposited under the held
// reconnect token, answered token_revoked or token_invalid (code) is a
// failed try (the reconnect bound), and that reconnect token is dropped.
// Kept, it would stay held until its exp, up to a year: an issued
// reconnect token is adopted only if its exp is later, so no honest one
// could replace it. A revoked one's jti is also recorded, so that it is
// refused if offered again (heldToken). It is audited
// reconnect_token_revoked or reconnect_token_invalid. With no reconnect
// token left, the next reconnect finds none (the reconnect bound: stale)
// unless the peer issues a new one first. It reports whether e was such
// an hs.init.
func (m *Manager) reconnectRefused(e *OutboxEntry, code string, now time.Time) bool {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.InitOutbox != e.ID || og.New != nil || og.Purpose != handshake.PurposeReconnect {
			continue
		}
		op := m.peer(og.PeerID)
		if op == nil || op.Kind != KindConnection {
			return false
		}
		named := og.Named
		if op.Reconnect.Token == e.Token {
			op.Reconnect = HeldToken{}
		}
		if code == CodeTokenRevoked {
			m.recordRevokedHeld(op, e.Token, now)
		}
		m.audit(now, "reconnect_"+code, op.ID)
		m.abandonOutgoing(id, now)
		e.Done = true
		m.reconnectFailed(op, named, now)
		m.dirty = true
		return true
	}
	return false
}

// dropHeldToken forgets tok as p's standing token and records its jti as
// revoked until its exp, so that it is refused if offered again.
func (m *Manager) dropHeldToken(p *Peer, tok string, now time.Time) {
	if p.Standing.Token == tok {
		p.Standing = HeldToken{}
	}
	m.recordRevokedHeld(p, tok, now)
}

// recordRevokedHeld records tok's jti in p.RevokedHeld until its exp
// (dropping the entries whose exp has passed), so that heldToken refuses
// it if it is offered again.
func (m *Manager) recordRevokedHeld(p *Peer, tok string, now time.Time) {
	if c, err := relayauth.ParseToken(tok, p.Relay.PK); err == nil {
		kept := p.RevokedHeld[:0]
		for _, r := range p.RevokedHeld {
			if now.Before(r.Exp) && r.JTI != c.Jti {
				kept = append(kept, r)
			}
		}
		p.RevokedHeld = append(kept, RevokedToken{JTI: c.Jti, Exp: c.Exp})
	}
	m.dirty = true
}

// noStandingToken is the "no valid standing token" case for connection
// p: a pending rekey is abandoned (§6.3.1, restarting as a reconnect),
// otherwise the vault reconnects (§6.6).
func (m *Manager) noStandingToken(p *Peer, now time.Time) {
	if m.rk11Wait(p, now) {
		return // §3.4.2 RK11: not judged while tokens naming a newer key of the vault's are held
	}
	if pe := p.Pending; pe != nil && pe.Purpose == handshake.PurposeRekey {
		m.abandonPending(p, "no_token", true, now)
		return
	}
	m.startReconnect(p, now)
}

// timedRequests are the request types whose answers carry the relay's time
// of the request, checked against the vault's own deposits of it
// (BALLOT-PROTOCOL 0.15.0 §4.2, VAULT-MESSAGING §10.19.5).
var timedRequests = map[string]bool{"vote.cast": true, "vote.status": true}

// maxDepositTimes bounds the times kept per request (retries of one entry),
// maxDepositRequests the requests kept (the oldest goes first).
const (
	maxDepositTimes    = 16
	maxDepositRequests = 4096
)

// recordDepositTime keeps the relay's time of a timed request's deposit,
// from the msg_id the relay returned for it. A msg_id that is not a ULID
// records nothing (the answer is then judged no answer).
func (m *Manager) recordDepositTime(e *OutboxEntry, msgID string, now time.Time) {
	if e.InnerID == "" || !timedRequests[e.Type] {
		return
	}
	ms, ok := envelope.ULIDTime(msgID)
	if !ok {
		return
	}
	if m.st.DepositTimes == nil {
		m.st.DepositTimes = map[string]*DepositTimes{}
	}
	d := m.st.DepositTimes[e.InnerID]
	if d == nil {
		if len(m.st.DepositTimes) >= maxDepositRequests {
			m.dropOldestDepositTimes()
		}
		d = &DepositTimes{At: now}
		m.st.DepositTimes[e.InnerID] = d
		m.dirty = true
	}
	for _, x := range d.MS {
		if x == ms {
			return
		}
	}
	if len(d.MS) < maxDepositTimes {
		d.MS = append(d.MS, ms)
		m.dirty = true
	}
}

// depositTimes returns the relay's times of the request's deposits.
func (m *Manager) depositTimes(innerID string) []int64 {
	if d := m.st.DepositTimes[innerID]; d != nil {
		return append([]int64(nil), d.MS...)
	}
	return nil
}

// dropOldestDepositTimes removes the request whose first deposit is the
// oldest (an answer to it is then no answer, and it is asked again).
func (m *Manager) dropOldestDepositTimes() {
	oldest := ""
	var at time.Time
	for k, d := range m.st.DepositTimes {
		if oldest == "" || d.At.Before(at) || d.At.Equal(at) && k < oldest {
			oldest, at = k, d.At
		}
	}
	delete(m.st.DepositTimes, oldest)
}

// volatileHeld reports whether memory-only entry e was sealed under an epoch
// of its connection that is now held (§3.4.1 "Epochs at a resolve": nothing
// sealed under a rejected or unseated epoch is sent; a demoted one alike),
// whatever epoch is current by now.
func (m *Manager) volatileHeld(e *OutboxEntry) bool {
	p := m.peer(e.PeerID)
	if p == nil {
		return false
	}
	if len(e.SealedUnder) == 0 {
		return p.Kind == KindConnection // fail closed: a connection's is always recorded
	}
	meta := p.epochMeta(e.SealedUnder)
	if meta == nil {
		return p.Kind == KindConnection // fail closed: an epoch with no record is no usable one
	}
	return meta.held()
}

// dropHeldVolatile wipes connection p's memory-only entries sealed under an
// epoch now held (at a resolve, in its write).
func (m *Manager) dropHeldVolatile(p *Peer) {
	kept := m.volatile[:0]
	for _, e := range m.volatile {
		if e.PeerID == p.ID && m.volatileHeld(e) {
			suite.Wipe(e.Payload)
			continue
		}
		kept = append(kept, e)
	}
	for i := len(kept); i < len(m.volatile); i++ {
		m.volatile[i] = nil
	}
	m.volatile = kept
}

// removalNoticeLife is how long a connection.removed is tried (§7.4): the
// outbox's usual end.
const removalNoticeLife = 14 * 24 * time.Hour

// endRemovalNotices ends the removal notices tried for removalNoticeLife
// without reaching the relay, audited undelivered_removed (§7.4, §8.3).
func (m *Manager) endRemovalNotices(now time.Time) {
	for _, e := range m.st.Outbox {
		if e.Done || e.RemovedIK == nil || now.Sub(e.Created) <= removalNoticeLife {
			continue
		}
		e.Done, e.Payload = true, nil
		m.audit(now, "undelivered_removed", "")
		m.dirty = true
	}
}

// dropRemovalNotices drops the removal notices still waiting for p's
// person (its identity or relay key) when the member adds it again: the
// old notice must not end the new connection (§7.4).
func (m *Manager) dropRemovalNotices(p *Peer, now time.Time) {
	for _, e := range m.st.Outbox {
		if e.Done || e.RemovedIK == nil {
			continue
		}
		if suite.EqualPublic(e.RemovedIK, p.IK) || suite.EqualPublic(e.RemovedRelayPK, p.Relay.PK) {
			e.Done, e.Payload = true, nil
			m.audit(now, "removal_notice_superseded", p.ID)
			m.dirty = true
		}
	}
}

// receiptKindOf reads a message.receipt body's receipt ("" if none).
func receiptKindOf(body []byte) string {
	_, kind := receiptIDKind(body)
	return kind
}

// laterOfTimes is the later of a and b.
func laterOfTimes(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
