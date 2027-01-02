package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Retention windows (§8.2).
// ephemeralKeep is how long an ephemeral message's mark is kept (§8.5):
// EphemeralDedupe after its handling; with relay-key rotation on
// (rotation), after its handling or after its exp, whichever is later, so
// that a copy collected before its exp and handled within EphemeralDedupe
// of that collect (a rotation's hold, heldLong) still finds it. The exp
// counts at most ephemeralExpKeep past the handling: a peer's far exp
// cannot keep marks for good, and a copy collected later than that is a
// redelivery, as before. Not only for held messages: a first copy handled
// just before a rotation starts needs it too.
func ephemeralKeep(handled, exp time.Time, rotation bool) time.Time {
	until := handled
	if rotation && exp.After(until) {
		until = exp
	}
	if lim := handled.Add(ephemeralExpKeep); until.After(lim) {
		until = lim
	}
	return until.Add(EphemeralDedupe)
}

// ephemeralExpKeep bounds how far past its handling an ephemeral message's
// exp keeps its mark (ephemeralKeep).
const ephemeralExpKeep = time.Hour

const (
	DedupeRetention   = 16 * 24 * time.Hour
	ResponseRetention = 24 * time.Hour
	EphemeralDedupe   = 10 * time.Minute
	AuditMax          = 1000
	// SeenInnerRetention keeps an inner id past the durable ts window
	// (§8.4: 16 days in the past, 5 minutes in the future), so that no
	// copy a sender's re-seal keeps the ts of (§8.3) is accepted after its
	// id is forgotten, whatever skew the first copy's ts had (0.88.7).
	SeenInnerRetention = DedupeRetention + envelope.MaxClockSkewFuture
)

// disposition of one collected message.
type disposition int

const (
	ackAfterFlush disposition = iota // durable: ack once the batch is flushed
	ackNow                           // ephemeral: ack after handling
	// The reasons a message is left open, unacked for redelivery (§8.2
	// "Why a message is left open"): each its own disposition, so that every
	// return that leaves one names its reason (openReasons).
	openNewEpoch     // an existing connection's message in a new epoch before its hs.fin
	openFirstContact // a first contact's (or device's) message before its hs.fin
	openApproved     // an approved request's message before the peer's connection.approved
	openForRoom      // a durable message held back for room, until the next write
	openBehindHeld   // behind a message of its sender held back for room, in order
	openHoldRoom     // a device's or agent's request with no room to be held, until the next write
	openRuleT        // §3.4.1 rule T: a relay.token.issued deferred (processed for the unlock's drain)
	openEnd          // not a disposition: the end of the reasons (a new one goes above it)
	// keptBack is no reason of its own: the message goes back to the hold
	// for order, kept back (§3.4.1 "Kept back"; §8.2's "held for order"),
	// and ProcessBatch neither acks it nor notes it as left open.
	keptBack
)

// leftOpen reports whether d leaves the message unacked for redelivery:
// any disposition but the two acks, so that one declared past openEnd is
// left open too, and unnamed (noteWhy).
func (d disposition) leftOpen() bool { return d != ackAfterFlush && d != ackNow }

// strictOpenReasons: a message left open with no named reason panics
// (tests set it).
var strictOpenReasons bool

// openReasons names each reason a message is left open, as §8.2's table
// does (TestOpenReasonsAreTheTable).
var openReasons = map[disposition]string{
	openNewEpoch: "new_epoch", openFirstContact: "first_contact", openApproved: "approved_request",
	openForRoom: "held_for_room", openBehindHeld: "behind_held", openHoldRoom: "hold_room", openRuleT: "rule_t",
}

// The unlock's drain (0.100.6 §12.2): t is the unlock plus DrainSkew (the
// skew RELAY-PROTOCOL §4.1 allows); a mailbox's drain point is its first
// long-poll collect started DrainPointAfter after the unlock or later that
// returns fewer than max. Both on the vault's clock.
const (
	DrainSkew       = 90 * time.Second
	DrainPointAfter = 180 * time.Second
)

// Start runs the unlock sequence of §12.2 (re-mint tokens and start
// reconnects, rekey device sessions, drain the outbox) and opens the
// collector. Run calls it; tests that drive Step call it once.
func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked {
		return ErrLocked
	}
	if m.started {
		m.attStart(ctx) // a run loop after an earlier one ended
		return nil
	}
	m.started = true
	now := m.now()
	m.record(Activity{Kind: "vault.unlocked", DeviceID: m.unlockedBy, Audit: true}, now)
	m.ownerCheckInit(now)
	m.retryOwedRotation(now) // §11.14.10: a rotation owed since a recovery
	m.remintIssued(now)
	m.markDeviceTokens(now)
	m.reconnectExpired(now)
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State == PeerActive {
			m.startRekey(p, now) // device sessions rekey on every unlock (§6.5)
		}
	}
	m.ownerCheckTick(now) // past the deadline: held from the unlock on (§3.6.3)
	// The unlock ticked the owner check (the first batch does the rest of a
	// batch start's housekeeping): Run's first round is due one idle round
	// on, as a collect that returned at once would put its next batch.
	m.batchedAt = time.Now()
	m.attLateAtUnlock(m.attNow())
	m.relayOwedAtUnlock(now) // §3.4.1 "The gate": checked again at each unlock, the key stored by this write
	m.stateTrimAtUnlock()    // §7.5: past the limit, the kept answers go first
	if err := m.persist(ctx, false); err != nil {
		return err
	}
	// §3.4 (0.84.0): complete a relay key left pending (the rotate, or the
	// registration, then the second write); one attempt, and the unlock
	// goes on whatever its answer.
	m.relayKeyAtUnlock(ctx)
	if m.locked {
		return ErrLocked
	}
	m.attStart(ctx) // finishes what a lock or crash interrupted, from the index (§10.5.1)
	if h := testAfterAttStart; h != nil {
		h(m)
	}
	m.reportAppKey() // a backup bit first recorded by this release (0.16.0)
	m.drainOutbox(ctx)
	if err := m.flushIfDirty(ctx); err != nil || !m.relayRotation() {
		return err
	}
	// §3.4: a relay key the drain's writes stored as pending (a transfer's
	// rotation after the old phone's notice): its rotate follows them.
	m.relayKeyStep(ctx, false)
	if m.locked {
		return ErrLocked
	}
	m.drainOutbox(ctx)
	return m.flushIfDirty(ctx)
}

// testAfterAttStart, set only by tests, runs in Start right after the
// attachments runner starts.
var testAfterAttStart func(m *Manager)

// Run collects and processes batches until ctx ends or the vault locks.
func (m *Manager) Run(ctx context.Context) (err error) {
	defer func() { err = m.withPanic(err) }()
	// What Run starts (the attachments runner, Start's) lives only as long
	// as Run: a return while the caller's context is still live (a failed
	// write, a lock, a closed relay) ends it too.
	ctx, endRun := context.WithCancel(ctx)
	defer endRun()
	// Run's own context, not the caller's: endRun also ends it when Run
	// returns on its own, so a deferred request whose wait ends after that
	// answers nothing either (stopping).
	m.mu.Lock()
	m.runCtx = ctx
	m.mu.Unlock()
	if err := m.Start(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	wake := m.runWake // the Manager's: zeroize closes it, ending the waits below
	locked := m.locked
	m.mu.Unlock()
	// Vaults that start together do not send their first poll together
	// (tests set PollWait and poll at once); a lock ends the spread too.
	if m.opt.PollWait == 0 && !locked && !sleepUnless(ctx, wake, firstPollDelay()) {
		return ctx.Err()
	}
	// §3.6.8 (0.29.0, release L): the idle lock does not wait for the
	// collect loop, which a host can stall (a relay that never answers,
	// a collect that blocks); its own timer locks the vault.
	wctx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	m.Go(func() { m.idleWatch(wctx) })
	refused := 0
	var pace hkPace // the latest housekeeping round's, across the waits
	for {
		_, err := m.Step(ctx)
		if err == nil {
			refused = 0
			continue
		}
		// ErrRelayClosed: the vault was zeroized mid-collect; it is locked.
		if errors.Is(err, ErrLocked) || errors.Is(err, ErrSplitBrain) || errors.Is(err, ErrCrash) || errors.Is(err, ErrRelayClosed) || ctx.Err() != nil {
			return err
		}
		switch RelayCode(err) {
		case CodeMailboxUnknown, CodeTimestampStale:
			refused++
		default:
			refused = 0
		}
		if RelayCode(err) == CodeMailboxUnknown {
			// §3.4: while a relay key is pending (and not refused),
			// mailbox_unknown on the current mailbox starts the rotate,
			// then the registration of the pending key.
			if err := m.relayMailboxUnknown(ctx); errors.Is(err, ErrLocked) || errors.Is(err, ErrSplitBrain) {
				return err
			}
		}
		// A lock meanwhile ends the wait: the next Step reports it. The
		// batch's housekeeping does not wait for a collect that succeeds
		// (waitWithHousekeeping).
		ok, werr := m.waitWithHousekeeping(ctx, wake, m.loopWait(refused, err), &pace)
		if werr != nil {
			return werr // §12.3: the bound's write found another writer
		}
		if !ok {
			return ctx.Err()
		}
	}
}

// waitWithHousekeeping is Run's wait d after a failed collect, with a
// housekeeping round (housekeepRound) whenever housekeepEvery has passed
// since the start of the last batch or round: what a batch's start does
// (the owner check's tick, expiries, the held answers, their notices, then
// the outbox) does not wait for a collect that succeeds, so a relay that
// refuses every collect, with a retry_after of up to an hour, does not hold
// it back. When each round is due is hkNext's: from the recorded start
// (batchedAt) of the latest batch or round, an overdue round being one
// round, half an interval after a round that overran; the wait still ends
// at d, the relay's. pace, Run's, keeps the latest round's start and end
// across the waits, so that a round that overran is followed by half an
// interval even when a refused poll comes between: until a batch, which
// moves batchedAt past it. False if
// ctx ended; another writer (§12.3), a crash, or a failure that ended the
// vault in a round (housekeepRound) is returned.
func (m *Manager) waitWithHousekeeping(ctx context.Context, wake <-chan struct{}, d time.Duration, pace *hkPace) (bool, error) {
	deadline := time.Now().Add(d)
	every := m.housekeepEvery()
	limitWoke := false // the latest wait ended for a held message's limit
	for {
		m.mu.Lock()
		locked, last := m.locked, m.batchedAt
		m.mu.Unlock()
		if locked {
			return true, nil // the next Step reports it
		}
		if ctx.Err() != nil {
			return false, nil
		}
		var end time.Time
		if !pace.start.IsZero() && last.Equal(pace.start) {
			end = pace.end // no batch since
		}
		act, w := hkNext(time.Now(), deadline, last, end, every)
		if act != hkDone {
			// §3.4.1 "When the limit acts": a held message whose limit has
			// passed goes now, without a collect, before a housekeeping
			// round; the wait goes on to the relay's deadline after it.
			done, err := m.releaseByLimit(ctx)
			if err := m.roundErr(err); err != nil {
				return false, err
			}
			limitWoke = !done && limitWoke // a wake for the limit that released nothing
			if done {
				continue
			}
		}
		switch act {
		case hkDone:
			return true, nil
		case hkRound:
			if err := m.housekeepRound(ctx); err != nil {
				return false, err
			}
			m.mu.Lock()
			pace.start = m.batchedAt
			m.mu.Unlock()
			pace.end = time.Now()
			continue
		}
		if lw, ok := m.holdLimitWait(); ok && lw < w {
			// The wait ends at the earliest limit; at least heldPollFloor
			// after a wake for it that released nothing, so that a clock
			// read before the limit is not polled hard.
			if limitWoke {
				lw = max(lw, heldPollFloor)
			}
			w, limitWoke = lw, true
		} else {
			limitWoke = false
		}
		if ok, err := m.waitWithoutBatch(ctx, wake, w); err != nil || !ok {
			return ok, err
		}
	}
}

// hkPace is the latest housekeeping round's start (its batchedAt) and end,
// kept by Run across waitWithHousekeeping's waits.
type hkPace struct{ start, end time.Time }

// hkAction is waitWithHousekeeping's next step (hkNext).
type hkAction int

const (
	hkWait  hkAction = iota // wait, then decide again
	hkRound                 // run a housekeeping round now
	hkDone                  // the wait's deadline (the relay's retry_after) came
)

// hkNext decides waitWithHousekeeping's next step at now: the wait ends at
// deadline, checked first, so that a round due at the same moment does not
// delay the next collect; otherwise a round is due every after last, the
// start of the latest batch or round, however late (an overdue round is
// one round). After a round that overran its interval (end, its end, at
// least every after last; zero after a batch) half an interval passes
// first, so that slow rounds do not follow each other at once. With
// hkWait, the wait is until the earlier of the round and the deadline.
func hkNext(now, deadline, last, end time.Time, every time.Duration) (hkAction, time.Duration) {
	if !now.Before(deadline) {
		return hkDone, 0
	}
	due := last.Add(every)
	if !end.IsZero() && !end.Before(due) {
		due = end.Add(every / 2)
	}
	if !now.Before(due) {
		return hkRound, 0
	}
	return hkWait, min(deadline.Sub(now), due.Sub(now))
}

// housekeepEvery is the longest Run goes without a batch or a housekeeping
// round while its collects fail: one idle round (the long-poll's wait).
func (m *Manager) housekeepEvery() time.Duration {
	if m.opt.PollWait > 0 {
		return m.opt.PollWait
	}
	return LongPollWait
}

// hkRoundBound bounds a housekeeping round's context. A variable only so
// that a test can shorten it (TestHousekeepingRoundDeletionUnbounded); a
// test that sets it changes it for the whole package, so it must not run
// in parallel with another Run (no vault test calls t.Parallel).
var hkRoundBound = idleLockFlush

// housekeepRound is a round of the idle collector's kind: no messages, the
// batch's housekeeping, flush and outbox (ProcessBatch), so a round can
// also finish a pending lock or delete, as an idle batch does. Features
// see it as a round in which nothing was collected (Session.Collected).
// Its idle collector is never the vault's collector (Step's, or none), so
// its obligation sweep (sweepObligations) ends only what expired: a
// mailbox's leaving the collect set is judged by the collector's batches.
// Its context is bounded as the idle lock's flush is (hkRoundBound,
// idleLockFlush), a pending lock's write included, which is that same
// flush's; except while a deletion is pending: finishDelete has budgets of
// its own (the mark's, step 2's, the erase's), as in a batch, which one
// bound would cut short. A lock is left to the next Step to report and a failed write
// to the next round or batch; another writer (§12.3), a crash, and any
// failure that left the vault locked (a pending deletion whose erase
// failed, a lock whose write failed) are returned, so that Run ends with
// the cause. (After a batch the same failure ends Run as ErrLocked, at the
// next Step; the marker stays either way, for the resume.)
func (m *Manager) housekeepRound(ctx context.Context) error {
	m.mu.Lock()
	deleting := m.deletePending
	m.mu.Unlock()
	rctx := ctx
	if !deleting {
		var cancel context.CancelFunc
		rctx, cancel = context.WithTimeout(ctx, hkRoundBound)
		defer cancel()
	}
	return m.roundErr(m.ProcessBatch(rctx, idleCollector{vault: m}, nil))
}

// roundErr is what a batch processed during Run's wait (a housekeeping
// round, a release by the hold's limit) returns to it: another writer, a
// crash, or a failure that left the vault locked; anything else (a write
// refused, which keeps its backoff) lets the wait go on.
func (m *Manager) roundErr(err error) error {
	if err == nil || errors.Is(err, ErrLocked) {
		return nil
	}
	if errors.Is(err, ErrSplitBrain) || errors.Is(err, ErrCrash) {
		return err
	}
	m.mu.Lock()
	locked := m.locked
	m.mu.Unlock()
	if locked {
		return err
	}
	return nil
}

// collectWait is the wait after a failed poll: retryWait, or the
// retry_after of a 429 or 5xx when it asks for longer (at most an hour,
// relayWait), spread by up to a second and a half past it, never sooner.
// Another refusal (mailbox_unknown, a stale timestamp) keeps retryWait's
// short wait whatever retry_after it carries: only the next poll tells
// the vault that it is over (§12.2). The relay client itself waits out
// only a short retry_after and returns a longer one.
func collectWait(refused int, err error) time.Duration {
	w := retryWait(refused)
	if ra := relayWait(busyRetryAfter(err)); ra > 0 {
		w = max(w, ra+jitter(retryBase, 0.5))
	}
	return w
}

// Waits of the collect loop (VAULT-RELAY-SCALING §4 G): no vault retries
// at a fixed interval, or every vault of a host would ask again in the
// same instant after a relay error.
const (
	retryBase = time.Second
	retryMax  = 15 * time.Second
)

// firstPollDelay is Run's first poll's delay, spread over a second (a var so
// that a test can fix it, and see when Run draws it).
var firstPollDelay = func() time.Duration { return rand.N(time.Second) }

// retryWait is the wait before the next poll after a failed one: about a
// second after a transient relay error, as before. refused counts the
// polls in a row that the relay refused for a reason another poll will
// not change by itself (the mailbox is unknown to it, or the vault's
// clock is off): the wait then doubles each time, up to about 15 s. Not
// further: nothing but the next poll tells the vault that the mailbox is
// back or the clock right, and until then it is deaf. Every wait is
// spread by half either way.
func retryWait(refused int) time.Duration {
	d := retryBase
	if refused > 1 {
		d = min(retryBase<<min(refused-1, 16), retryMax)
	}
	return jitter(d, 0.5)
}

// busyRetryAfter is the retry_after of a relay's 429 or 5xx (0 for any
// other answer or error), by the HTTP status (relayclient never takes it
// from the error body).
func busyRetryAfter(err error) int {
	var e *relayclient.Error
	if errors.As(err, &e) && (e.Status == http.StatusTooManyRequests || e.Status >= 500 && e.Status <= 599) {
		return e.RetryAfter
	}
	return 0
}

// sleepUnless waits d, or until wake is closed; false if ctx ended first.
func sleepUnless(ctx context.Context, wake <-chan struct{}, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-wake:
	case <-ctx.Done():
		return false
	}
	return true
}

// sleep waits d; false if ctx ended first.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Step collects one batch (blocking up to the long-poll wait) and processes
// it. It returns the number of messages collected.
func (m *Manager) Step(ctx context.Context) (int, error) {
	// §3.4.1 "When the limit acts": before the work done ahead of a
	// collect (the relay key's step, the outbox, a hand-off).
	if done, err := m.releaseByLimit(ctx); done || err != nil {
		return 0, err
	}
	if err := m.beforeCollect(ctx); err != nil {
		return 0, err
	}
	c, err := m.getCollector(ctx)
	if err != nil {
		if herr := m.handOff(ctx); herr != nil { // what can go on without a collector
			return 0, herr
		}
		return 0, err
	}
	// What dropped collectors hold: adopted by c, or processed first.
	if err := m.handOff(ctx); err != nil {
		return 0, err
	}
	m.mu.Lock()
	if m.locked {
		m.mu.Unlock()
		return 0, ErrLocked
	}
	if m.collector != c {
		m.mu.Unlock()
		return 0, nil // a hand-off's batch replaced the collector: the next step takes the new one
	}
	m.collecting = c
	m.loneStart = m.now() // the start of this collect (a settled collect's, §3.4.2 RK14 step 1)
	m.mu.Unlock()
	msgs, err := c.Next(ctx)
	if collectsCurrent(c) {
		m.collectedCurrent()
	}
	m.mu.Lock()
	m.collecting = nil
	var closeAfter Collector
	if m.collector != c && !m.locked { // a lock closed it (zeroize), and cleared what it held
		// Dropped while it collected (a new set of mailboxes, a rotation):
		// what it collected since stays owed to the drain, and what it
		// holds is adopted by the next collector or processed (handOff);
		// one that holds nothing is closed once its batch is acked.
		m.drainKeep(c)
		if mc, ok := c.(*multiCollector); ok && mc.holds() {
			if !m.handedOff(mc) {
				m.handoffs = append(m.handoffs, mc)
			}
		} else if mc, ok := c.(*multiCollector); !ok || !m.handedOff(mc) {
			closeAfter = c
		}
	} else if err != nil && m.collector == c {
		m.dropCollector()
	}
	m.mu.Unlock()
	if closeAfter != nil {
		defer func() {
			if mc, ok := closeAfter.(*multiCollector); ok && mc.holds() {
				return // its batch kept a message back: handed off (ProcessBatch), closed by handOff
			}
			_ = closeAfter.Close()
		}()
	}
	if err != nil {
		return 0, err
	}
	err = m.ProcessBatch(ctx, c, msgs)
	m.mu.Lock()
	if m.toStream || m.toPoll {
		// The drain is complete (or S9's wait started): the long-poll gives
		// way to the stream; or an S9 wait began: the stream gives way to
		// the long-poll (getCollector opens the one it wants at the next
		// step).
		m.toStream, m.toPoll = false, false
		if m.collector == c {
			m.dropCollector()
		}
	}
	m.mu.Unlock()
	if err == nil {
		err = m.handOff(ctx)
	}
	return len(msgs), err
}

// handedOff reports whether mc waits in handoffs. With m.mu held.
func (m *Manager) handedOff(mc *multiCollector) bool {
	for _, h := range m.handoffs {
		if h == mc {
			return true
		}
	}
	return false
}

func (m *Manager) getCollector(ctx context.Context) (Collector, error) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked {
		return nil, ErrLocked
	}
	if m.collector != nil {
		return m.collector, nil
	}
	var c Collector
	ws := false
	if m.relayRotation() && !m.st.Relay.Collect.Stopped.IsZero() {
		// §3.4.2 RK14 step 1: the current mailbox, answered mailbox_unknown
		// while a key is pending, is not collected again.
	} else if cr, ok := m.relay.(*ClientRelay); ok && !m.opt.WebSocket && m.opt.PollWait > 0 {
		c = cr.NewPollCollector(m.opt.PollWait)
	} else {
		var err error
		// §3.4.1 "Order of processing"; 0.100.6 §12.2: by long-poll while
		// the unlock's drain is open and while S9 waits for short collects
		// (a stream never shows a short collect).
		ws = m.wantStream()
		if c, err = m.relay.Collector(ctx, ws); err != nil {
			return nil, err
		}
	}
	m.armProof(c) // RELAY-PROTOCOL 0.14.3 §6.3: what proves its mailbox drained
	if m.relayRotation() {
		c = m.rotationCollector(ctx, c) // §3.4: and the old mailboxes still collected
	}
	m.collector = c
	m.collectorMailbox = m.st.Relay.Mailbox // what a lone collector polls (0.100.6 §12.2)
	// The collector just chosen is the one wanted: a switch asked for the
	// one before it no longer applies.
	m.toStream, m.toPoll = false, false
	m.collectorStream = ws
	return c, nil
}

// wantStream reports whether the vault would collect by stream (the
// development WebSocket option): not while the unlock's drain is open, a
// dropped collector's messages wait (handOff, adopt), an S9 wait has not
// started, old mailboxes are collected, or the current
// mailbox's collects are stopped (RK14). With m.mu held.
func (m *Manager) wantStream() bool {
	if !m.opt.WebSocket || !m.unlockDrain || m.s9Waiting() || m.handOffsHold() || m.holdsHanded() {
		return false
	}
	return !m.relayRotation() || !m.collectsOld() && m.st.Relay.Collect.Stopped.IsZero()
}

// HeldAnswerHoldBound is the longest an unlock holds back the due held
// neutral answers (0.100.8 §10.4.1): the hold ends with the batch that
// completes the unlock's drain (§12.2), or with the first batch that ends
// at or after this long after the unlock, after that batch's messages
// (heldHoldEnds); with no batch being processed then, at this bound
// (releaseHeldAtBound).
const HeldAnswerHoldBound = 240 * time.Second

// idleWait is a collector's wait d with no collect in progress
// (waitWithoutBatch): the idle collector's, or a round of several
// mailboxes with none long-polled. A lock ends it at once, as it ends
// Run's (runWake), and the collect returns nothing: the next step reports
// the lock. A lock before it, whose runWake is gone, skips it. Not with
// m.mu held, nor a collector's own lock.
func (m *Manager) idleWait(ctx context.Context, d time.Duration) error {
	m.mu.Lock()
	if m.locked {
		m.mu.Unlock()
		return nil
	}
	wake := m.runWake
	m.mu.Unlock()
	ok, err := m.waitWithoutBatch(ctx, wake, d)
	if err != nil {
		return err
	}
	if !ok {
		return ctx.Err()
	}
	return nil
}

// heldHoldEnds reports whether the unlock's hold of the held neutral
// answers ends at t, the end of a batch or a wait between collects: the
// unlock's drain complete, or t at or past HeldAnswerHoldBound after the
// unlock. It is judged only there, never at a batch's start, so that a
// withdraw in the batch that ends the hold still drops its answer. With
// m.mu held.
func (m *Manager) heldHoldEnds(t time.Time) bool {
	return m.unlockDrain || !t.Before(m.openedAt.Add(HeldAnswerHoldBound))
}

// waitWithoutBatch is a wait d with no batch being processed and no
// collect in progress: Run's after a failed step, the idle collector's,
// a round of several mailboxes with none long-polled (idleWait). The
// unlock's hold of the held neutral answers ends at its bound within it,
// or at its end if that is the bound (0.100.8 §10.4.1: "or then if no
// batch is being processed"); the wait then goes on. Messages a collector
// of several mailboxes holds only for their order are not a batch being
// processed: a withdraw among them that is processed after the release
// cannot recall the answer (§12.2 Residual). The bound is judged again
// when the first part of the wait ends (up to the bound, or all of it), by
// the vault's clock: a timer that fires a moment past the bound releases
// then, not at the next batch's end, and nothing is released before it.
// False if ctx ended first; ErrSplitBrain if the bound's write found
// another writer (§12.3).
func (m *Manager) waitWithoutBatch(ctx context.Context, wake <-chan struct{}, d time.Duration) (bool, error) {
	m.mu.Lock()
	pending := !m.locked && !m.heldReleased
	m.mu.Unlock()
	if !pending {
		return sleepUnless(ctx, wake, d), nil
	}
	start := time.Now()
	// The first part, until the bound by the vault's clock: the release
	// decides it (one reading of that clock), and the wait goes on to the
	// bound again while it answers "not yet" (a clock that lost its
	// monotonic reading may read before the bound when a part ends), so the
	// hold does not run on to the next wait; never past d. The first pass
	// sleeps exactly the time left to the bound (none if the clock has
	// reached it since the release's reading), so the release is not late;
	// a later pass, which the clock still read before the bound after a
	// sleep that should have reached it, sleeps at least heldPollFloor, so
	// that a clock stuck just before the bound is not polled hard.
	slept := false
	for {
		early, err := m.releaseHeldAtBound(ctx)
		if err != nil {
			return false, err
		}
		left := d - time.Since(start)
		if !early || left <= 0 {
			break
		}
		m.mu.Lock()
		until := m.openedAt.Add(HeldAnswerHoldBound).Sub(m.now())
		m.mu.Unlock()
		wait := max(until, 0)
		if slept {
			wait = max(until, heldPollFloor)
		}
		slept = true
		if !sleepUnless(ctx, wake, min(wait, left)) {
			return false, nil
		}
	}
	return sleepUnless(ctx, wake, max(d-time.Since(start), 0)), nil
}

// heldPollFloor is the shortest pass of waitWithoutBatch's first part after
// its first sleep (a var so that a test can widen it).
var heldPollFloor = 10 * time.Millisecond

// releaseHeldAtBound ends the unlock's hold of the held neutral answers
// at its bound while no batch is being processed (waitWithoutBatch): the
// answers due by then are sent, stored and deposited. Not while a lock or
// a deletion a batch asked for is still owed (the next batch carries it
// out), nor once ctx ended. A failed write leaves them to the next
// batch's; one that found another writer is returned (ErrSplitBrain).
// early reports "not yet": nothing else stops the release, but the
// vault's clock reads before the bound (the one reading the decision is
// made on).
func (m *Manager) releaseHeldAtBound(ctx context.Context) (early bool, err error) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.lockPending || m.deletePending || ctx.Err() != nil || m.heldReleased {
		return false, nil
	}
	now := m.now()
	if !m.heldHoldEnds(now) {
		return true, nil
	}
	m.heldReleased = true
	m.sendHeldAnswers(now)
	if err := m.flushThenDrain(ctx); errors.Is(err, ErrSplitBrain) {
		return false, err
	}
	return false, nil
}

// ProcessBatch handles one batch as §8.3 prescribes: for each message, in
// order, dedupe, decrypt, authorize, apply and record; then flush state;
// then ack; then deposit the outbox.
func (m *Manager) ProcessBatch(ctx context.Context, c Collector, msgs []Message) error {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked {
		return ErrLocked
	}
	if isIdle(c) && len(msgs) == 0 && ctx.Err() != nil {
		return ctx.Err() // a round whose wait ended meanwhile (Run's end): nothing of it is owed
	}
	m.batchC = c
	defer func() { m.batchC = nil }()
	m.batchedAt = time.Now() // a batch or a housekeeping round (waitWithHousekeeping)
	m.refusedSent = nil      // 0.101.4 §8.3: at most RefusedPerBatch a batch and connection
	now := m.now()
	m.refreshOwnerCred()
	// Held neutral answers due while the vault was locked, or since the
	// unlock, go out only once the unlock's hold has ended (heldReleased):
	// until then housekeeping keeps them back, and the batch that ends the
	// hold sends them after its messages (0.100.8 §10.4.1).
	m.holdAnswers = !m.heldReleased
	m.notBatch = !realBatch(c, msgs)
	// Features' Tick and BatchEnd (Session.Collected): a poll of the current
	// mailbox returned for this batch (collectsCurrent), where keep-alives
	// arrive; not messages a collector held from an earlier poll, nor only
	// an old mailbox's poll during a relay-key rotation (a round that let
	// them go before the current mailbox's long poll), nor a dropped
	// collector's (handOff), nor a round; nor a poll of a mailbox that a
	// rotation's second write made old while it ran (the collector's
	// mailbox, a lone one's or the main part's, is no longer current).
	m.unpolled = !collectReturned(c) || !collectsCurrent(c) || m.inHandOff ||
		m.polledMailbox() != m.st.Relay.Mailbox
	// Session.HandledThrough: while the collector holds messages back for
	// their order (a relay-key rotation's freshness window, an old
	// mailbox's retry_after or failing collects), a keep-alive among them,
	// or still in a mailbox not collected again, has not been handled.
	m.horizon = collectHorizon(c)
	if mc, ok := c.(*multiCollector); ok {
		m.shortSeen = mc.shortSeen() // for the next collector of several, should this one be dropped
		if !m.unpolled {
			m.collectGap = mc.takeGap() // a batch that is no collect leaves it to the next that is
		}
	}
	got := collectStarts(c)
	defer func() {
		m.notBatch, m.unpolled, m.horizon, m.msgGot, m.collectGap = false, false, time.Time{}, time.Time{}, 0
	}()
	m.bWaits = m.pendingUnderIn(msgs, now)
	m.housekeeping(now)
	m.notifyUnlocked(now)
	var durable, ephemeral []string
	processed := make([]bool, len(msgs))
	mc, _ := c.(*multiCollector)
	keys := m.holdKeys() // each relay key judged once until a message is handled
	for i := 0; i < len(msgs); i++ {
		msg := msgs[i]
		if mc != nil {
			// §3.4.1 "Taken one at a time": whose message it is, and whether
			// an earlier one of that sender is still held, is judged now; that
			// one goes first, as far as the batch has room (MaxBatch); if it
			// has none, the message is held again behind it.
			earlier, full := mc.takeEarlier(msg.MsgID, MaxBatch-len(msgs), keys.same(msg.Sender), keys.known)
			if len(earlier) == 0 && full {
				m.holdAgainIn(mc, msg.MsgID, false)
				continue
			}
			if len(earlier) > 0 {
				msgs = append(append(append(make([]Message, 0, len(msgs)+len(earlier)), msgs[:i]...), earlier...), msgs[i:]...)
				processed = append(append(append(make([]bool, 0, len(processed)+len(earlier)), processed[:i]...), make([]bool, len(earlier))...), processed[i:]...)
				if got == nil {
					got = map[string]time.Time{}
				}
				for _, e := range earlier {
					if h, ok := mc.takenMeta(e.MsgID); ok {
						got[e.MsgID] = h.got
					}
				}
				i--
				continue
			}
		}
		m.msgGot = got[msg.MsgID]
		m.msgMailbox = collectMailbox(c, msg.MsgID, m.st.Relay.Mailbox)
		m.msgPolled = collectMailbox(c, msg.MsgID, m.polledMailbox())
		// The mailbox it was collected from: the one polled (collectedFrom),
		// taken before the handler may change the current one.
		mb := m.collectedFrom()
		m.keptFixed = false
		if mc != nil && !keys.known(msg.Sender) && mc.keptBefore(msg.MsgID) {
			// A later message under the same unknown key waits behind one kept
			// back, whatever it is (§3.4.1 "Kept back").
			m.keepBackIn(mc, msg.MsgID)
			continue
		}
		m.mayKeepBack = mc != nil && !mc.provenFor(msg.MsgID)
		d := m.handleMessage(ctx, msg, now)
		keys.reset() // its handler may have made a key known
		m.mayKeepBack = false
		m.size.selfMark = 0 // §7.5: its own mark, only while it is judged
		if d == keptBack {
			// Back to the hold, kept back: neither acked nor processed, and
			// owed to the drain as any held message is.
			delete(m.st.SeenMsgIDs, msg.MsgID)
			m.keepBackIn(mc, msg.MsgID)
			continue
		}
		if d == ackNow && m.keptFixed {
			d = ackAfterFlush // the cut-off it fixed is recorded in the write that accepts it
		}
		m.keptFixed = false
		switch d {
		case ackAfterFlush:
			durable = append(durable, msg.MsgID)
			processed[i] = true
		case ackNow:
			ephemeral = append(ephemeral, msg.MsgID)
			processed[i] = true
		default: // left open (leftOpen)
			if m.st != nil {
				delete(m.st.SeenMsgIDs, msg.MsgID) // process it again on redelivery
			}
		}
		m.drainNote(msg, mb, processed[i] || d == openRuleT)
		if d == openRuleT {
			m.noteObl(msg, mb, true) // processed for the unlock's drain, open for "A mailbox held open"'s clock
		}
		if d.leftOpen() {
			m.noteWhy(msg.MsgID, d)
		}
		if m.locked {
			m.msgMailbox, m.msgPolled = "", ""
			return ErrSplitBrain
		}
	}
	m.msgMailbox, m.msgPolled = "", ""
	// §3.4.2 RK14 step 1: last_msg_id, in this batch's flush.
	m.noteCollected(c, msgs, processed)
	m.noteBatchDrained(c, msgs, now)

	// The batch's end: its decisions take the time after its messages.
	end := m.now()
	// The first drain is a collect that returned fewer than max, all
	// given (drainingCollect): not a dropped collector's batch (handOff).
	if m.drainingCollect(c, msgs) && !m.inHandOff {
		m.attDrained()
		m.drainedOnce = true
	}
	m.noteShorts(c)
	m.sweepObligations(c, end) // 0.100.7 §12.2: retention expiry, mailboxes that left
	drainEnds := false
	if !m.unlockDrain && !m.notBatch && m.drainComplete(c, msgs, end) {
		m.unlockDrain, drainEnds = true, true // 0.100.6 §12.2: until the vault locks
		// A stream only where getCollector would open one (not while old
		// mailboxes are collected, nor while S9 waits for short collects).
	}
	// §6.3.1 (0.90.13): B waits for the batch's messages where the batch
	// carries one under the pending epoch (bWaits), so that a confirmation
	// comes first. 0.100.6 §12.2: B is first judged at the end of the batch
	// that completes the unlock's drain, after its messages.
	for _, p := range m.allPeers() {
		if drainEnds && m.bPassed(p, end) {
			m.abandonPending(p, "b_passed", true, end)
			continue
		}
		m.tickPendingB(p, end)
	}
	m.bWaits = nil
	m.s9Boundary(c, end)    // §3.4.1 S9: its 24 hours start at its boundary, after the drain
	m.batchOutcomes(c, end) // 0.101.4 §8.3: after the seen door, the definite ends, then the computed case
	m.noteProofWanted(c, len(msgs))
	// The stream once the drain is complete and no S9 wait is left (not
	// while old mailboxes are collected): the long-poll gives way.
	if c == m.collector && !m.collectorStream && m.wantStream() {
		m.toStream = true
	}
	m.batchEndFeatures(end)    // after the messages: call liveness sees the batch's keep-alives
	m.reconfirmAll(end)        // §6.3.1: hs.confirm again, once per batch, unless one is queued
	m.judgeRekeyFallbacks(end) // 0.100.4 §6.3.1: after the batch's messages, so that an hs.resp in it comes first
	if !m.heldReleased && m.heldHoldEnds(end) {
		// The hold ends with this batch (the drain completed in it, or the
		// bound passed by its end: a collect in flight at the bound is the
		// batch being processed): the answers due by then go after its
		// messages; later ones keep their due time.
		m.heldReleased = true
		m.sendHeldAnswers(end)
	}
	m.holdAnswers = false
	for _, id := range ephemeral {
		_ = c.Ack(ctx, id)
	}
	if len(msgs) > 0 || m.dirty || m.headerBehind {
		var err error
		if m.unsavedFails > 0 && m.now().Before(m.nextWriteTry) && !m.lockPending && !m.deletePending && !m.stateTryWrite {
			// §7.5: after a refused write the batch's own write waits for
			// its backoff; the batch is not acked and comes again. Answers
			// sent from memory (pure reads) go out now: a drain sends only
			// what a write stored, and those.
			err = errUnsavedWait
			m.drainOutbox(ctx)
		} else {
			err = m.persist(ctx, false)
		}
		m.stateTryWrite = false
		if err != nil {
			if m.lockPending {
				return m.lockLocked(ctx) // §7.5: a lock goes at once, write or not
			}
			// The host reports (alarms, app_key, the name) stay pending:
			// the in-memory state they describe is stored by the next
			// write that succeeds, and they are sent after it.
			return err
		}
	}
	m.reportAlarms()
	m.reportAppKey()
	if h := m.opt.Hooks.AfterFlush; h != nil {
		if err := h(); err != nil {
			m.zeroize()
			return ErrCrash
		}
	}
	for _, id := range durable {
		_ = c.Ack(ctx, id) // idempotent; a lost ack means redelivery, which dedupe absorbs
	}
	if m.deletePending {
		m.deletePending = false
		return m.finishDelete(ctx) // §12.5; the vault is locked afterwards
	}
	// §3.4: a relay key this batch stored as pending (credential.rotate, a
	// recovered phone's pairing), or a sooner retry come due: the relay's
	// rotate, then the second write.
	m.relayKeyStep(ctx, false)
	if m.locked {
		return ErrLocked
	}
	m.drainOutbox(ctx)
	if err := m.flushIfDirty(ctx); err != nil {
		return err
	}
	if m.lockPending {
		return m.lockLocked(ctx)
	}
	return nil
}

// handleMessage classifies one message only by its collect sender, its
// recipient_kid and the session that decrypts it (§13.6).
func (m *Manager) handleMessage(ctx context.Context, msg Message, now time.Time) disposition {
	if m.st.Deleting != nil {
		return ackAfterFlush // being deleted (§12.5): nothing more is handled
	}
	if _, seen := m.st.SeenMsgIDs[msg.MsgID]; seen {
		return ackAfterFlush // relay msg_id dedupe (§8.2 layer 1)
	}
	// §7.5: every input is counted where it comes in. Past the state's
	// limit a message leaves no msg_id mark (the inner id's dedupe still
	// holds for one handled), so that drops cannot grow the state.
	m.size.selfMark = 0
	if ok, _ := m.stateRoom("", stateMarkCost); ok {
		m.size.selfMark = stateMarkCost // its own, left out when it is judged (never held back by itself)
		m.st.SeenMsgIDs[msg.MsgID] = now
	}
	m.relayAt, m.msgID, m.msgJTI = time.Time{}, msg.MsgID, msg.JTI
	if t, err := time.Parse(time.RFC3339Nano, msg.DepositedAt); err == nil {
		m.relayAt = t.UTC()
	}
	sender, ok := relayauth.DecodeKey(msg.Sender)
	if !ok {
		m.audit(now, "bad_sender", "")
		return ackAfterFlush
	}
	// The sender first: a known one's refusals count in its own share of the
	// audit log (§10.9), not the shared one of senders that can't be told.
	p := m.peerByRelayKey(sender)
	env, err := envelope.Parse(msg.Payload)
	if err != nil {
		who := ""
		if p != nil {
			who = p.ID
		}
		m.audit(now, "bad_envelope", who)
		return ackAfterFlush
	}
	if _, marked := m.st.SeenMsgIDs[msg.MsgID]; marked && p != nil && p.Kind != KindConnection {
		// §7.5: a device's or an agent's relay mark stays only with an
		// inner mark of the message (whatever path it took: an early
		// refusal, a stale ts, a handshake, a decryption that failed), and
		// is kept with its sender, counted in its part, removed with it.
		m.innerMarkKept = false
		mid, pid := msg.MsgID, p.ID
		defer func() {
			if !m.innerMarkKept {
				delete(m.st.SeenMsgIDs, mid)
				delete(m.st.MsgIDPeer, mid)
				return
			}
			if _, ok := m.st.SeenMsgIDs[mid]; ok {
				if m.st.MsgIDPeer == nil {
					m.st.MsgIDPeer = map[string]string{}
				}
				m.st.MsgIDPeer[mid] = pid
			}
			m.innerMarkKept = false
		}()
	}
	// §7.1 (0.10.3): a request token covers only the rest of a handshake
	// that awaits approval and connection.approved.
	if m.issuedKind(msg.JTI) == TokRequest {
		// Never kept back (§3.4.1 "Kept back"): the relay takes a deposit on
		// a request token only from the key the vault minted it for (its
		// sub), a pending request's, so its key is never one the vault knows
		// for no one.
		return m.handleOnRequestToken(ctx, env, msg.Payload, sender, p, now)
	}
	// §6.6 permitted use, decided by the collect jti (RELAY-PROTOCOL 0.4.0):
	// a connection's deposit on its reconnect token (or without a jti) may
	// only be a sealed hs.init with purpose reconnect, which is the only
	// message addressed to our static KEM key from a known connection that
	// handleInit accepts.
	if p != nil && p.Kind == KindConnection && m.reconnectClass(msg.JTI) {
		if env.Mode() != envelope.ModeSealed || m.lookupKEM(env.RecipientKid()) == nil {
			m.audit(now, "reconnect_token_misuse", p.ID)
			return ackAfterFlush
		}
		return m.handleInit(ctx, msg.Payload, sender, p, true, now)
	}
	if env.Mode() == envelope.ModeSealed {
		return m.handleSealed(ctx, env, msg.Payload, sender, p, now)
	}
	if p != nil {
		kr := m.sessions[p.ID]
		if kr != nil {
			in, ep, err := kr.Open(env, now)
			if err == nil {
				defer wipeInner(in) // handled: nothing keeps its body (dispatch copies what it keeps)
				m.noteDepositJTI(p, msg.JTI, now)
				return m.dispatch(ctx, p, in, ep, msg.Payload, sender, now)
			}
			if !errors.Is(err, envelope.ErrKid) {
				m.audit(now, "decrypt_failed", p.ID)
				return ackAfterFlush
			}
		}
	}
	// Not an active epoch: perhaps hs.fin for a handshake awaiting it, or
	// a message under a request's epoch before activation (0.10.3).
	if id := m.awaitingByKids(env, sender); id != "" {
		return m.handleFin(ctx, id, msg.Payload, sender, now)
	}
	if id := m.requestByKids(env, sender); id != "" {
		return m.handleRequestMessage(id, env, now)
	}
	if p == nil && m.mayKeepBack {
		return keptBack // §3.4.1 "Kept back": refused only for its key, before the proof
	}
	m.oweUnopened(p, sender, now) // 0.100.4 §8.3 "Told when it cannot be opened"
	m.audit(now, "unknown_kid", peerID(p))
	return ackAfterFlush
}

// testWipeInnerHook, set only by tests, sees each opened inner wipeInner
// is about to wipe.
var testWipeInnerHook func(in *envelope.Inner)

// wipeInner wipes the plaintext body of an inner this vault opened (a
// peer's message, or one of its own read back from the outbox) once nothing
// reads it any more. Only Body is wiped: the string members (id, type, the
// error's message) are Go strings and stay. Whatever outlives the message
// is a copy: a held request and a cached response are marshalled, parsed
// members are copies, and a blob call keeps the request without its body.
func wipeInner(in *envelope.Inner) {
	if in == nil {
		return
	}
	if h := testWipeInnerHook; h != nil {
		h(in)
	}
	in.Wipe()
}

func peerID(p *Peer) string {
	if p == nil {
		return ""
	}
	return p.ID
}

func (m *Manager) handleSealed(ctx context.Context, env *envelope.Envelope, raw []byte, sender ed25519.PublicKey, p *Peer, now time.Time) disposition {
	rk := env.RecipientKid()
	if m.lookupKEM(rk) != nil {
		return m.handleInit(ctx, raw, sender, p, false, now)
	}
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if kid, err := kidFrom(og.EphKid); err == nil && kid.Equal(rk) {
			return m.handleResp(ctx, id, raw, sender, now)
		}
	}
	m.audit(now, "unknown_kid", peerID(p))
	return ackAfterFlush
}

// lookupKEM returns the static KEM key (current or retired, §6.6) for kid.
func (m *Manager) lookupKEM(kid suite.Kid) *suite.PrivateKey {
	if kid.Equal(m.keys.kem.Public().Kid()) {
		return m.keys.kem
	}
	for _, r := range m.keys.retired {
		if kid.Equal(r.Public().Kid()) {
			return r
		}
	}
	return nil
}

func kidFrom(b []byte) (suite.Kid, error) {
	var k suite.Kid
	if len(b) != suite.KidSize {
		return k, ErrState
	}
	copy(k[:], b)
	return k, nil
}

func (m *Manager) peerByRelayKey(pk ed25519.PublicKey) *Peer {
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if suite.EqualPublic(p.Relay.PK, pk) {
			return p
		}
	}
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if suite.EqualPublic(p.Relay.PK, pk) {
			return p
		}
	}
	if m.opt.RelayKeyRotation {
		// §3.4.1 "Relay-key states": a key the vault followed a peer away
		// from is still that peer's (earlier), judged by Table A.
		for _, p := range m.allPeers() {
			if p.earlierRelay(pk) != nil {
				return p
			}
		}
	}
	return nil
}

// dispatch handles a decrypted session-mode message from principal p.
func (m *Manager) dispatch(ctx context.Context, p *Peer, in *envelope.Inner, ep *handshake.Epoch, raw []byte, sender ed25519.PublicKey, now time.Time) disposition {
	defer func() {
		m.stateNoCache, m.gateKeepPast, m.gateCharge, m.gateChargeGrownOnly = false, false, 0, false // §7.5: set for this message only
		m.gateKeepNoMark = false
		m.gateKept, m.gateKeptSet = 0, false
	}()
	keepMark := false // §7.5: the request was held or handed to its handler
	m.msgSender = sender
	defer func() { m.msgSender = nil }()
	if m.opt.RelayKeyRotation && in.Type == peerwire.TypeRelayAddressUpdate && m.updateParseRefuses(p, in, now) {
		// §3.4.1 rule U, "When it is refused": a link's form or the
		// chain's count, at parse time, before acceptFrom step 1.
		return ackAfterFlush
	}
	if m.opt.RelayKeyRotation && in.Type == peerwire.TypeRelayAddressUpdate && m.updateRelayEvidence(p, in, sender, now) {
		// §3.4.1 acceptFrom step 3 for relay links, and step 1 for a
		// suspended record (§3.4.2 RK12): rule C first. A device's second
		// successor is refused here (conflict).
		return ackAfterFlush
	}
	if p.Kind == KindConnection && p.Fork != nil {
		// §6.6 (0.72.0): a connection suspended on fork evidence accepts
		// nothing, identity.rotate included. One paused for storage accepts
		// nothing either, but rule C runs first on the links it carries
		// (§7.5): fork evidence keeps its precedence.
		if ep != nil {
			// Under any epoch the record holds, as rule C for a contact
			// that is not paused: a copy's links under an earlier epoch
			// are evidence too.
			if links := carriedLinks(in); len(links) > 0 {
				m.storageEvidence(p, links, now)
			}
		}
		m.audit(now, "fork_suspended_drop", p.ID)
		return ackAfterFlush
	}
	if m.rejectedEpochMessage(p, ep, in, now) {
		return ackAfterFlush
	}
	if forkEvidence(p, ep, in.TS, now) {
		// §6.6 "Fork detection": authenticated traffic of a line a restore
		// replaced, later than the accepted reconnect: two copies of the
		// peer exist. Suspend; the message is not processed.
		m.suspendFork(p, now)
		return ackAfterFlush
	}
	if p.Kind == KindConnection && p.Conflict != nil && in.Type != "identity.rotate" {
		// Release R (§3.4): a connection with two successors of one key
		// is suspended; nothing is accepted from either.
		m.audit(now, "rotation_conflict_drop", p.ID)
		return ackAfterFlush
	}
	// 0.86.0 (§6.3.1): a confirmation takes effect before anything else is
	// done with the message (dedupe, the ts window, its handler).
	if m.evidenceFirst(p, in, now) {
		return ackAfterFlush
	}
	if m.opt.RelayKeyRotation && m.tableARefuses(p, in, ep, sender, now) {
		return ackAfterFlush // §3.4.1 acceptFrom step 4, Table A: an earlier key after its cut-off
	}
	if m.ruleTDefers(p, in, now) {
		return openRuleT // §3.4.1 rule T: a relay.token.issued from a mailbox not yet known, deferred
	}
	if m.beforeAccept(p, ep, in, now) {
		return ackAfterFlush
	}
	if in.Type != handshake.TypeInit {
		// 0.100.4 §6.3.1 "The rekey fallback", at once (a rekey hs.init:
		// after Table B, handleRekeyInit): judged once the handler is done,
		// and only if nothing refused the message as a peer key (Table B in
		// identity.rotate and relay.address.update, an identity statement's
		// own refusals) or suspended the record.
		n := m.peerKeyRefusals + m.rotationRefusals
		m.idPassed = false
		idStatement := in.Type == "identity.rotate" || in.Type == "relay.address.update"
		defer func() {
			if m.peerKeyRefusals+m.rotationRefusals == n && (!idStatement || m.idPassed) {
				m.splitProof(p, ep, in, now)
			}
		}()
	}
	if p != nil && p.Kind == KindConnection && in.Type == "message.receipt" {
		// §3.4.2 RK14 step 3: a delivered or read receipt ends the keep of
		// the message it names, once the checks above have passed (the
		// suspension and fork drops, Table A) and only if nothing refused it
		// as a peer key. It runs before the ts window, the rate limit, the
		// dedupe and the gate: an authenticated receipt from the peer proves
		// the peer has the message, whatever happens to the receipt itself.
		body, n := append([]byte(nil), in.Body...), m.peerKeyRefusals
		defer func() {
			if m.peerKeyRefusals == n {
				m.keepReceipt(p, body)
				m.outcomeReceipt(p, "message.receipt", body, now) // 0.101.4 §8.3: only when it changes something
			}
		}()
	}
	if p != nil && p.Kind == KindConnection && in.Type == TypeAttStatus {
		// 0.101.4 §8.3: a stored status for the member's own photo takes
		// the receipt's early path.
		body, n := append([]byte(nil), in.Body...), m.peerKeyRefusals
		defer func() {
			if m.peerKeyRefusals == n {
				m.outcomeReceipt(p, TypeAttStatus, body, now)
			}
		}()
	}
	if ep != nil {
		// §3.4.2 RK7: accepted under ep from sender, recorded once the
		// handler is done and only if nothing refused the message.
		id, n := ep.ID(), m.peerKeyRefusals
		defer func() {
			if m.peerKeyRefusals == n {
				m.rk7Accepted(p, id[:], sender)
			}
		}()
	}
	if m.opt.RelayKeyRotation && in.Type == tokenIssuedType && m.relayStateOf(p, sender) == relayEarlierAfter {
		// §3.4.1 Table A, "Earlier, after its cut-off": relay.token.issued
		// gives its tokens only (heldToken checks each), after the epoch's
		// checks above; nothing else of it counts (features, S5's
		// resend, dedupe, an answer).
		m.storeIssuedTo(p, in.Body, now)
		return ackAfterFlush
	}
	if m.opt.RelayKeyRotation && in.Type == "identity.rotate" && m.relayStateOf(p, sender) == relayEarlierAfter {
		// Table A let it through only because every link is already
		// followed: it is ignored, and only R29-K9 is still judged
		// (rule C ran at step 3). Nothing else of it counts (features,
		// S5's resend, the ts window, the rate limit, dedupe).
		if links, err := rotateLinks(in.Body); err == nil {
			var epID []byte
			if ep != nil {
				id := ep.ID()
				epID = id[:]
			}
			m.k9(p, links, epID, now)
		}
		return ackAfterFlush
	}
	// §10.8: counted once the message is not refused for its epoch
	// (destroyed, demoted; review L4). A connection's rekey hs.init's are
	// taken in handleRekeyInit, unless Table B's Rejected or Ancestor row
	// refuses it (an unknown_ik one still gives them); a
	// device's and an agent's here as any message's (R29-D4 needs them,
	// and no Rejected row applies to them).
	if in.Type != handshake.TypeInit || p.Kind != KindConnection {
		m.noteFeatures(p, in.Features)
	}
	m.idResend(p, ep, in, now)
	if in.Type == handshake.TypeConfirm { // 0ee0078 inbound.go:481: an unknown type, unsupported_type
		return ackAfterFlush // not a request: never answered; one that confirms nothing is ignored, unaudited
	}
	if in.Type == handshake.TypeFin {
		// (0.88.2, the final review's F3) An hs.fin whose answer is gone (a
		// duplicate after the epoch was established) is acked and ignored, as
		// an hs.confirm that confirms nothing, never answered unsupported_type.
		return ackAfterFlush
	}
	if in.Type == handshake.TypeInit {
		return m.handleRekeyInit(ctx, p, in, ep, raw, sender, now)
	}
	te := m.registry[in.Type]
	eph := te != nil && te.spec.Ephemeral
	// A held ephemeral message (a relay-key rotation's collector held it
	// for its order, §3.4.1) has its exp judged at the start of the collect
	// that brought it: the vault had it then (GC #30426). Every other held
	// message is judged at its batch's start, as one handled as collected: a
	// request still unhandled at its exp never applies (§11.14.9: a PIN or
	// password change, a reset, a deletion, a lock; GC #30845).
	expAt := now
	if (eph || te != nil && te.spec.ExpAtCollect) && !m.msgGot.IsZero() {
		expAt = m.msgGot // (0.101.12) a held call.offer too, §10.10
	}
	// An ephemeral message held longer than its dedupe is kept
	// (EphemeralDedupe, from a copy's handling) is refused: another copy
	// handled before it may be forgotten by now, so this one would be
	// handled twice (§8.5).
	heldLong := eph && !m.msgGot.IsZero() && now.Sub(m.msgGot) > EphemeralDedupe
	if err := in.CheckTimeExpAt(now, expAt, !eph); err != nil || heldLong {
		m.auditRef(now, "stale_or_future", p.ID, in.ID) // 0.88.7: ref = its inner id
		return ackAfterFlush
	}
	if eph {
		if in.Exp.IsZero() {
			m.audit(now, "ephemeral_without_exp", p.ID)
			return ackNow
		}
		key := p.ID + "|" + in.ID
		if _, dup := m.ephemeralSeen[key]; dup {
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID) // §7.5: a copy keeps no relay mark of its own
			}
			return ackNow
		}
		// §7.5: the one admission point, before anything is stored.
		if d, done := m.gateIn(p, in, te, raw, true, now); done {
			return d
		}
		m.ephemeralSeen[key] = ephemeralKeep(now, in.Exp, m.relayRotation())
	}
	key := p.ID + "|" + in.ID
	if p.Kind != KindConnection {
		// §7.5: tells handleMessage whether the message's inner mark
		// stays (its relay mark stays only then).
		defer func() {
			_, marked := m.st.SeenInner[key]
			m.innerMarkKept = marked && !eph
		}()
	}
	// Volatile responses (§8.2) also to an agent whose grant covers the
	// type (LEASH decides below): an agent's answer is never cached either.
	volatile := te != nil && te.spec.Volatile && te.spec.Request && in.Re == "" && (te.allows(p.Kind) || p.Kind == KindAgent)
	// §7.5: a pure read from a device or an agent is always volatile: no
	// mark, no kept answer (a copy runs it again, which changes nothing).
	volatile = volatile || te != nil && te.spec.Request && in.Re == "" && p.Kind != KindConnection && stateReadOnly[in.Type]
	if !eph {
		if m.seenDup(p, key, in.ID, now) {
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID) // §7.5: a copy keeps no relay mark of its own
			}
			// §8.2 layer 2: a retransmission. Re-send a cached response, in a
			// new envelope; never re-execute. A volatile request is seen
			// only while it is held for an approval. (§7.3) To a connection,
			// the answer sent again takes from the bucket of the copy's
			// class; with none left it is not sent (the copy was handled
			// already: nothing is lost). A copy not answered takes nothing.
			if !volatile {
				m.noteKept(p, in.ID, in.Type, true, now) // §3.4.2 RK14 step 2: a copy dropped, whatever its answer
			}
			if cr, ok := m.st.Responses[key]; ok {
				if p.Kind == KindConnection && !m.bucketTake(p.ID, in.Type, inboundUpkeep(in.Type, te != nil), now) {
					m.auditRef(now, "rate_limited", p.ID, in.ID)
					return ackAfterFlush
				}
				m.resendCached(p, cr.Inner)
			}
			return ackAfterFlush
		}
		// §7.3 (0.101.2): a connection's durable messages take from its
		// buckets (member messages, receipts and statuses, upkeep), after
		// the dedupe check and the ts window (a copy, or a message refused
		// for its ts, takes nothing) and before the inner id is recorded,
		// so that a later copy is not taken for one already handled. Past
		// the bucket: acked, dropped and audited; neither member is told
		// (§8.3 Residuals).
		if p.Kind == KindConnection && !m.bucketTake(p.ID, in.Type, inboundUpkeep(in.Type, te != nil), now) {
			m.auditRef(now, "rate_limited", p.ID, in.ID)
			return ackAfterFlush
		}
		// §7.5 (0.101.3): the one admission point, before anything is
		// stored for the message (no mark, no hold, no handler). One it
		// holds back to come again gives its bucket's token back.
		if d, done := m.gateIn(p, in, te, raw, false, now); done {
			return d
		}
		if m.gateKeepNoMark {
			// §7.5: past the reserves a keep request runs without a mark: no
			// inner mark, no kept id, no kept answer, and no relay mark, so
			// a copy runs it again, which it is safe to (gateKeepWhy).
			volatile = true
			if m.msgID != "" {
				delete(m.st.SeenMsgIDs, m.msgID)
			}
		}
		if !volatile {
			m.markSeen(p, key, in.ID, in.Type, now) // with §3.4.2 RK14 step 2's dedupe
			if m.gateKeepPast && p.Kind == KindConnection {
				// §7.5: a connection's keep request past the quarter: its
				// mark is one of the bounded ones from here on, whether or
				// not its handler is reached (a withdrawal with the
				// credential not ready). A device's or agent's is taken
				// before its handler (below): one refused or held before
				// it leaves no mark at all.
				m.gateKeepMark(p.ID, key)
				if m.msgID != "" {
					delete(m.st.SeenMsgIDs, m.msgID) // its inner mark, bounded, is its dedupe; no relay mark beside it
				}
			}

			if p.Kind != KindConnection {
				// §7.5: a device's or an agent's request refused before
				// its handler (an unknown type, one it may not send, a
				// missing session) leaves no mark and no kept answer: a
				// copy is refused again, and nothing grows.
				defer func() {
					if !keepMark {
						delete(m.st.SeenInner, key)
						if cr, ok := m.st.Responses[key]; ok {
							suite.Wipe(cr.Inner)
							delete(m.st.Responses, key)
						}
					}
				}()
			}
		}
	}
	m.s1Heard(p, now) // §3.4.2 RK13: past dedupe and the ts window, under an epoch
	m.heard(p, now)   // §7.5: anything of theirs that opened
	// rkey is the key the answers below are cached under: none for a
	// volatile request, errors included (§8.2), so that no answer to its id
	// is ever resent from a cache.
	rkey := key
	if volatile {
		rkey = volatileKey
	}
	if !eph {
		p.LastActiveAt = now.UTC().Truncate(time.Minute) // listings (§10.3, §10.4)
	}
	if in.Re != "" {
		m.handleResponse(p, in, now)
		return disp(eph)
	}
	if p.Kind == KindConnection && m.gateConnection(p, in, te, rkey, now) {
		return disp(eph) // §6.4: a service's allow-list, the votes' kinds
	}
	if te == nil {
		m.respondError(p, in, rkey, "unsupported_type", "", now)
		return disp(eph)
	}
	// req: the message is answered, a request of its type, or (0.98.0) a
	// device's message of a type that is a request from devices only.
	req := te.request(p.Kind)
	if req {
		// §3.5.4 "Using a UTK" (0.52.0): the UTK the request presents is
		// spent before any other check, so every refusal below leaves it
		// spent too. A body without a readable utk_id spends nothing.
		m.spendPresented(p, in, now)
		defer m.endPresented()
	}
	if te.spec.Shape != nil && req && te.allows(p.Kind) && !te.spec.Shape(in.Body) {
		// A shape checked before the credential and the hold (§10.5.1
		// "Compatibility": message.attachment.get{} is bad_request whether
		// or not the vault is held).
		m.respondError(p, in, rkey, "bad_request", "", now)
		return disp(eph)
	}
	handled := false
	if in.Type == "message.send" {
		// §10.5.1: every refusal of a message.send that names a blob deletes
		// the blob, the refusals before its handler included.
		defer func() {
			if !handled {
				m.attRefusedSendBody(in.Body)
			}
		}()
	}
	// After the blob cleanup above: the refusal deletes a named blob too.
	if p.Kind != KindConnection && req && m.serviceDeviceRefused(in.Type, in.Body) {
		// §6.4: a request naming a service connection for a type it never
		// takes; nothing is sent.
		m.respondError(p, in, rkey, "forbidden", "", now)
		return disp(eph)
	}
	if !m.credentialAllows(p, in.Type) {
		// §3.5.7: a vault without a credential is restricted; so is one
		// with a credential but no holder (§3.5.9, 0.52.0), which says so
		// in the body. Never during enrollment: no credential, no body.
		if req {
			var body json.RawMessage
			if m.credentialExists() {
				body = json.RawMessage(NoHolderBody)
			}
			m.respondErrorBody(p, in, rkey, "credential_required", "", body, now)
		} else {
			m.audit(now, "credential_required", p.ID)
		}
		return disp(eph)
	}
	m.refreshOwnerCred()
	if p.Kind != KindConnection && !p.Recovering {
		// The daily owner check (§3.6.3): past the deadline the app, and
		// with the hold on every owner device, may send only the hold's
		// allow list. A recovering app keeps its own set (§11.11.5).
		if st := m.ownerCheckState(); st != OwnerCheckOK && !m.holdAllows(p, in.Type, in.Body, st) {
			if req {
				m.respondError(p, in, rkey, "owner_check_required", "", now)
			} else {
				m.audit(now, "owner_check", p.ID)
			}
			return disp(eph)
		}
	}
	s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), ctx: ctx, now: now, inner: in, relayAt: m.relayAt, epoch: ep, heldFrom: m.msgGot}
	allowed := te.allows(p.Kind) && !(p.Recovering && !recoveryAllowed[in.Type])
	if (p.Kind == KindAgent || p.Kind == KindDesktop) &&
		(appOnlyPending(in.Type, in.Body) || m.hasAccess(p, now) && m.appOnlyWithdrawal(in.Type, in.Body)) {
		// (0.95.0, §6.4 "Who approves") A core form that declines a
		// connection request or withdraws the member's own: the app's
		// alone, refused at once, never held or delegated. The withdrawal
		// forms depend on what the vault holds, so they are judged only
		// for a sender with an access session: one without is answered
		// session_required below whatever the id, and learns nothing of it.
		m.respondError(p, in, rkey, "forbidden", "", now)
		return disp(eph)
	}
	if (p.Kind == KindAgent || p.Kind == KindDesktop) && !te.spec.DesktopApproval {
		if af, ok := te.handler.(AppOnlyForms); ok && af.AppOnly(in.Type, in.Body) {
			// A form only the app may send, whatever the sender's grants
			// (message.send with an attachment, §10.5.1).
			if req {
				m.respondError(p, in, rkey, "forbidden", "", now)
			} else {
				m.audit(now, "forbidden_type", p.ID)
			}
			return disp(eph)
		}
	}
	ask := false
	var refusal *HandlerError
	var held Approval
	if p.Kind == KindAgent && m.hasAccess(p, now) && (!allowed || te.spec.AgentPolicy) {
		// LEASH hook (§6.8, §10.11): the agent's policy may allow an owner
		// type or refer it to the owner, and decides every agent.request;
		// app-only types never. A refusal may name its error (0.42.0:
		// way_not_allowed), and a referral its approval (flags, previous pin, proxy, note).
		switch m.agentDecision(s, te, in) {
		case AgentAllow:
			allowed = true
		case AgentAsk:
			allowed, ask = true, true
			held = s.approval
		default:
			allowed = false
			refusal = s.agentRefusal
		}
	}
	if !allowed {
		if req && refusal != nil {
			m.respondErrorBody(p, in, rkey, refusal.Code, refusal.Message, refusal.Body, now)
		} else if req {
			m.respondError(p, in, rkey, "forbidden", "", now)
		} else {
			m.audit(now, "forbidden_type", p.ID)
		}
		return disp(eph)
	}
	if !accessExempt[in.Type] && !m.hasAccess(p, now) && !(p.Kind == KindDesktop && m.callOutlivesSession(p.ID, in.Type, in.Body, now)) {
		// §6.8: a desktop or agent acts only within an access session;
		// a desktop's active call continues until it ends, its own
		// keep-alive, ice and end passing an expired session.
		if req {
			m.respondError(p, in, rkey, "session_required", "", now)
		} else {
			m.audit(now, "session_required", p.ID)
		}
		return disp(eph)
	}
	if p.Kind == KindDesktop && te.spec.DesktopApproval {
		if af, ok := te.handler.(AppOnlyForms); ok && af.AppOnly(in.Type, in.Body) ||
			in.Type == "settings.set" && namesOwnerCheck(in.Body) { // §3.6.2, §3.6.7
			// A form only an app may send (§10.7, §10.12): refused at once,
			// never held for an approval it could not pass.
			m.respondError(p, in, rkey, "forbidden", "", now)
			return disp(eph)
		}
		// A read-only form (a dry run, §10.7 0.21.0) changes nothing: no
		// step-up.
		if rf, ok := te.handler.(ReadOnlyForms); !ok || !rf.ReadOnly(in.Type, in.Body) {
			ask = true
		}
	}
	if ask {
		if req && !eph {
			// §7.5: a request to be held is admitted on the reserve at its
			// held size, whatever its type's class; no room, or 8 held:
			// limit, and nothing is left.
			v := m.holdRoom(p, in)
			if v == holdLater && m.openTooLong(m.collectedFrom()) {
				v = holdFull // past "A mailbox held open"'s limit: refused for room now (§8.2)
			}
			if v != holdOK && p.Kind == KindAgent {
				for _, f := range m.features {
					if r, ok := f.(ReferralReturner); ok {
						r.ReferralNotHeld(s)
					}
				}
			}
			switch v {
			case holdLater:
				m.heldBackMark(p, in, now)
				return openHoldRoom
			case holdFull:
				m.stateNoCache = true
				m.respondErrorBody(p, in, rkey, "limit", "", limitBody("storage", m.stateLimit(), -1), now)
				return disp(eph)
			case holdTooMany:
				m.stateNoCache = true
				m.respondErrorBody(p, in, rkey, "limit", "", limitBody("held_approvals", MaxHeldPerDevice, -1), now)
				return disp(eph)
			}
			keepMark = true // held: its mark is its dedupe while it waits
			m.hold(p, in, key, volatile, held, now)
		} else {
			m.audit(now, "approval_required", p.ID)
		}
		return disp(eph)
	}
	handled = true
	keepMark = true
	if m.gateKeepPast && !volatile && p.Kind != KindConnection {
		m.gateKeepMark(p.ID, key) // §7.5: a device's or agent's keep request past its quarter, handed to its handler
		if m.msgID != "" {
			delete(m.st.SeenMsgIDs, m.msgID) // its inner mark, bounded, is its dedupe; no relay mark beside it
		}
	}
	m.replInHandler = false
	m.heldInHandler, m.heldBefore = false, nil
	body, herr := te.handler.Handle(ctx, s, in)
	var lim *HandlerError
	if errors.As(herr, &lim) && lim.Code == "limit" && strings.Contains(string(lim.Body), `"storage"`) {
		keepMark = false      // §7.5: refused for room (a contact at its quarter): a retry under the same id runs
		m.stateNoCache = true // and its answer is not kept
	}
	if herr != nil && !errors.Is(herr, ErrDeferred) && !errors.Is(herr, ErrUnanswered) {
		// Release R (§11.14.2): a handler that failed after step 1 of a
		// DEK replacement changes nothing more: the `next` part is dropped
		// (a generation it closed stays closed), and a transfer it
		// approved does not complete.
		if m.replInHandler {
			m.dropNext(now)
		}
		if m.heldInHandler {
			m.st.HeldKeyRotation = m.heldBefore // a statement it held is not stored (§11.14.10)
		}
		m.transferAfter = ""
		if t := m.st.Transfer; t != nil && t.State == TransferApproved {
			// The new phone's secret was spent by the approval: the transfer
			// ends and is started again (§11.14.10).
			m.abortTransfer("failed", now)
		}
	}
	m.replInHandler = false
	m.heldInHandler, m.heldBefore = false, nil
	m.afterHandle(now)
	if req {
		var he *HandlerError
		switch {
		case errors.Is(herr, ErrDeferred):
			// Answered later: from memory for a volatile request
			// (message.attachment.get, §10.5.1), or when a blob call has run
			// (BlobHost, vote.site.sync).
		case errors.Is(herr, ErrUnanswered):
			// No answer at all (a device's refresh inside its bound, §7.2).
		case herr == nil:
			m.respondCached(p, in, rkey, body, s.cacheBody, s.sentOnce, s.holdCall, now)
		case errors.As(herr, &he):
			m.respondErrorBody(p, in, rkey, he.Code, he.Message, he.Body, now)
		default:
			m.respondError(p, in, rkey, "internal", "", now)
		}
	}
	m.afterRespond(now)
	return disp(eph)
}

func disp(eph bool) disposition {
	if eph {
		return ackNow
	}
	return ackAfterFlush
}

// respond deposits a response to the requester only (§9.1), and caches it
// for 24 h (§8.2).
func (m *Manager) respond(p *Peer, req *envelope.Inner, key string, body json.RawMessage, now time.Time) {
	m.respondCached(p, req, key, body, nil, false, "", now)
}

// respondCached is respond with cached, if not nil, as the body of the cached copy (Session.CacheResponseAs).
func (m *Manager) respondCached(p *Peer, req *envelope.Inner, key string, body, cached json.RawMessage, sentOnce bool,
	holdCall string, now time.Time) {
	if body == nil {
		body = json.RawMessage(`{}`)
	}
	m.sendResponseCached(p, req, key, &envelope.Inner{Type: req.Type, Re: req.ID, Status: envelope.StatusOK, Body: body}, cached, sentOnce, holdCall, now)
}

// volatileKey is the response key of an answer to a volatile request
// (§8.2): every answer to it, an error too, is never cached and never in
// vault state (not in the outbox either); it is deposited from memory
// after the batch's flush, and lost if that deposit fails.
const volatileKey = ""

// ErrResponseTooLarge is the error code of a response that could not be
// sealed within §5.5's bound (§8.1, §10.1; 0.32.0).
const ErrResponseTooLarge = "response_too_large"

// tooLarge is the response_too_large answer that replaces out (§8.1): the
// same id, type and re, no body.
func tooLarge(out *envelope.Inner) *envelope.Inner {
	return &envelope.Inner{ID: out.ID, TS: out.TS, Type: out.Type, Re: out.Re, Status: envelope.StatusError,
		Error: &envelope.Error{Code: ErrResponseTooLarge}}
}

func (m *Manager) respondError(p *Peer, req *envelope.Inner, key, code, msg string, now time.Time) {
	m.respondErrorBody(p, req, key, code, msg, nil, now)
}

func (m *Manager) respondErrorBody(p *Peer, req *envelope.Inner, key, code, msg string, body json.RawMessage, now time.Time) {
	m.sendResponse(p, req, key, &envelope.Inner{Type: req.Type, Re: req.ID, Status: envelope.StatusError,
		Error: &envelope.Error{Code: code, Message: msg}, Body: body}, now)
}

func (m *Manager) sendResponse(p *Peer, req *envelope.Inner, key string, out *envelope.Inner, now time.Time) {
	m.sendResponseCached(p, req, key, out, nil, false, "", now)
}

// sendResponseCached is sendResponse with cached, if not nil, as the body of the copy kept for retransmissions:
// the same id, time, type and re (a retransmission is the same answer), another body.
func (m *Manager) sendResponseCached(p *Peer, req *envelope.Inner, key string, out *envelope.Inner, cached json.RawMessage,
	sentOnce bool, holdCall string, now time.Time) {
	if sentOnce || holdCall != "" {
		// (§8.2, §10.10, 0.97.0) The body with the secret is wiped on every
		// exit: sealed once from memory, copied into memory for its call,
		// replaced by response_too_large, or dropped (no id, no usable
		// epoch).
		body := out.Body
		defer suite.Wipe(body)
	}
	if !envelope.ValidType(out.Type) {
		out.Type = "error"
	}
	id, err := envelope.NewULID(now)
	if err != nil {
		return
	}
	out.ID, out.TS = id, now
	out.Features = m.featuresFor(p) // counted in the size (0.86.0, §5.3)
	// §8.1 (0.32.0): a response is never silence. One that cannot be
	// sealed within §5.5's bound is replaced by response_too_large, which
	// is cached and sent instead (sent only, for a volatile request).
	if !m.fits(out) {
		out = tooLarge(out)
	}
	if key == volatileKey {
		kr := m.sessions[p.ID]
		if kr == nil || kr.Current() == nil || p.RelayConflict != nil {
			return
		}
		raw, err := m.sealFor(p, kr.Current(), out)
		if err != nil {
			return
		}
		m.volatile = append(m.volatile, &OutboxEntry{ID: id, Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL,
			Mailbox: p.Relay.Mailbox, Payload: raw, BestEffort: true, Created: now, SealedUnder: curID(kr)})
		return
	}
	keep := out
	if cached != nil && out.Status == envelope.StatusOK {
		c := *out
		c.Body = cached
		keep = &c
	}
	// §7.5: an answer is kept for copies only while it fits under the
	// state's limit (counted then); one that does not fit, or any answer
	// past the limit to a request on the list of what still goes through,
	// is neither kept nor stored in the outbox: it is sent once from memory.
	fromMemory := m.stateNoCache
	if !fromMemory && m.stateRoomFor(p, out.Type, m.outboxCost(len(out.Body)+768), true) == "memory" {
		fromMemory = true // §7.5: above the ceiling an answer goes once from memory
	}
	if !fromMemory {
		if j, err := keep.Marshal(envelope.ModeSealed); err == nil { // cached without seq
			if !m.stateFits(responseEntrySize(key, CachedResponse{Inner: j}) + m.outboxCost(len(j))) {
				suite.Wipe(j)
				fromMemory = true
			} else {
				if old, ok := m.st.Responses[key]; ok {
					suite.Wipe(old.Inner) // replaced: the older answer's plaintext goes
				}
				m.st.Responses[key] = CachedResponse{Inner: j, Expires: now.Add(ResponseRetention)}
			}
		}
	}
	if keep != out && sentOnce {
		// The answer holds what the vault must never keep (a pairing code,
		// §6.7.2; (0.97.0 §8.2) an agent's item.get, item.run or item.proxy
		// value; CacheResponseAsSentOnce): sent once from memory after the
		// batch's flush, never in the stored outbox, and its body wiped
		// once sealed. A lost deposit is answered from the cache's copy on
		// retransmission.
		m.depositOnce(p, out)
		return
	}
	if keep != out && holdCall != "" {
		// (0.97.0 §10.10) A call.start answer with a TURN credential
		// (CacheResponseAsHeldForCall): held in memory while the call
		// lasts, never stored (callheld.go). Not held (no usable epoch, a
		// suspended device), it is lost as a sent-once answer is, and a
		// retransmission gets the cache's copy. The handler's bytes are
		// wiped either way (above; holdCallMsg keeps a copy).
		m.holdCallMsg(p, out, holdCall, false, "", now)
		return
	}
	if fromMemory {
		m.depositOnce(p, out)
		return
	}
	m.sealAndQueue(p, out)
}

// depositOnce seals out for p and deposits it from memory only (as a
// volatile answer is), then wipes its body.
func (m *Manager) depositOnce(p *Peer, out *envelope.Inner) {
	defer suite.Wipe(out.Body)
	kr := m.sessions[p.ID]
	if kr == nil || kr.Current() == nil || p.RelayConflict != nil || p.Fork != nil {
		return
	}
	raw, err := m.sealFor(p, kr.Current(), out)
	if err != nil {
		return
	}
	m.volatile = append(m.volatile, &OutboxEntry{ID: out.ID, Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL,
		Mailbox: p.Relay.Mailbox, Payload: raw, BestEffort: true, Created: m.now(), SealedUnder: curID(kr)})
}

// fits reports whether in, sealed in session mode, stays within §5.5's
// bound (its padded inner plaintext at most MaxPadded bytes). The seq is
// counted at its widest, so that a response which fits now also fits
// when it is sealed again for a retransmission.
func (m *Manager) fits(in *envelope.Inner) bool {
	c := *in
	c.Seq = strictjson.MaxSafeInteger
	j, err := c.Marshal(envelope.ModeSession)
	if err != nil {
		return true // not a size problem: sealing reports it as before
	}
	defer suite.Wipe(j) // a plaintext copy of the answer (a value, a code)
	if h := m.opt.Hooks.FitsCopy; h != nil {
		h(j)
	}
	_, err = envelope.PaddedLen(len(j))
	return err == nil
}

func (m *Manager) resendCached(p *Peer, raw []byte) {
	in, err := envelope.ParseInner(raw, envelope.ModeSealed)
	if err != nil {
		return
	}
	defer wipeInner(in) // a parsed copy of the cached answer: sealed at once below
	in.Features = m.featuresFor(p)
	if !m.fits(in) {
		in = tooLarge(in) // cached by a release before §8.1's rule
	}
	// (0.97.0 §10.10 "A lost call.start answer") A retransmitted
	// call.start whose call the vault still holds gets the live answer
	// again, from memory, in the mailbox's order; the cache's copy only
	// once it no longer does.
	if m.rearmCallAnswer(p, in.ID, m.now()) {
		return
	}
	// A duplicate of a request whose answer is still waiting in memory
	// (sent once, depositOnce: a pairing code) goes behind it, in memory
	// too, so the device gets the answer with the code first (0.94.1
	// §6.7.2 step 6).
	for _, v := range m.volatile {
		if v.ID == in.ID && v.PeerID == p.ID {
			m.depositOnce(p, in)
			return
		}
	}
	m.sealAndQueue(p, in)
}

// handleResponse matches a response to one of the vault's own requests.
func (m *Manager) handleResponse(p *Peer, in *envelope.Inner, now time.Time) {
	if p.Kind == KindConnection && m.attUnsupported(p, in, now) {
		return // a peer without release A answered our attachment's deliver (§10.5.1)
	}
	if fr, ok := m.featureReqs[in.Re]; ok && fr.peer == p.ID {
		delete(m.featureReqs, in.Re)
		s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), now: now, inner: in, relayAt: m.relayAt}
		for _, f := range m.features {
			if o, ok := f.(ResponseObserver); ok && o.Response(s, in) {
				return
			}
		}
		return
	}
	peer, ok := m.requests[in.Re]
	if (!ok || peer != p.ID) && quotaRequest(p, in.Re) {
		// One of p's quota refreshes still open, also one asked before a
		// restart (m.requests is memory only): the issuer grants the
		// first one, so its answer is taken whenever it comes (§7.2).
		peer, ok = p.ID, true
	}
	if !ok || peer != p.ID {
		if p.isService() {
			// §6.4: a response from a service that matches no request.
			m.record(Activity{Kind: auditServiceType, ConnectionID: p.ID, Ref: p.ID + " " + in.Type, Audit: true}, now)
		}
		return // §8.1: a response matching no pending request is dropped
	}
	delete(m.requests, in.Re)
	if in.Type == "relay.token.refresh" && in.Status == envelope.StatusOK {
		m.storeIssuedTo(p, in.Body, now)
	} else if in.Type == "relay.token.refresh" && in.Error != nil && in.Error.Code == peerwire.CodeTooSoon {
		m.quotaTooSoon(p, in.Re, in.Body, now)
	}
	if quotaRequest(p, in.Re) {
		m.forgetRequest(p, in.Re) // answered
	}
}

// note keeps an event in the vault's internal audit entries only: no
// activity (§10.9) and so no History line. For the bookkeeping of 0.86.0
// (an epoch abandoned, destroyed or demoted, a reconnect started).
func (m *Manager) note(now time.Time, event, peer string) {
	m.st.Audit = append(m.st.Audit, AuditEntry{At: now, Event: event, PeerID: peer})
	if n := len(m.st.Audit); n > AuditMax {
		m.st.Audit = append([]AuditEntry(nil), m.st.Audit[n-AuditMax:]...)
	}
}

func (m *Manager) audit(now time.Time, event, peer string) { m.auditRef(now, event, peer, "") }

// auditRef is audit with a ref (0.88.7: a message's inner id).
func (m *Manager) auditRef(now time.Time, event, peer, ref string) {
	_, conn := m.st.Connections[peer]
	m.auditPeer(now, event, peer, ref, conn)
}

// auditPeer is auditRef for a peer the caller says is a connection or not
// (one not active yet is not in the connections).
func (m *Manager) auditPeer(now time.Time, event, peer, ref string, conn bool) {
	m.auditRoom(AuditEntry{At: now, Event: event, PeerID: peer, Ref: ref})
	m.st.Audit = append(m.st.Audit, AuditEntry{At: now, Event: event, PeerID: peer, Ref: ref})
	if k := auditKind(event); k != "" {
		a := Activity{Kind: k, Audit: true, Ref: ref}
		if conn {
			a.ConnectionID = peer
		} else if peer != "" {
			a.DeviceID = peer
		}
		m.record(a, now)
	}
	if n := len(m.st.Audit); n > AuditMax {
		m.st.Audit = append([]AuditEntry(nil), m.st.Audit[n-AuditMax:]...)
	}
}

// prune drops expired dedupe, response-cache and ephemeral entries.
func (m *Manager) prune() {
	now := m.now()
	// §3.4.2 RK14 step 2: the record begins with what §8.2 holds, before
	// §8.2's first prune can forget any of it (the first write after an
	// upgrade, at the unlock).
	m.keptStart(now)
	for k, t := range m.st.SeenMsgIDs {
		if now.Sub(t) > DedupeRetention {
			delete(m.st.SeenMsgIDs, k)
		}
	}
	for k := range m.st.MsgIDPeer {
		if _, ok := m.st.SeenMsgIDs[k]; !ok {
			delete(m.st.MsgIDPeer, k) // its mark gone (expired, or dropped at the unlock)
		}
	}
	for k, d := range m.st.DepositTimes {
		if now.Sub(d.At) > DedupeRetention {
			delete(m.st.DepositTimes, k)
		}
	}
	for k, t := range m.st.SeenInner {
		if now.Sub(t) > SeenInnerRetention {
			delete(m.st.SeenInner, k)
		}
	}
	for k, t := range m.st.SeenInit {
		if now.Sub(t) > InitMarkRetention { // §6.6 "Replay"
			delete(m.st.SeenInit, k)
		}
	}
	for k, r := range m.st.Responses {
		if now.After(r.Expires) {
			suite.Wipe(r.Inner) // the cached answer's plaintext
			delete(m.st.Responses, k)
		}
	}
	for k, until := range m.ephemeralSeen {
		if now.After(until) {
			delete(m.ephemeralSeen, k)
		}
	}
	kept := m.st.Outbox[:0]
	for _, e := range m.st.Outbox {
		if !e.Done || m.keptForS2(e) {
			kept = append(kept, e)
		} else {
			suite.Wipe(e.Held) // a done entry's held plaintext, if a path left it, goes with the entry
		}
	}
	m.st.Outbox = kept
	for _, kr := range m.sessions {
		kr.Prune(now)
	}
}

// rejectedEpochMessage is §3.4.1 "Epochs at a resolve" (0.100.3) for a
// session-mode message from p under ep: when ep was rejected at a resolve,
// the message's identity links are judged by rule C (acceptFrom step 3:
// a second successor of a key on the kept line still suspends), and it is
// then refused rejected_ik, whatever its deposit time, before a demoted
// epoch's, R29-K9's, rule E's and §6.6 "Fork detection"'s checks. It is
// never fork evidence and suspends nothing: the copy that holds the
// dropped key is expected to go on sending for a while. It reports whether
// the message was dealt with here.
func (m *Manager) rejectedEpochMessage(p *Peer, ep *handshake.Epoch, in *envelope.Inner, now time.Time) bool {
	if p == nil || p.Kind != KindConnection || ep == nil {
		return false
	}
	id := ep.ID()
	if e := p.epochMeta(id[:]); e == nil || !e.Rejected {
		return false
	}
	if !m.evidenceFirst(p, in, now) {
		m.refusePeerKey(p, "rejected_ik", now)
	}
	return true
}

// carriedLinks is the identity links an identity.rotate or a rekey hs.init
// carries (none if it does not read).
func carriedLinks(in *envelope.Inner) []*handshake.Rotation {
	switch in.Type {
	case "identity.rotate":
		links, err := rotateLinks(in.Body)
		if err == nil {
			return links
		}
	case handshake.TypeInit:
		if b, err := handshake.ParseInit(in.Body); err == nil {
			return b.Rotations
		}
	}
	return nil
}

// credentialAllows reports whether dispatch's credential gate (§3.5.7) lets
// a message of type typ from p through.
func (m *Manager) credentialAllows(p *Peer, typ string) bool {
	return allowedWithoutCredential[typ] || m.credentialReady() || p.Recovering && recoveryAllowed[typ] && m.credentialExists()
}
