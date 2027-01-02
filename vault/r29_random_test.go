package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// The release 29 deadlock search on the real code (owner decision a, GC
// 01M6SRQ1B7NM0Q00G0CEGHFES8): two real vaults in process, with real
// crypto and real state writes through the store; only the relay and the
// clock are simulated. A seeded run draws random actions, mirroring the
// trust model's mix (internal/trustmodel genRun and randomAction):
// rotations by each path, sends, collects (partial and full, with
// reordering, leases and redelivery), housekeeping ticks, time jumps,
// locks and unlocks, crashes (a restart from the store, losing what was
// not written) and injected deposit failures (429, 503). The simulated
// relay enforces a token's exp, its revocation and its quota (§6.6: a
// reconnect token's 4 deposits), and drops what it held 14 days (T).
//
// At quiescence (both unlocked, everything delivered, time past every
// bound) the pair must have converged: one current epoch, each side's
// record of the other at the other's current ik, no pending epoch or open
// handshake, nothing held, a valid standing token each way, and (GC
// #7160, every mode) every test.note a side queued handled exactly once by
// the other, by inner id (note-lost@s, note-duplicate@s; notesLost). A
// note not handled is excused only if the relay dropped a copy of it at T
// and the run has a lock longer than T. No lock class absorbs a lost or
// duplicate note. An honest pair must not suspend, nor end stale, except
// the stated residuals, counted apart: rapid rotations (3 or more key
// changes within 2 hours on a side, ending by quota_exceeded), a lock
// longer than T (with R29RP_RELAYROT, a copy whose recorded T had ended by
// the time its mailbox was removed, a tie included, counts as dropped at T;
// one with any of its T left then is a loss), and a note told rather than
// delivered (rpToldResidual, rpCrashToldResidual, and a note its sender
// told by its own id with an end of §8.3, rpToldNoticeResidual; one told
// by an end a faulty RK14 telling leads to is note-told@s, a failure). The
// quota-wait and lock-wait residuals are closed
// by card GC #6875's re-stamp at deposit. TestR29RandomPair fails when any
// run ends outside them (rpAccepted).
//
// Run: R29RP_RUNS=n go test -run TestR29RandomPair ./vault/
//   R29RP_SEED   the master seed (default 1)
//   R29RP_STEPS  at most this many random actions per run (default 40)
//   R29RP_BURST  set: each side first rotates 3 to 6 times in quick
//                succession
//   R29RP_TRACE  a run seed: replay that run alone, with its trace
//   R29RP_SHOW   how many seeds to list per failure class (default 5)
//   R29RP_LOSTANS set: an injected "503" fault is instead a deposit the
//                relay stores and whose answer is lost (a transport error):
//                the vault deposits it again, and the peer's inner-id dedupe
//                (§8.2) must absorb the copy (note-duplicate@s otherwise).
//   R29RP_SHUFFLE set: every collect takes its batch from anywhere in the
//                mailbox, in any order (cross-batch reordering, §8.4), and
//                a batch left unacked comes back in any later one
//   R29RP_REFRESH set: a connection's standing token has a quota of
//                rpStandingQuota deposits at the relay, and a low-weight
//                action (and quiescence) has a side refused for it ask for a
//                quota refresh (relay.token.refresh, §7.2; option A of
//                GC #6591: the denial by the collect jti and its spares).
//                Only test.note deposits (known by their bytes) spend it,
//                as an upload spends the byte quota, so the refresh itself
//                still fits; the refresh is asked by the harness, not by
//                the vault's deposit path (it tests the issuer's §7.2, not
//                the holder's trigger). Once quiet, a deposit still queued
//                for the peer or an unanswered refusal is quota-stuck@s.
//                The vault's own deposit path asks too (GC #6783): a note
//                refused for the token's quota waits for a fresh token,
//                letting the handshakes and the refresh pass; the two seeds
//                that ended quota-stuck before it (13894595740220335007,
//                9200229175364500436) are TestQuotaSeeds.
//   R29RP_SPENT  set (with R29RP_REFRESH): the production relay's answer
//                (RELAY-PROTOCOL 0.9.2 §7.1): every deposit under a
//                standing token spends its quota (rpSpentQuota), the
//                refusal carries `quota: token`, and once spent the token
//                refuses every deposit, the refresh included (its msgs
//                spent): the vault's reconnect at once (owner decision a,
//                GC #6840) is what recovers (the lead's review M2, #7027).
//                The quiet phase's housekeeping spends no quota (70 days of
//                re-mints and rekeys would spend a token of rpSpentQuota
//                every few weeks; the real quota is 20,000); a token spent
//                before stays spent. Every test.note must arrive
//                (note-lost@s). The vault often recovers without decision a
//                too (the issuer's re-mint within 16 days), so the search
//                is a weak check of it; the unit tests pin it.
//
// A run replays from its seed: crypto randomness is seeded per run
// (testing/cryptotest), the fixtures are made at a start time drawn from
// the seed and run on the run's clock, and the vault iterates its maps in
// sorted order. R29RP_TRACE runs a seed alone with its trace, and
// R29RP_REPEAT=n replays it n more times and tallies the verdicts.

type rpOp int

const (
	rpRotate rpOp = iota
	rpSend
	rpCollect
	rpTick
	rpTime
	rpLock
	rpUnlock
	rpCrash
	rpFault
	rpRefresh
	rpNumOps
)

var rpOpName = [...]string{"rotate", "send", "collect", "tick", "time", "lock", "unlock", "crash", "fault", "refresh"}

// rpWeight: the refresh action has weight 0 unless R29RP_REFRESH is set
// (rpWeights), so that the other modes draw the runs they always drew.
var rpWeight = [...]int{6, 8, 14, 6, 8, 3, 3, 2, 3, 0}

// rpRefreshWeight is the refresh action's weight under R29RP_REFRESH.
const rpRefreshWeight = 2

// rpStandingQuota is how many bulk messages (test.note) a connection's
// standing token may deposit at the harness relay under R29RP_REFRESH (the
// real quota, PeerQuotaMsgs, is never reached in a run).
const rpStandingQuota = 2

// rpSpentQuota is how many deposits of any kind a connection's standing
// token may make under R29RP_SPENT.
const rpSpentQuota = 24

// rpModes are the optional modes of a run.
type rpModes struct{ shuffle, refresh, spent, lost, relayrot bool }

func rpEnvModes() rpModes {
	refresh := os.Getenv("R29RP_REFRESH") != ""
	return rpModes{shuffle: os.Getenv("R29RP_SHUFFLE") != "", refresh: refresh, spent: refresh && os.Getenv("R29RP_SPENT") != "",
		lost: os.Getenv("R29RP_LOSTANS") != "", relayrot: os.Getenv("R29RP_RELAYROT") != ""}
}

func (md rpModes) weights() [rpNumOps]int {
	w := rpWeight
	if md.refresh {
		w[rpRefresh] = rpRefreshWeight
	}
	return w
}

// rpTotals sums what the modes did over the runs of a search (the summary).
var rpTotals struct {
	shuffled, shuffleRuns           int // messages delivered ahead of an older one; runs with any
	refreshes, refreshRuns, quotaed int // refreshes asked; runs with any; standing-quota refusals
	granted                         int // refreshes the issuer granted
	refusedRuns, spentRecs, recRuns int // R29RP_SPENT: runs with a refused quota refresh; reconnects after one; runs with any
	// Notes not handled whatever the run's label (#435 review, R2): told as
	// specified (an accepted end, the member told), and excused by a long
	// lock, split by whether the sender's member was told in the end.
	specRuns, specNotes                                   int
	windowRuns, windowNotes                               int            // told by undelivered_window, or unconfirmed_late (toldRef)
	excusedBy                                             map[string]int // excused by a long lock, by cause, lock and what the app shows
	excusedRuns, excusedNotes, excusedTold, excusedUntold int
	// heldOpen: drop.held_open entries (§3.4.2 RK14 step 1, "A mailbox
	// held open"), and the seeds of the runs with any.
	heldOpen      int
	heldOpenSeeds []uint64
}
var rpJumps = [...]time.Duration{61 * time.Second, 10 * time.Minute, time.Hour + time.Second, 24*time.Hour + time.Second,
	7*24*time.Hour + time.Second, 14*24*time.Hour + time.Second, 30*24*time.Hour + time.Second}

type rpAction struct {
	Op      rpOp
	A, B, N int
}

func (a rpAction) String() string {
	s := a.A % 2
	switch a.Op {
	case rpRotate:
		return fmt.Sprintf("rotate %d (%s)", s, [...]string{"credential.rotate", "transfer", "recovery"}[a.B%3])
	case rpCollect:
		return fmt.Sprintf("collect %d (max %d, %s)", s, rpCollectMax(a.B), map[bool]string{true: "redeliver", false: "ack"}[a.N%10 == 0])
	case rpTime:
		return fmt.Sprintf("time +%v", rpJumps[a.N%len(rpJumps)])
	case rpFault:
		return fmt.Sprintf("fault %d (%d × %s)", s, 1+a.N%3, map[bool]string{true: "429", false: "503"}[a.B%2 == 0])
	}
	return fmt.Sprintf("%s %d", rpOpName[a.Op], s)
}

func rpCollectMax(b int) int { return []int{1, 2, 5, 32}[b%4] }

func rpGen(rs uint64, steps int, burst bool, md rpModes) []rpAction {
	rng := rand.New(rand.NewPCG(rs, 3))
	rpWeight := md.weights()
	total := 0
	for _, w := range rpWeight {
		total += w
	}
	n := 1 + rng.IntN(steps)
	acts := make([]rpAction, 0, n)
	for range n {
		x := rng.IntN(total)
		op := rpOp(0)
		for x >= rpWeight[op] {
			x -= rpWeight[op]
			op++
		}
		acts = append(acts, rpAction{Op: op, A: rng.IntN(64), B: rng.IntN(64), N: rng.IntN(64)})
	}
	if burst {
		var b []rpAction
		for s := 0; s < 2; s++ {
			for k := 3 + rng.IntN(4); k > 0; k-- {
				b = append(b, rpAction{Op: rpRotate, A: s, B: rng.IntN(64)}, rpAction{Op: rpCollect, A: rng.IntN(64), B: 3},
					rpAction{Op: rpTime, N: rng.IntN(2)}) // 61 s or 10 min
			}
		}
		rng.Shuffle(len(b), func(i, j int) { b[i], b[j] = b[j], b[i] })
		acts = append(b, acts...)
	}
	return acts
}

// rpSeal is what a note deposit carried, judged when the relay saw it (the
// sender running, even in the drain of its own lock): its inner id and ts,
// and whether it was sealed under the sender's epoch current since that ts
// (no key change since it was sealed).
type rpSeal struct {
	id   string
	ts   time.Time
	same bool
}

// rpEpochSeen is a side's current epoch and when the harness first saw it.
type rpEpochSeen struct {
	id    []byte
	since time.Time
}

// rpTTL is the relay's message_ttl_seconds (T), 14 days; each copy records
// its own T at the deposit (rpMsg.exp), which the drops then read.
const rpTTL = 14 * 24 * time.Hour

type rpMsg struct {
	m    Message
	at   time.Time
	exp  time.Time // the relay's T for it, recorded at the deposit (at + rpTTL)
	from int
	typ  string // what the depositor sealed (decoded at deposit time)
	note string // a test.note's inner id ("" for any other message)
	mb   string // R29RP_RELAYROT: the mailbox it waits in
}

// rpWorld is one run.
type rpWorld struct {
	t       *testing.T
	f       *r29Fx
	locked  [2]bool
	lockAt  [2]time.Time
	maxLock time.Duration
	q       [2][]rpMsg // q[s]: what waits in side s's mailbox
	n       int
	quota   map[string]int64 // deposits per jti under a quota
	qbytes  map[string]int64 // payload bytes per jti under a byte quota (as the relay's chargeToken)
	spentJ  map[string]bool  // R29RP_SPENT: the standing tokens whose quota is spent (every deposit refused)
	rot     [2][]time.Time   // when each side rotated
	fail    [2]int           // injected deposit failures left, by depositing side
	fail429 [2]bool
	refused map[string]int // relay refusals by code
	expired int            // messages the relay dropped at T
	drops   []string       // which, for the trace
	locks   [2][][2]time.Time
	hasher  []string     // what the run did, for its fingerprint
	dn      atomic.Int64 // the relay's msg_ids, named at the deposit (its 201)
	trace   []string
	verbose bool
	el      *epochLedger // trace only (r29_epochtrace_test.go)
	// the relay keys and mailboxes, which never change (A5), kept here
	// so that a locked side's are known
	pub  [2]ed25519.PublicKey
	mbox [2]string
	// R29-T1 (0.88.2): the adoptions of a carried token its issuer had
	// already revoked, and the relay.token.issued stores of one
	// (judgeAdoption).
	violations    []string
	issuedRevoked int
	// followRevoked[s]: the jtis of the reconnect tokens side s revoked
	// at a follow of the other side's relay link (Hooks.Revoke, "follow";
	// revokePassedReconnect), RK17's known case (rk17Known)
	followRevoked [2]map[string]bool
	// the optional modes (R29RP_SHUFFLE, R29RP_REFRESH)
	md        rpModes
	srng      *rand.Rand      // the shuffle's, seeded from the run
	shuffled  int             // messages delivered ahead of an older one
	quotaHit  [2]bool         // side s's standing token refused for its quota since its last refresh
	notes     map[string]bool // R29RP_REFRESH: the sealed test.note deposits, by their bytes
	quotaed   int             // standing-quota refusals
	refreshes int             // quota refreshes asked
	qrrSeen   [2]int          // R29RP_SPENT: side s's quota_refresh_refused audits already followed by a reconnect deposit
	spentRecs int             // R29RP_SPENT: reconnect-token deposits that followed a refused quota refresh (decision a's path)
	quiet     bool            // in quiesce: R29RP_SPENT's housekeeping deposits do not spend a quota (the real one is 20,000)
	granted   int             // quota refreshes the issuer granted (its Refreshed stamp moved)
	// The note oracle (GC #7160, every mode): each test.note side s queued
	// (sent[s], by inner id) must be handled exactly once by the other side
	// (r29Fx.gotIDs): note-lost@s, note-duplicate@s.
	sent      [2][]string
	noteBytes map[string]string // a note's bytes as queued -> its inner id
	epochAt   [2]rpEpochSeen    // side s's current epoch and since when (seen at each pull)
	ttlNote   map[string]bool   // a copy the relay dropped at T
	// ttlAt is where each such copy was dropped: its mailbox and msg_id,
	// so the oracle can tell whether a telling covered it (rk14Covers).
	ttlAt map[string][]rpDropped
	// rcvCovered and sndCovered latch rk14Covers per dropped copy during
	// the run: the records it reads are pruned before the end (Keep.Told
	// at 60 days, a hold at its 76).
	rcvCovered map[string]time.Time // by note|copy msg_id: the covering telling's 201
	sndCovered map[string]bool
	// tellDropped are the deposit times of the tellings to side s the
	// relay dropped at T, unseen: a receiver's hold for one of them does
	// not cover.
	tellDropped [2][]time.Time
	quotaNote   map[string]bool      // a deposit of it refused for the standing quota (R29RP_REFRESH)
	quotaLast   map[string]time.Time // when it was last refused for it
	sealed      map[string]rpSeal    // what each note deposit's bytes carried, seen at the relay (the sender live)
	lockNote    map[string]bool      // a copy accepted with no key change since its ts, after a lock of the sender's over 16 days since that ts
	staleNote   map[string]bool      // a copy accepted with a ts over 16 days old, under an epoch current since that ts (no key change), after a standing-quota refusal of the sender's since that ts
	noteAhead   map[string]string    // the note queued by the same side just before it (the entry ahead in the outbox, of the notes)
	fiveNote    map[string]bool      // a deposit of it answered an injected 5xx (possibly stored, to the vault)
	crashNote   map[string]bool      // waiting in its sender's outbox when the sender crashed (#6875: possibly tried)
	lastRef     [2]time.Time
	// R29RP_RELAYROT: the relay's mailboxes (r29_relayrot_test.go)
	rr *rrState
}

// rpIssuedRevokedRuns are the runs in which a side stored a revoked token
// from relay.token.issued (reported in the summary, not a verdict).
var rpIssuedRevokedRuns = map[string]bool{}

// rpRK17CarriedRevoked counts the carried reconnect tokens naming the
// holder's key for the issuer that the issuer had already revoked, at its
// follow of the holder's relay link (rk17Known), when they were adopted, and
// rpRK17CarriedRevokedRuns the runs with one: VAULT-MESSAGING 0.100.2 §3.4.2
// RK17 keeps such a token (the holder cannot see that follow), and RK9 meets
// its token_revoked (lead, GC #24133). Reported in the summary, not a
// violation.
var (
	rpRK17CarriedRevoked     int
	rpRK17CarriedRevokedRuns = map[string]bool{}
)

// judgeAdoption is R29-T1's oracle (0.88.2 §6.3.1 "A handshake's tokens
// are adopted at confirmation", "Revocation by the issuer"), called by the
// Adopt hook in the write in which side s starts to hold tok: the issuer
// (the other side) must not have revoked it already, judged by the
// issuer's own registry (Issued[].Denied, in memory, or its stored state
// while it is locked) and by the relay's denylist. A token revoked after it
// was adopted (a quota refresh) is not judged here.
//
// R29-T1 is about carried tokens (from "carried"). A relay.token.issued
// whose token the issuer revoked while it was in flight (a quota refresh
// after a near-end re-mint; Fable L1 of the code review, a follow-up) is
// counted in issuedRevoked, not as a violation; §8.6 handles its refusal.
func (w *rpWorld) judgeAdoption(s int, kind, tok, from string) {
	o := 1 - s
	c, err := relayauth.ParseToken(tok, w.pub[o])
	var rrDeny []string
	if w.md.relayrot {
		c, rrDeny, err = w.rrParse(o, tok)
	}
	if err != nil {
		return
	}
	denied := slices.Contains(rrDeny, "jti:"+c.Jti)
	if st := w.f.m(o).st; st != nil && !w.locked[o] {
		for _, t := range st.Issued {
			if t.JTI == c.Jti && t.Denied {
				denied = true
			}
		}
	}
	r := w.f.d[o].relay
	r.mu.Lock()
	denied = denied || slices.Contains(r.revoked, "jti:"+c.Jti)
	r.mu.Unlock()
	if denied && from != "carried" {
		w.issuedRevoked++
		rpIssuedRevokedRuns[w.f.t.Name()] = true
		w.logf("side %d stored a revoked %s token from relay.token.issued", s, kind)
		return
	}
	if denied && w.md.relayrot && from == "carried" && kind == TokReconnect && w.rk17Known(s, c.Jti, c.Sub) {
		rpRK17CarriedRevoked++
		rpRK17CarriedRevokedRuns[w.f.t.Name()] = true
		w.logf("RK17: side %d adopted a carried reconnect token for its key for %d, revoked by %d (RK9 meets it)", s, o, o)
		return
	}
	if denied && w.md.relayrot {
		// Which issuing mailbox's key the token verifies under, and which record denies it (the trace).
		w.logf("R29-T1 detail: %s token, jti %s, iss %s, by the mailbox denylist %v, by the issuer's own record %v, from %q",
			kind, c.Jti, short(c.Iss), slices.Contains(rrDeny, "jti:"+c.Jti), w.issuerDenied(o, c.Jti), from)
	}
	if denied {
		v := fmt.Sprintf("%d:%s@%s", s, kind, w.f.clk.Format("01-02 15:04:05"))
		w.violations = append(w.violations, v)
		w.logf("R29-T1 violation: %s adopted a revoked token", v)
	}
}

func (w *rpWorld) logf(format string, args ...any) {
	if w.verbose {
		w.trace = append(w.trace, fmt.Sprintf("%s ", w.f.clk.Format("01-02 15:04:05"))+fmt.Sprintf(format, args...))
	}
}

// rpMsgID is the relay model's n-th msg_id: ULID-shaped (RELAY-PROTOCOL
// §2), as relay.mailbox.closed's last_msg_id must be, and in the relay's
// order. A 26-digit zero-padded counter is valid Crockford base32 (its
// first symbol is 0, so it is below 7ZZ…) and sorts as the counter does.
func rpMsgID(n uint64) string { return fmt.Sprintf("%026d", n) }

// hook sets side s's relay stub to the simulated clock and relay checks.
func (w *rpWorld) hook(s int) {
	r := w.f.d[s].relay
	r.mu.Lock()
	r.now = func() time.Time { return w.f.clk }
	r.checkPayload = func(mailbox, token string, payload []byte) error { return w.check(s, mailbox, token, payload) }
	r.newID = func() string { return rpMsgID(uint64(w.dn.Add(1))) }
	r.mu.Unlock()
	w.f.m(s).opt.Hooks.Adopt = func(_, kind, tok, from string) { w.judgeAdoption(s, kind, tok, from) }
	w.f.m(s).opt.Hooks.Revoke = func(_, jti, why string) {
		if why != "follow" {
			return
		}
		if w.followRevoked[s] == nil {
			w.followRevoked[s] = map[string]bool{}
		}
		w.followRevoked[s][jti] = true
	}
}

// check is the relay's judgement of a deposit by side s (RELAY-PROTOCOL
// §5.3): injected failures, then the token (exp, revocation, quota).
func (w *rpWorld) check(s int, mailbox, token string, payload []byte) error {
	w.seeNote(s, payload)
	if w.fail[s] > 0 {
		w.fail[s]--
		if w.fail429[s] {
			return &relayclient.Error{Status: 429, Code: "rate_limited"}
		}
		if w.md.lost {
			// R29RP_LOSTANS: stored, and the answer lost (a transport error).
			w.logf("relay: %d's deposit stored, its answer lost", s)
			return storedErr{err: errors.New("transport: connection reset after the relay stored it")}
		}
		if id := w.noteOf(s, payload); id != "" {
			w.fiveNote[id] = true
		}
		return &relayclient.Error{Status: 503, Code: "unavailable"}
	}
	o := 1 - s
	opk := w.pub[o]
	if w.md.relayrot {
		pub, err := w.rrCheck(s, mailbox, token)
		if err != nil || pub == nil {
			return err
		}
		opk = pub
	} else if mailbox != w.mbox[o] {
		return nil
	}
	c, err := relayauth.ParseToken(token, opk)
	if err != nil {
		return nil // not a token this relay judges (an open token, a placeholder)
	}
	if w.md.spent && c.Quota != nil && c.Quota.Bytes != nil && *c.Quota.Bytes == handshake.ReconnectTokenQuotaBytes { // by bytes: a request token allows 8 messages too
		// A reconnect's deposit after a refused quota refresh: decision a's
		// path reached (counted once per refusal).
		if n := w.f.auditCount(s, "quota_refresh_refused"); n > w.qrrSeen[s] {
			w.qrrSeen[s], w.spentRecs = n, w.spentRecs+1
		}
	}
	refuse := func(st int, code string) error {
		w.refused[code]++
		w.logf("relay: %d's deposit refused %s", s, code)
		return &relayclient.Error{Status: st, Code: code}
	}
	if !w.f.clk.Before(c.Exp) {
		return refuse(401, CodeTokenExpired)
	}
	if w.md.relayrot {
		// §5.3 step 7: the request is signed by the key the token names.
		w.rr.mu.Lock()
		sig := w.rr.depSigner
		w.rr.mu.Unlock()
		if sig != nil && c.Sub != "*" && c.Sub != relayauth.EncodeKey(sig) {
			return refuse(401, "signature_invalid")
		}
	}
	if !w.md.relayrot { // (rrCheck judged the issuing mailbox's denylist)
		or := w.f.d[o].relay
		for _, x := range or.revoked {
			if x == "jti:"+c.Jti || x == "sub:"+c.Sub {
				return refuse(403, CodeTokenRevoked)
			}
		}
	}
	if q := c.Quota; q != nil && q.Msgs != nil {
		limit := *q.Msgs
		// Under R29RP_REFRESH a standing token's quota is spent by the bulk
		// messages alone (test.note, as an attachment's upload spends the
		// byte quota): a small message, the refresh among them, still fits.
		standing := w.md.refresh && limit == PeerQuotaMsgs
		note := ""
		if standing {
			note = w.noteOf(s, payload)
			if w.md.spent && w.spentJ[c.Jti] {
				w.quotaed++
				w.quotaHit[s] = true
				if note != "" {
					w.quotaNote[note] = true
					w.quotaLast[note] = w.f.clk
				}
				w.logf("relay: %d's deposit refused %s (standing quota spent) note %q", s, CodeQuotaExceeded, note)
				return &relayclient.Error{Status: 429, Code: CodeQuotaExceeded, Quota: relayclient.QuotaToken}
			}
			if w.md.spent {
				// Every deposit spends it (Fable, #7043): an hs.fin or a
				// rekey's traffic can be the first refusal. Not the quiet
				// phase's housekeeping (70 days of re-mints and rekeys
				// would spend a token of rpSpentQuota every few weeks, the
				// real one 20,000); a token spent before stays spent.
				if w.quiet {
					return nil
				}
				limit = rpSpentQuota
			} else if note == "" && !w.notes[string(payload)] {
				return nil
			} else {
				limit = rpStandingQuota
			}
		}
		if q.Bytes != nil && w.qbytes[c.Jti]+int64(len(payload)) > *q.Bytes {
			// The token's byte quota, as the relay enforces it
			// (chargeToken: used bytes plus this payload over quota_bytes).
			w.logf("relay: %d's deposit refused %s (bytes %d+%d > %d)", s, CodeQuotaExceeded, w.qbytes[c.Jti], len(payload), *q.Bytes)
			w.refused[CodeQuotaExceeded]++
			return &relayclient.Error{Status: 429, Code: CodeQuotaExceeded, Quota: relayclient.QuotaToken} // the token's own quota, named as the relay names it
		}
		if w.quota[c.Jti] >= limit {
			if standing {
				// Counted apart: a reconnect token's quota_exceeded is what the
				// rapid-rotation residual is judged by, never this one.
				w.quotaed++
				w.quotaHit[s] = true
				if note != "" {
					w.quotaNote[note] = true
					w.quotaLast[note] = w.f.clk
				}
				w.logf("relay: %d's deposit refused %s (standing quota) note %q", s, CodeQuotaExceeded, note)
				if w.md.spent {
					w.spentJ[c.Jti] = true
					return &relayclient.Error{Status: 429, Code: CodeQuotaExceeded, Quota: relayclient.QuotaToken}
				}
				return &relayclient.Error{Status: 429, Code: CodeQuotaExceeded}
			}
			// The token's own quota, named as the relay names it
			// (RELAY-PROTOCOL §7.1 `quota`).
			w.refused[CodeQuotaExceeded]++
			w.logf("relay: %d's deposit refused %s (token)", s, CodeQuotaExceeded)
			return &relayclient.Error{Status: 429, Code: CodeQuotaExceeded, Quota: relayclient.QuotaToken}
		}
		w.quota[c.Jti]++
		w.qbytes[c.Jti] += int64(len(payload))
	}
	return nil
}

// typeOf decodes what side s deposited: a sealed-mode handshake message,
// or a session message opened with s's own send keys.
func (w *rpWorld) typeOf(s int, payload []byte) string {
	env, err := envelope.Parse(payload)
	if err != nil {
		return "?"
	}
	if env.Mode() == envelope.ModeSealed {
		return "sealed(hs.init|hs.resp)"
	}
	if w.locked[s] || w.f.m(s).st == nil {
		return "session"
	}
	kr := w.f.m(s).sessions[w.f.id[s]]
	if kr == nil {
		return "session"
	}
	for _, ep := range []*handshake.Epoch{kr.Current(), kr.Pending()} {
		if ep == nil {
			continue
		}
		if in, err := ep.OpenSent(env); err == nil {
			return in.Type
		}
	}
	return "session(hs.fin or older epoch)"
}

// noteInner opens side s's deposit with its own send keys (current or
// pending epoch): the inner and the epoch's id, or nil.
func (w *rpWorld) noteInner(s int, payload []byte) (*envelope.Inner, []byte) {
	env, err := envelope.Parse(payload)
	if err != nil || env.Mode() != envelope.ModeSession || w.f.m(s).st == nil {
		return nil, nil
	}
	kr := w.f.m(s).sessions[w.f.id[s]]
	if kr == nil {
		return nil, nil
	}
	for _, ep := range []*handshake.Epoch{kr.Current(), kr.Pending()} {
		if ep == nil {
			continue
		}
		if in, err := ep.OpenSent(env); err == nil {
			id := ep.ID()
			return in, id[:]
		}
	}
	return nil, nil
}

// seeNote records a test.note deposit side s is making (the relay's check:
// the vault is running, also in the drain of its own lock): its bytes, so
// that a copy re-sealed since it was queued is still known by them later
// (the lead's re-check Low 1), and what it carried (rpSeal).
func (w *rpWorld) seeNote(s int, payload []byte) {
	in, ep := w.noteInner(s, payload)
	if in == nil || in.Type != "test.note" {
		return
	}
	w.seeEpochLive(s)
	w.noteBytes[string(payload)] = in.ID
	w.sealed[string(payload)] = rpSeal{id: in.ID, ts: in.TS,
		same: bytes.Equal(ep, w.epochAt[s].id) && !w.epochAt[s].since.After(in.TS)}
}

// noteOf is the inner id of side s's test.note deposit: by its bytes (as
// queued, or as seen at the relay) or opened, else "".
func (w *rpWorld) noteOf(s int, payload []byte) string {
	if id, ok := w.noteBytes[string(payload)]; ok {
		return id
	}
	if in, _ := w.noteInner(s, payload); in != nil && in.Type == "test.note" {
		return in.ID
	}
	return ""
}

// noteAccepted is noteOf for a deposit the relay accepted; it records a
// copy sealed under side s's epoch current since its ts (no key change since
// it was sealed: a key change re-seals it with a fresh ts, 0.88.7 §8.3)
// that waited behind the standing quota. Whether the peer refused it for
// its ts is the peer's stale_or_future with its id (notesLost), not judged
// here.
func (w *rpWorld) noteAccepted(s int, payload []byte) string {
	id := w.noteOf(s, payload)
	if id == "" {
		return ""
	}
	sl, ok := w.sealed[string(payload)]
	if !ok {
		w.logf("note %s from %d accepted, sealed under an epoch since replaced", id, s)
		return id
	}
	same := sl.same
	w.logf("note %s from %d accepted: ts %s, no key change since %v", id, s, sl.ts.Format("01-02 15:04"), same)
	// Behind the standing quota: this note refused for it, or the note
	// queued just before it to that mailbox (which held it in the outbox's
	// order; a token-carrying deposit may pass between them, §8.4). The lead's
	// review L-b; this residual goes once #216 (the quota wait) and #6875
	// (the 16-day re-stamp at deposit) land.
	// The note ahead's refusal counts only if it came after this note's ts
	// (the lead's re-check Low 2).
	ahead := w.noteAhead[id]
	waited := w.quotaNote[id] || ahead != "" && w.quotaNote[ahead] && !w.quotaLast[ahead].Before(sl.ts)
	if same && waited {
		w.staleNote[id] = true
	}
	// The sender itself locked for over 16 days since the note's ts, with
	// no key change: deposited at its unlock with that ts (#6875's re-stamp
	// at deposit ends it).
	for _, iv := range w.locks[s] {
		if same && !iv[0].Before(sl.ts) && iv[1].Sub(iv[0]) > envelope.MaxDurableAge {
			w.lockNote[id] = true
		}
	}
	return id
}

// seeEpoch records side s's current epoch, and when it was first seen.
func (w *rpWorld) seeEpoch(s int) {
	if w.locked[s] {
		return
	}
	w.seeEpochLive(s)
}

// seeEpochLive is seeEpoch while side s's vault runs (also in its lock's
// drain).
func (w *rpWorld) seeEpochLive(s int) {
	if w.f.m(s).st == nil {
		return
	}
	kr := w.f.m(s).sessions[w.f.id[s]]
	if kr == nil || kr.Current() == nil {
		return
	}
	id := kr.Current().ID()
	if !bytes.Equal(id[:], w.epochAt[s].id) {
		w.epochAt[s] = rpEpochSeen{id: append([]byte(nil), id[:]...), since: w.f.clk}
	}
}

// pull moves side s's deposits for the other side into its mailbox.
func (w *rpWorld) pull(s int) {
	o := 1 - s
	if !w.locked[s] {
		m := w.f.m(s)
		m.mu.Lock()
		_ = m.flushThenDrain(context.Background())
		m.mu.Unlock()
	}
	w.seeEpoch(s)
	r := w.f.d[s].relay
	r.mu.Lock()
	deps := r.deposits
	r.deposits = nil
	r.mu.Unlock()
	var signers []ed25519.PublicKey
	if w.md.relayrot {
		signers = w.rrSigners(s, len(deps))
	}
	for i, d := range deps {
		opk, sender := w.pub[o], w.pub[s]
		if w.md.relayrot {
			x := w.rr.mb[d.mailbox]
			if x == nil || x.side != o {
				continue
			}
			opk, sender = x.pub, signers[i]
		} else if d.mailbox != w.mbox[o] {
			continue
		}
		jti := ""
		if c, err := relayauth.ParseToken(d.token, opk); err == nil {
			jti = c.Jti
		}
		w.n++
		typ := w.typeOf(s, d.payload)
		note := w.noteAccepted(s, d.payload)
		w.hasher = append(w.hasher, fmt.Sprintf("dep %d m%08d %s %s", s, w.n, typ, w.f.clk.Format(time.RFC3339)))
		mid := d.id
		if mid == "" {
			mid = fmt.Sprintf("m%08d", w.n)
		}
		w.q[o] = append(w.q[o], rpMsg{m: Message{MsgID: mid, Sender: relayauth.EncodeKey(sender), JTI: jti,
			Payload: d.payload, DepositedAt: w.f.clk.UTC().Format(time.RFC3339Nano)}, at: w.f.clk, exp: w.f.clk.Add(rpTTL), from: s, typ: typ, note: note, mb: d.mailbox})
	}
}

func (w *rpWorld) pullBoth() {
	w.pull(0)
	w.pull(1)
	w.latchCovers()
	if w.md.refresh {
		w.noteGrants()
	}
}

// noteGrants counts the quota refreshes each side granted: its stamp of
// the last one (§7.2, at most one in 24 hours) moved.
func (w *rpWorld) noteGrants() {
	for s := 0; s < 2; s++ {
		if w.locked[s] {
			continue
		}
		m := w.f.m(s)
		if m == nil || m.st == nil {
			continue
		}
		p := w.f.p(s)
		if p == nil {
			continue
		}
		if t, ok := m.st.attach().Refreshed[p.ID]; ok && !t.Equal(w.lastRef[s]) {
			w.granted++
			w.lastRef[s] = t
		}
	}
}

// expire drops what the relay held 14 days (T).
func (w *rpWorld) expire() {
	if w.md.relayrot {
		w.rrExpire()
	}
	for s := 0; s < 2; s++ {
		kept := w.q[s][:0]
		for _, x := range w.q[s] {
			if w.f.clk.Before(x.exp) {
				kept = append(kept, x)
			} else {
				w.expired++
				if x.note != "" {
					w.ttlNote[x.note] = true
					w.ttlAt[x.note] = append(w.ttlAt[x.note], rpDropped{mb: x.mb, id: x.m.MsgID, cause: "expired", at: w.f.clk})
				}
				if x.typ == peerwire.TypeRelayMailboxClosed {
					w.tellDropped[s] = append(w.tellDropped[s], x.at)
				}
				d := fmt.Sprintf("%s %s from %d (deposited %s) dropped at T", x.m.MsgID, x.typ, x.from, x.at.Format("01-02 15:04"))
				w.drops = append(w.drops, w.f.clk.Format("01-02 15:04 ")+d)
				w.logf("relay: %s", d)
			}
		}
		w.q[s] = kept
	}
	w.latchCovers() // before the next Step can prune what a dropped copy's coverage reads
}

// collect hands side s up to max waiting messages in one batch;
// redeliver leaves them leased (delivered again later); reorder swaps
// two of them.
func (w *rpWorld) collect(s, max int, redeliver, reorder bool, rng *rand.Rand) {
	if w.locked[s] {
		return
	}
	w.expire()
	if w.md.relayrot {
		w.rrCollect(s, max, redeliver)
		return
	}
	var noteOf map[string]string
	if w.verbose {
		noteOf = map[string]string{}
		for _, x := range w.q[s] {
			noteOf[x.m.MsgID] = x.note
		}
	}
	k := min(max, len(w.q[s]))
	batch := make([]Message, 0, k)
	if w.md.shuffle && k > 0 {
		// Cross-batch: k messages from anywhere in the mailbox, in any order.
		pick := w.srng.Perm(len(w.q[s]))[:k]
		taken := map[int]bool{}
		for _, i := range pick {
			taken[i] = true
		}
		for _, i := range pick {
			batch = append(batch, w.q[s][i].m)
			for j := 0; j < i; j++ {
				if !taken[j] {
					w.shuffled++ // delivered ahead of an older one still waiting
					break
				}
			}
		}
		if !redeliver {
			kept := w.q[s][:0]
			for i, x := range w.q[s] {
				if !taken[i] {
					kept = append(kept, x)
				}
			}
			w.q[s] = kept
		}
	} else {
		for _, x := range w.q[s][:k] {
			batch = append(batch, x.m)
		}
		if reorder && k > 1 {
			i, j := rng.IntN(k), rng.IntN(k)
			batch[i], batch[j] = batch[j], batch[i]
		}
		if !redeliver {
			w.q[s] = w.q[s][k:]
		}
	}
	var notes []Message
	audits := 0
	if w.verbose { // trace only: which collected note a batch did not handle
		w.epochSnap("before collect")
		for _, mm := range batch {
			if noteOf[mm.MsgID] != "" {
				notes = append(notes, mm)
			}
		}
		if st := w.f.m(s).st; st != nil {
			audits = len(st.Audit)
		}
	}
	if err := w.f.m(s).ProcessBatch(context.Background(), w.pollOf(s, len(batch) < max), batch); err != nil {
		w.logf("side %d: batch error %v: restart", s, err)
		w.crash(s)
	}
	if w.verbose && len(notes) > 0 {
		got := w.f.handledIDs(s)
		var ev []string
		if st := w.f.m(s).st; st != nil && len(st.Audit) > audits {
			for _, a := range st.Audit[audits:] {
				ev = append(ev, a.Event)
			}
		}
		for _, mm := range notes {
			if n := noteOf[mm.MsgID]; got[n] == 0 {
				w.logf("side %d collected note %s, not handled; batch audits: %s; %s", s, n, strings.Join(ev, " "), w.droppedNote(s, n, mm.Payload))
			}
		}
		w.epochSnap("collect")
	}
	w.pullBoth()
}

// advanceLive moves the clock by d. An unlocked vault collects
// continuously (vault/inbound.go Manager.Run: a long-poll of about 25 s,
// retries at most about 15 s apart; GC #6206), so a jump longer than a day
// is made in steps of at most a day, and after each step every unlocked
// side collects what waits for it and ticks. "Not collecting" is modelled
// only as a lock (the lead, GC #6449): before this, a 30-day jump with both
// sides unlocked let messages expire at the relay unread (seed
// 14735564589240170962).
func (w *rpWorld) advanceLive(d time.Duration) {
	const step = 24 * time.Hour
	for d > step {
		w.f.advance(step)
		d -= step
		for s := 0; s < 2; s++ {
			if w.locked[s] {
				continue
			}
			for i := 0; i < 20 && len(w.q[s]) > 0; i++ {
				w.collect(s, 32, false, false, nil)
			}
			w.tick(s)
		}
	}
	w.f.advance(d)
}

// unlockCollect is the first short collect a vault makes once unlocked
// (its collector starts at the unlock), so that what waits for it at the
// relay is taken before anything else can happen. Without it an unlock
// followed at once by a lock collected nothing, and two locks with no
// collect between them, longer than T together, let the relay drop a note
// at T that a real vault would have taken (seeds 18156677481926059718,
// 7316038411081238857; GC #7899).
func (w *rpWorld) unlockCollect(s int) {
	for i := 0; i < 20 && len(w.q[s]) > 0 && !w.locked[s]; i++ {
		w.collect(s, 32, false, false, nil)
	}
}

// pollOf is the vault's collector for a batch delivered without Step: one
// long-poll collect started now, short when everything queued fit under
// the limit the collect used (0.100.6 §12.2 "A mailbox's drain point").
func (w *rpWorld) pollOf(s int, short bool) Collector {
	m := w.f.m(s)
	c := &pollFake{start: w.f.clk, short: short}
	m.mu.Lock()
	if m.st != nil {
		m.collector, m.collectorMailbox = c, m.st.Relay.Mailbox
	}
	m.mu.Unlock()
	return c
}

func (w *rpWorld) tick(s int) {
	if w.locked[s] {
		return
	}
	// A tick collects nothing: no drain evidence, and the vault's own
	// collector (a rotation's) stays.
	if err := w.f.m(s).ProcessBatch(context.Background(), &fakeCollector{}, nil); err != nil {
		w.logf("side %d: tick error %v: restart", s, err)
		w.crash(s)
	}
	w.pullBoth()
}

// open unlocks side s from the store, as r29Fx.restart does after a lock.
func (w *rpWorld) open(s int) {
	f := w.f
	d := f.d[s]
	old := d.relay
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		w.t.Fatalf("side %d: unlock: %v", s, err)
	}
	d.m = m
	if old != d.relay { // (R29RP_RELAYROT keeps one stub per side: nothing to carry over)
		old.mu.Lock()
		d.relay.mu.Lock()
		d.relay.deposits, d.relay.revoked, d.relay.claims, d.relay.blobs = old.deposits, old.revoked, old.claims, old.blobs
		d.relay.mu.Unlock()
		old.mu.Unlock()
	}
	m.now = func() time.Time { return f.clk }
	m.register(TypeSpec{Type: "test.note", From: []string{KindConnection}, Connections: PeersBoth},
		HandlerFunc(func(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
			f.got[s] = append(f.got[s], string(in.Body))
			f.handled(s, in)
			return nil, nil
		}))
	m.features = append(m.features, f.sink[s])
	w.hook(s)
	if w.md.relayrot {
		m.mu.Lock()
		followAll(m) // relay_follow, as the switch-on would advertise it (RK0)
		m.mu.Unlock()
	}
	startWrite(m)
	if w.locked[s] {
		w.maxLock = max(w.maxLock, f.clk.Sub(w.lockAt[s]))
		w.locks[s] = append(w.locks[s], [2]time.Time{w.lockAt[s], f.clk})
	}
	w.locked[s] = false
	w.pullBoth()
}

func (w *rpWorld) lock(s int) {
	if w.locked[s] {
		return
	}
	if err := w.f.m(s).Lock(context.Background()); err != nil {
		w.logf("side %d: lock: %v", s, err)
	}
	w.pull(s)
	w.locked[s], w.lockAt[s] = true, w.f.clk
}

// crash ends side s without its last unwritten changes and opens it again
// from the store.
func (w *rpWorld) crash(s int) {
	if !w.locked[s] {
		w.pull(s)
		// Card GC #6875: what waits at a crash is taken as possibly tried
		// at the restart (no clean end), so it is told, not stamped again.
		m := w.f.m(s)
		m.mu.Lock()
		for _, e := range m.stOutbox() {
			// As State.init marks: a waiting deposit with a payload (a held
			// entry is sealed again, never marked).
			if !e.Done && e.Op == OpDeposit && e.InnerID != "" && len(e.Payload) > 0 && e.Held == nil {
				if w.crashNote == nil {
					w.crashNote = map[string]bool{}
				}
				w.crashNote[e.InnerID] = true
			}
		}
		m.mu.Unlock()
		m.Crash()
	}
	w.open(s) // a locked side's lock ends here (counted in maxLock)
}

func (w *rpWorld) do(s int, fn func(m *Manager, p *Peer)) {
	if w.locked[s] {
		return
	}
	m := w.f.m(s)
	m.mu.Lock()
	if w.md.relayrot {
		followAll(m)
	}
	fn(m, w.f.p(s))
	_ = m.flushThenDrain(context.Background())
	m.mu.Unlock()
	w.pullBoth()
}

func (w *rpWorld) exec(a rpAction, rng *rand.Rand) {
	s := a.A % 2
	w.logf("== %s", a)
	w.hasher = append(w.hasher, fmt.Sprintf("act %s %s", a, w.f.clk.Format(time.RFC3339)))
	switch a.Op {
	case rpRotate:
		if w.locked[s] {
			return
		}
		w.rot[s] = append(w.rot[s], w.f.clk)
		w.do(s, func(m *Manager, _ *Peer) {
			now := w.f.clk
			switch a.B % 3 {
			case 0: // credential.rotate
				if err := m.session(now).RotateIdentity(); err != nil {
					w.logf("rotate: %v", err)
				}
			case 1: // a transfer's rotation
				m.st.RotationOwed = &RotationOwed{Transfer: "t" + strconv.Itoa(w.n), At: now.Add(-8 * 24 * time.Hour), DEKVersion: m.dekVersion()}
				m.retryOwedRotation(now)
			case 2: // a recovery's
				m.st.RotationOwed = &RotationOwed{Recovery: "r" + strconv.Itoa(w.n)}
				m.retryOwedRotation(now)
			}
		})
	case rpSend:
		w.do(s, func(m *Manager, p *Peer) {
			n := len(m.st.Outbox)
			if id := m.sendTo(p, "test.note", json.RawMessage(`{"n":"x"}`), w.f.clk); id != "" {
				if n := len(w.sent[s]); n > 0 {
					w.noteAhead[id] = w.sent[s][n-1]
				}
				w.sent[s] = append(w.sent[s], id)
				if len(m.st.Outbox) > n {
					if e := m.st.Outbox[len(m.st.Outbox)-1]; len(e.Payload) > 0 {
						w.noteBytes[string(e.Payload)] = id
					}
				}
			}
			if w.md.refresh && len(m.st.Outbox) > n {
				// Known by its bytes, not by opening it: a note sealed under
				// an epoch since replaced must still spend the quota.
				if w.notes == nil {
					w.notes = map[string]bool{}
				}
				w.notes[string(m.st.Outbox[len(m.st.Outbox)-1].Payload)] = true
			}
		})
	case rpCollect:
		w.collect(s, rpCollectMax(a.B), a.N%10 == 0, a.N%7 == 0, rng)
	case rpTick:
		w.tick(s)
	case rpTime:
		w.advanceLive(rpJumps[a.N%len(rpJumps)])
	case rpLock:
		w.lock(s)
	case rpUnlock:
		if w.locked[s] {
			w.open(s)
			w.unlockCollect(s)
		}
	case rpCrash:
		// A crash ends a locked side's lock (open), so it takes the first
		// collect as an unlock does: without it, two locks either side of
		// the crash with no collect between them, longer than T together,
		// let the relay drop a note at T that a real vault would have taken
		// (seed 12042912861268708665 with R29RP_REFRESH; GC #24465).
		wasLocked := w.locked[s]
		w.crash(s)
		if wasLocked {
			w.unlockCollect(s)
		}
	case rpFault:
		w.fail[s], w.fail429[s] = 1+a.N%3, a.B%2 == 0
	case rpRefresh:
		w.refresh(s)
	}
}

// refresh: side s, refused for its standing token's quota, asks the other
// for a fresh one (§7.2), as the vault's own path does (attAskToken).
func (w *rpWorld) refresh(s int) {
	if !w.quotaHit[s] || w.locked[s] {
		return
	}
	w.quotaHit[s] = false
	w.do(s, func(m *Manager, p *Peer) {
		if p == nil || m.requestPending(p.ID, tokenRefreshType) {
			return
		}
		if id := m.sendTo(p, tokenRefreshType, peerwire.TokenRefreshBody(), w.f.clk); id != "" {
			m.requests[id] = p.ID
			m.requestTypes[id] = tokenRefreshType
			w.refreshes++
			w.logf("side %d: quota refresh asked", s)
		}
	})
}

// quiesce: both unlocked, no injected failure, everything delivered, and
// time past every bound (B, the handshake lifetimes, token refreshes).
func (w *rpWorld) quiesce() {
	w.logf("== quiesce")
	w.quiet = true
	for s := 0; s < 2; s++ {
		w.fail[s] = 0
		if w.locked[s] {
			w.open(s)
		}
	}
	steps := []time.Duration{time.Minute, time.Minute, time.Hour, time.Hour}
	for range 70 {
		steps = append(steps, 24*time.Hour)
	}
	for _, d := range steps {
		for i := 0; i < 20 && (len(w.q[0]) > 0 || len(w.q[1]) > 0); i++ {
			w.collect(0, 32, false, false, nil)
			w.collect(1, 32, false, false, nil)
		}
		// One poll of each side whatever its queue holds: a vault's
		// long-poll returns an empty batch, a real one, so a side with
		// nothing queued still completes its unlock's drain (0.100.6
		// §12.2) and S1's end is judged (RK13).
		w.collect(0, 32, false, false, nil)
		w.collect(1, 32, false, false, nil)
		w.tick(0)
		w.tick(1)
		if w.md.refresh {
			w.refresh(0) // a side still refused for its quota asks again
			w.refresh(1)
		}
		w.f.advance(d)
	}
	for i := 0; i < 20 && (len(w.q[0]) > 0 || len(w.q[1]) > 0); i++ {
		w.collect(0, 32, false, false, nil)
		w.collect(1, 32, false, false, nil)
	}
}

// rapid: 3 or more key changes within 2 hours on a side.
func (w *rpWorld) rapid() bool {
	for s := 0; s < 2; s++ {
		ts := w.rot[s]
		for i := 0; i+2 < len(ts); i++ {
			if ts[i+2].Sub(ts[i]) <= 2*time.Hour {
				return true
			}
		}
	}
	return false
}

// lockShape: whether both sides had locks longer than T that overlapped
// (the hs.confirm re-send worst case, the 0.88.1 residual the owner
// accepted), or a single side's lock longer than T.
func (w *rpWorld) lockShape() (overlapping, single bool) {
	const T = 14 * 24 * time.Hour
	var long [2][][2]time.Time
	for s := 0; s < 2; s++ {
		for _, iv := range w.locks[s] {
			if iv[1].Sub(iv[0]) > T {
				long[s] = append(long[s], iv)
			}
		}
	}
	for s := 0; s < 2; s++ {
		for _, a := range long[s] {
			hit := false
			for _, b := range long[1-s] {
				if a[0].Before(b[1]) && b[0].Before(a[1]) {
					hit = true
				}
			}
			if hit {
				overlapping = true
			} else {
				single = true
			}
		}
	}
	return overlapping, single
}

// rpAccepted reports whether a run's class is one of the stated residuals,
// counted apart and not a failure of the search: the "residual:" classes
// (rapid rotations ending by quota_exceeded, overlapping long locks) and a
// single lock longer than T ("lock>T:single", converged or not).
func rpAccepted(class string) bool {
	return strings.HasPrefix(class, "residual:") || strings.HasPrefix(class, "lock>T:single") || class == "lock-untold"
}

// lockClass: a failure's class when long locks explain it.
func (w *rpWorld) lockClass() string {
	switch over, single := w.lockShape(); {
	case over && !single:
		return "residual:overlapping-locks"
	case single:
		return "lock>T:single"
	}
	return ""
}

// verdict classifies the end state ("" for converged).
func (w *rpWorld) verdict() string {
	f := w.f
	if len(w.violations) > 0 {
		return "violation:R29-T1 adopted-revoked " + w.violations[0]
	}
	var p [2]*Peer
	for s := 0; s < 2; s++ {
		p[s] = f.p(s)
		if p[s] == nil {
			return fmt.Sprintf("record-gone:%d", s)
		}
	}
	// A note handled twice fails whatever else the run did (a stale end
	// included, which keeps its undelivered notes).
	lost, residual := w.notesLost()
	if slices.ContainsFunc(lost, func(x string) bool { return strings.HasPrefix(x, "note-duplicate") }) {
		return "diverged:" + strings.Join(lost, ",")
	}
	for s := 0; s < 2; s++ {
		if p[s].suspended() {
			return fmt.Sprintf("suspend:%d", s)
		}
	}
	var stale []string
	for s := 0; s < 2; s++ {
		if p[s].State == PeerStale {
			stale = append(stale, strconv.Itoa(s))
		}
	}
	if len(stale) > 0 {
		// A run that ends stale (the #217 review, Opus L4) still accounts
		// for every note: handled once, still waiting in its sender's
		// outbox, or told (drop.undelivered_* with its id); else lost,
		// whatever the stale class. Case (a), the pending-reconnect
		// abandonment: markStale abandons the vault's pending reconnect
		// epoch, and the notes waiting behind it stay in the outbox (kept,
		// 0.88.7 "Stale is not final"): waiting, not lost.
		if why := w.notesUnaccounted(); len(why) > 0 {
			return "diverged:" + strings.Join(why, ",")
		}
		by := []string{}
		for _, c := range []string{CodeQuotaExceeded, CodeTokenRevoked, CodeTokenExpired} {
			if w.refused[c] > 0 {
				by = append(by, c)
			}
		}
		tag := strings.Join(stale, ",")
		switch {
		case w.refused[CodeQuotaExceeded] > 0 && w.rapid():
			return "residual:rapid-rotation"
		case w.lockClass() != "":
			return w.lockClass()
		case len(by) > 0:
			tag += " after " + strings.Join(by, "+")
		}
		if w.expired > 0 {
			tag += " (relay TTL drops)"
		}
		return "stale:" + tag
	}
	var why []string
	if !bytes.Equal(f.cur(0), f.cur(1)) {
		why = append(why, "epoch")
	}
	for s := 0; s < 2; s++ {
		o := 1 - s
		if !bytes.Equal(p[s].IK, f.m(o).keys.ik.Public().(ed25519.PublicKey)) {
			why = append(why, fmt.Sprintf("ik@%d", s))
		}
		if p[s].Pending != nil {
			why = append(why, fmt.Sprintf("pending@%d", s))
		}
		for _, og := range f.m(s).st.Outgoing {
			if og.PeerID == p[s].ID {
				why = append(why, fmt.Sprintf("outgoing-%s@%d", og.Purpose, s))
			}
		}
		for _, aw := range f.m(s).st.Awaiting {
			if aw.PeerID == p[s].ID {
				why = append(why, fmt.Sprintf("answer-%s@%d", aw.Purpose, s))
			}
		}
		for _, e := range f.m(s).st.Outbox {
			if !e.Done && e.Held != nil && e.PeerID == p[s].ID {
				why = append(why, fmt.Sprintf("held@%d", s))
				break
			}
		}
		if w.md.refresh {
			// A standing-quota refusal is retried, so its note stays in the
			// outbox: once quiet, every deposit to the peer must have got
			// through and no refusal may be left unanswered by a refresh.
			stuck := w.quotaHit[s]
			for _, e := range f.m(s).st.Outbox {
				if !e.Done && e.Held == nil && e.Op == OpDeposit && e.PeerID == p[s].ID {
					stuck = true
					break
				}
			}
			if stuck {
				why = append(why, fmt.Sprintf("quota-stuck@%d", s))
			}
		}
		if !f.clk.Before(p[s].Standing.Exp) {
			why = append(why, fmt.Sprintf("token@%d", s))
		}
		if f.m(s).currentDemoted(p[s]) {
			why = append(why, fmt.Sprintf("demoted@%d", s))
		}
		if f.m(s).carriedWait(p[s], f.clk) {
			// I1 (0.88.2, R29-T1): no carried tokens awaiting adoption.
			why = append(why, fmt.Sprintf("carried@%d", s))
		}
	}
	if len(lost) > 0 {
		// Never absorbed by a lock class (the lead's review M2).
		return "diverged:" + strings.Join(append(why, lost...), ",")
	}
	if len(why) > 0 {
		if c := w.lockClass(); c != "" {
			return c + " (not converged)"
		}
		return "diverged:" + strings.Join(why, ",")
	}
	return residual
}

// rpToldResidual: a run whose only fault is a test.note answered a 5xx
// (which may have been stored, 0.88.7 §8.3), then re-sealed at a key change
// with its kept ts past 16 days, so not deposited and told
// (drop.undelivered_window: "may or may not have been delivered", card GC
// #6875's notice). The harness's 503 stores nothing, so the note is in fact
// lost, as the vault cannot know. Counted apart, accepted.
const rpToldResidual = "residual:told-after-5xx (#6875)"

// rpCrashToldResidual: a run whose only fault is a test.note waiting in its
// sender's outbox at a crash, taken as possibly tried at the restart (card
// GC #6875: a crash leaves no clean end, so a Tried may have been lost),
// and so ended past 16 days as undelivered_window, told ("may not have
// been delivered") rather than stamped again (which could make the peer
// run it twice). Counted apart, accepted.
const rpCrashToldResidual = "residual:told-after-crash (#6875)"

// rpDropped is a copy the relay dropped at T: its mailbox and msg_id.
// rpDropped is a copy the relay dropped at T: its mailbox and msg_id, why
// (expired: its T ran out in a mailbox still there; removed: its mailbox
// was removed at a relay-key rotation) and when.
type rpDropped struct {
	mb, id, cause string
	at            time.Time
}

// rk14Covers reports whether a telling covers a copy of side s's note id
// that the relay dropped at T: the receiver told s, and the relay
// accepted the telling (§3.4.2 RK14 step 2), that it stopped collecting
// that mailbox with a last_msg_id below the copy's; or s recorded such a
// telling (step 4). RK14's re-deposit, not the lock, then decides whether
// the note arrives, so it is never excused as dropped at T. The
// receiver's side counts too, so that a sender that ignores tellings
// fails.
func (w *rpWorld) rk14Covers(s int, id string) bool {
	n := len(w.ttlAt[id])
	if n == 0 {
		return false
	}
	d := w.ttlAt[id][n-1] // the newest dropped copy decides (an older one's telling does not cover a re-deposit)
	k := id + "|" + d.id
	w.latchCopy(s, id, d)
	if w.sndCovered[k] {
		return true
	}
	t, ok := w.rcvCovered[k]
	return ok && !w.tellingDropped(s, t)
}

// tellingDropped reports whether the telling to side s accepted at t was
// itself dropped at T (deposit time and 201 are the same in the model).
func (w *rpWorld) tellingDropped(s int, t time.Time) bool {
	for _, d := range w.tellDropped[s] {
		if d.Sub(t).Abs() < time.Minute {
			return true
		}
	}
	return false
}

// latchCovers records, for each copy of a note dropped at T so far,
// whether a telling covers it now; the records it reads are pruned before
// the end of a run. Called after every pull and right after expire.
func (w *rpWorld) latchCovers() {
	for s := 0; s < 2; s++ {
		for _, id := range w.sent[s] {
			for _, d := range w.ttlAt[id] {
				w.latchCopy(s, id, d)
			}
		}
	}
}

// latchCopy latches the two sides' records for one dropped copy apart:
// the receiver's telling, accepted (a 201, not a deadline set after a
// 5xx) with a last_msg_id below the copy's, and the sender's record of
// such a telling. The receiver's counts only if that telling was not
// itself dropped at T unseen (tellDropped, judged at the end too). A telling
// that comes after the sender's pin ended (RK14 step 6) still counts: the
// note is then told by keep_unconfirmed, labelled note-told, as "A lock
// across the end of a grace" (§3.4.1 Residuals) states.
func (w *rpWorld) latchCopy(s int, id string, d rpDropped) {
	k := id + "|" + d.id
	below := func(last string) bool { return last == "" || msgIDBefore(last, d.id) }
	if _, ok := w.rcvCovered[k]; !ok {
		if st := w.f.m(1 - s).st; st != nil {
			for _, p := range st.Connections {
				for _, h := range p.TellDedupe {
					accepted := !h.Until.IsZero() && (h.TriedAt.IsZero() || !h.Until.Equal(h.TriedAt.Add(TellDedupeWindow)))
					if h.Mailbox == d.mb && accepted && below(h.LastMsgID) && !w.tellingDropped(s, h.Until.Add(-TellDedupeWindow)) {
						w.rcvCovered[k] = h.Until.Add(-TellDedupeWindow)
					}
				}
			}
		}
	}
	if !w.sndCovered[k] {
		if st := w.f.m(s).st; st != nil {
			for _, p := range st.Connections {
				if p.Keep == nil {
					continue
				}
				if t, ok := p.Keep.Told[d.mb]; ok && below(t.LastMsgID) {
					w.sndCovered[k] = true
				}
			}
		}
	}
}

// ttlExcused: a note the relay dropped at T in a run with a lock longer
// than T, and that no telling covers (rk14Covers): the lock residual.
func (w *rpWorld) ttlExcused(s int, id string, over, single bool) bool {
	return w.ttlNote[id] && (over || single) && !w.rk14Covers(s, id)
}

// notesUnaccounted is the note oracle for a run that ends stale: a note
// not handled must still wait in its sender's outbox or have been told
// (drop.undelivered_* with its id), unless excused as notesLost excuses.
func (w *rpWorld) notesUnaccounted() (why []string) {
	lost, _ := w.notesLost()
	if len(lost) == 0 {
		return nil
	}
	over, single := w.lockShape()
	for s := 0; s < 2; s++ {
		o := 1 - s
		got := w.f.handledIDs(o)
		m := w.f.m(s)
		bad, toldBad := false, false
		for _, id := range w.sent[s] {
			if got[id] > 0 || w.ttlExcused(s, id, over, single) {
				continue
			}
			waiting, told := false, false
			for _, e := range m.st.Outbox {
				if !e.Done && (e.InnerID == id || heldID(e.Held) == id) {
					waiting = true
				}
			}
			// Told: an undelivered_* audit with the member's notice under
			// the note's id (any notice kind), or toldRef's window cases.
			for _, a := range m.st.Audit {
				if a.Ref == id && strings.HasPrefix(a.Event, "undelivered_") && w.noticed(s, id) {
					told = true
				}
			}
			told = told || w.toldRef(s, id) && w.noticed(s, id)
			switch {
			case w.toldHow(s, id) == rpToldFallback:
				// Told by an RK14 fallback (keep_unconfirmed and the like):
				// counted as note-told, as notesLost counts it, still a
				// failure.
				toldBad = true
				w.logf("note %s from %d told by a fallback end, at a stale end", id, s)
			case waiting || told:
			default:
				bad = true
				w.logf("note %s from %d unaccounted at a stale end", id, s)
			}
		}
		if bad {
			why = append(why, fmt.Sprintf("note-lost@%d", s))
		}
		if toldBad {
			why = append(why, fmt.Sprintf("note-told@%d", s))
		}
	}
	for _, x := range lost {
		if strings.HasPrefix(x, "note-duplicate") {
			why = append(why, x)
		}
	}
	return why
}

// notesLost is the note oracle (GC #7160, every mode): each test.note side
// s queued is handled exactly once by the other side, by inner id. One not
// handled is excused only if the relay dropped a copy of it at T and the
// run has a lock longer than T (the lock residual); or if it was answered
// a 5xx, or was waiting at a crash, and its sender audited
// undelivered_window, or unconfirmed_late at its deposit (told:
// rpToldResidual, rpCrashToldResidual).
func (w *rpWorld) notesLost() (why []string, residual string) {
	told, crashTold, toldAny := false, false, false // quota-wait and lock-wait are no longer excused (#6875)
	over, single := w.lockShape()
	for s := 0; s < 2; s++ {
		o := 1 - s
		lost, dup, fallback := false, false, false
		got := w.f.handledIDs(o)
		for _, id := range w.sent[s] {
			switch n := got[id]; {
			case n > 1:
				dup = true
			case n == 1:
			case w.ttlExcused(s, id, over, single):
			// The quota-wait and lock-wait residuals are no longer excused:
			// card GC #6875's re-stamp at deposit closes both (a note that
			// waited past 16 days with no key change and no attempt is
			// sealed again with a fresh ts), so such a loss is a loss.
			case w.fiveNote[id] && w.toldRef(s, id):
				told = true
			case w.crashNote[id] && w.toldRef(s, id):
				crashTold = true
			case w.toldHow(s, id) == rpToldNotice:
				toldAny = true
			case w.toldHow(s, id) == rpToldFallback:
				fallback = true
				w.logf("note %s from %d told by a fallback end", id, s)
			default:
				lost = true
				w.logf("note %s from %d lost: ttl %v quota %v stale-copy %v dropped-with-a-mailbox %v", id, s, w.ttlNote[id], w.quotaNote[id], w.staleNote[id], w.rrRemovedNote(id))
			}
		}
		if lost {
			why = append(why, fmt.Sprintf("note-lost@%d", s))
		}
		if fallback {
			why = append(why, fmt.Sprintf("note-told@%d", s))
		}
		if dup {
			why = append(why, fmt.Sprintf("note-duplicate@%d", s))
		}
	}
	switch {
	case told:
		residual = rpToldResidual
	case crashTold:
		residual = rpCrashToldResidual
	case toldAny:
		residual = rpToldNoticeResidual
	}
	return why, residual
}

func (w *rpWorld) dumpAudit() {
	for s := 0; s < 2; s++ {
		var ev []string
		for _, a := range w.f.m(s).st.Audit {
			ev = append(ev, a.Event)
		}
		w.trace = append(w.trace, fmt.Sprintf("audit %d: %s", s, strings.Join(ev, " ")))
		for _, a := range w.f.m(s).st.Audit {
			if a.Event != "crossing_abandoned" {
				w.trace = append(w.trace, fmt.Sprintf("AUD %d %s %s ref=%s", s, a.At.Format("01-02 15:04:05"), a.Event, a.Ref))
			}
		}
	}
}

// fingerprint hashes what the run did: its actions and deposits, every
// audit entry of both vaults, and the end epochs.
func (w *rpWorld) fingerprint() string {
	h := sha256.New()
	for _, x := range w.hasher {
		h.Write([]byte(x + "\n"))
	}
	for s := 0; s < 2; s++ {
		for _, a := range w.f.m(s).st.Audit {
			fmt.Fprintf(h, "%d %s %s %s\n", s, a.At.Format(time.RFC3339Nano), a.Event, a.PeerID)
		}
		fmt.Fprintf(h, "epoch %d %x\n", s, w.f.cur(s))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// rpRun runs one seed; it returns the verdict and, if verbose, the trace.
// rpRun runs one seed for the pinned-seed tests, which check that no note
// is lost: a long lock's untold loss (lock-untold) is an accepted class,
// shown as "" here until card GC #33615 closes it (then it must be gone).
func rpRun(t *testing.T, rs uint64, steps int, burst, verbose bool) (string, []string) {
	v, tr, _ := rpRunFP(t, rs, steps, burst, verbose)
	if v == "lock-untold" {
		v = ""
	}
	return v, tr
}

// rpRunModes is the mode set every run of this process uses (from the env).
var rpRunModes = rpEnvModes()

// rpNoStrayRunners fails the run while another test's vault still has
// its attachments runner going. The run's crypto randomness is one seeded
// stream for the whole process (cryptotest.SetGlobalRandom): a goroutine
// of another vault that draws from it, as that runner may on its
// wall-clock tick, shifts every later draw and with it the run, so that a
// seed no longer replays. A test that starts a vault passes its own
// t.Context(), which ends the runner when the test ends; the runner exits
// at once, so it is waited for briefly.
func rpNoStrayRunners(t *testing.T) {
	t.Helper()
	const frame = "vault.(*Manager).attLoop("
	var n int
	for wait := 0; wait < 50; wait++ {
		buf := make([]byte, 1<<22)
		n = strings.Count(string(buf[:runtime.Stack(buf, true)]), frame)
		if n == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%d attachments runners of other vaults still running: a seeded run would not replay (start a test's vault with t.Context())", n)
}

// rpNewWorld makes run rs's world with modes md, as a run starts: the
// fixtures at the seed's start time, the relay checks hooked, and under
// R29RP_RELAYROT the relay's mailboxes set up.
func rpNewWorld(t *testing.T, rs uint64, verbose bool, md rpModes) *rpWorld {
	rpNoStrayRunners(t)
	cryptotest.SetGlobalRandom(t, rs)
	// A fixed start time from the seed: the fixtures are made at it, and
	// from then on everything runs on the run's clock.
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(rs%(365*24*3600)) * time.Second)
	var fx *r29Fx
	fixtureNow = func() time.Time {
		if fx != nil {
			return fx.clk
		}
		return start
	}
	t.Cleanup(func() { fixtureNow = nil })
	f := newR29Fx(t)
	f.notesInState = true
	f.d[0].liveDrain, f.d[1].liveDrain = false, false // the random pair's batches give their own collects (pollOf)
	fx = f
	w := &rpWorld{t: t, f: f, quota: map[string]int64{}, qbytes: map[string]int64{}, spentJ: map[string]bool{}, refused: map[string]int{}, verbose: verbose, md: md,
		noteBytes: map[string]string{}, noteAhead: map[string]string{},
		ttlNote: map[string]bool{}, ttlAt: map[string][]rpDropped{}, rcvCovered: map[string]time.Time{}, sndCovered: map[string]bool{}, quotaNote: map[string]bool{}, staleNote: map[string]bool{}, fiveNote: map[string]bool{},
		crashNote: map[string]bool{},
		quotaLast: map[string]time.Time{}, sealed: map[string]rpSeal{}, lockNote: map[string]bool{},
		srng: rand.New(rand.NewPCG(rs, 11))}
	for s := 0; s < 2; s++ {
		w.pub[s], w.mbox[s] = f.pk(s), f.m(s).st.Relay.Mailbox
	}
	w.hook(0)
	w.hook(1)
	if w.md.relayrot {
		w.rrSetup()
	}
	return w
}

// rpRunFP is rpRun with the run's fingerprint.
func rpRunFP(t *testing.T, rs uint64, steps int, burst, verbose bool) (string, []string, string) {
	w := rpNewWorld(t, rs, verbose, rpRunModes)
	rng := rand.New(rand.NewPCG(rs, 7))
	for _, a := range rpGen(rs, steps, burst, w.md) {
		w.exec(a, rng)
		w.epochSnap(a.String())
	}
	w.quiesce()
	v := w.verdict()
	if w.rr != nil {
		rrTotals.rotates += w.rr.rotates
		rrTotals.removals += w.rr.removals
		rrTotals.unknown += w.rr.unknown
		if n := w.refused["signature_invalid"]; n > 0 {
			rrTotals.sigInvalid += n
			rrTotals.sigRuns++
		}
		if w.rr.rotates > 0 {
			rrTotals.rotRuns++
		}
	}
	rpTotals.shuffled += w.shuffled
	rpTotals.refreshes += w.refreshes
	rpTotals.quotaed += w.quotaed
	rpTotals.granted += w.granted
	rpTotals.spentRecs += w.spentRecs
	if w.spentRecs > 0 {
		rpTotals.recRuns++
	}
	if w.f.audited(0, "quota_refresh_refused") || w.f.audited(1, "quota_refresh_refused") {
		rpTotals.refusedRuns++
	}
	held := 0
	for s := 0; s < 2; s++ {
		if st := w.f.m(s).st; st != nil {
			for _, a := range st.Audit {
				if a.Event == "held_open" {
					held++
				}
			}
		}
	}
	if held > 0 {
		rpTotals.heldOpen += held
		rpTotals.heldOpenSeeds = append(rpTotals.heldOpenSeeds, rs)
	}
	spec, exc, excTold, win := w.noteTally()
	if win > 0 {
		rpTotals.windowRuns++
		rpTotals.windowNotes += win
	}
	if spec > 0 {
		rpTotals.specRuns++
		rpTotals.specNotes += spec
	}
	if exc > 0 {
		rpTotals.excusedRuns++
		rpTotals.excusedNotes += exc
		rpTotals.excusedTold += excTold
		rpTotals.excusedUntold += exc - excTold
		for k, n := range w.excusedBreakdown() {
			if rpTotals.excusedBy == nil {
				rpTotals.excusedBy = map[string]int{}
			}
			rpTotals.excusedBy[k] += n
		}
	}
	// A note lost to a long lock with nobody told is a class of its own,
	// so that it cannot hide under "converged" (#33935).
	if exc-excTold > 0 {
		if v == "" {
			v = "lock-untold"
		} else {
			v += " +lock-untold"
		}
	}
	if w.shuffled > 0 {
		rpTotals.shuffleRuns++
	}
	if w.refreshes > 0 {
		rpTotals.refreshRuns++
	}
	if verbose {
		for s := 0; s < 2; s++ {
			w.trace = append(w.trace, fmt.Sprintf("locks %d: %v", s, w.locks[s]))
		}
		w.trace = append(w.trace, "relay TTL drops:")
		w.trace = append(w.trace, w.drops...)
		w.dumpAudit()
	}
	return v, w.trace, w.fingerprint()
}

func rpEnv(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return def
}

// TestR29RandomPairReplay: R29RP_SEEDS lists run seeds, each "seed" or
// "seed:b" (burst); each is run twice, and the verdicts and fingerprints
// compared.
func TestR29RandomPairReplay(t *testing.T) {
	list := os.Getenv("R29RP_SEEDS")
	if list == "" {
		t.Skip("R29RP_SEEDS not set")
	}
	steps, same := rpEnv("R29RP_STEPS", 40), 0
	var diff []string
	ss := strings.Split(list, ",")
	for _, x := range ss {
		burst := strings.HasSuffix(x, ":b")
		rs, err := strconv.ParseUint(strings.TrimSuffix(x, ":b"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		var v [2]string
		var fp [2]string
		for i := 0; i < 2; i++ {
			t.Run(fmt.Sprintf("%s-%d", x, i), func(t *testing.T) { v[i], _, fp[i] = rpRunFP(t, rs, steps, burst, false) })
		}
		t.Logf("%-24s %-40q %s %s", x, v[0], fp[0], fp[1])
		if v[0] == v[1] && fp[0] == fp[1] {
			same++
		} else {
			diff = append(diff, x)
		}
	}
	t.Logf("%d of %d seeds replayed identically; differing: %v", same, len(ss), diff)
	if len(diff) > 0 {
		t.Errorf("%d seeds did not replay identically: %v", len(diff), diff)
	}
}

func TestR29RandomPair(t *testing.T) {
	steps, burst := rpEnv("R29RP_STEPS", 40), os.Getenv("R29RP_BURST") != ""
	if s := os.Getenv("R29RP_TRACE"); s != "" {
		rs, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Run("trace", func(t *testing.T) {
			for _, a := range rpGen(rs, steps, burst, rpRunModes) {
				t.Logf("action %s", a)
			}
			v, tr := rpRun(t, rs, steps, burst, true)
			t.Log("trace:\n" + strings.Join(tr, "\n"))
			t.Logf("verdict: %q", v)
		})
		// R29RP_REPEAT: replay the seed this many more times and tally the
		// verdicts (map iteration order is not seeded, so a replay can
		// differ).
		tally := map[string]int{}
		for i := 0; i < rpEnv("R29RP_REPEAT", 0); i++ {
			t.Run(fmt.Sprintf("repeat%d", i), func(t *testing.T) {
				v, _ := rpRun(t, rs, steps, burst, false)
				tally[v]++
			})
		}
		if len(tally) > 0 {
			t.Logf("replays: %v", tally)
		}
		return
	}
	runs := rpEnv("R29RP_RUNS", 0)
	if runs == 0 {
		t.Skip("R29RP_RUNS not set")
	}
	master := rand.New(rand.NewPCG(uint64(rpEnv("R29RP_SEED", 1)), 99))
	classes := map[string][]uint64{}
	start := time.Now()
	for i := 0; i < runs; i++ {
		rs := master.Uint64()
		var v string
		t.Run(fmt.Sprintf("run%d", i), func(t *testing.T) { v, _ = rpRun(t, rs, steps, burst, false) })
		if v == "" {
			v = "converged"
		}
		classes[v] = append(classes[v], rs)
	}
	el := time.Since(start)
	var ks []string
	for k := range classes {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	show := rpEnv("R29RP_SHOW", 5)
	for _, k := range ks {
		seeds := classes[k]
		var ss []string
		for _, s := range seeds[:min(show, len(seeds))] {
			ss = append(ss, strconv.FormatUint(s, 10))
		}
		t.Logf("%-50s %5d  e.g. %s", k, len(seeds), strings.Join(ss, " "))
	}
	t.Logf("notes told as specified (not handled, the member told as the spec states), whatever the run's label: %d in %d runs", rpTotals.specNotes, rpTotals.specRuns)
	t.Logf("notes told by a window end (undelivered_window, or unconfirmed_late with the peer's stale_or_future), with the member's notice, whatever the run's label: %d in %d runs", rpTotals.windowNotes, rpTotals.windowRuns)
	t.Logf("drop.held_open (a mailbox held open): %d in %d runs %v", rpTotals.heldOpen, len(rpTotals.heldOpenSeeds), rpTotals.heldOpenSeeds)
	t.Logf("notes excused by a long lock (not handled), whatever the run's label: %d in %d runs; the sender's member told %d, nobody told %d",
		rpTotals.excusedNotes, rpTotals.excusedRuns, rpTotals.excusedTold, rpTotals.excusedUntold)
	var keys []string
	for k := range rpTotals.excusedBy {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("  excused by a long lock: %-60s %d", k, rpTotals.excusedBy[k])
	}
	t.Logf("runs in which relay.token.issued delivered a token already revoked (follow-up, not R29-T1): %d", len(rpIssuedRevokedRuns))
	t.Logf("RK17 (0.100.2): carried reconnect tokens for the key for the issuer adopted already revoked (RK9 meets them, not R29-T1): %d in %d runs",
		rpRK17CarriedRevoked, len(rpRK17CarriedRevokedRuns))
	// The search fails when any run ends outside the accepted residuals (the
	// lead, GC #7066): a PASS then means no such run, not just no crash.
	for _, k := range ks {
		if k != "converged" && !rpAccepted(k) {
			t.Errorf("%d runs ended %s (not an accepted residual), e.g. %d", len(classes[k]), k, classes[k][0])
		}
	}
	md := rpRunModes
	t.Logf("shuffle %v: %d messages delivered ahead of an older one, in %d runs", md.shuffle, rpTotals.shuffled, rpTotals.shuffleRuns)
	if md.relayrot {
		t.Logf("relayrot: %d relay-key rotations in %d runs; %d mailboxes removed; %d collects answered mailbox_unknown",
			rrTotals.rotates, rrTotals.rotRuns, rrTotals.removals, rrTotals.unknown)
		t.Logf("relayrot: %d deposits refused signature_invalid (§5.3 step 7) in %d runs", rrTotals.sigInvalid, rrTotals.sigRuns)
		if rrTotals.sigInvalid > 0 {
			t.Errorf("%d deposits were signed with a key other than the one their token names", rrTotals.sigInvalid)
		}
	}
	t.Logf("refresh %v (spent %v): ~%d quota refreshes asked (by the harness) in %d runs, ~%d granted (approximate), %d standing-quota refusals (quota %d, spent %d)", md.refresh, md.spent,
		rpTotals.refreshes, rpTotals.refreshRuns, rpTotals.granted, rpTotals.quotaed, rpStandingQuota, rpSpentQuota)
	if md.spent {
		t.Logf("spent (quiet-phase housekeeping spends no quota): %d runs with a refused quota refresh; %d reconnect deposits after one (decision a), in %d runs", rpTotals.refusedRuns, rpTotals.spentRecs, rpTotals.recRuns)
	}
	t.Logf("%d runs (burst %v, steps %d) in %v: %v per 10,000", runs, burst, steps, el.Round(time.Second),
		(el * time.Duration(10000) / time.Duration(runs)).Round(time.Second))
}

// stOutbox is the outbox, or none for a zeroized state.
func (m *Manager) stOutbox() []*OutboxEntry {
	if m.st == nil {
		return nil
	}
	return m.st.Outbox
}

// rpToldNoticeResidual: a run whose only fault is a test.note its sender's
// member was told about, by the note's own id, with an end of §8.3 that no
// fault of RK14's telling leads to (toldHow, rpToldNotice): not a silent
// loss, so counted apart.
const rpToldNoticeResidual = "residual:told (§8.3)"

// How a sender's member was told, by the note's own id, that it may not
// have been delivered (toldHow).
const (
	rpToldNone = iota
	// rpToldNotice: §8.3's not delivered, for a message that cannot reach
	// the peer now (the connection can no longer come back, its key or its
	// record gone): an accepted residual.
	rpToldNotice
	// rpToldFallback: told, but by an end that is also what a faulty RK14
	// telling leads to: RK14 step 6's keep_unconfirmed (no telling came)
	// and step 5's undelivered_cutoff. Counted apart (note-told@s), and
	// still a failure. Not §8.3's undelivered_mailbox_unknown: a deposit
	// the relay refused, held to the hold's limit and told there, as RK14
	// "The hold" states; no telling re-deposits it (rpToldNotice).
	rpToldFallback
)

// toldHow reports how side s's member was told, under note id's own ref,
// that the note may not have been delivered: a feed notice and the audit
// it comes with, each audit with its own notice. Not undelivered_window: a
// note past §8.4's 16 days is excused only after a 5xx or a crash
// (toldRef), so that a regression of the #6875 re-stamp stays a loss; nor
// undelivered_unreadable or undelivered_refused, which a re-seal or key
// fault would end notes with. A drop record's telling is shown under its
// first message's id with a count: that message counts as told, the
// record's other messages do not (they stay lost: the oracle errs that way).
// The notice is matched by ref and kind, not to the audit's own telling.
func (w *rpWorld) toldHow(s int, id string) int {
	ends := map[string]struct {
		notice string
		how    int
	}{
		"undelivered_stale":           {NoticeNotDelivered, rpToldNotice},
		"undelivered_key_gone":        {NoticeNotDelivered, rpToldNotice},
		"undelivered_removed":         {NoticeNotDelivered, rpToldNotice},
		"keep_unconfirmed":            {NoticeUnconfirmed, rpToldFallback},
		"undelivered_cutoff":          {NoticeUnconfirmed, rpToldFallback},
		"undelivered_mailbox_unknown": {NoticeNotDelivered, rpToldFallback}, // rpToldNotice at the hold's limit, below
	}
	if w.f.sink[s] == nil {
		return rpToldNone
	}
	how := rpToldNone
	for _, a := range w.f.m(s).st.Audit {
		e, ok := ends[a.Event]
		if ok && a.Event == "undelivered_mailbox_unknown" && w.heldToLimit(s, a.At) {
			e.how = rpToldNotice
		}
		if !ok || a.Ref != id || e.how <= how {
			continue
		}
		for _, n := range w.f.sink[s].got {
			if n.Ref == id && n.Kind == e.notice {
				how = e.how
				break
			}
		}
	}
	return how
}

// excusedBreakdown sorts the notes excused by a long lock by why the
// relay dropped their newest copy (expired, or its mailbox removed), how
// long the receiver's lock around that drop was, and what the sender's
// app shows: "not confirmed" (its member was told, or the connection is
// stale) or "sent" (nothing tells it otherwise).
func (w *rpWorld) excusedBreakdown() map[string]int {
	out := map[string]int{}
	over, single := w.lockShape()
	for s := 0; s < 2; s++ {
		if w.f.m(s).st == nil {
			continue
		}
		got := w.f.handledIDs(1 - s)
		for _, id := range w.sent[s] {
			if got[id] > 0 || !w.ttlExcused(s, id, over, single) {
				continue
			}
			cause, lock := "unknown", "no lock"
			if ds := w.ttlAt[id]; len(ds) > 0 {
				d := ds[len(ds)-1]
				cause = d.cause
				var longest time.Duration
				for _, iv := range w.locks[1-s] {
					end := iv[1]
					if end.IsZero() {
						end = w.f.clk
					}
					// A lock that overlaps the copy's time at the relay (its T
					// of 14 days, ending at the drop).
					if !iv[0].After(d.at) && end.After(d.at.Add(-14*24*time.Hour)) {
						longest = max(longest, end.Sub(iv[0]))
					}
				}
				switch {
				case longest == 0:
					lock = "no lock"
				case longest < 7*24*time.Hour:
					lock = "lock <7d"
				case longest <= 14*24*time.Hour:
					lock = "lock 7-14d"
				default:
					lock = "lock >14d"
				}
			}
			app := "sent"
			if w.noticed(s, id) || w.f.p(s) != nil && w.f.p(s).State == PeerStale {
				app = "not confirmed"
			}
			out[cause+", "+lock+", app shows "+app]++
		}
	}
	return out
}

// noteTally counts the notes not handled: told as specified (rpToldNotice),
// told by a window end (toldRef, with the notice) when not so, and
// excused by a long lock (ttlExcused), and of those how many the sender's
// member was told of in the end (any notice under its id).
func (w *rpWorld) noteTally() (spec, excused, excusedTold, window int) {
	over, single := w.lockShape()
	for s := 0; s < 2; s++ {
		if w.f.m(s).st == nil {
			continue
		}
		got := w.f.handledIDs(1 - s)
		for _, id := range w.sent[s] {
			if got[id] > 0 {
				continue
			}
			if w.toldHow(s, id) == rpToldNotice {
				spec++
			} else if w.toldRef(s, id) && w.noticed(s, id) {
				window++
			}
			if w.ttlExcused(s, id, over, single) {
				excused++
				if w.noticed(s, id) {
					excusedTold++
				}
			}
		}
	}
	return spec, excused, excusedTold, window
}

// heldToLimit reports whether an undelivered_mailbox_unknown at time at,
// on side s, is the end RK14 "The hold" states: side s ends stale, and
// this hold (the peer's RelayHold) is over, ended at or after its Since
// plus HoldLimit. Any other such end (a deposit ended at its first
// refusal, or at a follow instead of re-addressed) is a fallback, a
// failure; an older hold on record does not count.
func (w *rpWorld) heldToLimit(s int, at time.Time) bool {
	p := w.f.p(s)
	if p == nil || p.State != PeerStale || p.RelayHold == nil || !p.RelayHold.Over {
		return false
	}
	return !at.Before(p.RelayHold.Since.Add(HoldLimit))
}

// noticed reports whether side s's member got a notice under note id's
// own ref (message.not_delivered or message.delivery_unconfirmed).
func (w *rpWorld) noticed(s int, id string) bool {
	if w.f.sink[s] == nil {
		return false
	}
	for _, n := range w.f.sink[s].got {
		if n.Ref == id && (n.Kind == NoticeNotDelivered || n.Kind == NoticeUnconfirmed) {
			return true
		}
	}
	return false
}

// toldRef reports whether side s told the member that note id may not have
// been delivered: ended past 16 days (undelivered_window), or deposited
// late as it is (unconfirmed_late, #7901) and then refused by the peer as
// too old (its stale_or_future for that id), the loss the notice is for.
func (w *rpWorld) toldRef(s int, id string) bool {
	if w.f.auditedRef(s, "undelivered_window", id) {
		return true
	}
	return w.f.auditedRef(s, "unconfirmed_late", id) && w.f.auditedRef(1-s, "stale_or_future", id)
}

// The unlock's first short collect (GC #7899): two seeds whose receiver
// locked, unlocked and locked again at once, longer than T together, so the
// relay dropped a note at T before the harness modelled that collect. Each
// must now converge.
func TestR29UnlockCollectSeeds(t *testing.T) {
	for _, seed := range []uint64{18156677481926059718, 7316038411081238857} {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			if v, _ := rpRun(t, seed, 40, false, false); v != "" {
				t.Fatalf("verdict %q, want converged", v)
			}
		})
	}
}

// rk17Known reports whether side s's adoption of the carried reconnect
// token jti, naming sub, revoked by its issuer, is RK17's known case: sub
// is s's key for the other side (its RelayRecipient.KeyFor, read in the
// write in which s adopts: the Adopt hook runs under s's lock), and the
// issuer revoked that very token at its follow of s's relay link past the
// key (Hooks.Revoke, "follow"). A token the issuer revoked for any other
// reason (an abandoned or dropped handshake) stays an R29-T1 violation.
func (w *rpWorld) rk17Known(s int, jti, sub string) bool {
	m := w.f.m(s)
	if m.st == nil || m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[w.f.p(s).ID]
	if rec == nil || rec.KeyFor != sub || sub == m.ownRelaySub() {
		return false
	}
	return w.followRevoked[1-s][jti]
}
