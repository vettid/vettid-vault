package calls

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callswire"
	"github.com/vettid/vettid-vault/vms/callwire"
)

// ICESource gives each call's ICE configuration its servers (VAULT-MESSAGING §10.10 "Servers and credentials").
// *Pool is the release's; tests may supply another.
type ICESource interface {
	// Servers returns the servers for callID's configuration and the configuration's exp. It never waits for
	// the issuer (§10.10 "Never waiting, almost": the wait is a MAY, and a handler holds the vault's lock).
	Servers(s *vault.Session, callID string, now time.Time) ([]callwire.ICEServer, time.Time, error)
	// Retire takes the credential callID was given out of use: the call was placed (call.start succeeded), or any
	// device's call.answer for it reached the vault (delivered onward or not: that device has allocated with it).
	// A credential that only went out with offers nobody answered stays in use.
	Retire(callID string)
	// Drop takes the credential callID was given out of use because the configuration it went into could not be
	// made (it would have been too large to sign): it is not offered again.
	Drop(callID string)
	// Prime asks the issuer for credentials when the pool is short and the limits and the waits after a failed
	// attempt allow: at unlock and at each tick. (Servers also asks, before it picks, and, with no usable
	// credential, past those waits; the answer goes to a later configuration.)
	Prime(s *vault.Session, now time.Time)
}

// ICEWaiter is an ICESource a call.start may wait on (§10.10 "Never waiting, almost", 0.100.29): *Pool.
type ICEWaiter interface {
	// Wait prepares callID's configuration as Servers does before it picks, and returns the channel of the
	// request in flight when the pool has no usable credential (closed when that request ends), nil otherwise.
	Wait(s *vault.Session, callID string, now time.Time) <-chan struct{}
}

// The pool's numbers (§10.10).
const (
	// PoolSize is the most credentials the vault keeps; it asks for 4 at unlock.
	PoolSize = 4
	// PoolLow: below this many usable credentials, the vault asks for as many as are missing.
	PoolLow = 2
	// UsableFor: a credential is usable while its exp is more than this away (a device never gets one in its
	// last 2 hours).
	UsableFor = 2 * time.Hour
	// RequestsPerHour and RequestsPerDay are the vault's own limits, in memory, reset at unlock (0.100.24: 4 and 24
	// before, which left about 12 calls an hour with a TURN server).
	RequestsPerHour = 15
	RequestsPerDay  = 120
	// RequestTime bounds each attempt, in its own context, from the vault process's side: the 10 s of §10.10, as the
	// supervisor's own bound.
	RequestTime = 10 * time.Second
	// MaxGiven bounds the calls whose credential the pool remembers (to retire it when the call is placed or
	// answered); when it forgets a call, it retires that call's credential then (0.100.25).
	MaxGiven = 16
)

// backoff is the wait after the nth failed attempt in a row (each ±20 %), then 30 minutes between attempts (not
// jittered: §10.10 jitters the first three only).
var backoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

const backoffAfter = 30 * time.Minute

// Pool is the vault's TURN credentials from the calling service's issuer (§10.10 "The pool"): up to PoolSize in
// memory only, never in the state or a flush, gone with the feature at lock. A feature value lives for one
// opening of the vault, and so does its pool.
type Pool struct {
	// Issuer returns the issuer for a session (default: the session's, vault.Options.Calls); nil: none, and
	// every configuration's server list is empty.
	Issuer func(*vault.Session) vault.CallsIssuer
	// STUN returns the STUN URLs for while no accepted answer has listed any (default: the session's, the release
	// constant calls_stun, 0.100.24).
	STUN func(*vault.Session) []string
	// Jitter returns a factor in [-0.2, 0.2] for a wait (default: random).
	Jitter func() float64
	// Since is how long has passed since a time of the monotonic clock (default: time.Since; tests).
	Since func(time.Time) time.Duration

	mu         sync.Mutex
	issuer     vault.CallsIssuer
	issuerSeen bool
	stun, turn []string
	creds      []callswire.Credential
	given      map[string]string // call id → the username it was given
	givenOrder []string
	sent       []time.Time // this opening's requests (within the last day)
	failures   int         // failed attempts in a row
	next       time.Time   // no request before
	inFlight   bool
	cancel     context.CancelFunc // the request in flight's
	done       chan struct{}      // closed when the request in flight ends (tests)
	closed     bool               // zeroized at lock: nothing is asked for or taken any more
	lastFetch  string             // how the last request ended: FetchOK, FetchFailed or FetchRefused; "" before one
	askedFor   []string           // the calls whose configurations asked past the waits, newest last (0.100.29: once per call)
	lastAt     time.Time          // when, by the vault's clock
}

// How the pool's last request to the issuer ended (VAULT-MESSAGING 0.100.24, call.list's ice_pool).
const (
	FetchOK      = "ok"
	FetchFailed  = "failed"  // no answer, an error answer or the 10 s bound
	FetchRefused = "refused" // an answer the vault discarded under §10.10's checks
)

// PoolStatus is what call.list says of the pool (0.100.24 ice_pool): no URL, username or credential.
type PoolStatus struct {
	Usable    int
	LastFetch string    // "" before the first request
	LastAt    time.Time // zero before the first request
}

// ICEStatus is an ICESource that can say how its pool stands (*Pool): false when the session has no issuer (a
// release without calls_url), and call.list then says nothing of it.
type ICEStatus interface {
	Status(s *vault.Session, now time.Time) (PoolStatus, bool)
}

// Status implements ICEStatus.
func (p *Pool) Status(s *vault.Session, now time.Time) (PoolStatus, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.issuerFor(s) == nil {
		return PoolStatus{}, false
	}
	p.usable(now)
	return PoolStatus{Usable: p.usableCount(), LastFetch: p.lastFetch, LastAt: p.lastAt}, true
}

// fallbackSTUN is calls_stun (or the STUN hook's); under mu.
func (p *Pool) fallbackSTUN(s *vault.Session) []string {
	if p.STUN != nil {
		return p.STUN(s)
	}
	if s != nil {
		return s.CallsSTUN()
	}
	return nil
}

// String keeps the pool's credentials out of logs and errors.
func (p *Pool) String() string { return "calls.Pool" }

// GoString is String, for %#v.
func (p *Pool) GoString() string { return p.String() }

// Zeroize forgets everything the pool holds and closes it (the vault locks): the credentials, the URLs, the calls
// given them and how the last request ended; a request in flight is cancelled, and its answer, if it still comes,
// is not taken. A closed pool gives no servers, calls_stun included.
func (p *Pool) Zeroize() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.cancel != nil {
		p.cancel()
	}
	clear(p.creds)
	p.creds, p.stun, p.turn, p.given, p.givenOrder = nil, nil, nil, nil, nil
	p.sent, p.failures, p.next = nil, 0, time.Time{}
	p.lastFetch, p.lastAt, p.askedFor = "", time.Time{}, nil
}

func (p *Pool) issuerFor(s *vault.Session) vault.CallsIssuer {
	if !p.issuerSeen {
		p.issuerSeen = true
		if p.Issuer != nil {
			p.issuer = p.Issuer(s)
		} else if s != nil {
			p.issuer = s.CallsIssuer()
		}
	}
	return p.issuer
}

// usable drops the credentials whose exp is UsableFor or less away; under mu.
func (p *Pool) usable(now time.Time) {
	p.creds = slices.DeleteFunc(p.creds, func(c callswire.Credential) bool { return c.Exp.Sub(now) <= UsableFor })
}

// usableCount is how many credentials could go into a TURN entry now: those usable (after usable(now)), and none
// while no accepted answer has listed TURN URLs (0.100.24); under mu.
func (p *Pool) usableCount() int {
	if len(p.turn) == 0 {
		return 0
	}
	return len(p.creds)
}

// withinLimits reports whether the hour's and the day's limits let a request go now; under mu.
func (p *Pool) withinLimits(now time.Time) bool {
	p.sent = slices.DeleteFunc(p.sent, func(t time.Time) bool { return now.Sub(t) >= 24*time.Hour })
	hour := 0
	for _, t := range p.sent {
		if now.Sub(t) < time.Hour {
			hour++
		}
	}
	return hour < RequestsPerHour && len(p.sent) < RequestsPerDay
}

// Prime implements ICESource: a refill the vault makes on its own, held back by the waits after a failed
// attempt as well as by the limits.
func (p *Pool) Prime(s *vault.Session, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.primeLocked(s, now, "", false)
}

// primeLocked starts a request when the pool is short and it may go; under mu. forCall: the call whose
// configuration is being made (Servers, Wait), "" for a refill on the vault's own; with no usable credential in the
// pool it asks at once, past the waits after a failed attempt and whatever the pool's size, within the hour's and
// the day's limits only (0.100.28 "Never waiting, almost"), and (0.100.29) once per call: a configuration made after
// its call waited does not ask past the waits again. record: the call waits (Wait), so its ask is remembered. That
// attempt counts as any other: toward the limits, and, if it fails, toward the waits. The answer is taken under mu
// once the request ends, so a configuration made in the same hold of mu never carries it.
func (p *Pool) primeLocked(s *vault.Session, now time.Time, forCall string, record bool) {
	// While the vault is held for the owner check it may skip (§3.6.3): a held vault makes no calls.
	if p.closed || p.inFlight || (s != nil && s.OwnerHeld()) {
		return
	}
	is := p.issuerFor(s)
	if is == nil {
		return
	}
	p.usable(now)
	callAsks := forCall != "" && !slices.Contains(p.askedFor, forCall) && p.usableCount() == 0
	if !p.withinLimits(now) || (len(p.creds) >= PoolLow && !callAsks) {
		return
	}
	if now.Before(p.next) && !callAsks {
		return
	}
	n := PoolSize - len(p.creds)
	if callAsks {
		n = PoolSize // none of the pool's credentials can be given: a full pool's worth
	}
	if callAsks && record {
		// Remembered for as many calls as the pool remembers given credentials: far more than wait at once. Only
		// a call that waits (Wait) is remembered, so other calls' configurations (an incoming call's) never push
		// a waiting call out.
		if p.askedFor = append(p.askedFor, forCall); len(p.askedFor) > MaxGiven {
			p.askedFor = slices.Delete(p.askedFor, 0, len(p.askedFor)-MaxGiven)
		}
	}
	p.inFlight = true
	p.done = make(chan struct{})
	p.sent = append(p.sent, now)
	ctx, cancel := context.WithTimeout(context.Background(), RequestTime)
	p.cancel = cancel
	done := p.done
	run := func() { p.fetch(ctx, cancel, is, n, now, done) }
	if s != nil {
		s.Go(run) // one of the vault's goroutines (Manager.Go)
	} else {
		go run()
	}
}

// fetch makes one attempt and takes its answer: the URLs, and the credentials up to PoolSize. A failure is not
// audited and creates no feed item; it only sets the wait before the next attempt.
func (p *Pool) fetch(ctx context.Context, cancel context.CancelFunc, is vault.CallsIssuer, count int, at time.Time,
	done chan struct{}) {
	defer close(done)
	defer cancel()
	start := time.Now()
	a, err := is.Credentials(ctx, count)
	// The time of the failure on the vault's clock: the attempt's start plus what it took (monotonic, in whole
	// seconds).
	since := time.Since
	if p.Since != nil {
		since = p.Since
	}
	failedAt := at.Add(since(start).Truncate(time.Second))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.inFlight, p.cancel = false, nil
	if p.closed {
		return // locked meanwhile: nothing is kept
	}
	if err != nil {
		p.lastFetch, p.lastAt = FetchFailed, failedAt
		if errors.Is(err, callswire.ErrResponse) {
			p.lastFetch = FetchRefused
		}
		w := backoffAfter
		if p.failures < len(backoff) {
			w = jittered(backoff[p.failures], p.Jitter)
		}
		p.failures++
		p.next = failedAt.Add(w) // counted from the failure, not the attempt's start
		return
	}
	p.failures, p.next = 0, time.Time{}
	p.lastFetch, p.lastAt = FetchOK, failedAt
	// New TURN URLs: the credentials of the earlier answer are for the earlier servers, and never go out with
	// these.
	if !slices.Equal(p.turn, a.TURN) {
		clear(p.creds)
		p.creds = nil
	}
	// The STUN URLs last learned stay when the issuer cannot be reached; an answer that lists any replaces them
	// (0.100.24: one with none leaves them, so calls_stun stays in force until an answer has listed some).
	if len(a.STUN) > 0 {
		p.stun = a.STUN
	}
	p.turn = a.TURN
	// At most the count asked for, and no username twice (in the answer or the pool): a retire takes out the
	// credential its call went out with by username.
	took := 0
	for _, c := range a.Credentials {
		if took == count || len(p.creds) >= PoolSize {
			break
		}
		if slices.ContainsFunc(p.creds, func(h callswire.Credential) bool { return h.Username == c.Username }) {
			continue
		}
		p.creds = append(p.creds, c)
		took++
	}
}

// jittered is w stretched or shortened by jitter() (default: random), a factor kept within [-0.2, 0.2].
func jittered(w time.Duration, jitter func() float64) time.Duration {
	j := rand.Float64()*0.4 - 0.2
	if jitter != nil {
		j = jitter()
	}
	j = max(-0.2, min(0.2, j))
	return time.Duration(float64(w) * (1 + j))
}

// Servers implements ICESource: one entry with the STUN URLs and, if the pool has a usable credential and TURN
// URLs, one entry with the TURN URLs and that credential. The configuration's exp is the credential's, or
// now + ICETTL without one.
func (p *Pool) Servers(s *vault.Session, callID string, now time.Time) ([]callwire.ICEServer, time.Time, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	exp := now.Add(ICETTL)
	if p.closed {
		return nil, exp, nil
	}
	var out []callwire.ICEServer
	// (0.100.24) The STUN URLs of the last accepted answer that listed any; while none has, calls_stun.
	stun := p.stun
	if len(stun) == 0 {
		stun = p.fallbackSTUN(s)
	}
	if len(stun) > 0 {
		out = append(out, callwire.ICEServer{URLs: slices.Clone(stun)})
	}
	p.beforePick(s, callID, now, false)
	if p.usableCount() == 0 {
		return out, exp, nil
	}
	// The first usable credential: credentials are only appended and taken out, so a call made again gets the
	// one it had while that is still in the pool.
	c := p.creds[0]
	p.give(callID, c.Username)
	out = append(out, callwire.ICEServer{URLs: slices.Clone(p.turn), Username: c.Username, Credential: c.Credential})
	return out, c.Exp, nil
}

// beforePick is what a configuration for callID does before it picks a credential; under mu. (0.100.25) A new call
// that would make the pool remember more than MaxGiven calls makes it forget the oldest first, retiring that call's
// credential, so the configuration never carries a retired credential; before the pool primes, so a retire that
// empties it is an empty pool to this call. (0.100.28) The request it may start is answered after mu is released:
// this configuration never has it.
func (p *Pool) beforePick(s *vault.Session, callID string, now time.Time, record bool) {
	p.usable(now)
	if _, again := p.given[callID]; !again && p.usableCount() > 0 && len(p.givenOrder) >= MaxGiven {
		p.forgetOldest()
	}
	p.primeLocked(s, now, callID, record)
}

// Wait implements ICEWaiter: it does for callID what Servers does before it picks (forgetting the oldest call, a
// request past the waits with no usable credential) and, while the pool has no usable credential and a request is
// in flight, returns the channel closed when that request ends.
func (p *Pool) Wait(s *vault.Session, callID string, now time.Time) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.beforePick(s, callID, now, true)
	if p.usableCount() > 0 || !p.inFlight {
		return nil
	}
	return p.done
}

// give records which credential callID went out with; under mu.
func (p *Pool) give(callID, user string) {
	if p.given == nil {
		p.given = map[string]string{}
	}
	if _, ok := p.given[callID]; !ok {
		p.givenOrder = append(p.givenOrder, callID)
	}
	p.given[callID] = user
}

// forgetOldest forgets the oldest call given a credential and retires that credential now, since a later answer
// to that call could no longer retire it, and a credential a device used must never go to another call; under mu.
func (p *Pool) forgetOldest() {
	if len(p.givenOrder) == 0 {
		return
	}
	oldest := p.givenOrder[0]
	if u, ok := p.given[oldest]; ok {
		p.creds = slices.DeleteFunc(p.creds, func(c callswire.Credential) bool { return c.Username == u })
	}
	delete(p.given, oldest)
	p.givenOrder = p.givenOrder[1:]
}

// Drop implements ICESource: the credential goes as a retired one does.
func (p *Pool) Drop(callID string) { p.Retire(callID) }

// Retire implements ICESource.
func (p *Pool) Retire(callID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, ok := p.given[callID]
	if !ok {
		return
	}
	delete(p.given, callID)
	p.givenOrder = slices.DeleteFunc(p.givenOrder, func(id string) bool { return id == callID })
	p.creds = slices.DeleteFunc(p.creds, func(c callswire.Credential) bool { return c.Username == u })
}
