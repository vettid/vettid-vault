package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/paircode"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Message is one collected relay message.
type Message = relayclient.Message

// Limits are the relay policy values advertised at registration (§1.2).
type Limits = relayclient.Limits

// Relay is everything the vault does on relays, as the holder of its relay
// key. All requests are signed inside the vault (§1.1 decision 5).
type Relay interface {
	// BaseURL is the vault's own relay (the audience of tokens it mints).
	BaseURL() string
	Register(ctx context.Context) (Limits, error)
	// Collector opens a collect session on the vault's mailbox (§12.2).
	Collector(ctx context.Context, websocket bool) (Collector, error)
	// Deposit deposits into a mailbox on any relay.
	Deposit(ctx context.Context, relayURL, mailbox, token string, payload []byte) (string, error)
	Revoke(ctx context.Context, kind, value string) error
	PutClaim(ctx context.Context, data []byte, ttl time.Duration) (string, time.Time, error)
	GetClaim(ctx context.Context, relayURL, claimID string) ([]byte, error)
	DeleteClaim(ctx context.Context, claimID string) error
	// DeleteMailbox deletes the vault's own mailbox and everything in it
	// (RELAY-PROTOCOL 0.5.0 §6.10; idempotent). A relay before 0.5.0
	// answers not_found.
	DeleteMailbox(ctx context.Context) error
	// MintToken mints a deposit token for sub. ownerDevice sets the
	// owner_device claim (RELAY-PROTOCOL 0.9.2 §5.2): only on the tokens
	// the vault mints for its own devices (§7.1, 0.32.0).
	MintToken(sub ed25519.PublicKey, ttl time.Duration, jti string, quota *relayauth.Quota, ownerDevice bool) (string, error)
	MintOpenToken(ttl time.Duration, jti string) (string, error)
	// Blob transfer (RELAY-PROTOCOL §6.8; VAULT-MESSAGING §5.5, §10.5.1).
	// PutBlob uploads to a mailbox on any relay under a deposit token;
	// GetBlob, DeleteBlob and ListBlobs act on the vault's own mailbox.
	PutBlob(ctx context.Context, relayURL, mailbox, token string, data []byte) (id string, expires time.Time, err error)
	GetBlob(ctx context.Context, id string) ([]byte, error)
	DeleteBlob(ctx context.Context, id string) error
	// ListBlobs lists the own mailbox's blobs (RELAY-PROTOCOL 0.9.2
	// POST /v1/blobs); a relay without the list answers not_found.
	ListBlobs(ctx context.Context) (BlobList, error)
}

// RotateAnswer is a rotate's answer as the vault reads it.
type RotateAnswer struct {
	// Mailbox is the successor's mailbox id.
	Mailbox string
	// TokensNotBefore is the tombstone time, as received (not rounded), the
	// relay reported holding for the successor's id (RELAY-PROTOCOL 0.13.0 §6.7, "Marker and field T"):
	// tokens for it with iat before it are refused. Zero when the answer
	// reported none (the marker without the field), reported nothing (no
	// marker: a relay before 0.13.0), or reported what can't be read (as no
	// marker); relayclient's Rotation.Tombstone reads it, rounded up to the
	// whole second.
	TokensNotBefore time.Time
}

// rawTombstone is the tombstone time a rotate answer reported, as received:
// relayclient's Rotation.Tombstone decides whether there is one (the
// marker, a field that parses), and the time is read again without its
// rounding up, so that RELAY-PROTOCOL 0.14.2's bound judges the value
// received (relayKeyCall), not the rounded one. Zero when none.
func rawTombstone(rot relayclient.Rotation) time.Time {
	nb, ok := rot.Tombstone()
	if !ok || nb.IsZero() {
		return time.Time{}
	}
	var s string
	if json.Unmarshal(rot.TokensNotBefore, &s) != nil {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// RelayRotator is what a Relay offers for the vault's own relay-key
// rotation (§3.4 "The order of a relay-key rotation"; RELAY-PROTOCOL §6.1,
// §6.7). Only with Options.RelayKeyRotation; a Relay without it rotates no
// relay key (the rotation's attempt is not made). Each call is one
// attempt: the vault retries on its own schedule.
type RelayRotator interface {
	// Rotate moves the mailbox of this Relay's key to newKey's, in a
	// request signed by this Relay's key; it returns the answer: the new
	// mailbox id and the tombstone it reported for it.
	Rotate(ctx context.Context, newKey ed25519.PrivateKey) (RotateAnswer, error)
	// RegisterCreated registers this Relay's key and reports whether the
	// relay created the mailbox (201) or already had it (200).
	RegisterCreated(ctx context.Context) (Limits, bool, error)
	// WithKey is a Relay on the same relay for another of the vault's own
	// relay keys (a pending one, or an old one kept for deposits).
	WithKey(key ed25519.PrivateKey) Relay
}

// BlobEntry is one blob of the own mailbox's list.
type BlobEntry = relayclient.BlobEntry

// BlobList is the own mailbox's blob list and its storage use.
type BlobList struct {
	Blobs     []BlobEntry
	UsedBytes int64
	MaxBytes  int64
}

// Collector is a collect session: long-poll or WebSocket.
type Collector interface {
	// Next returns the next batch (up to 32 messages), blocking up to the
	// long-poll wait.
	Next(ctx context.Context) ([]Message, error)
	Ack(ctx context.Context, msgID string) error
	Close() error
}

// Relay error codes the runtime acts on (RELAY-PROTOCOL §7.1, VAULT-MESSAGING
// §8.6).
const (
	CodeTokenExpired   = "token_expired"
	CodeTokenRevoked   = "token_revoked"
	CodeTokenInvalid   = "token_invalid"
	CodeTokenUsed      = "token_used"
	CodeMailboxUnknown = "mailbox_unknown"
	CodeClaimUnknown   = "claim_unknown"
	CodeTimestampStale = "timestamp_stale"
	CodeReplayDetected = "replay_detected"
	CodeBlobUnknown    = "blob_unknown"
	CodeQuotaExceeded  = "quota_exceeded"
	CodeNotFound       = "not_found"
)

// RelayQuota returns the quota member of a quota_exceeded error (""
// otherwise, or from a relay before 0.9.2).
func RelayQuota(err error) string { return relayclient.QuotaOf(err) }

// RelayCode returns the relay error code of err, or "".
func RelayCode(err error) string {
	var e *relayclient.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// ClientRelay implements Relay with relayclient. HTTP is the transport
// (injectable: the enclave dials through the parent in phase V3).
type ClientRelay struct {
	base string
	key  ed25519.PrivateKey // its own copy, wiped by Close
	http *http.Client
	now  func() time.Time
	g    *relayGuard  // this relay's calls and its key copy
	fam  *relayFamily // the relays WithKey derives share it: Close closes them all
	// goFn starts its goroutines (the manager's Go, set by track); nil
	// for a plain goroutine.
	goFn func(func())

	mu sync.Mutex
	// clients make relayclient's retries (up to three attempts, each
	// waiting out a retry_after of up to 30 s): only for a call whose
	// context is from withRetries.
	clients map[string]*relayclient.Client
	// onceClients make one attempt a call: every other call. Most relay
	// calls are made with the vault's lock (m.mu) held, and a relay, a
	// peer's too, that answered with waits would otherwise hold that lock
	// for up to a minute a call, the idle lock (idleWatchOnce) with it.
	// Deposits are always one attempt (0.88.7 §8.3, §8.6): the outbox
	// retries with its own backoff, and an in-client retry could hide that
	// an earlier attempt was stored (its answer lost) behind a later
	// attempt's refusal, so that the entry would not be marked as one that
	// may have reached the relay (Tried).
	onceClients map[string]*relayclient.Client
	// doubt: its collect attempts that failed or were not answered
	// (RELAY-PROTOCOL 0.14.3 §6.3), which its http transport records;
	// plain is that http client before it was wrapped (WithKey's relays
	// wrap it for their own key, their own mailbox).
	doubt *collectDoubt
	plain *http.Client
}

// NewClientRelay returns a Relay for the vault whose relay key is key and
// whose mailbox lives at baseURL. httpClient may be nil.
//
// It keeps its own copy of key, so that the vault's wipe of its keys never
// races a request in flight; Close ends the relay's requests and wipes the
// copy.
func NewClientRelay(baseURL string, key ed25519.PrivateKey, httpClient *http.Client, now func() time.Time) *ClientRelay {
	return newClientRelay(baseURL, key, httpClient, now, &relayFamily{})
}

func newClientRelay(baseURL string, key ed25519.PrivateKey, httpClient *http.Client, now func() time.Time, fam *relayFamily) *ClientRelay {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	if now == nil {
		now = time.Now
	}
	own := append(ed25519.PrivateKey(nil), key...)
	g := newRelayGuard(own)
	doubt := newCollectDoubt(now())
	r := &ClientRelay{base: strings.TrimRight(baseURL, "/"), key: own, http: withDoubt(httpClient, doubt, now), now: now, g: g, fam: fam,
		clients: map[string]*relayclient.Client{}, onceClients: map[string]*relayclient.Client{}, doubt: doubt, plain: httpClient}
	g.drop = r.dropKey // set before the family can close it
	fam.add(g)
	return r
}

// dropKey lets go of every reference to the relay's key copy, once its
// guard has wiped the copy and no call is in flight: its own, and its
// clients'. crypto/ed25519 caches each key's expanded form (seed, scalar
// and prefix) for as long as the key's bytes are reachable, so only
// dropping them all makes that copy collectible: a later GC frees it, and
// it is never wiped.
func (r *ClientRelay) dropKey() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.key = nil
	for _, c := range r.clients {
		c.Key = nil
	}
	for _, c := range r.onceClients {
		c.Key = nil
	}
}

// Close ends the requests in flight of the relay and of every relay of its
// family (WithKey's), waits for them up to relayCloseWait, and then wipes
// all their key copies: also if the wait ran out (fail secure), the seed
// alone then. A request that does not end keeps the key's references until
// it returns (relayclient's HTTP timeout bounds that), and with them
// crypto/ed25519's cached expansion of the key (seed, scalar and prefix),
// which nothing can wipe; once it returns they are dropped (dropKey). An
// answer that arrives after Close is not used: the call returns
// ErrRelayClosed. Every later call returns ErrRelayClosed. Close is for
// the end of the vault's keys (zeroize); to drop one relay, use Release.
func (r *ClientRelay) Close() { r.cut()(time.Now().Add(relayCloseWait)) }

// cut is Close in two steps: it refuses new calls and cancels those in
// flight of the whole family now, and returns the wait and wipe, which the
// caller runs later against a deadline of its own (zeroize: one deadline
// for every family, after it has destroyed its other secrets).
func (r *ClientRelay) cut() func(deadline time.Time) {
	gs := r.fam.begin()
	return func(deadline time.Time) {
		for _, g := range gs {
			g.close(deadline)
		}
	}
}

// Release closes this relay alone, as Close does, and wipes its key copy:
// for a key the vault drops while its other relays go on (a pending key
// given up, a recovery's relays rebuilt). The family no longer holds it.
func (r *ClientRelay) Release() {
	r.fam.remove(r.g)
	r.g.close(time.Now().Add(relayCloseWait))
}

// relayCloseWait bounds how long a close waits for the requests in flight
// it has cancelled. Real transports end a cancelled request in
// milliseconds; the bound is for one that does not (the key copy is wiped
// at it anyway), and it is spent under the Manager's lock.
var relayCloseWait = 2 * time.Second

// ErrRelayClosed is returned by a relay call once the relay is closed
// (the vault zeroized).
var ErrRelayClosed = errors.New("vault: relay closed")

// relayFamily is the guards of a ClientRelay and the relays WithKey
// derived from it: close ends them all.
type relayFamily struct {
	mu     sync.Mutex
	guards []*relayGuard
	closed bool
}

func (f *relayFamily) add(g *relayGuard) {
	f.mu.Lock()
	closed := f.closed
	if !closed {
		f.guards = append(f.guards, g)
	}
	f.mu.Unlock()
	if closed {
		g.close(time.Now()) // a relay derived after Close: never usable
	}
}

// begin closes the family: it cancels every guard's calls at once and
// returns the guards, for the caller to wait for against one deadline (the
// bound is one wait, not one per relay). A second begin returns none.
func (f *relayFamily) begin() []*relayGuard {
	f.mu.Lock()
	f.closed = true
	gs := f.guards
	f.guards = nil
	f.mu.Unlock()
	for _, g := range gs {
		g.begin()
	}
	return gs
}

// remove takes a released relay's guard out of the family.
func (f *relayFamily) remove(g *relayGuard) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, x := range f.guards {
		if x == g {
			f.guards = append(f.guards[:i], f.guards[i+1:]...)
			return
		}
	}
}

// relayGuard ties one ClientRelay to its key copy: each call is counted
// and its context cut short by close; close waits for the calls, then
// wipes the copy.
type relayGuard struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	idle     *sync.Cond // signalled as calls end, and when the wait runs out
	inflight int
	closed   bool
	key      ed25519.PrivateKey
	// drop, run once after the wipe with no call in flight (at the wipe, or
	// as the last call left after a close that timed out ends: dropDue),
	// lets go of the key's other references ([ClientRelay.dropKey]). Run
	// without mu.
	drop    func()
	dropDue bool
}

func newRelayGuard(key ed25519.PrivateKey) *relayGuard {
	g := &relayGuard{key: key}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	g.idle = sync.NewCond(&g.mu)
	return g
}

// enter begins a call: ctx, cut short by close, and done, which ends it.
func (g *relayGuard) enter(ctx context.Context) (context.Context, func(), error) {
	g.mu.Lock()
	if g.closed {
		g.mu.Unlock()
		return nil, nil, ErrRelayClosed
	}
	g.inflight++
	g.mu.Unlock()
	c, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(g.ctx, cancel)
	return c, func() {
		stop()
		cancel()
		g.mu.Lock()
		g.inflight--
		g.idle.Broadcast()
		drop := g.takeDrop()
		g.mu.Unlock()
		if drop != nil {
			drop()
		}
	}, nil
}

// takeDrop returns drop once it is due (the key wiped, no call in flight),
// and never again. mu is held.
func (g *relayGuard) takeDrop() func() {
	if !g.dropDue || g.inflight > 0 {
		return nil
	}
	drop := g.drop
	g.drop, g.dropDue = nil, false
	return drop
}

func (g *relayGuard) isClosed() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.closed
}

// begin refuses new calls and cancels those in flight.
func (g *relayGuard) begin() {
	g.mu.Lock()
	g.closed = true
	g.mu.Unlock()
	g.cancel()
}

// close begins, waits for the calls in flight until deadline, and wipes
// the key whether or not they ended. It reports whether they all ended. A
// second close does nothing.
func (g *relayGuard) close(deadline time.Time) bool {
	g.begin()
	g.mu.Lock()
	if g.key == nil {
		g.mu.Unlock()
		return true // already wiped
	}
	g.mu.Unlock()
	timedOut := false
	t := time.AfterFunc(time.Until(deadline), func() {
		g.mu.Lock()
		timedOut = true
		g.idle.Broadcast()
		g.mu.Unlock()
	})
	defer t.Stop()
	var drop func()
	defer func() { // after the unlock below
		if drop != nil {
			drop()
		}
	}()
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.inflight > 0 && !timedOut {
		g.idle.Wait()
	}
	if g.key == nil {
		return true // a concurrent close wiped it
	}
	if g.inflight == 0 {
		suite.Wipe(g.key)
	} else {
		// The timeout path: a call that ignored its cancel may still be
		// signing with the copy. Only the seed is wiped. Ed25519 signing
		// reads the seed and the public half separately and does not check
		// one against the other, so a real seed read with a zeroed public
		// half would sign with the true scalar under a wrong public key,
		// and two such signatures over one message give the scalar away.
		// With the public half (public) left, a torn read gives a seed, and
		// so a scalar and nonce, unrelated to the real ones: nothing leaks.
		// The call's answer is dropped (ErrRelayClosed).
		suite.Wipe(g.key[:ed25519.SeedSize])
	}
	g.key = nil
	g.dropDue = true
	drop = g.takeDrop() // or as the last call in flight ends
	if testRelayClosedHook != nil {
		testRelayClosedHook(g.inflight == 0)
	}
	return g.inflight == 0
}

// testRelayClosedHook, set only by tests, learns whether a relay's close
// saw every call end before it wiped.
var testRelayClosedHook func(allEnded bool)

// guarded runs a call of r under its guard: ctx is cut short by Close, and
// a result that arrives after Close is not used (ErrRelayClosed), since the
// key it was made with may be wiped.
func guarded[T any](r *ClientRelay, ctx context.Context, f func(context.Context) (T, error)) (T, error) {
	var zero T
	c, done, err := r.g.enter(ctx)
	if err != nil {
		return zero, err
	}
	defer done()
	v, err := f(c)
	if r.g.isClosed() {
		return zero, ErrRelayClosed
	}
	return v, err
}

// guardedErr is guarded for a call with no result.
func guardedErr(r *ClientRelay, ctx context.Context, f func(context.Context) error) error {
	_, err := guarded(r, ctx, func(c context.Context) (struct{}, error) { return struct{}{}, f(c) })
	return err
}

func (r *ClientRelay) client(url string) *relayclient.Client {
	url = strings.TrimRight(url, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.clients[url]
	if !ok {
		c = relayclient.New(url, r.key)
		c.HTTP, c.Now = r.http, r.now
		r.clients[url] = c
	}
	return c
}

// onceClient is client with one attempt per call.
func (r *ClientRelay) onceClient(url string) *relayclient.Client {
	url = strings.TrimRight(url, "/")
	r.mu.Lock()
	defer r.mu.Unlock()
	c, ok := r.onceClients[url]
	if !ok {
		c = relayclient.New(url, r.key)
		c.HTTP, c.Now, c.MaxAttempts = r.http, r.now, 1
		r.onceClients[url] = c
	}
	return c
}

// pick is the client for a call with context ctx at url: relayclient's
// retries only for a context from withRetries, else one attempt.
func (r *ClientRelay) pick(ctx context.Context, url string) *relayclient.Client {
	if ctx.Value(retriesKey{}) != nil {
		return r.client(url)
	}
	return r.onceClient(url)
}

// retriesKey marks a context whose relay calls may retry (withRetries).
type retriesKey struct{}

// withRetries is ctx for relay calls made without the vault's lock (m.mu)
// held, which may make relayclient's retries and wait out its short
// retry_after. Any other call makes one attempt (onceClients): the caller
// retries, by its outbox, its requester or its next pass. Mark only a
// context local to the call: one passed on into code that takes m.mu would
// bring the waits back under the lock. One exception holds the lock: a
// deletion's current and pending mailboxes (deleteMailbox) retry under m.mu,
// at the vault's own relay and within step 2's bound (step2For), since the
// vault locks once it ends and no idle lock waits behind it.
func withRetries(ctx context.Context) context.Context {
	return context.WithValue(ctx, retriesKey{}, true)
}

func (r *ClientRelay) BaseURL() string { return r.base }

func (r *ClientRelay) Register(ctx context.Context) (Limits, error) {
	reg, err := guarded(r, ctx, func(c context.Context) (relayclient.Registration, error) { return r.pick(c, r.base).Register(c) })
	return normalLimits(reg.Limits), err
}

// maxLimitSeconds bounds each of the relay's limits in seconds: the
// relay's own largest (RELAY_MAX_TOKEN_LIFETIME's hard limit, 100 years;
// a vault's message TTL is at most 14 days), so no real limit is cut. As
// a time.Duration it is about 3.2e18 ns, so a site may double it and add
// a margin without overflowing.
const maxLimitSeconds int64 = 100 * 365 * 24 * 60 * 60

// maxMessageTTLSeconds is the most of a relay's message_ttl_seconds the vault
// relies on: 14 days, which RELAY-PROTOCOL §6.1 promises for a relay that
// serves vaults (VAULT-MESSAGING §8.3 case 6, §3.4.2 RK14; owner decision a,
// GC #27485). A non-conforming relay's longer TTL is taken as 14 days, so it
// cannot make the vault keep a stale connection's messages, hold the unlock's
// drain or prune nothing for longer.
const maxMessageTTLSeconds int64 = 14 * 24 * 60 * 60

// normalLimits keeps the relay's true-only flags (reports_tombstones,
// pair_codes) as true or absent, never as the relay sent them: the limits
// are kept in memory and in the stored state (PendingRelay.Limits), and a
// relay's answer may be as large as its body. Each limit in seconds is
// kept between 0 (a negative one counts as absent) and maxLimitSeconds,
// so every site that makes a time.Duration of one can trust it; the message
// TTL at most maxMessageTTLSeconds.
func normalLimits(l Limits) Limits {
	flag := func(raw json.RawMessage) json.RawMessage {
		var b bool
		if json.Unmarshal(raw, &b) == nil && b {
			return json.RawMessage("true")
		}
		return nil
	}
	l.ReportsTombstones, l.PairCodes = flag(l.ReportsTombstones), flag(l.PairCodes)
	secs := func(v int64) int64 { return min(max(v, 0), maxLimitSeconds) }
	l.MessageTTLSeconds = min(secs(l.MessageTTLSeconds), maxMessageTTLSeconds)
	l.VisibilityTimeoutSeconds = secs(l.VisibilityTimeoutSeconds)
	l.MaxTokenLifetimeSeconds = secs(l.MaxTokenLifetimeSeconds)
	l.OpenTokenMaxLifetimeSeconds = secs(l.OpenTokenMaxLifetimeSeconds)
	l.ClaimTTLSeconds = secs(l.ClaimTTLSeconds)
	if l.BlobTTLSeconds != nil {
		v := secs(*l.BlobTTLSeconds)
		l.BlobTTLSeconds = &v
	}
	return l
}

// once is the client for one attempt (RelayRotator).
func (r *ClientRelay) once() *relayclient.Client {
	c := relayclient.New(r.base, r.key)
	c.HTTP, c.Now, c.MaxAttempts = r.http, r.now, 1
	return c
}

func (r *ClientRelay) Rotate(ctx context.Context, newKey ed25519.PrivateKey) (RotateAnswer, error) {
	return guarded(r, ctx, func(c context.Context) (RotateAnswer, error) {
		rot, err := r.once().Rotate(c, newKey)
		return RotateAnswer{Mailbox: rot.MailboxID, TokensNotBefore: rawTombstone(rot)}, err
	})
}

func (r *ClientRelay) RegisterCreated(ctx context.Context) (Limits, bool, error) {
	reg, err := guarded(r, ctx, func(c context.Context) (relayclient.Registration, error) { return r.once().Register(c) })
	return normalLimits(reg.Limits), reg.Created, err
}

// WithKey is a relay for another of the vault's relay keys, of r's family:
// Close on any of them closes them all, Release only the one.
func (r *ClientRelay) WithKey(key ed25519.PrivateKey) Relay {
	return newClientRelay(r.base, key, r.plain, r.now, r.fam)
}

func (r *ClientRelay) Deposit(ctx context.Context, relayURL, mailbox, token string, payload []byte) (string, error) {
	return guarded(r, ctx, func(c context.Context) (string, error) {
		return r.onceClient(relayURL).Deposit(c, mailbox, token, payload) // always one attempt (onceClients)
	})
}

func (r *ClientRelay) Revoke(ctx context.Context, kind, value string) error {
	return guardedErr(r, ctx, func(c context.Context) error {
		return r.pick(c, r.base).Revoke(c, relayclient.Revocation{Kind: kind, Value: value})
	})
}

func (r *ClientRelay) PutClaim(ctx context.Context, data []byte, ttl time.Duration) (string, time.Time, error) {
	type claim struct {
		id  string
		exp time.Time
	}
	v, err := guarded(r, ctx, func(c context.Context) (claim, error) {
		id, exp, err := r.pick(c, r.base).PutClaim(c, data, ttl)
		return claim{id, exp}, err
	})
	return v.id, v.exp, err
}

func (r *ClientRelay) GetClaim(ctx context.Context, relayURL, claimID string) ([]byte, error) {
	return guarded(r, ctx, func(c context.Context) ([]byte, error) { return r.pick(c, relayURL).GetClaim(c, claimID) })
}

func (r *ClientRelay) DeleteClaim(ctx context.Context, claimID string) error {
	return guardedErr(r, ctx, func(c context.Context) error { return r.pick(c, r.base).DeleteClaim(c, claimID) })
}

func (r *ClientRelay) DeleteMailbox(ctx context.Context) error {
	return guardedErr(r, ctx, func(c context.Context) error { return r.pick(c, r.base).DeleteMailbox(c) })
}

func (r *ClientRelay) MintToken(sub ed25519.PublicKey, ttl time.Duration, jti string, quota *relayauth.Quota, ownerDevice bool) (string, error) {
	return guarded(r, context.Background(), func(context.Context) (string, error) {
		return r.client(r.base).MintToken(relayauth.EncodeKey(sub), r.base, relayclient.TokenOptions{TTL: ttl, JTI: jti, Quota: quota, OwnerDevice: ownerDevice})
	})
}

func (r *ClientRelay) PutBlob(ctx context.Context, relayURL, mailbox, token string, data []byte) (string, time.Time, error) {
	type put struct {
		id  string
		exp time.Time
	}
	v, err := guarded(r, ctx, func(c context.Context) (put, error) {
		id, exp, err := r.pick(c, relayURL).PutBlob(c, mailbox, token, data)
		return put{id, exp}, err
	})
	return v.id, v.exp, err
}

func (r *ClientRelay) GetBlob(ctx context.Context, id string) ([]byte, error) {
	return guarded(r, ctx, func(c context.Context) ([]byte, error) { return r.pick(c, r.base).GetBlob(c, id) })
}

func (r *ClientRelay) DeleteBlob(ctx context.Context, id string) error {
	return guardedErr(r, ctx, func(c context.Context) error { return r.pick(c, r.base).DeleteBlob(c, id) })
}

// maxBlobPages bounds a listing (500 a page): a mailbox's blobs are bounded
// by the relay's per-sender counts; this only stops a relay that never
// ends its list.
const maxBlobPages = 64

func (r *ClientRelay) ListBlobs(ctx context.Context) (BlobList, error) {
	return guarded(r, ctx, r.listBlobs)
}

func (r *ClientRelay) listBlobs(ctx context.Context) (BlobList, error) {
	c := r.pick(ctx, r.base)
	var out BlobList
	after := ""
	for range maxBlobPages {
		p, err := c.ListBlobs(ctx, after, 500)
		if err != nil {
			return BlobList{}, err
		}
		out.Blobs = append(out.Blobs, p.Blobs...)
		out.UsedBytes, out.MaxBytes = p.UsedBytes, p.MaxBytes
		if p.Next == "" || p.Next == after {
			return out, nil
		}
		after = p.Next
	}
	return out, nil
}

func (r *ClientRelay) MintOpenToken(ttl time.Duration, jti string) (string, error) {
	return guarded(r, context.Background(), func(context.Context) (string, error) {
		return r.client(r.base).MintOpenToken(r.base, ttl, jti)
	})
}

// MaxBatch is the collect batch size (§8.3).
const MaxBatch = 32

// LongPollWait is the longest long-poll wait (§12.2). Each poll asks for a
// random whole number of seconds from LongPollWait - LongPollSpread up to
// it: vaults the relay answered in the same instant (it does when a relay
// task stops) would otherwise poll in step from then on
// (VAULT-RELAY-SCALING §4.2).
const (
	LongPollWait   = 25 * time.Second
	LongPollSpread = 5 * time.Second
)

func (r *ClientRelay) Collector(ctx context.Context, websocket bool) (Collector, error) {
	if !websocket {
		return &pollCollector{r: r, c: r.client(r.base), once: r.onceClient(r.base), wait: LongPollWait, spread: LongPollSpread}, nil
	}
	// Only the stream's opening is signed; its messages and acks are not.
	// It is opened with the vault's lock held (getCollector): one attempt
	// unless ctx says otherwise (pick).
	s, err := guarded(r, ctx, r.pick(ctx, r.base).OpenStream)
	if err != nil {
		// RELAY-PROTOCOL 0.14.3 §6.3: an open that failed may have been
		// taken by the relay, and a session leases: an uncertain attempt,
		// with the longest wait.
		if RelayCode(err) == "" {
			r.doubt.noteUnanswered(r.now(), LongPollWait)
		} else {
			r.doubt.note(r.now(), LongPollWait)
		}
		return nil, err
	}
	return r.newWSCollector(s), nil
}

// newWSCollector is the collector on stream s: its reader runs through
// r's goFn (the manager's Go, set by track).
func (r *ClientRelay) newWSCollector(s *relayclient.Stream) *wsCollector {
	return &wsCollector{s: s, goFn: r.goFn, r: r}
}

// NewPollCollector returns a long-poll collector with a custom wait (tests
// use short waits).
func (r *ClientRelay) NewPollCollector(wait time.Duration) Collector {
	return &pollCollector{r: r, c: r.client(r.base), once: r.onceClient(r.base), wait: wait}
}

type pollCollector struct {
	r *ClientRelay // its calls run under r's guard: Close ends a long poll
	// c makes relayclient's retries, for the collect, which Step makes
	// without the vault's lock; once makes one attempt, for the acks,
	// which a batch's processing makes with it held.
	c, once *relayclient.Client
	wait    time.Duration
	spread  time.Duration // 0: every poll waits the same
	// oneAttempt: the collect too makes one attempt, so that its start is
	// that attempt's (a part of a collector of several mailboxes, which
	// judges a held message's exp at its collect's start, §3.4.1; its own
	// rounds retry).
	oneAttempt bool
	// vis, wantFrom: the visibility timeout a short batch is judged with,
	// and from when a drain point is wanted (armProof); lastProof: the
	// start of the latest collect that proved the mailbox drained; probe:
	// the next collect asks with wait=0 (RELAY-PROTOCOL 0.14.3 §6.3).
	// lastProbe: the start of the latest collect asked with wait=0 for a
	// proof (one that failed or proved nothing counts); need: the vault
	// waits for a proof of this mailbox (Manager.noteProofWanted), so one
	// is asked for proofSoon after the latest, not proofEvery.
	vis                            time.Duration
	wantFrom, lastProof, lastProbe time.Time
	probe                          bool
	need                           atomic.Bool
	// start, short: the last collect (Next's caller reads them after it);
	// short only for one that proves its mailbox drained.
	start time.Time
	short bool
}

// collectReporter is a collector that says when its last collect started
// and whether it was a long-poll collect that proves its mailbox drained:
// it returned fewer than max, and (a pollCollector) the relay looked
// after every lease an uncertain attempt may have taken had ended
// (RELAY-PROTOCOL 0.14.3 §6.3). A stream's never is. A collector without
// this report (there is none in the product: tests' collectors only) is
// judged by its batch's length alone.
type collectReporter interface {
	lastCollect() (start time.Time, short bool)
}

func (p *pollCollector) Next(ctx context.Context) ([]Message, error) {
	start := p.r.now()
	cl := p.c
	if p.oneAttempt {
		cl = p.once
	}
	wait := pollWait(p.wait, p.spread)
	if p.probe {
		wait, p.lastProbe = 0, start
	}
	msgs, err := guarded(p.r, ctx, func(c context.Context) ([]Message, error) {
		return cl.Collect(c, wait, MaxBatch)
	})
	now := p.r.now()
	if err != nil {
		// A body never read, or cut off (the transport saw the rest); with
		// no status at all, it may still reach the relay later.
		if RelayCode(err) == "" {
			p.r.doubt.noteUnanswered(now, wait)
		} else {
			p.r.doubt.note(now, wait)
		}
	}
	// A failed collect is no drain point (0.100.6 §12.2), nor a short one
	// that may be short without what an uncertain attempt leased, nor an
	// empty answer to a waiting collect, which may rest on an earlier look
	// (RELAY-PROTOCOL 0.14.3 §6.3).
	from := p.r.doubt.proofFrom(max(p.vis, RuleTVisibility))
	short := err == nil && len(msgs) < MaxBatch
	proof := short && !start.Before(from) && (len(msgs) > 0 || wait == 0)
	p.start, p.short, p.probe = start, proof, false
	if proof {
		p.lastProof = start
	} else if short && len(msgs) == 0 && wait > 0 && !now.Before(from) && p.wantProof(now) {
		p.probe = true // the next collect looks now
	}
	return msgs, err
}

// wantProof: whether a collect with wait=0 is due after an empty answer
// at now. At most one every proofSoon: while none has proved the mailbox
// drained since the unlock's drain wants one (from wantFrom), or while
// the vault waits for a proof (need); otherwise one every proofEvery. A
// probe that failed or proved nothing counts as one.
func (p *pollCollector) wantProof(now time.Time) bool {
	last := p.lastProof
	if p.lastProbe.After(last) {
		last = p.lastProbe
	}
	every := proofEvery
	switch drainWaits := p.lastProof.IsZero() || p.lastProof.Before(p.wantFrom); {
	case p.need.Load():
		every = proofSoon // something waits for a proof, the drain's 180 s or not
	case drainWaits && now.Before(p.wantFrom):
		return false
	case drainWaits:
		every = proofSoon
	}
	return last.IsZero() || now.Sub(last) >= every
}

// lastCollect: when the last long-poll collect started, and whether it
// proved its mailbox drained (0.100.6 §12.2 "A mailbox's drain point";
// RELAY-PROTOCOL 0.14.3 §6.3).
func (p *pollCollector) lastCollect() (time.Time, bool) { return p.start, p.short }

// pollWait is one poll's wait: whole seconds, evenly from wait - spread
// to wait (not secret: math/rand).
func pollWait(wait, spread time.Duration) time.Duration {
	if spread < time.Second {
		return wait
	}
	return wait - time.Duration(rand.Int64N(int64(spread/time.Second)+1))*time.Second
}
func (p *pollCollector) Ack(ctx context.Context, id string) error {
	return guardedErr(p.r, ctx, func(c context.Context) error { return p.once.Ack(c, id) })
}
func (p *pollCollector) Close() error { return nil }

// wsCollector gathers pushed messages into batches: it blocks for the
// first, then takes whatever else arrives within a short window.
type wsCollector struct {
	s *relayclient.Stream
	// r: its relay, whose doubt its close adds to (the frames it leased
	// and never gave, RELAY-PROTOCOL 0.14.3 §6.4 as §6.3).
	r    *ClientRelay
	goFn func(func()) // nil: a plain goroutine
	mu   sync.Mutex
	next chan wsItem
	once sync.Once
}

type wsItem struct {
	m   Message
	err error
}

func (w *wsCollector) start(ctx context.Context) {
	w.once.Do(func() {
		w.next = make(chan wsItem, MaxBatch)
		read := func() {
			for {
				m, err := w.s.Next(context.Background())
				w.next <- wsItem{m, err}
				if err != nil {
					close(w.next)
					return
				}
			}
		}
		if w.goFn != nil {
			w.goFn(read)
		} else {
			go read()
		}
	})
}

var errStreamClosed = errors.New("vault: collect stream closed")

const wsBatchWindow = 50 * time.Millisecond

func (w *wsCollector) Next(ctx context.Context) ([]Message, error) {
	w.start(ctx)
	var batch []Message
	select {
	case it, ok := <-w.next:
		if !ok {
			return nil, errStreamClosed
		}
		if it.err != nil {
			return nil, it.err
		}
		batch = append(batch, it.m)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(LongPollWait):
		return nil, nil
	}
	timer := time.NewTimer(wsBatchWindow)
	defer timer.Stop()
	for len(batch) < MaxBatch {
		select {
		case it, ok := <-w.next:
			if !ok || it.err != nil {
				return batch, nil
			}
			batch = append(batch, it.m)
		case <-timer.C:
			return batch, nil
		}
	}
	return batch, nil
}

// lastCollect: a stream's batch ends on a time window, never showing a
// short collect (0.100.6 §12.2).
func (w *wsCollector) lastCollect() (time.Time, bool) { return time.Time{}, false }

func (w *wsCollector) Ack(ctx context.Context, id string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.s.Ack(ctx, id)
}

func (w *wsCollector) Close() error {
	if w.r != nil {
		w.r.doubt.noteUnanswered(w.r.now(), LongPollWait) // what it leased and never gave counts as an attempt not answered
	}
	if w.s == nil {
		return nil
	}
	return w.s.Close()
}

// noLimits reports whether l holds no relay limits yet (none read at
// registration). Limits holds raw JSON members, so it is compared deeply.
func noLimits(l Limits) bool { return reflect.DeepEqual(l, Limits{}) }

// The code claim calls (RELAY-PROTOCOL 0.14.0 §6.9.1; PairCodeRelay): on
// the vault's own relay, signed by its key (the salts read is not), each
// one attempt (they are made with the vault's lock held).

func (r *ClientRelay) PairCodeSalts(ctx context.Context) ([]paircode.Salt, error) {
	return guarded(r, ctx, func(c context.Context) ([]paircode.Salt, error) {
		got, err := r.pick(c, r.base).PairCodeSalts(c)
		if err != nil {
			return nil, err
		}
		out := make([]paircode.Salt, len(got))
		for i, s := range got {
			out[i] = paircode.Salt{SaltID: s.SaltID, Epoch: s.Epoch, Nonce: s.Nonce}
		}
		return out, nil
	})
}

func (r *ClientRelay) PutPairCode(ctx context.Context, claimID, saltID string, tag, salt, blob []byte) (time.Time, error) {
	return guarded(r, ctx, func(c context.Context) (time.Time, error) {
		return r.pick(c, r.base).PutPairCode(c, claimID, relayclient.PairCodePut{SaltID: saltID, Tag: tag, Salt: salt, Blob: blob})
	})
}

func (r *ClientRelay) DeletePairCode(ctx context.Context, claimID string) error {
	return guardedErr(r, ctx, func(c context.Context) error { return r.pick(c, r.base).DeletePairCode(c, claimID) })
}

var _ PairCodeRelay = (*ClientRelay)(nil)
