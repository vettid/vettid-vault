// Package vault is the vault runtime (VAULT-PLAN phase V2): one Manager
// per unlocked vault (decision D4) that holds the DEK-encrypted state,
// collects from the vault's mailbox, routes every message by sender,
// recipient kid and the session that decrypts it (§13.6), runs the
// handshakes (§6), the delivery rules (§8) and the token registry (§7),
// and dispatches to feature handlers by inner `type` (§10).
//
// Nothing in this package logs. Errors are sentinels or carry only
// non-secret context.
package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/vettid/vettid-vault/vault/counter"
	"github.com/vettid/vettid-vault/vms/recovery"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Errors.
var (
	ErrLocked     = errors.New("vault: locked")
	ErrSplitBrain = errors.New("vault: newer state written by another instance; locked")
	ErrBadPIN     = errors.New("vault: bad PIN")
	ErrBackoff    = errors.New("vault: unlock backoff in effect")
	ErrRollback   = errors.New("vault: state rollback detected")
	ErrHeader     = errors.New("vault: sealed header invalid")
	ErrState      = errors.New("vault: state invalid")
	ErrExists     = errors.New("vault: vault exists")
	ErrMissing    = errors.New("vault: vault missing")
	ErrCrash      = errors.New("vault: simulated crash")
	ErrRelease    = errors.New("vault: sealed to another release")
	// ErrStateUnsupported: a state without messaging_release 29 or more
	// (R29-U1, §6.3.1 "No upgrade").
	ErrStateUnsupported = errors.New("vault: state from before release 29")
	// ErrStateUnreadable: a feature others call directly could not read its
	// part of the state (§3.3, 0.88.17).
	ErrStateUnreadable = errors.New("vault: a required feature's state does not read")
)

// Options configure a Manager.
type Options struct {
	Store  store.Store
	Sealer Sealer
	// StateLimit replaces StateLimit (§7.5) when above 0 (tests).
	StateLimit int
	// StateCeiling replaces the ceiling C (§7.5) when above 0 (tests).
	StateCeiling int
	// StateMargin replaces the margin M (§7.5) when above 0 (tests).
	StateMargin int
	// StateBand replaces the own work's bound U (§7.5) when above 0 (tests).
	StateBand int
	// StateCopies replaces the copies' term (§7.5) when above 0 (tests).
	StateCopies int
	// StateEvidence replaces the evidence term (§7.5) when above 0 (tests).
	StateEvidence int
	// StateAudit replaces the audit log's term (§7.5) when above 0 (tests).
	StateAudit int
	// StateLinks replaces the link term (§7.5) when above 0 (tests).
	StateLinks int
	// Relay, if nil, is a ClientRelay built from the state's relay URL and
	// key with HTTP as transport.
	Relay func(baseURL string, key ed25519.PrivateKey) Relay
	HTTP  *http.Client
	Now   func() time.Time
	// WebSocket selects WebSocket collect instead of long-poll (§12.2).
	WebSocket bool
	// PollWait overrides the long-poll wait (tests).
	PollWait time.Duration
	// Features are the feature handlers (§10). Core types are built in.
	Features []Feature
	// ConnectionStandingTTL caps the lifetime of standing tokens issued to
	// connections below the 30-day default (tests use it to exercise
	// expiry and reconnects).
	ConnectionStandingTTL time.Duration
	Hooks                 Hooks
	// Release is the running release (§11.10); the header this manager
	// reads and writes is the one sealed to it, through Sealer.
	Release Release
	// DeviceAttest verifies an app's device_attest at pairing (§6.7,
	// §11.7) against the challenge and returns the binding. If nil, apps
	// pair without a binding and cannot unlock over the alternate channel
	// (development).
	DeviceAttest func(d *altchan.DeviceAttest, challenge [32]byte, now time.Time) (json.RawMessage, error)
	// Lifecycle receives lifecycle events for the parent (§11.5).
	Lifecycle func(LifecycleEvent)
	// OnPanic, if set, is told of a panic in one of the vault's own
	// goroutines (Manager.Go) or in a request (Manager.Fail), once it is
	// recorded and while the zeroize runs; a vault process logs it and ends
	// as an error.
	OnPanic func(*PanicError)
	// OwnerCheckClock, if set, is the clock the daily owner check compares
	// (§3.6; tests move it past a deadline while messages keep the real
	// time). Nil: Now.
	OwnerCheckClock func() time.Time
	// IdleMonotonic, if set, is the monotonic clock the idle lock's time
	// advances on at least (§3.6.8, idleNow): the time since some fixed
	// point. Nil: Go's monotonic reading since the Manager was made. For
	// tests.
	IdleMonotonic func() time.Duration
	// IdleWatchEvery is how often Run's own timer looks at the idle lock
	// beside the collect loop (§3.6.8; 0: IdleWatchDefault). For tests.
	IdleWatchEvery time.Duration
	// KeyRand, if set, draws the seeds of a key rotation (tests: a draw that
	// fails is a rotation that cannot be made, §11.14.10 "Failure").
	KeyRand func(n int) ([]byte, error)
	// AskRand, if set, draws the delay of a suppressed ask's neutral
	// answer (§10.4.1): a uniform value in [0, n). Nil: crypto/rand.
	AskRand func(n int64) int64
	// AndroidSigners are the Android signers the running release pins,
	// with their classes (0.27.0, §11.7.1): what the vault reports for
	// its signer binding. The enclave decides what is pinned; this is
	// for naming.
	AndroidSigners []SignerPin
	// Push is the channel's push gateway (0.24.0, §14); nil: the release
	// has none and push.register is answered unavailable.
	Push PushGateway
	// Calls is the channel's calling-service issuer (VAULT-MESSAGING §10.10 "Servers and credentials"); nil: the
	// release has none, and every call's ICE configuration has an empty server list.
	Calls CallsIssuer
	// CallsSTUN are the channel's STUN URLs for a call's ICE configuration while no issuer answer since the unlock
	// has given any (VAULT-MESSAGING 0.100.24 §10.10, the release constant calls_stun); nil without them.
	CallsSTUN []string
	// PushTiming overrides the wake rules' numbers (tests).
	PushTiming *PushTiming
	// Transfers is the instance's admission of blob transfers (the
	// supervisor's, by memory, §10.5.1); nil: only the vault's own limit
	// of attwire.VaultTransfers.
	Transfers TransferGate
	// AttachTick overrides the attachment runner's period (tests).
	AttachTick time.Duration
	// AttachClock, if set, is the clock of the attachment windows and
	// backoffs (§10.5.1; tests move it while messages keep the real time).
	AttachClock func() time.Time
	// AttachLimits, if set, replaces release A's attachment limits (tests).
	AttachLimits *AttachLimits
	// Counter is the recovery attempt counter's bucket (0.33.0, release
	// R, §11.14.4); nil: unreachable. HeavyPermit takes the supervisor's
	// permit for the recovery wrap's heavy derivation and returns its
	// release (§11.14.3); nil: always given (development, tests).
	Counter counter.Bucket
	// A refusal (ok false) with a non-nil release (NoRoom) is one for lack
	// of memory: busy at once; with a nil one, another holds the permit
	// and the vault may wait a little.
	HeavyPermit func(ctx context.Context) (release func(), ok bool)
	// CodePermit takes the supervisor's permit for a code pairing's two
	// 256 MiB derivations (0.94.0 §6.7.2), refused while an unlock is in
	// flight (unlocks go first) or without room; nil: always given.
	CodePermit func(ctx context.Context) (release func(), ok bool)
	// RecoveryWaitUnit and RecoveryQuiet are the release constants
	// recovery_wait_unit_seconds and recovery_quiet_seconds (§11.10.8);
	// zero: 24 h and 72 h.
	RecoveryWaitUnit time.Duration
	RecoveryQuiet    time.Duration
	// RecoveryCounterLock is the counter's lock period of token, success
	// and close records, the measured channel's (releasecfg.CounterLock,
	// VAULT-MESSAGING 0.33.2 §11.14.4: staging a day, production 100
	// years); zero: 100 years.
	RecoveryCounterLock time.Duration
	// RecoveryNotOffered is the inverse of the measured release
	// constant recovery_offered (§11.14.13); it only drops
	// recovery_offered from a transfer bundle's capabilities (§11.10.9).
	// Zero: offered (development, tests).
	RecoveryNotOffered bool
	// TimeScale is the running release's time scale (VAULT-MESSAGING
	// 0.43.0 §11.10.8, STAGING-TIME-SCALE): the enclave's measured value,
	// 1 outside staging and development (releasecfg.Config.TimeScale).
	// It divides the waits of timescale.go when each starts, and is
	// reported in vault.status and a transfer bundle. Zero: 1.
	TimeScale uint64
	// MarkDeleting asks the parent to record a deletion whose marking
	// flush is stored (0.51.0, §12.5 "Mark at the host",
	// VAULT-HOST-PROTOCOL §5.6) and returns nil on its ok; the vault
	// retries it for 2 minutes and delivers nothing of step 2 before.
	// Nil fails closed: the deletion is never recorded and the vault ends
	// locked. NoHostMark is the explicit choice of a vault without a host
	// (development, tests).
	MarkDeleting func(ctx context.Context, vaultID string) error
	// DeleteRetry overrides a deletion's retry schedules (tests).
	DeleteRetry *DeleteRetry
	// ConfirmAppKey asks the parent to confirm that the vault row names an
	// app key the vault is about to adopt (an enrollment, a transfer, a
	// recovery, a key rotation) as app_key_next, or as app_key at
	// enrollment; nil only on the parent's ok. The vault retries it with
	// backoff and writes no header that names the key before it (see
	// appkeyconfirm.go). Nil fails closed; NoHostAppKey is the explicit
	// choice of a vault without a host (development, tests).
	ConfirmAppKey func(ctx context.Context, c AppKeyConfirm) error
	// AppKeyRetry overrides the confirmation's retry schedule (tests).
	AppKeyRetry *AppKeyRetry
	// RelayKeyRotation turns on the receiving side of relay-key rotation
	// between vaults that is built so far (VAULT-MESSAGING 0.90.4 §3.4.1,
	// §3.4.2): a peer's earlier relay keys and their cut-offs, Table A's
	// rows for them, rule C for relay links with the relay fork, RK12,
	// rule U and rule T, RK2, RK5 and RK6. Off (the default) the vault behaves exactly as without it. No
	// release turns it on before the whole of §3.4.2 is built (RK0: the
	// vault does not advertise relay_follow).
	RelayKeyRotation bool
	// RelayKeyRotationUnfinished must be set with RelayKeyRotation, or no
	// vault is made or opened (ErrRelayKeyRotationUnfinished): tests and
	// the harness only, until the rest of §3.4.2 is built. Both
	// relay.address.update and relay.mailbox.closed are now sent, and RK14
	// step 2's dedupe (76 days) is kept (relays9.go). Still owed before the
	// switch-on:
	//   - the spec-gap erratum (GC #21857): a re-deposit burst over P's
	//     per-peer limit, and Q's kept msg_id against P's.
	//   - the rest of the plan (#9441): the harness mode, the model, the
	//     switch-on itself (relay_follow advertised).
	RelayKeyRotationUnfinished bool

	// PiecesTestConn (VAULT-MESSAGING 0.102 §7.6, card GC #39889), if set,
	// is the connection (or comma-separated connections) whose new
	// messages go into conversation pieces: the store side being proved before anything is moved. No
	// release build sets it (TestPiecesSwitchOffInReleaseBuilds), and no
	// release reads what it writes.
	PiecesTestConn string
}

// ErrRelayKeyRotationUnfinished refuses Options.RelayKeyRotation without
// Options.RelayKeyRotationUnfinished.
var ErrRelayKeyRotationUnfinished = errors.New("vault: relay-key rotation is unfinished: tests and harness only")

// relayRotationRefused reports Options that turn the switch on without the
// test-only companion.
func (o *Options) relayRotationRefused() bool {
	return o.RelayKeyRotation && !o.RelayKeyRotationUnfinished
}

// LifecycleEvent is reported to the parent, which writes it to the vault
// table (§11.5). It is advisory and holds no secrets.
type LifecycleEvent struct {
	Event        string // enrolled, unlocked, locked, moved, app_key, ...
	VaultID      string
	Release      string // moved: the target release; otherwise the running one
	VaultVersion string // the release that reports
	StateVersion int
	// AppKey and AppKeySeq are the vault's current app key (SPKI DER) and
	// its change count (0.15.0, §11.5): on enrolled, unlocked, locked and
	// app_key; nil and 0 for a vault without one.
	AppKey    []byte
	AppKeySeq uint64
	// CredentialBackup is the vault's backup bit (0.16.0, §11.5): on
	// enrolled, unlocked, locked and credential_backup; nil when not
	// reported.
	CredentialBackup *bool
	// Name is the name request of account_name (0.18.0, §11.5); nil on
	// every other event.
	Name *NameChange
	// Release R (§11.5, §11.14.2): Next says on unlocked and locked whether
	// the header has a `next` part (nil: not reported) and HeaderSeq is
	// that header's header_seq (also the step-1 write's on app_key_next);
	// NextCleared marks an app_key event that repeats the current key and
	// only clears app_key_next.
	Next        *bool
	HeaderSeq   uint64
	NextCleared bool
	// CancelledRecoveryID (0.49.0, §11.5) is the recovery that the unlock
	// behind the event ended: on that unlock's unlocked event, or on its
	// moved event when it completed a release move (which emits no
	// unlocked); empty on every other event.
	CancelledRecoveryID string
}

// EventAppKeyNext reports the next app key of a replacement in progress
// with its first header write (release R, §11.5, §11.14.2).
const EventAppKeyNext = "app_key_next"

// EventAppKeyAssert tells a parent again the current app key the
// supervisor last relayed for a vault (after a connect). The parent writes
// it as app_key (conditional on seq). A key of a replacement in progress is
// not asserted: the acknowledged request put it on the row.
const EventAppKeyAssert = "app_key_assert"

// EventAppKeyNextClear removes the row's app_key_next only if it is the
// event's key at the event's header_seq (a failed step 1's orphan; the
// ordinary next_cleared of an app_key event is the other rule).
const EventAppKeyNextClear = "app_key_next_clear"

// EventCredentialBackup reports a changed backup bit (0.16.0, §11.5).
const EventCredentialBackup = "credential_backup"

// EventAppKey reports a changed app key (a transfer or a recovery
// replaced the app, §11.5, 0.15.0), after the flush that wrote it.
const EventAppKey = "app_key"

// Hooks let tests and supervisors observe or interrupt processing.
type Hooks struct {
	// FitsCopy, if set, is handed the plaintext copy fits() makes of an
	// answer before it is wiped (a test of the wipe).
	FitsCopy func([]byte)
	// UpdateBody, if set, is handed the plaintext body depositAddressUpdate
	// makes before it is sealed and wiped (a test of the wipe).
	UpdateBody func([]byte)
	// Adopt, if set, is called in the write in which the vault starts to
	// hold token tok of kind (standing, reconnect) for the peer; from is
	// "carried" (an adoption of a handshake's carried tokens, 0.88.2
	// R29-T1) or "issued" (relay.token.issued). The random pair's oracle
	// judges it against the issuer's registry.
	Adopt func(peerID, kind, tok, from string)
	// Revoke, if set, is called in the write in which the vault revokes
	// the token jti it issued to the peer, with why: "follow" for a
	// reconnect token naming a relay key of the peer's that the vault
	// followed it past (revokePassedReconnect, §3.4.1 rule U). The random
	// pair's oracle tells RK17's known case from other revocations by it.
	Revoke func(peerID, jti, why string)
	// AfterFlush runs after a batch's state flush and before its acks. An
	// error stops processing there, like a crash: nothing is acked and the
	// in-memory state is discarded.
	AfterFlush func() error
	// DropDeposit, if it returns true for an outbox deposit, drops it as if
	// it were lost (fault injection for best-effort notices).
	DropDeposit func(e *OutboxEntry) bool
	// AttachStep, if it returns an error at a step of the attachment
	// runner ("thumb": an object written, its flush not yet made;
	// "prepared", "stored": the content's flush made, the blob not yet
	// deleted), crashes the vault there (fault injection, §10.5.1 write
	// order).
	AttachStep func(step string) error
	// RestampFail, if it returns an error, fails ageCheck's re-seal of e
	// with it (fault injection, card GC #6875: an entry that can't be sealed
	// again).
	RestampFail func(e *OutboxEntry) error
	// WaitEnded, if set, is called with the vault's lock held once a
	// deferred request's wait (DeferWait) has ended and the vault has
	// answered it or not (a lock, a stop, a device gone): a test sees the
	// moment the answer would have gone.
	WaitEnded func(deviceID, requestID string)
}

// Manager is one unlocked vault.
type Manager struct {
	// panicErr is the first panic of one of the vault's goroutines
	// (Manager.Go): Run returns it, whatever else ended the loop.
	panicErr atomic.Pointer[PanicError]
	// panicking is set the moment a panic is seen, before it is described
	// and before any deferred unlock lets another goroutine in.
	panicking atomic.Bool
	// removingOwn: removeConnection is applying the member's own removal
	// (card GC #6875, NoticeOwnRemoval).
	removingOwn bool
	// relayAt is the relay time of the message being handled (see
	// Session.RelayTime); set by handleMessage.
	relayAt time.Time
	// msgID is the relay msg_id of the message being handled: with
	// relayAt, its position (§3.4.1 "Terms", 0.86.0).
	msgID string
	// msgMailbox is the vault's own mailbox the message being handled was
	// collected from (§3.4.1 "Cut-off"; "" outside a batch: the current
	// one).
	msgMailbox string
	// msgPolled is the mailbox the message being handled was polled from:
	// msgMailbox, except that a collector of one mailbox polls the one
	// current when it was made (collectorMailbox), whatever is current by
	// the time its poll is handled (0.100.4 §8.3: the notice's mailbox).
	msgPolled string
	// msgGot is the start of the collect that brought the message being
	// handled, when a collector of several mailboxes held it back for its
	// order (zero otherwise): an ephemeral message's exp is judged then
	// (§3.4.1), any other's at its handling.
	msgGot time.Time
	// mayKeepBack: the message being handled was released by the hold for
	// order before its proof came (§3.4.1 "Kept back"): where it would be
	// refused only because its relay key is one the vault knows for no
	// one, it is kept back instead (keptBack), before anything is changed.
	mayKeepBack bool
	// batchC is the collector whose batch ProcessBatch is processing: one
	// dropped meanwhile is handed off, not closed, since the batch may
	// still keep a message back into it (§3.4.1 "Kept back").
	batchC Collector
	// keptFixed is set when the message being handled fixed a kept-line
	// cut-off (§3.4.1 "Epochs at a resolve"): it is acked after the write
	// that records the cut-off, even an ephemeral one.
	keptFixed bool
	// msgSender is the collect sender of the message being dispatched
	// (rule U's end checks, §3.4.1).
	msgSender ed25519.PublicKey
	// peerKeyRefusals counts drop.peer_key refusals (refusePeerKey) only,
	// so that a message's handling can tell whether §3.4.1 refused it:
	// RK7 records the messages accepted under an epoch, and a message
	// accepted there that a handler then answers with an error (a
	// request's bad_request, say) still counts as accepted.
	peerKeyRefusals int
	// rotationRefusals counts, besides those, the identity statements a
	// handler refuses without drop.peer_key (bad_rotation, a link dropped at
	// a resolution): 0.100.4 §6.3.1's proof of a split is judged only on a
	// message nothing refused.
	rotationRefusals int
	// idPassed: the identity statement of the message being dispatched (an
	// identity.rotate's links, a relay.address.update's RK5) passed Table B.
	// Only then is either judged a proof of a split (0.100.4 §6.3.1): one
	// that returned early (stale, rate limited, a duplicate) was never
	// checked.
	idPassed bool
	// msgJTI is the collect jti of the message being handled (RELAY-PROTOCOL 0.4.0 §6.3): the token it was deposited
	// under, "" when the relay gave none.
	msgJTI string
	// noLinkRestart: followLinks runs inside handleResp, whose own
	// handshake is about to make the new epoch: it restarts nothing.
	noLinkRestart bool
	// refusedSent counts the refused receipts sent to each connection in
	// this batch (0.101.4 §8.3, at most RefusedPerBatch).
	refusedSent map[string]int
	// writtenSeq is the state seq the last successful write stored: an
	// AfterWrite volatile entry waits for it (0.101.4 §8.3).
	writtenSeq uint64
	// headerSeq is the state seq the last header write stored named
	// (§7.6.2: piece drops are deleted only up to it).
	headerSeq uint64
	// seenPrunes counts the full prunes of seen links (pruneSeen), for
	// the tests that check a message's links cost one, not one each.
	seenPrunes int
	// reconfirm are the peers a batch held a message from under their
	// confirmed epoch while it is not current: each gets hs.confirm again
	// after the batch unless one is still in the outbox (§6.3.1).
	reconfirm map[string]bool
	// featureReqs are the requests features sent (Host.SendRequest) and
	// await an answer to; memory only, so an answer after a restart is dropped
	// like any that matches no request.
	featureReqs map[string]featureReq
	// unlockSeen: UnlockObserver features were told of this opening.
	unlockSeen bool
	// openSeen: OpenObserver features were told of this opening.
	openSeen bool
	// restoring is set while a reconnect that named an older epoch of a
	// service activates (§6.6, 0.72.0): it is told as
	// connection.restored_reconnect, not connection.reconnected.
	restoring bool

	mu   sync.Mutex
	opt  Options
	now  func() time.Time
	keys *keyset

	st        *State
	hdr       *Header
	dek       []byte
	stateVer  store.Version
	headerVer store.Version
	relay     Relay
	limits    Limits
	collector Collector
	// runWake, made with the Manager (one per opening), is closed by
	// zeroize: a lock the collect loop did not ask for (the idle lock, a
	// crash) ends Run's wait after a failed poll, which a relay's
	// retry_after can make an hour long, and a collector's idle wait
	// (idleWait), whether the Manager is driven by Run or by Start and Step.
	runWake chan struct{}
	// batchedAt is when the latest batch or housekeeping round began (the
	// monotonic clock): Run's wait after a failed collect runs one when
	// housekeepEvery has passed since (waitWithHousekeeping).
	batchedAt time.Time
	// relays are every Relay the Manager made (track): zeroize closes
	// them, ending their requests and wiping their key copies, before it
	// destroys the keys.
	relays []Relay
	// rk is the runtime of the vault's own relay-key rotation (§3.4;
	// relayrotate.go).
	rk relayKeyRun
	// moveDecided: this unlock confirms or abandons a release move, which
	// only its ok answer completes (the old header deleted, moved).
	moveDecided bool
	// storedHeaderSeq is the header_seq of the header last known stored
	// (read at the load, or put by writeHeaderWith). m.hdr.HeaderSeq runs
	// ahead of it after a put that failed: such a put may still have
	// stored, so the seq is not used again, and an answer reports this
	// one, a floor the phone may safely keep (§11.4, §13.2).
	storedHeaderSeq uint64

	sessions map[string]*handshake.Keyring
	awaiting map[string]*handshake.Responder
	// reqEpochs are the established, not yet active epochs of Requests
	// (§6.3, 0.10.3).
	reqEpochs map[string]*handshake.Epoch
	outgoing  map[string]*handshake.Initiator

	registry map[string]*typeEntry
	features []Feature
	// featureNames are the registered features' names (0.26.0, §11.10.8).
	featureNames map[string]bool

	ephemeralSeen map[string]time.Time
	buckets       map[string]*peerBucket // §7.3 (0.101.2): in memory, full at each start
	requests      map[string]string      // our outstanding request inner id -> peer id
	requestTypes  map[string]string      // ... -> type
	quotaAsk      map[string]*quotaAsk   // peer id -> its quota refreshes (memory: a restart asks again)
	// volatile holds deposits that must never reach vault state (responses
	// carrying secret values, TypeSpec.Volatile); drained after the
	// durable outbox, dropped on failure or lock.
	volatile []*OutboxEntry
	// callMsgs are the call messages carrying a TURN credential, held in
	// memory only by inner id (0.97.0 §10.10, callheld.go); wiped at lock.
	callMsgs map[string]*callMsg
	dirty    bool
	// outcomeEnds: real ends of a message's copies since the last write,
	// stored by outcomeSettle (0.101.4 §8.3).
	outcomeEnds []outcomeEnding

	// transferAfter is the transfer request the current handler approved:
	// the transfer completes after the handler returns (§6.7.1), outside
	// the credential feature's lock.
	transferAfter string
	// replaceAfter is the recovered app whose recovery completed in the
	// current handler: the other apps are removed after it returns
	// (§11.11.5). alarms are host alarms reported after the flush (§11.5).
	replaceAfter string
	alarms       []string
	// appKeyChanged: the header's app key changed in this batch; reported
	// to the host after the flush (§11.5).
	appKeyChanged bool
	// acked is the app key (with ackedSeq) the stored header names or the
	// host confirmed on the row; enrolling: the vault's first header is
	// not written yet (appkeyconfirm.go).
	acked     []ackedKey
	pinned    ackedKey // the key the stored header names
	enrolling bool
	// nameReport: a name request stored in this batch; reported as
	// account_name after the flush (0.18.0, §11.5).
	nameReport *NameChange
	// backupChanged: the header's credential_backup changed; reported
	// after the flush (0.16.0, §11.5).
	backupChanged bool
	// deletePending: a deletion was marked in this batch; it is finished
	// after the flush (§12.5).
	deletePending bool
	deleteRequest string
	// markStored: a header that records Deleting is stored (0.51.0,
	// §12.5: the host's mark and step 2 wait for it).
	markStored bool
	// markOK: step 1 is complete, the host's ok included (completeMark);
	// until then a marked vault delivers nothing (holdForMark).
	markOK bool

	locked bool
	// splitBrained: §12.3's guard zeroized this manager (another writer
	// advanced the state). A Manager is never unlocked again, so it stays
	// set; persist and flushIfDirty report it instead of using the wiped
	// state.
	splitBrained bool
	// drainedOnce: a collect has returned less than a full batch since
	// this unlock, all given (of several mailboxes: each, with nothing of
	// the unlock's backlog still held; drainingCollect); holdAnswers: the
	// batch being processed began within the unlock's hold of the held
	// neutral answers, so its housekeeping keeps them back (0.100.8
	// §10.4.1); heldReleased: that hold has ended for this unlock, at a
	// batch's end or in a wait between collects (heldHoldEnds), never at a
	// batch's start. A Manager is one unlock: a lock ends it, and the next
	// unlock starts the hold again.
	drainedOnce, holdAnswers, heldReleased bool
	// unlockDrain: the unlock's drain is complete (0.100.6 §12.2,
	// unlockdrain.go), until the vault locks: the rekey fallback is judged
	// only from then on. drainPoints: the mailboxes whose drain point is
	// reached; drainOwed: collected messages deposited by t not yet
	// processed. toStream: the drain just completed with a WebSocket
	// wanted: the long-poll collector gives way to a stream.
	unlockDrain bool
	drainPoints map[string]bool
	drainOwed   map[string]bool
	toStream    bool
	// shortAt: for each mailbox, when its latest short long-poll collect
	// since this unlock started; s9Owed: the collected messages not yet
	// processed this unlock (an entry stays until processed), with their
	// deposited_at
	// (zero: none given); toPoll: an S9 wait began while a stream collects,
	// so the stream gives way to the long-poll (§3.4.1 S9, 0.100.6 §12.2).
	shortAt map[string]time.Time
	s9Owed  map[string]time.Time
	toPoll  bool
	// obls: the collected messages not acked or dropped this unlock, with
	// their deposited_at, first collect and mailbox; leftFor: those left
	// for redelivery by a rule of the specification, with the rule;
	// leftIDs: per rule, the distinct IDs it left (the cap); capDrops: per
	// peer, the messages dropped past the cap this unlock (0.100.7 §12.2).
	obls     map[string]obligation
	leftFor  map[string]leftRule
	leftIDs  map[leftRule]map[string]bool
	capDrops map[string]int
	// handoffs: dropped collectors whose held messages are still to be
	// processed (handOff), closed after.
	handoffs []*multiCollector
	// notBatch: the round being processed is not a batch (realBatch): the
	// idle collector's, or one in which nothing was collected (judging).
	notBatch bool
	// unpolled: the batch being processed followed no collect that
	// returned (Session.Collected).
	unpolled bool
	// shortSeen: each collected mailbox's latest collect that returned
	// fewer than max, as the collectors of several mailboxes saw it (kept
	// across collectors: multiCollector.horizon of the next one).
	shortSeen map[string]partSeen
	// collectGap: the batch's Session.CollectGap (zero: no gap ended).
	collectGap time.Duration
	// horizon: the time by which everything the vault had in the batch's
	// collector's mailboxes has been given to a batch (zero: the batch's
	// time; collectHorizon, Session.HandledThrough).
	horizon time.Time
	// collecting: the collector Step's Next is running on (dropCollector
	// leaves it to Step).
	collecting Collector
	// heldOpenDrops: per peer, the drops by "A mailbox held open" in this
	// unlock (heldOpenDropped's thinning).
	heldOpenDrops map[string]int
	// refuseCounts: per peer and reason, the refusals that leave no mark in
	// this unlock (refuseRepeated's thinning).
	refuseCounts map[string]int
	// loneStart is when Step began its latest collect: the start of a
	// lone collector's collect, for a settled collect (§3.4.2 RK14 step 1).
	loneStart time.Time
	// inHandOff: the batch being processed is a dropped collector's
	// (handOff), not a collect.
	inHandOff bool
	// collectorStream: the collector was opened as a stream.
	collectorStream bool
	// oldWaits: an old mailbox whose relay asked to wait (a 429 or 5xx's
	// retry_after) is not collected before then. Kept here, not in a
	// collector, so a collector dropped after a failed collect (Step)
	// does not forget it.
	oldWaits map[string]time.Time
	// collectorMailbox: the current mailbox when the collector was made,
	// the one a collector of one mailbox polls: its drain point is that
	// mailbox's (0.100.6 §12.2), whatever the current mailbox is by then.
	collectorMailbox string
	// unproven: a batch processed messages since the current mailbox's latest
	// collect that proved it drained (noteProofWanted).
	unproven bool
	// bWaits: the peers, past B, whose pending epoch the current batch
	// carries a message under (by recipient kid): B is judged for them
	// after the batch's messages (§6.3.1, 0.90.13). Set for one batch.
	bWaits map[string]bool
	// openedAt is when this Manager was made (the unlock): the held
	// neutral answers' hold ends when the unlock's drain completes or
	// HeldAnswerHoldBound after it, whichever is first, so a mailbox that
	// never drains cannot hold the answers forever.
	openedAt    time.Time
	lockPending bool
	lockReason  string
	// unlockID names this opening of the vault (VAULT-MESSAGING 0.29.0
	// §10.2 "Locks", release L): 16 random bytes as 32 lowercase hex,
	// made when the Manager is made (every enroll, unlock or recovery
	// open makes one), kept in memory only, never in the state or the
	// header. It ends with the Manager, so every earlier value is stale
	// after any lock, restart or move. Not a secret.
	unlockID string
	// unlockedBy: the app whose unlock started this manager (its device
	// id; "" for a PIN-only unlock or an app without a device record
	// yet), audited on vault.unlocked (0.23.2, §10.9).
	unlockedBy string
	// lockBy: the owner device whose vault.lock is pending, audited on
	// vault.locked (0.23.2); "" for every other lock.
	lockBy string
	// The idle lock's look at this opening (§3.6.8 "After an unlock"):
	// idleOpened once it was taken; idleGrace is one hour from an unlock
	// that came when the idle lock's time had already passed (zero
	// otherwise). Memory only: every opening has its own.
	idleOpened bool
	idleGrace  time.Time
	// The idle lock's clock at this opening (idleNow): its last time and
	// the monotonic reading taken with it. Memory only.
	idleLast    time.Time
	idleLastMon time.Duration
	monoBase    time.Time // a reading with Go's monotonic clock, at New
	started     bool
	hadFailures bool // the stored header holds a failure count this unlock resets
	holdsDEK    bool // counted in unlocked
	// ocCred caches whether the vault has a credential, for the owner
	// check (refreshOwnerCred).
	ocCred bool
	// push sends the registration's wakes (0.24.0, §14.2); pushGen
	// changes with every registration so that late outcomes of an older
	// one are ignored.
	push *pusher
	// ringers (C2) are the features that know whether a call rings.
	ringers []CallRinger
	pushGen uint64
	// att is the attachment runner while the vault runs (§10.5.1).
	att *attRunner
	// blobBusy is the request id of the blob call in flight, by device
	// (vote.site.sync's blob form): at most one per device.
	blobBusy map[string]string
	// waitBusy is the request id of the request waiting (DeferWait), by device: at most one per device.
	waitBusy map[string]string
	// runCtx is Run's own context, ended once Run is cancelled or returns (stopping): a deferred request (DeferWait,
	// DeferBlob) whose wait ends after that answers nothing. Nil until Run starts.
	runCtx context.Context
	// attWrites counts the runner's store writes in flight (finishDelete
	// waits for them before it erases).
	attWrites sync.WaitGroup

	// Release R (§11.14.1, §11.14.2): the unlock key and the phone's
	// secret since the unlock (memory only, never written), a DEK
	// replacement whose step 1 is stored, the reasons of those promoted in
	// this batch, and the lifecycle news for the parent: app_key_next sent
	// with a step 1, a `next` part with an app key dropped.
	unlockKey    []byte
	unlockSecret []byte
	// requiredUnreadable: a Required feature's part of the state did not
	// read (§3.3, 0.88.17); the unlock is refused before any write.
	requiredUnreadable bool
	repl               *replacement
	replaced           []string
	nextCleared        bool
	orphans            []orphanClear // confirmed keys no stored header names, to clear again
	// rec is the recovery runtime: the counter, the last status read, the
	// presence retry (§11.14.4, §11.14.5).
	rec recoveryRuntime
	// presentAfterFlush: an event that marks the member present (a
	// completed transfer) waits for its state write (§11.14.5).
	presentAfterFlush bool
	// replInHandler: the current handler stored step 1 of a replacement.
	replInHandler bool
	// heldInHandler: the current handler held a credential key rotation
	// statement; heldBefore is what was held before it, restored if the
	// handler fails (§11.14.10).
	heldInHandler bool
	heldBefore    *HeldKeyRotation
	// unstored: the outbox entries queued since the last state write that
	// succeeded (queue). A drain sends none of them: nothing leaves the
	// vault before the write that commits it (§11.14.2 "order of writes",
	// §8.3, §3.4). A batch whose write failed keeps its in-memory state
	// and its entries wait; the next write that succeeds stores and
	// releases them, and a lock or crash before one loses them with it.
	unstored map[string]bool
	// settledWrite: a drain settled a transfer's notice and made the owed
	// rotation; the drain writes the state, then sends its notices.
	settledWrite bool
	// transferSecret is a transfer's new phone's unlock secret from its
	// hs.init, in memory only until the approval (§11.14.10).
	transferSecret []byte
	// storedView is the header as last read or written (a header write
	// that failed leaves it): `locked` reports it (report).
	storedView *headerView
	// headerBehind: the last state write was stored and the header write
	// after it failed; the batch's host reports wait for a write that
	// stores the header too (ProcessBatch).
	headerBehind bool
	// stateWritten: the current persist stored the state (its header
	// write may still fail).
	stateWritten bool
	// stateBehind: the last state write failed and none has stored the
	// state since: memory is ahead of storage (a device removed in memory
	// only, a phone move's step 2). beginReplace refuses until a write
	// catches up, since its header names the devices in memory.
	stateBehind bool
	// unsavedFails counts the writes refused in a row (§7.5: the wait
	// grows with it); size is the state's measure.
	unsavedFails int
	// unsavedAlarmed: alarm.state_unsaved was sent since the last stored
	// write (kept apart from the count: a piece put's waits count too).
	unsavedAlarmed bool
	nextWriteTry   time.Time // §7.5: a batch's write is not tried before
	size           stateSize
	stateNoCache   bool // §7.5: this request's answer is not kept for copies
	gateCharge     int  // §7.5: what the gate took for this message
	// gateChargeGrownOnly: the gate took it in the whole estimate only,
	// not in the sender's part (a read, a keep past its quarter).
	gateChargeGrownOnly bool
	// admitting: the peer whose work admit has taken already (an
	// identity's telling: its reconnect and rekey come with it).
	admitting string
	// acct: the state's accounts, measured at each write, and what the door
	// took since (§7.5).
	acct acctState
	// class: the account of what the current code queues (withClass);
	// unclassed counts entries queued with none (tests fail on it).
	class          msgClass
	unclassed      int
	unclassedTypes []string // what had no class (tests)
	notTaken       bool     // the door's last answer was "not taken"
	// sendNoRoom: the last sendWith was refused by the door for room
	// (§7.5), not for another reason.
	sendNoRoom bool
	// mintStrict: a peer's own token refresh is minting (§7.5: refused
	// when its records are all still needed).
	mintStrict bool
	// pc is the conversation pieces' bookkeeping of the current state
	// write and unlock (§7.6.2, pieces.go).
	pc pieceCycle
	// innerMarkKept: the message being handled, from a device or an agent,
	// left an inner mark (§7.5: its relay mark stays only then).
	innerMarkKept bool
	gateKeepPast  bool // §7.5: a keep request admitted past its sender's reserve
	// gateKeepNoMark: a keep request admitted past the reserves too: it
	// runs without any mark, its relay mark included (§7.5).
	gateKeepNoMark bool
	// gateKept, gateKeptSet: the class the gate decided for this message's
	// kept id (§3.4.2 RK14 step 2), for this message only.
	gateKept    int
	gateKeptSet bool
	// heldBack: the senders a message of which was held back (§7.5), in
	// memory: their later ones wait behind it, across batches, until it
	// gets in or its lease and a margin have passed.
	heldBack map[string]heldBackEntry
	// stateTryWrite: the batch ran a request on the list of what still
	// goes through that changes the state (a delete): its write is tried
	// at once, backoff or not (§7.5).
	stateTryWrite bool
	lastOtherTry  time.Time // §7.5: the last write tried at once for a sender not the member's
}

// unlocked counts the managers in this process that hold a DEK.
var unlocked atomic.Int64

// Unlocked returns how many managers in this process hold a DEK. The
// enclave's supervisor must always report 0: vaults run in their own
// processes (VAULT-MESSAGING §12.4).
func Unlocked() int64 { return unlocked.Load() }

// keyset holds the vault's private keys in usable form.
type keyset struct {
	relay   ed25519.PrivateKey
	ik      ed25519.PrivateKey
	kem     *suite.PrivateKey
	retired []*suite.PrivateKey
	// pendingRelay is RelayState.Pending's key, oldRelay the old relay
	// keys of RelayState.Old, in order (§3.4).
	pendingRelay ed25519.PrivateKey
	oldRelay     []ed25519.PrivateKey
	// oldIK are identity keys an identity rotation replaced, and oldIKSeed
	// their seeds: kept until the rotation's write is stored, and an old key
	// also until no handshake signs with it (wipeOldIdentity).
	oldIK     []ed25519.PrivateKey
	oldIKSeed [][]byte
}

func (k *keyset) destroy() {
	if k == nil {
		return
	}
	suite.Wipe(k.relay)
	suite.Wipe(k.pendingRelay)
	for _, o := range k.oldRelay {
		suite.Wipe(o)
	}
	suite.Wipe(k.ik)
	for _, o := range k.oldIK {
		suite.Wipe(o)
	}
	for _, s := range k.oldIKSeed {
		suite.Wipe(s)
	}
	if k.kem != nil {
		k.kem.Destroy()
	}
	for _, r := range k.retired {
		r.Destroy()
	}
}

func (o *Options) defaults() {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Relay == nil {
		h, now := o.HTTP, o.Now
		o.Relay = func(base string, key ed25519.PrivateKey) Relay { return NewClientRelay(base, key, h, now) }
	}
}

// CreateParams create a new vault.
type CreateParams struct {
	Options
	VaultID  string // "" = random 128-bit id
	UserGUID string
	PIN      string
	// UnlockSecret is the phone's unlock secret (release R, §11.14.1).
	UnlockSecret []byte
	KDF          KDFParams
	RelayURL     string
	Provisional  bool
	// App is the first app, bound at enrollment (§11.3). Optional.
	App *EnrollApp
	// Account is the enroll queue message's account snapshot (0.18.0,
	// §11.5, §11.13), stored before the first flush. The enclave refuses
	// an enrollment without a valid one; development vaults may omit it.
	Account []byte
	// Release fields of the first header (§11.10): the manifest serial
	// seen at enrollment and the verified sealing key (§11.10.7).
	ManifestSerial  uint64
	SealKeyVerified *SealKeyRecord
	// Replace, if set, overwrites an existing vault's objects at these
	// versions instead of creating them (§11.3 re-enrollment of a
	// provisional vault older than 24 h).
	Replace *Replace
}

// Replace names the versions of the objects a re-enrollment overwrites
// ("" for an object that does not exist).
type Replace struct {
	State, Header store.Version
}

// EnrollApp is the first app's public enrollment data (§11.3).
type EnrollApp struct {
	Name      string
	IK        ed25519.PublicKey
	KEM       *suite.PublicKey
	Relay     PeerRelay
	OpenToken string // open token for the app's mailbox, ≤ 10 min
	RequestID string
	// Attestation is the verified device-attestation binding (§11.7).
	Attestation json.RawMessage
	// APIKey is the app key (SPKI DER, 0.15.0): the header's app key,
	// app_key_seq 1.
	APIKey []byte
	// Attest, if set, returns the attestation document carried in
	// vault.enrolled for the exact vault_bundle bytes (nonce = the app's
	// nonce, user_data = SHA-256("vettid/vms/2/vault" || vault_bundle)).
	Attest func(vaultBundle []byte) ([]byte, error)
}

// Create creates a vault: keys, mailbox registration, DEK-encrypted state
// and sealed header written create-only. The vault is returned unlocked.
func Create(ctx context.Context, p CreateParams) (*Manager, error) {
	p.Options.defaults()
	if p.Options.relayRotationRefused() {
		return nil, ErrRelayKeyRotationUnfinished
	}
	now := p.Now()
	if p.VaultID == "" {
		b, err := suite.RandomBytes(16)
		if err != nil {
			return nil, err
		}
		p.VaultID = hex.EncodeToString(b)
	}
	if !store.ValidKey(store.StateKey(p.VaultID)) || !validRelease(p.Release) || p.RelayURL == "" || p.Store == nil || p.Sealer == nil {
		return nil, errors.New("vault: invalid create parameters")
	}
	seeds := make([][]byte, 4) // relay, ik, kem, wake
	for i := range seeds {
		s, err := suite.RandomBytes(32)
		if err != nil {
			return nil, err
		}
		seeds[i] = s
	}
	pepper, err := suite.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	st := &State{
		V: 1, VaultID: p.VaultID, UserGUID: p.UserGUID, MessagingRelease: MessagingRelease,
		Relay:        RelayState{URL: p.RelayURL, Seed: seeds[0]},
		IdentitySeed: seeds[1], KEMSeed: seeds[2], WakeSeed: seeds[3],
		SealedRelease: p.Release.PCR0, AnnouncedRelease: p.Release.PCR0,
		DeviceTokensMarked: true, // every device token is minted with owner_device (§7.1)
	}
	st.init()
	hdr := &Header{V: 1, VaultID: p.VaultID, UserGUID: p.UserGUID, Provisional: p.Provisional, CreatedAt: now.UTC(),
		KDF: p.KDF, Pepper: pepper, SealedRelease: p.Release.PCR0, ManifestSerial: p.ManifestSerial,
		SealKeyVerified: p.SealKeyVerified}
	if p.Provisional {
		// The enrollment window, divided by the time scale (0.43.0, S13).
		hdr.EnrollUntil = hdr.CreatedAt.Add(p.Options.scale(EnrollWindow))
	}
	if p.App != nil && len(p.App.APIKey) > 0 {
		hdr.AppKey, hdr.AppKeySeq = append([]byte(nil), p.App.APIKey...), 1
	}
	// Release R (§11.14.1): a random DEK, wrapped under the unlock key of
	// the PIN and the phone's secret, and the counter key (§11.14.3).
	uk, err := deriveUnlockKey(p.PIN, p.UnlockSecret, p.KDF, pepper, p.VaultID)
	if err != nil {
		return nil, err
	}
	dek, err := suite.RandomBytes(recovery.SecretSize)
	if err != nil {
		return nil, err
	}
	hdr.V, hdr.DEKVersion = HeaderVersion, 1
	if hdr.DEKWrap, err = recovery.WrapDEK(uk, dek, p.VaultID, 1); err != nil {
		return nil, err
	}
	if hdr.SecretCheck, err = recovery.SecretCheck(pepper, p.VaultID, p.UnlockSecret); err != nil {
		return nil, err
	}
	if hdr.Rec.CounterKey, err = suite.RandomBytes(recovery.SecretSize); err != nil {
		return nil, err
	}
	m := newManager(p.Options, st, hdr, dek)
	m.storedView, m.storedHeaderSeq = nil, 0 // its header is not stored yet
	if len(hdr.AppKey) > 0 {
		m.acked, m.pinned, m.enrolling = nil, ackedKey{}, true // the first header: the host confirms it
	}
	m.unlockKey, m.unlockSecret = uk, append([]byte(nil), p.UnlockSecret...)
	if err := m.loadKeys(); err != nil {
		return nil, err
	}
	st.Relay.Mailbox = mailboxOf(m.keys.relay)
	m.relay = m.track(p.Relay(p.RelayURL, m.keys.relay))
	// Relayclient's retries (withRetries): the vault is not unlocked yet, so
	// no idle lock or other caller waits on this manager's lock.
	if m.limits, err = m.relay.Register(withRetries(ctx)); err != nil {
		m.zeroize()
		return nil, err
	}
	m.limits = normalLimits(m.limits) // bounded whatever the Relay implementation
	if len(p.Account) > 0 && !m.applyAccount(p.Account, now) {
		m.zeroize()
		return nil, ErrAccount
	}
	if p.App != nil {
		if err := m.enrollApp(ctx, p.App, now); err != nil {
			m.zeroize()
			return nil, err
		}
	}
	if r := p.Replace; r != nil {
		m.stateVer, m.headerVer = r.State, r.Header
	}
	if err := m.persist(ctx, p.Replace == nil); err != nil {
		m.zeroize()
		return nil, err
	}
	m.drainOutbox(ctx) // vault.enrolled goes out after the create-only write (§11.3)
	if err := m.flushIfDirty(ctx); err != nil {
		m.zeroize()
		return nil, err
	}
	return m, nil
}

func validRelease(r Release) bool {
	return r.PCR0 != "" && store.ValidKey("x/"+r.PCR0) && !strings.Contains(r.PCR0, "/")
}

// UnlockParams unlock an existing vault directly with a PIN (development
// and tests; the enclave uses UnlockAlt).
type UnlockParams struct {
	Options
	VaultID      string
	PIN          string
	UnlockSecret []byte
	// Client-anchored rollback minimums (§13.2).
	MinStateSeq  uint64
	MinHeaderSeq uint64
}

// UnlockResult reports the sequence numbers the app stores (§11.4).
type UnlockResult struct {
	StateSeq  uint64
	HeaderSeq uint64
}

// backoffDelays after 3 consecutive failures (§11.8).
var backoffDelays = []time.Duration{30 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute, 60 * time.Minute}

func backoffFor(failures int) time.Duration {
	if failures < 3 {
		return 0
	}
	i := failures - 3
	if i >= len(backoffDelays) {
		i = len(backoffDelays) - 1
	}
	return backoffDelays[i]
}

// Unlock opens a vault with a PIN only: the header, backoff, DEK and the
// rollback checks of §13.2, without device or release checks. A failed PIN
// is counted in the header (header_seq increments); failures never wipe
// the vault.
func Unlock(ctx context.Context, p UnlockParams) (*Manager, UnlockResult, error) {
	m, out := UnlockAlt(ctx, AltUnlockParams{Options: p.Options, VaultID: p.VaultID, PIN: p.PIN, UnlockSecret: p.UnlockSecret,
		MinStateSeq: p.MinStateSeq, MinHeaderSeq: p.MinHeaderSeq, pinOnly: true})
	res := UnlockResult{StateSeq: out.StateSeq, HeaderSeq: out.HeaderSeq}
	if out.OK {
		return m, res, nil
	}
	return nil, res, out.err()
}

// newUnlockID makes an unlock_id: 16 bytes from crypto/rand, as 32
// lowercase hex characters (§10.2 "Locks").
func newUnlockID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24)
	return hex.EncodeToString(b[:])
}

// UnlockID returns the name of this opening of the vault (§10.2 "Locks"),
// for the enroll, unlock and recovery-open results.
func (m *Manager) UnlockID() string { return m.unlockID }

func newManager(o Options, st *State, hdr *Header, dek []byte) *Manager {
	m := &Manager{
		monoBase: time.Now(),
		opt:      o, now: o.Now, st: st, hdr: hdr, dek: dek,
		sessions: map[string]*handshake.Keyring{}, reqEpochs: map[string]*handshake.Epoch{},
		awaiting: map[string]*handshake.Responder{}, outgoing: map[string]*handshake.Initiator{},
		ephemeralSeen: map[string]time.Time{}, requests: map[string]string{}, requestTypes: map[string]string{},
		unlockID: newUnlockID(),
		runWake:  make(chan struct{}),
	}
	if o.Now != nil {
		m.openedAt = o.Now()
	}
	if dek != nil {
		m.holdsDEK = true
		unlocked.Add(1)
	}
	if hdr != nil {
		m.storedView = viewOf(hdr) // Create clears it: its header is not stored yet
		m.storedHeaderSeq = hdr.HeaderSeq
	}
	if hdr != nil && len(hdr.AppKey) > 0 {
		// The stored header names it already (a crash that lost the report
		// is repaired by the unlocked report, the parent's re-assertion).
		m.pin(hdr.AppKey, hdr.AppKeySeq)
	}
	m.registerCore()
	// §3.3 (0.88.17, owner decision 2026-11-11): a feature whose part of the
	// state does not read (damaged, or written by a later release) fails
	// closed. It is not added: its types are not registered (unknown types,
	// §11.10.8: answered unsupported_type, one with re dropped), its
	// observers and timers do not run, and its part is carried unchanged
	// (an entry for a feature this image does not run is never rewritten,
	// §11.10.8), so a release that can read it finds it whole.
	var failed []string
	for _, f := range o.Features {
		if raw, ok := st.Features[f.Name()]; ok {
			if err := f.Load(raw); err != nil {
				if r, ok := f.(Required); ok && r.RequiredAtUnlock() {
					// Others call it directly: the unlock is refused (the
					// callers check requiredUnreadable before any write).
					m.requiredUnreadable = true
				}
				failed = append(failed, f.Name())
				continue
			}
		}
		m.addFeature(f)
	}
	if st.Pieces != nil && o.PiecesTestConn == "" {
		// §7.6 (card GC #39889): a state with conversation pieces in a build
		// without them is refused, as a part it can't read: such a build
		// would drop the pool, probe and delete objects it doesn't know.
		m.requiredUnreadable = true
	}
	m.outcomeOpened() // 0.101.4 §8.3: the fact on every waiting text message after an unclean load
	// Audited once per opening of the state (an unlock, a recovery open),
	// by the features that record activity. The audit log is Required:
	// when it does not read, nothing is opened and nothing recorded.
	for _, name := range failed {
		m.record(Activity{Kind: "feature.load_failed", Ref: name, Audit: true}, m.now())
	}
	if len(failed) > 0 && !m.requiredUnreadable {
		// Durable: stored with the state the opening writes (the audit
		// log's entry is in the audit feature's part). A refused opening
		// writes nothing, the record included.
		m.dirty = true
	}
	m.clearDeadHolder() // §3.5.9 (0.52.0): a holder naming no live app is none
	return m
}

func (st *State) init() {
	st.Relay.seqs()
	// §7.5: a state from before compact followed links keeps every one but
	// the newest compact from its first load.
	for _, p := range st.Connections {
		if p != nil {
			compactChain(p)
		}
	}
	// Any waiting session-mode deposit may have reached the relay:
	//   - card GC #6875: not a clean end (a crash after a deposit the relay
	//     accepted, before the write that stored its Tried);
	//   - 0.88.7 §8.3: a release 29 state (its answers were not told
	//     apart, and an attempt cut off by a lock or a crash not counted).
	// One held for mailbox_unknown is not sent while held, so it keeps what
	// it was (0.100.32: an untried one is sealed again fresh at its follow).
	if !st.CleanEnd || !st.OutboxTried {
		for _, e := range st.Outbox {
			if e == nil || e.Done || e.Op != OpDeposit || len(e.Payload) == 0 || e.RelayHeld {
				continue
			}
			if env, err := envelope.Parse(e.Payload); err == nil && env.Mode() == envelope.ModeSession {
				if !e.Tried {
					// Its tokens join the sent list now (a crash may have
					// come between its deposit and the write that recorded
					// it); one already Tried was added then, in its order.
					st.noteCarried(e, time.Time{})
				}
				e.Tried = true
			}
		}
	}
	st.loadedClean = st.CleanEnd && st.OutboxTried
	st.CleanEnd = false // set again only by a lock's last write
	st.OutboxTried = true
	if st.Attach != nil {
		// Its maps are omitempty: one stored empty is read back nil, and
		// the runner writes some of them (turns) without going through
		// attach() (staging, release 33: a nil map panicked after an unlock).
		st.attach()
	}
	if st.Devices == nil {
		st.Devices = map[string]*Peer{}
	}
	if st.Connections == nil {
		st.Connections = map[string]*Peer{}
	}
	if st.Invites == nil {
		st.Invites = map[string]*Invite{}
	}
	if st.Awaiting == nil {
		st.Awaiting = map[string]*AwaitingHS{}
	}
	if st.Outgoing == nil {
		st.Outgoing = map[string]*OutgoingHS{}
	}
	if st.Requests == nil {
		st.Requests = map[string]*Request{}
	}
	if st.SeenMsgIDs == nil {
		st.SeenMsgIDs = map[string]time.Time{}
	}
	if st.SeenInner == nil {
		st.SeenInner = map[string]time.Time{}
	}
	if st.SeenInit == nil {
		st.SeenInit = map[string]time.Time{}
	}
	if st.Responses == nil {
		st.Responses = map[string]CachedResponse{}
	}
	if st.Features == nil {
		st.Features = map[string]json.RawMessage{}
	}
	if st.Blocks == nil {
		st.Blocks = map[string]*Block{}
	}
	if st.AccessRequests == nil {
		st.AccessRequests = map[string]*AccessRequest{}
	}
	if st.Held == nil {
		st.Held = map[string]*HeldRequest{}
	}
}

func (m *Manager) loadKeys() error {
	k := &keyset{}
	var err error
	if len(m.st.Relay.Seed) != 32 || len(m.st.IdentitySeed) != 32 {
		return ErrState
	}
	k.relay = ed25519.NewKeyFromSeed(m.st.Relay.Seed)
	k.ik = ed25519.NewKeyFromSeed(m.st.IdentitySeed)
	if k.kem, err = suite.NewPrivateKey(m.st.KEMSeed); err != nil {
		return ErrState
	}
	for _, r := range m.st.RetiredKEMs {
		rk, err := suite.NewPrivateKey(r.Seed)
		if err != nil {
			return ErrState
		}
		k.retired = append(k.retired, rk)
	}
	if err := k.loadRelayRotation(&m.st.Relay); err != nil {
		return err
	}
	m.keys = k
	m.rk.loaded(k)
	return nil
}

// restoreLive rebuilds sessions and in-flight handshakes from state.
func (m *Manager) restoreLive() error {
	for _, p := range m.allPeers() {
		kr, err := handshake.ImportKeyring(p.Sessions)
		if err != nil {
			return ErrState
		}
		m.sessions[p.ID] = kr
	}
	// In-flight handshakes and requests that do not restore (made by an
	// earlier release, before 0.10.3) are dropped: they would fail anyway,
	// and the vault must still unlock.
	for _, id := range sortedKeys(m.st.Awaiting) {
		aw, sortedOK := m.st.Awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		r, err := handshake.RestoreResponder(aw.Resp)
		if err != nil {
			m.forgetAwaiting(id)
			m.audit(m.now(), "handshake_not_restored", aw.PeerID)
			continue
		}
		m.awaiting[id] = r
	}
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.Replaced && og.New == nil && og.Purpose == handshake.PurposeRekey {
			// A rekey of the replaced line (§6.6) is kept as fork evidence
			// only: restored without an identity key, so it verifies a
			// late hs.resp and signs nothing (no hs.fin), whichever ik its
			// hs.init named (a rotation since does not lose the evidence).
			if i, err := handshake.RestoreInitiatorVerifyOnly(og.Init); err == nil {
				m.outgoing[id] = i
				continue
			}
		}
		i, err := handshake.RestoreInitiator(og.Init, m.keys.ik)
		if err != nil {
			// Also a handshake begun under an identity key a rotation has
			// since replaced (§3.4). It is cleaned up as an aborted one is
			// (handleResp): its hs.init is not sent, the tokens it minted
			// are denied, and a new connection's devices hear it failed.
			// What this queues is unstored until the unlock's (or
			// recovery's) first write; no drain sends it before then.
			now := m.now()
			m.audit(now, "handshake_not_restored", og.PeerID)
			m.abandonOutgoing(id, now)
			if og.New != nil {
				m.denyPeerTokens(og.New, now)
				m.notifyDevices("connection.event", connEvent(og.PeerID, "failed"), "", now)
			}
			continue
		}
		m.outgoing[id] = i
	}
	for _, id := range sortedKeys(m.st.Requests) {
		r, sortedOK := m.st.Requests[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		e, err := handshake.ImportEpoch(r.Epoch)
		if err != nil || r.Peer == nil {
			m.forgetRequestRecord(id)
			m.audit(m.now(), "handshake_not_restored", "")
			continue
		}
		m.reqEpochs[id] = e
	}
	return nil
}

// exportLive writes live sessions and handshakes back into state. Each
// snapshot it replaces is wiped: a restore copies a snapshot's bytes, so
// nothing live shares them.
func (m *Manager) exportLive() {
	for _, p := range m.allPeers() {
		if kr, ok := m.sessions[p.ID]; ok {
			old := p.Sessions
			p.Sessions = kr.Export()
			old.Wipe()
		}
	}
	for id, e := range m.reqEpochs {
		if r := m.st.Requests[id]; r != nil {
			old := r.Epoch
			r.Epoch = e.Export()
			old.Wipe()
		}
	}
	for _, id := range sortedKeys(m.awaiting) {
		r, sortedOK := m.awaiting[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if s, err := r.Export(); err == nil {
			aw := m.st.Awaiting[id]
			old := aw.Resp
			aw.Resp = s
			old.Wipe()
		}
	}
	for _, id := range sortedKeys(m.outgoing) {
		i, sortedOK := m.outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if s, err := i.Export(); err == nil {
			og := m.st.Outgoing[id]
			old := og.Init
			og.Init = s
			old.Wipe()
		}
	}
	for _, f := range m.features {
		if raw, err := f.Save(); err == nil && raw != nil {
			m.st.Features[f.Name()] = raw
		}
	}
}

func (m *Manager) allPeers() []*Peer {
	out := make([]*Peer, 0, len(m.st.Devices)+len(m.st.Connections))
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		out = append(out, p)
	}
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		out = append(out, p)
	}
	return out
}

// persist flushes state. create = the first write (create-only objects).
func (m *Manager) persist(ctx context.Context, create bool) error {
	if m.Panicked() {
		// A goroutine panicked (Manager.Go): the state may be half changed,
		// and nothing of it is stored before the zeroize takes it.
		return ErrLocked
	}
	if m.st == nil {
		// Zeroized (a split brain, a crash): nothing is written. A caller
		// that goes on after the loss reaches here, not a nil state.
		if m.splitBrained {
			return ErrSplitBrain
		}
		return ErrLocked
	}
	m.noteRetiredCapped(m.now()) // §7.5: counted without the contact
	m.settleSeen(m.now())        // §7.5: the seen door, for the links kept since the last write
	// 0.101.4 §8.3: outcomes once no copy of the message is open; last, so
	// that a message the seen door's pause ended has its outcome in this write.
	m.outcomeSettle(m.now())
	m.stateWritten = false
	err := m.persistState(ctx, create)
	pieceErr := errors.Is(err, errPiecesWait) || errors.Is(err, errPiecesRefused) || errors.Is(err, errPiecesForeign)
	if errors.Is(err, errPiecesRefused) || errors.Is(err, errPiecesForeign) {
		// §7.6.2: puts refused for good, or foreign objects that used the
		// pool up (another instance): the vault locks; nothing stored is
		// lost, and what wasn't acked comes back from the relay. The
		// refused write's bookkeeping below applies too.
		m.lockPending = true // the batch loop locks (its final flush may fail, as here)
	}
	if err != nil && !errors.Is(err, ErrSplitBrain) && !m.stateWritten {
		// A write not made, whatever stopped it (the store, or a piece put
		// that waits, §7.6.2): memory is ahead of the store, and everything
		// that must not act on an unstored state waits (a DEK replacement,
		// answers from memory).
		m.dropVolatile()
		m.stateBehind = true
		if !m.unsavedAlarmed && m.st != nil && (!errors.Is(err, errPiecesWait) || m.pieceWaitedLong()) {
			// §7.5: the host hears of a refused write at once (a piece put
			// that merely waits is not a refusal, until it has waited ten
			// minutes, whatever the count of tries says, §7.6.2), once
			// until a write is stored, whatever waited before it.
			m.report("alarm.state_unsaved", m.st.VaultID, m.opt.Release.PCR0)
			m.unsavedAlarmed = true
		}
		m.unsavedFails++
		m.nextWriteTry = m.now().Add(jitter(unsavedBackoff(m.unsavedFails), 0.25))
		if pieceErr {
			m.nextWriteTry = m.now().Add(jitter(pieceBackoff(m.pc.failing, m.now(), m.pc.probed), 0.25))
		}
	}
	if m.stateWritten {
		if m.st != nil { // not zeroized during the write
			was := m.writtenSeq
			m.writtenSeq = m.st.StateSeq
			now := m.now()
			for _, e := range m.volatile {
				if e.afterSeq > was && e.afterSeq <= m.writtenSeq {
					e.waitFrom = now // (0.101.5 §8.3) released by this write: its minute starts now
				}
			}
		}
		m.stateBehind = false
		m.unsavedFails, m.unsavedAlarmed = 0, false
		m.wipeOldIdentity()
	}
	return err
}

// wipeOldIdentity wipes what an identity rotation replaced, once a state
// write has stored the new keys: the old seeds, and each old identity key
// no handshake still signs with (a connection or reconnect handshake begun
// before the rotation signs its hs.fin with the ik its hs.init named); such
// a key waits for a write after that handshake ends: at most a request's 8
// days, 16 for a reconnect or a rekey toward a peer that is not active, or
// the next lock (a replaced rekey keeps no key).
// Nothing else keeps them: the host's signers read keys.ik at each call, under m.mu, and a
// responder keeps no key.
func (m *Manager) wipeOldIdentity() {
	k := m.keys
	if k == nil {
		return
	}
	for _, s := range k.oldIKSeed {
		suite.Wipe(s)
	}
	k.oldIKSeed = nil
	var keep []ed25519.PrivateKey
	for _, o := range k.oldIK {
		if m.signsWith(o) {
			keep = append(keep, o)
			continue
		}
		suite.Wipe(o)
	}
	k.oldIK = keep
}

// signsWith reports whether a handshake in memory signs with ik.
func (m *Manager) signsWith(ik ed25519.PrivateKey) bool {
	for _, i := range m.outgoing {
		if i.SignsWith(ik) {
			return true
		}
	}
	return false
}

// dropVolatile discards the memory-only answers sealed since the last
// drain, and those kept behind a held call message ((0.97.0) §10.10
// "Order") (§8.2: lost, the requester retransmits). After a state write that
// failed they would tell what was not stored: the outbox's entries wait
// for the next write that stores them (queue), these are never written.
func (m *Manager) dropVolatile() {
	var kept []*OutboxEntry
	for _, e := range m.volatile {
		if e.afterSeq > 0 && len(kept) < keptMax {
			kept = append(kept, e) // (0.101.4 §8.3) it waits for the write that stores its message
			continue
		}
		suite.Wipe(e.Payload)
	}
	m.volatile = kept
}

func (m *Manager) persistState(ctx context.Context, create bool) error {
	// An app key the stored header does not name is confirmed on the
	// host's row before anything is stored (appkeyconfirm.go).
	if err := m.confirmAppKey(ctx); err != nil {
		return err
	}
	m.exportLive()
	m.prune()
	// §7.6.2: every changed piece written under a reserved name before the
	// state that names it; an error means the state write is not made.
	if err := m.piecesBeforeWrite(ctx, m.st.StateSeq+1); err != nil {
		return err
	}
	m.st.StateSeq++
	pt, err := json.Marshal(m.st)
	if err != nil {
		m.st.StateSeq--
		return err
	}
	m.measureState(pt) // §7.5: the state's measure, exact at each write
	// Step 2 of a DEK replacement (§11.14.2): the state under DEK_1.
	dek, ver := m.dek, m.hdr.DEKVersion
	if r := m.repl; r != nil {
		dek, ver = r.dek1, r.next.DEKVersion
	}
	blob, err := encryptState(dek, ver, m.st.VaultID, m.st.StateSeq, pt)
	suite.Wipe(pt)
	if err != nil {
		m.st.StateSeq--
		return err
	}
	ifMatch := m.stateVer
	if create {
		ifMatch = ""
	}
	v, err := m.opt.Store.Put(ctx, store.StateKey(m.st.VaultID), blob, ifMatch)
	if errors.Is(err, store.ErrConflict) {
		m.splitBrain()
		return ErrSplitBrain
	}
	if err != nil {
		m.st.StateSeq--
		return err
	}
	m.stateVer = v
	m.dirty = false
	m.unstored = nil
	m.stateWritten = true
	m.piecesStored() // §7.6.2: this write's promises settled
	m.st.loadedClean = false           // a write since the load: the store no longer says clean
	// §3.4: step 2 follows the write that stored the pending key.
	m.rk.stored = m.pendingMailbox()
	// The header is behind until its write below succeeds.
	m.headerBehind = true
	if err := m.promote(); err != nil { // step 3, written below
		return err
	}
	// The header follows the state to the same state_seq (§13.2). If this
	// write fails the state leads the header by one write, which is allowed.
	m.hdr.StateSeq = m.st.StateSeq
	if create {
		m.headerVer = ""
	}
	if err := m.writeHeader(ctx); err != nil {
		return err
	}
	m.headerBehind = false
	if m.presentAfterFlush {
		// After the event's state write (§11.14.5); not recorded: sent
		// again at the next unlock or owner check.
		m.presentAfterFlush = false
		if !m.markPresent(ctx, m.now()) {
			m.st.PresentPending = true
			m.dirty = true
		}
	}
	return nil
}

func (m *Manager) writeHeader(ctx context.Context) error { return m.writeHeaderWith(ctx, true) }

// writeHeaderWith writes the header; features false keeps the credential
// bits as they are (a DEK replacement's step 1 runs inside the credential
// feature's handler, which holds its lock), as does a Required feature
// that did not load.
func (m *Manager) writeHeaderWith(ctx context.Context, features bool) error {
	if m.Panicked() {
		return ErrLocked // as persist: nothing is stored after a panic
	}
	if err := m.confirmAppKey(ctx); err != nil {
		return err
	}
	m.syncUnlockKeys()
	// §3.3 (GC #8621 a): with a Required feature unread (a move that carries
	// it), the credential bits stay as stored: computed from the features
	// that loaded they would say "no credential" and refuse or cancel a
	// recovery until a release that reads it opens the vault.
	if m.st != nil && features && !m.requiredUnreadable {
		m.hdr.HasCredential = m.credentialExists() && m.hasGate()
		// §3.3, §11.5 (0.16.0): the backup bit, and an event when it
		// changes on a running vault (reported after the write).
		b := m.hdr.HasCredential && m.backupCopy()
		if m.hdr.CredentialBackup == nil || *m.hdr.CredentialBackup != b {
			if m.hdr.CredentialBackup != nil || m.started {
				m.backupChanged = true
			}
			m.hdr.CredentialBackup = &b
		}
	}
	m.hdr.HeaderSeq++
	b, err := sealHeader(ctx, m.opt.Sealer, m.hdr)
	if err != nil {
		return err
	}
	v, err := m.opt.Store.Put(ctx, store.HeaderKey(m.hdr.VaultID, m.hdr.SealedRelease), b, m.headerVer)
	if errors.Is(err, store.ErrConflict) {
		m.splitBrain()
		return ErrSplitBrain
	}
	if err != nil {
		return err
	}
	m.headerVer = v
	m.headerSeq = m.hdr.StateSeq // §7.6.2: drops a write listed are deleted only once a header names it
	m.storedHeaderSeq = m.hdr.HeaderSeq
	m.storedView = viewOf(m.hdr)
	if len(m.hdr.AppKey) > 0 {
		m.pin(m.hdr.AppKey, m.hdr.AppKeySeq) // the stored header names it now
	}
	if m.hdr.Deleting {
		m.markStored = true
	}
	return nil
}

// syncUnlockKeys keeps the header's unlock keys equal to the active apps
// (§6.7: added in the same flush as the device record; §7.4: removed on
// unlink), plus the first app while its enrollment handshake is pending
// (§11.3). The header's attestation bindings are authoritative: an app
// already listed keeps its binding (the iOS counter advances there).
func (m *Manager) syncUnlockKeys() {
	if m.st == nil {
		return
	}
	prev := map[string]json.RawMessage{}
	for _, k := range m.hdr.UnlockKeys {
		prev[string(k.IK)] = k.Attestation
	}
	binding := func(ik []byte, fallback json.RawMessage) json.RawMessage {
		if b, ok := prev[string(ik)]; ok && len(b) > 0 {
			return b
		}
		return fallback
	}
	var keys []UnlockKey
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.Recovering && !m.hdr.isRecoveryKey(p.IK) {
			continue // its recovery was cancelled (§11.11.4)
		}
		if p.Kind == KindApp && p.State == PeerActive {
			keys = append(keys, UnlockKey{DeviceID: p.ID, IK: p.IK, KEM: p.KEM, Attestation: binding(p.IK, p.Attestation)})
		}
	}
	if inv := m.st.Invites[m.st.VaultID]; inv != nil && inv.EnrollIK != nil && !inv.Used && m.now().Before(inv.Exp) {
		keys = append(keys, UnlockKey{DeviceID: enrollDeviceID, IK: inv.EnrollIK, KEM: inv.EnrollKEM, Attestation: binding(inv.EnrollIK, inv.EnrollAttest)})
	}
	// Release R (§11.14.6): a registered phone is no unlock key; a
	// recovered phone is one from the completion until its pairing (its
	// invite), and a transfer's or recovery's new phone is in the `next`
	// part until step 3 (findUnlockKey).
	for _, sortedK := range sortedKeys(m.st.Invites) {
		inv, sortedOK := m.st.Invites[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		// Kept until the phone pairs, past the invite's expiry: a lost
		// ok is resumed by this phone's unlock (owner decision of
		// 2026-10-16, §11.14.6).
		if inv.CreatedBy == inviteByRecovery && inv.EnrollIK != nil {
			present := false
			for _, k := range keys {
				present = present || suite.EqualPublic(k.IK, inv.EnrollIK)
			}
			if !present {
				// The header's binding is kept only for the attested key
				// the invite names (its iOS counter advances there);
				// otherwise the invite's binding. Defence in depth: no
				// known path leaves an earlier key's binding for this ik
				// in the header when the invite is set again for a new
				// attested key (§11.14.6 "A phone that could not tell"):
				// a new recovery request drops the registered phone's
				// key, and a completed recovery cannot be followed by a
				// new request for the same phone. If one did, the
				// earlier key's binding would not win over the invite's.
				att := inv.EnrollAttest
				if b, ok := prev[string(inv.EnrollIK)]; ok && sameAttestedKey(b, att) {
					att = b
				}
				keys = append(keys, UnlockKey{DeviceID: recoveryDeviceID, IK: inv.EnrollIK, KEM: inv.EnrollKEM, Attestation: att})
			}
		}
	}
	sortUnlockKeys(keys)
	m.hdr.UnlockKeys = keys
}

// attestedKey is the part of a device binding (devattest.Binding) that
// names the attested key: the platform, the public key and, on iOS, the
// App Attest key id.
type attestedKey struct {
	Platform  string `json:"platform"`
	PublicKey []byte `json:"pk"`
	KeyID     []byte `json:"key_id"`
}

// sameAttestedKey reports whether bindings a and b are for the same
// attested key. A binding that cannot be read, or names no key, is never
// the same as anything.
func sameAttestedKey(a, b json.RawMessage) bool {
	var ka, kb attestedKey
	if len(a) == 0 || len(b) == 0 || json.Unmarshal(a, &ka) != nil || json.Unmarshal(b, &kb) != nil {
		return false
	}
	return ka.Platform != "" && len(ka.PublicKey) > 0 && ka.Platform == kb.Platform &&
		bytes.Equal(ka.PublicKey, kb.PublicKey) && bytes.Equal(ka.KeyID, kb.KeyID)
}

// enrollDeviceID names the first app's unlock key until its enrollment
// handshake creates the device record.
const enrollDeviceID = "enroll"

// splitBrain is the §12.3 guard: another writer advanced the state. Zeroize
// immediately, without flushing or acking.
func (m *Manager) splitBrain() {
	m.splitBrained = true
	m.zeroize()
}

// zeroize wipes the DEK and every key, and marks the manager locked. It
// also drops every reference to the Ed25519 private keys it wiped (the
// vault's relay and identity keys and the relays' copies): crypto/ed25519
// keeps each key's expanded form (seed, scalar, prefix) cached for as long
// as the key's bytes are reachable, and that copy cannot be wiped: dropped,
// the entry becomes collectible, and the copy is freed by a later GC, never
// wiped. A relay call still in flight when the close's wait ran out keeps
// its key until it ends.
func (m *Manager) zeroize() {
	m.locked = true
	if m.runWake != nil {
		close(m.runWake)
		m.runWake = nil
	}
	// The relay cut off first: the collector, then every relay's calls
	// refused and cancelled. The relays sign with key copies of their own,
	// so the secrets below are destroyed at once; the wait for the
	// cancelled calls (one deadline for all) and the wipe of those copies
	// come last.
	if m.collecting != nil && m.collecting != m.collector {
		_ = m.collecting.Close() // dropped while Step collected with it (dropCollector left it to Step)
	}
	m.collecting = nil
	if m.collector != nil {
		_ = m.collector.Close()
		m.collector = nil
	}
	for _, h := range m.handoffs {
		_ = h.Close() // what they held is redelivered after the unlock
	}
	m.handoffs = nil
	finishRelays := m.cutRelays()
	defer finishRelays() // last: wait for the cancelled calls, wipe their key copies
	// m.relay and m.rk's relays are kept, closed: the workers that run
	// outside the lock get ErrRelayClosed from them, and a ClientRelay lets
	// go of its key once wiped (dropKey).
	m.attStop()
	if m.push != nil {
		m.push.stop()
		m.push = nil
	}
	if m.holdsDEK {
		m.holdsDEK = false
		unlocked.Add(-1)
	}
	if d, ok := m.opt.Sealer.(interface{ Destroy() }); ok {
		d.Destroy() // a KMS sealer's cached data key
	}
	suite.Wipe(m.dek)
	m.dek = nil
	suite.Wipe(m.unlockKey)
	suite.Wipe(m.unlockSecret)
	m.unlockKey, m.unlockSecret = nil, nil
	m.repl.wipe()
	m.repl = nil
	suite.Wipe(m.transferSecret)
	m.transferSecret = nil
	for _, f := range m.features {
		if z, ok := f.(Zeroizer); ok {
			z.Zeroize()
		}
	}
	m.keys.destroy()
	m.keys = nil
	for _, kr := range m.sessions {
		kr.Destroy()
	}
	m.sessions = map[string]*handshake.Keyring{}
	for _, e := range m.volatile {
		suite.Wipe(e.Payload)
	}
	m.volatile = nil
	m.dropCallMsgs()
	for _, e := range m.reqEpochs {
		e.Destroy()
	}
	for _, sortedK := range sortedKeys(m.awaiting) {
		r, sortedOK := m.awaiting[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		r.Abort()
	}
	for _, sortedK := range sortedKeys(m.outgoing) {
		i, sortedOK := m.outgoing[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		i.Abort()
	}
	m.reqEpochs, m.awaiting, m.outgoing = nil, nil, nil
	if m.st != nil {
		m.st.wipe()
	}
	m.st = nil
}

// wipe wipes every key, seed and stored plaintext of a state that is
// dropped whole: a running vault's state at zeroize, and a decoded state an
// unlock or a recovery open refuses (dropDecoded). One list for both, so
// they cannot drift (#18022). Strings cannot be wiped in Go: a held
// request's proxy host and folder paths have their references dropped,
// and bearer tokens (held tokens, the pending unlink's) are left as they
// are. A decoded state may hold a null map entry: every loop skips one.
func (st *State) wipe() {
	st.wipeSnapshots()
	st.wipePlaintexts()
	if st.Attach != nil {
		// k_att, blob keys and held thumbnails (§10.5.1).
		for _, e := range st.Attach.Entries {
			if e != nil {
				e.wipe()
			}
		}
	}
	if st.PendingUnlink != nil {
		st.PendingUnlink.wipe() // the kept send key (§11.14.10); stored under the DEK
	}
	suite.Wipe(st.Relay.Seed)
	if pr := st.Relay.Pending; pr != nil {
		suite.Wipe(pr.Seed)
	}
	for _, o := range st.Relay.Old {
		suite.Wipe(o.Seed)
	}
	st.Pieces.wipe() // the pieces' keys, the filter key, read content, pending puts
	suite.Wipe(st.IdentitySeed)
	suite.Wipe(st.KEMSeed)
	suite.Wipe(st.WakeSeed)
	if st.Push != nil {
		suite.Wipe(st.Push.WakeSeed)
	}
	if st.PushPending != nil {
		suite.Wipe(st.PushPending.WakeSeed)
	}
	for _, r := range st.RetiredKEMs {
		suite.Wipe(r.Seed)
	}
	// The features' saved parts (items, credentials, wallet...): each
	// feature's Load copies what it reads, so these are the only copies left.
	for _, raw := range st.Features {
		suite.Wipe(raw)
	}
	for _, h := range st.Held {
		if h != nil {
			suite.Wipe(h.Note)
			h.Proxy, h.Folders = nil, nil
		}
	}
	for _, p := range st.peers() {
		p.wipe()
	}
	for _, p := range st.pendingPeers() {
		p.wipe() // a requester's name, an agent's pairing grants
	}
	if st.Account != nil {
		suite.Wipe(st.Account.Snapshot)
	}
}

// wipePlaintexts wipes the message plaintexts a state keeps: the held
// requests' inners (§6.8), the cached answers' inners (§8.2) and the held
// outbox entries' plaintexts (§3.4.1). For a whole state that is dropped
// (zeroize, and a decoded state an unlock refuses): the running vault
// wipes each where it drops it (#301).
func (st *State) wipePlaintexts() {
	for _, h := range st.Held {
		if h != nil {
			suite.Wipe(h.Inner)
		}
	}
	for _, r := range st.Responses {
		suite.Wipe(r.Inner) // the map holds the struct; its Inner shares the stored bytes
	}
	for _, e := range st.Outbox {
		if e != nil {
			suite.Wipe(e.Held)
		}
	}
	for _, p := range st.peers() {
		if p != nil && p.Keep != nil {
			for _, k := range p.Keep.Entries {
				suite.Wipe(k.Inner) // §3.4.2 RK14 step 3: the kept inners, up to 8 MiB per peer
			}
		}
	}
}

// wipeSnapshots wipes the state's session and handshake snapshots (every
// peer's epochs, the outgoing, awaiting and request handshakes), for wipe.
func (st *State) wipeSnapshots() {
	for _, p := range st.peers() {
		p.Sessions.Wipe()
	}
	for _, p := range st.pendingPeers() {
		p.Sessions.Wipe()
	}
	for _, og := range st.Outgoing {
		if og != nil {
			og.Init.Wipe()
		}
	}
	for _, aw := range st.Awaiting {
		if aw != nil {
			aw.Resp.Wipe()
		}
	}
	for _, r := range st.Requests {
		if r != nil {
			r.Epoch.Wipe()
		}
	}
}

// wipe wipes what a peer record holds that is not a key: its profile, its
// held asks' answers and an agent's pairing grants (State.wipe).
func (p *Peer) wipe() {
	suite.Wipe(p.Profile)
	suite.Wipe(p.PairGrants)
	if p.Asks != nil {
		for i := range p.Asks.Held {
			suite.Wipe(p.Asks.Held[i].Body)
		}
	}
}

// pendingPeers is the peers of the state's open handshakes and requests,
// not yet among its devices and connections (an outgoing or awaiting
// handshake's New, a request's Peer).
func (st *State) pendingPeers() []*Peer {
	var out []*Peer
	for _, k := range sortedKeys(st.Outgoing) {
		if og := st.Outgoing[k]; og != nil && og.New != nil {
			out = append(out, og.New)
		}
	}
	for _, k := range sortedKeys(st.Awaiting) {
		if aw := st.Awaiting[k]; aw != nil && aw.New != nil {
			out = append(out, aw.New)
		}
	}
	for _, k := range sortedKeys(st.Requests) {
		if r := st.Requests[k]; r != nil && r.Peer != nil {
			out = append(out, r.Peer)
		}
	}
	return out
}

// peers is every peer of the state, devices then connections (each in key
// order), whatever their state.
func (st *State) peers() []*Peer {
	out := make([]*Peer, 0, len(st.Devices)+len(st.Connections))
	for _, k := range sortedKeys(st.Devices) {
		if p := st.Devices[k]; p != nil {
			out = append(out, p)
		}
	}
	for _, k := range sortedKeys(st.Connections) {
		if p := st.Connections[k]; p != nil {
			out = append(out, p)
		}
	}
	return out
}

// track records a Relay the Manager made, for zeroize to close. m.mu is
// held.
func (m *Manager) track(r Relay) Relay {
	if r != nil {
		m.relays = append(m.relays, r)
	}
	if c, ok := r.(*ClientRelay); ok {
		c.goFn = m.Go // its stream reader is one of the vault's goroutines
	}
	return r
}

// cutRelays closes every Relay the Manager made that can be closed: it
// refuses and cancels their calls now, and returns the rest of the close
// (a ClientRelay's wait for its calls and the wipe of its key copies),
// which zeroize runs last against one deadline for them all. m.mu is held.
func (m *Manager) cutRelays() func() {
	deadline := time.Now().Add(relayCloseWait)
	var finish []func(time.Time)
	for _, r := range m.relays {
		switch c := r.(type) {
		case interface{ cut() func(time.Time) }:
			finish = append(finish, c.cut())
		case interface{ Close() }:
			c.Close()
		}
	}
	m.relays = nil
	return func() {
		for _, f := range finish {
			f(deadline)
		}
	}
}

// release closes one relay the vault drops, its key copy wiped (not its
// family), and forgets it.
func (m *Manager) release(r Relay) {
	if r == nil {
		return
	}
	for i, x := range m.relays {
		if x == r {
			m.relays = append(m.relays[:i], m.relays[i+1:]...)
			break
		}
	}
	if c, ok := r.(interface{ Release() }); ok {
		c.Release()
	}
}

// Locked reports whether the vault is locked (by request, split brain or
// error).
func (m *Manager) Locked() bool {
	m.mu.Lock()
	defer m.unlockOnPanic()
	return m.locked
}

// Audit returns a copy of the audit log (dropped and refused messages). It
// holds no secrets.
func (m *Manager) Audit() []AuditEntry {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.st == nil {
		return nil
	}
	return append([]AuditEntry(nil), m.st.Audit...)
}

// FeatureEntries returns the names of the features.<name> entries in the
// vault's state, ascending (tests and tools; 0.26.0, §11.10.8: an image
// creates no entry for a feature it does not register and carries one it
// meets unchanged).
func (m *Manager) FeatureEntries() []string {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.st == nil {
		return nil
	}
	out := make([]string, 0, len(m.st.Features))
	for n := range m.st.Features {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// VaultID returns the vault id.
func (m *Manager) VaultID() string {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.st == nil {
		return ""
	}
	return m.st.VaultID
}

// Lock locks the vault on the owner's request (§12.3): flush, send
// vault.locking to the owner's devices, stop collecting, zeroize.
func (m *Manager) Lock(ctx context.Context) error { return m.LockReason(ctx, "") }

// LockReason is Lock with a reason in vault.locking ("recovery",
// §11.11.1; "" for none).
func (m *Manager) LockReason(ctx context.Context, reason string) error {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if reason == LockDelete {
		return m.deleteLocked(ctx, "host")
	}
	m.lockReason = reason
	m.lockBy = "" // the host's lock, not a device's (0.23.2)
	return m.lockLocked(ctx)
}

// LockDelete as a lock reason deletes the running vault (§12.5): the
// host's deletion (account cancellation) with the full semantics.
const LockDelete = "delete"

// Delete deletes the running vault (§12.5) on the host's authority.
func (m *Manager) Delete(ctx context.Context) error { return m.LockReason(ctx, LockDelete) }

func (m *Manager) deleteLocked(ctx context.Context, via string) error {
	if m.locked {
		return ErrLocked
	}
	m.beginDelete(via, m.now())
	m.deletePending = false
	if err := m.persist(ctx, false); err != nil {
		if errors.Is(err, ErrSplitBrain) {
			return err
		}
		// The state may not be marked: finishDelete still writes the
		// header's mark and asks the host before anything of step 2
		// (0.51.0), and erasing needs no marker. The header's mark and
		// the host's commit the deletion and what is queued (finishDelete).
	}
	return m.finishDelete(ctx)
}

func (m *Manager) lockLocked(ctx context.Context) error {
	if m.locked {
		return nil
	}
	// (0.97.0 §10.10 "Order") The call messages held in memory are dropped
	// first: their markers end in the drain below, and vault.locking never
	// waits behind them.
	m.dropCallMsgs()
	if m.st != nil && m.st.Deleting != nil {
		return m.lockDeleting(ctx)
	}
	// Deliver what is queued and stored first (an interrupted batch may
	// have left deposits, such as an hs.fin, in the outbox), then flush.
	// Entries no write has stored yet (a batch whose write failed) wait:
	// the lock's own write stores them, or nothing does.
	m.drainOutbox(ctx)
	// Waiting: entries no write has stored, or (review M1) no write since a
	// clean load, so that the first drain sent nothing and the second, after
	// this write, may.
	waiting := len(m.unstored) > 0 || m.st != nil && m.st.loadedClean
	// A device's vault.lock names the device (0.23.2, §10.9); a lock
	// with a reason (owner check, recovery) or by the host has none.
	by := ""
	if m.lockReason == "" {
		by = m.lockBy
	}
	ref := ""
	if m.lockReason == LockIdle {
		ref = LockIdle // §10.9 (0.29.0, release L): the idle lock, §3.6.8
	}
	m.record(Activity{Kind: "vault.locked", DeviceID: by, Ref: ref, Audit: true}, m.now())
	// A clean end (card GC #6875) is the last write, after the last drain:
	// this one, unless entries wait to go after it.
	if m.st != nil { // zeroized by a split brain in the drain above: persist says so
		m.st.CleanEnd = !waiting
	}
	err := m.persist(ctx, false)
	if errors.Is(err, ErrSplitBrain) {
		return err
	}
	if err == nil {
		if waiting {
			// What the write just stored goes out before vault.locking,
			// which must not overtake it.
			m.drainOutbox(ctx)
			if m.st != nil {
				m.st.CleanEnd, m.dirty = true, true // the last write, after the last drain
			}
			if err := m.flushIfDirty(ctx); errors.Is(err, ErrSplitBrain) {
				// The drain's settled write (a transfer's notice the
				// lock's write stored) lost to another copy: zeroized,
				// nothing more is sent.
				return err
			}
		}
		// Host reports a batch whose write failed kept pending: this
		// write stored what they describe (ProcessBatch).
		m.reportAlarms()
		m.reportAppKey()
		m.pushLockWake(m.sendLocking(ctx)) // §14.2 trigger 3, before zeroizing
	}
	// A write that failed: the vault ends as a crash would, with what is
	// stored. vault.locking and its wake would be sealed for the devices
	// and sessions in memory, which may not be the stored ones (a phone
	// move whose step 2 was not stored), so neither is sent; the next
	// unlock starts from the stored state, and `locked` reports the
	// stored header (storedView).
	vid := m.st.VaultID
	m.zeroize()
	if !m.Panicked() { // a panic's end is an error, never a lock (the process says so)
		m.report("locked", vid, m.opt.Release.PCR0)
	}
	return err
}

// headerView is what the lifecycle reports of a header: its app key,
// backup bit, `next` part and header_seq.
type headerView struct {
	appKey    []byte
	appKeySeq uint64
	backup    *bool
	next      bool
	headerSeq uint64
}

func viewOf(h *Header) *headerView {
	v := &headerView{appKey: append([]byte(nil), h.AppKey...), appKeySeq: h.AppKeySeq, next: h.Next != nil, headerSeq: h.HeaderSeq}
	if len(h.AppKey) == 0 {
		v.appKey = nil
	}
	if h.CredentialBackup != nil {
		b := *h.CredentialBackup
		v.backup = &b
	}
	return v
}

// lockDeleting locks a vault whose deletion is marked and whose step 2 has
// not run (a marking flush that failed, a lock that came first; 0.51.0,
// §12.5): nothing of the deletion leaves, neither the outbox (its notices)
// nor vault.locking. The mark is flushed if it is not stored, and the
// next unlock finishes the deletion.
func (m *Manager) lockDeleting(ctx context.Context) error {
	var err error
	if m.dirty || !m.markStored {
		err = m.persist(ctx, false)
		if errors.Is(err, ErrSplitBrain) {
			return err
		}
	}
	vid := m.st.VaultID
	m.zeroize()
	if !m.Panicked() { // a panic's end is an error, never a lock (the process says so)
		m.report("locked", vid, m.opt.Release.PCR0)
	}
	return err
}

func (m *Manager) report(event, vaultID, release string) {
	if m.opt.Lifecycle != nil {
		ev := LifecycleEvent{Event: event, VaultID: vaultID, Release: release,
			VaultVersion: m.opt.Release.PCR0, StateVersion: StateVersion}
		if event == "locked" || event == EventAppKey || event == "unlocked" || event == "enrolled" {
			ev.AppKey, ev.AppKeySeq = m.AppKey()
		}
		if event == "locked" || event == EventCredentialBackup || event == "unlocked" || event == "enrolled" {
			ev.CredentialBackup = m.CredentialBackup()
		}
		if (event == "locked" || event == "unlocked") && m.hdr != nil {
			next := m.hdr.Next != nil
			ev.Next, ev.HeaderSeq = &next, m.hdr.HeaderSeq
		}
		if v := m.storedView; event == "locked" && v != nil {
			// The stored header's values (§11.5): after a lock whose write
			// succeeded they are the header in memory; after a write that
			// failed (the lock's, a deletion's mark, a batch's header
			// write) not those set in memory and never stored (a
			// transfer's next app key, completeTransfer; the header_seq a
			// failed header write counted).
			next := v.next
			ev.AppKey, ev.AppKeySeq = append([]byte(nil), v.appKey...), v.appKeySeq
			if len(v.appKey) == 0 {
				ev.AppKey = nil
			}
			ev.CredentialBackup, ev.Next, ev.HeaderSeq = nil, &next, v.headerSeq
			if v.backup != nil {
				b := *v.backup
				ev.CredentialBackup = &b
			}
		}
		m.opt.Lifecycle(ev)
	}
}

// AppKey returns the vault's app key and its change count (0.15.0).
// It reads the header, which a lock leaves in place.
func (m *Manager) AppKey() ([]byte, uint64) {
	if m.hdr == nil || len(m.hdr.AppKey) == 0 {
		return nil, 0
	}
	return append([]byte(nil), m.hdr.AppKey...), m.hdr.AppKeySeq
}

// CredentialBackup returns the header's backup bit (nil before 0.16.0).
func (m *Manager) CredentialBackup() *bool {
	if m.hdr == nil || m.hdr.CredentialBackup == nil {
		return nil
	}
	b := *m.hdr.CredentialBackup
	return &b
}

// RecoveryRefusal reports whether a running vault would refuse a recovery
// (0.16.0, §11.11.1): "no_credential", "no_backup" or "". It decides from
// its own state, before anything is locked.
func (m *Manager) RecoveryRefusal() string {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil {
		return ""
	}
	switch {
	case !m.hasGate() || !m.credentialExists():
		return "no_credential"
	case !m.backupCopy():
		return "no_backup"
	}
	return ""
}

// setAppKey makes key the vault's app key (a transfer's or a recovery's
// new app, §6.7.1, §11.11.5): app_key_seq + 1, written with the batch's
// header and reported after the flush.
func (m *Manager) setAppKey(key []byte) {
	m.hdr.AppKey = append([]byte(nil), key...)
	m.hdr.AppKeySeq++
	m.appKeyChanged = true
	m.dirty = true
}

// reportAppKey reports a changed app key after the flush that stored it.
// After a panic only the orphan clears go (they remove a key no stored
// header names): the app key, the backup bit and the name would describe
// a state the panic may have left half changed, which no write stores.
func (m *Manager) reportAppKey() {
	if m.st == nil {
		return
	}
	if m.Panicked() {
		m.resendOrphans()
		return
	}
	if m.appKeyChanged {
		m.appKeyChanged = false
		m.nextCleared = false // app_key clears app_key_next by its seq
		m.report(EventAppKey, m.st.VaultID, m.opt.Release.PCR0)
	}
	if m.nextCleared {
		// A dropped replacement (§11.14.2): the current key again, with
		// next_cleared.
		m.nextCleared = false
		if m.opt.Lifecycle != nil {
			ev := lifecycle(m.opt, EventAppKey, m.st.VaultID, m.opt.Release.PCR0)
			ev.AppKey, ev.AppKeySeq = m.AppKey()
			ev.NextCleared, ev.HeaderSeq = true, m.hdr.HeaderSeq
			if ev.AppKey != nil {
				m.opt.Lifecycle(ev)
			}
		}
	}
	m.resendOrphans()
	if m.backupChanged {
		m.backupChanged = false
		m.report(EventCredentialBackup, m.st.VaultID, m.opt.Release.PCR0)
	}
	m.reportName()
}

// StateVersion is the vault-state format version reported in lifecycle
// events (§11.5). Release R raised it to 2 (format 0x02, §11.14.1);
// release 29 raises it to 3 (§6.3.1 "No upgrade": messaging_release).
const StateVersion = 3

// MessagingRelease is the state marker this release writes and the
// smallest it opens (§6.3.1 "No upgrade: release 29 starts clean").
const MessagingRelease = 29

// stateSupported reports whether a state opened from the store may run
// (R29-U1): its messaging_release is 29 or more.
func stateSupported(st *State) bool { return st.MessagingRelease >= MessagingRelease }

// Crash discards the in-memory vault without flushing (tests: process
// death; a panic). It waits at most crashLockWait for the manager's lock: a
// panic that left it held (no deferred unlock) must not hang the end, and
// the vault process then ends (Options.OnPanic), which wipes its memory.
func (m *Manager) Crash() {
	if !m.tryLockFor(crashLockWait) {
		return
	}
	defer m.unlockOnPanic()
	m.zeroize()
}
