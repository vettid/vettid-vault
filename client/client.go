// Package client is the reference client for a vault's owner devices: an
// app, desktop or agent (VAULT-MESSAGING §6.7, §9.1, §11.3). It enrolls or
// pairs with a vault, keeps the session (including vault-initiated rekeys),
// exchanges requests, responses and events, and handles token refresh and
// identity rotation. It is used by vaultctl and the end-to-end tests, and is
// the model for the app clients (VAULT-PLAN phase V6).
//
// State (Save/Load) contains private keys: store it encrypted or with
// restrictive permissions.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/nitro"
	"github.com/vettid/vettid-vault/vms/paircode"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

const devicePairRejected = "device.pair.rejected"

// Errors.
var (
	ErrNotPaired = errors.New("client: not paired with a vault")
	ErrProtocol  = errors.New("client: unexpected message from the vault")
	ErrToken     = errors.New("client: token invalid")
	// ErrPairRejected: the owner rejected this pairing or transfer on the
	// phone (device.pair.rejected, VAULT-MESSAGING §6.7, 0.10.5).
	ErrPairRejected = errors.New("client: pairing rejected on the phone")
	// ErrRefused: the vault's mailbox refused this device, the refused
	// relay key of §6.7.1: it answered a deposit token_revoked, and the
	// round that followed found no newer token (§8.6, round.go). The
	// device sends nothing more to that mailbox, keeps collecting its own
	// (a device.unlinked may be waiting) and does not erase its state on
	// this answer alone; it counts toward offering an erase. A later
	// valid token from the vault clears it.
	ErrRefused = errors.New("client: refused by the vault's mailbox (token_revoked)")
	// ErrOutboxDropped wraps a relay error that made Poll drop an
	// outbox entry for good (a client error other than 429).
	ErrOutboxDropped = errors.New("client: outbox deposit refused")
	// ErrHandshakeUnsent: the hs.fin of this device's pairing could not
	// be deposited, so the vault cannot complete the handshake.
	ErrHandshakeUnsent = errors.New("client: hs.fin could not be deposited")
	// ErrRunning: Run was called while it already runs, or Poll while
	// Run runs.
	ErrRunning = errors.New("client: Run is already running")
)

// Config configures a Device.
type Config struct {
	Role     string // "app", "desktop" or "agent"
	Name     string
	RelayURL string // the device's own relay
	// HTTP is the client for the relays. A resend the Device can't see
	// (a proxy's, or a transport's that doesn't report its writes through
	// net/http/httptrace) isn't counted, so a collect whose earlier answer
	// was lost there still counts as answered once (§8.6).
	HTTP *http.Client
	// Now is the clock (time.Now when nil). It must not run backwards
	// while the Device runs, as time.Now doesn't: §8.6's DrainAfter is
	// measured on it.
	Now func() time.Time
	// PollWait is the long-poll wait used while waiting (default 2 s).
	PollWait time.Duration
	// Trust pins the Nitro root and manifest keys for the alternate
	// channel (§11.2). With Trust set, vault.enrolled must carry a valid
	// attestation for the pending enrollment.
	Trust *Trust
	// Persist, if set, saves the device state (what Save returns) after
	// the messages of a collected batch are handled and before any of
	// them is acknowledged, as VAULT-MESSAGING §8.3 has devices do with
	// their local storage. If it returns an error, Poll returns that
	// error and acknowledges none of the batch, so the relay delivers it
	// again. The deposits that handling makes (a rekey's hs.resp, a
	// pairing's hs.fin, relay.token.issued and relay.token.refresh)
	// wait in the state's outbox until Persist has saved them and are
	// deposited after it, before the acks. Poll calls Persist without
	// the device's lock held and never twice at once; Persist may call
	// the Device's methods, though not Poll or the waiting calls. The
	// state slice is wiped when Persist returns: copy it to keep it.
	// Persist covers what the client records while handling (keys and
	// sessions, tokens, device.paired, the msg_ids seen); the responses
	// and events it hands to the caller stay in memory as before, so
	// what the caller makes of them is the caller's to save (or, with
	// PersistBatch, saved in the same write).
	//
	// Nothing a batch brought reaches the caller before the batch is
	// saved: its responses and events are held back from the waiting
	// calls until a Persist succeeds, and a pairing's SAS is returned
	// only once its hs.fin is saved and deposited. After a Persist
	// error the next Poll calls Persist again before collecting.
	// Terminal deposit errors from the outbox are returned by Poll
	// (ErrRefused, ErrOutboxDropped); see flushOutboxLocked for the
	// outbox's rules.
	//
	// Nil: each message is acknowledged right after it is handled, its
	// deposits are made at once, and the state is saved only when the
	// caller calls Save. In both modes a deposit to the vault's mailbox
	// answered token_revoked opens a round (§8.6, round.go), which either
	// goes on with a newer token or makes the device refused (ErrRefused,
	// Refused): it then sends nothing more to that mailbox. Without
	// Persist, the vault's request whose answer opened the round (the
	// answer deposited while handling it) is acked all the same and its
	// answer lost. Use Persist where that matters (the agent connector
	// does).
	Persist func(state []byte) error
	// PersistBatch, if set, is used instead of Persist, with everything
	// Persist's contract says, and is also given batch: the responses
	// and events handled and not yet saved, oldest first (this batch's,
	// and those of earlier batches whose save failed, which it is given
	// again). Nothing of them is acknowledged before it returns nil, so
	// a caller that keeps what it makes of them in the same save loses
	// none of it to a crash (AGENT-PLAN §7.1 AV1: the agent connector's
	// grants, access session and unlink). batch is nil when nothing is
	// held (a save of the state alone, such as a queued hs.confirm). It is
	// the caller's own slice, but the *Inner values in it are shared: the
	// same values go to the waiting calls and Events once the save
	// succeeds, as with Persist, so never modify them, and copy what you
	// keep: the client wipes the body of a message once the helper that
	// takes it (AwaitEnrolled, AwaitPaired, Op and the operations built on
	// it, ActionResult and the other event waits) is done with it. As with Events, a response may appear twice (an answer and
	// its replay, §8.2), and a response also reaches its waiting call:
	// key what you derive on ID and Re. Like Persist, it must not call
	// Poll, Deliver or the waiting calls. After an error the next Poll
	// calls it again before it collects, with the same messages (and any
	// that Deliver handled since).
	PersistBatch func(state []byte, batch []*envelope.Inner) error
	// RunError, if set, receives each error of a Poll that Run makes
	// (a Persist or PersistBatch error, a collect error, ErrRefused,
	// ErrOutboxDropped).
	// Run keeps collecting after it, with a backoff.
	RunError func(error)
}

// State is the device's persistent state.
type State struct {
	Role      string `json:"role"`
	Name      string `json:"name"`
	RelayURL  string `json:"relay_url"`
	IKSeed    []byte `json:"ik_seed"`
	KEMSeed   []byte `json:"kem_seed"`
	RelaySeed []byte `json:"relay_seed"`

	VaultID  string       `json:"vault_id,omitempty"`
	DeviceID string       `json:"device_id,omitempty"`
	Vault    *VaultRecord `json:"vault,omitempty"`

	Outgoing *handshake.InitiatorState  `json:"outgoing,omitempty"`
	Awaiting []handshake.ResponderState `json:"awaiting,omitempty"`
	// AwaitingSince is when each Awaiting responder was created, in the
	// same order, so that one whose hs.fin never comes can be dropped.
	AwaitingSince []time.Time          `json:"awaiting_since,omitempty"`
	Seen          map[string]time.Time `json:"seen,omitempty"`
	// SeenInner is the second dedupe layer (§8.2): the inner id of each
	// message handled, so that the vault's retransmission, stored under a
	// new msg_id, is handled once. Kept 16 days, saved with the batch.
	SeenInner map[string]time.Time `json:"seen_inner,omitempty"`
	// IssuedExp is the expiry of the standing token we last gave the vault.
	IssuedExp time.Time `json:"issued_exp,omitempty"`
	// Alt is the alternate-channel state (§11.10.6, §13.2).
	Alt *AltState `json:"alt,omitempty"`
	// Credential is this app's copy of the Protean Credential (§3.5): the
	// sealed blob, useless without the vault's CEK and the password.
	Credential *CredentialCopy `json:"credential,omitempty"`
	// UTKs is this app's pool of one-time transaction keys (§3.5.4).
	UTKs []UTK `json:"utks,omitempty"`
	// Recovery is set while this app recovers a vault (§11.11).
	Recovery *RecoveryState `json:"recovery,omitempty"`
	// AppKey is the app key's P-256 scalar (0.15.0, §11.12.2; an app
	// holds it in hardware, this reference client in its state).
	AppKey []byte `json:"app_key,omitempty"`
	// UserGUID is the member's id from the redeem or the recovery claim
	// (0.15.0), or a transfer's device.paired (0.17.0): the sealed
	// requests carry it.
	UserGUID string `json:"user_guid,omitempty"`
	// AttestChain is the certificate chain of this app's Android device
	// key, as sent at its last attestation (Android Keystore keeps it
	// with the key). 0.27.0 (§11.7.1): it is sent again with each unlock
	// until the vault has recorded this app's signer (SignerBound).
	AttestChain [][]byte `json:"attest_chain,omitempty"`
	SignerBound bool     `json:"signer_bound,omitempty"`
	// PhoneKey stands in for the phone key, the Android Keystore's
	// non-exportable HMAC key (release R, §11.14.1; this reference client
	// holds it in its state), with the vault id its secrets name and the
	// epoch of the current secret (1 at enrollment, a transfer and a
	// recovery; one higher at each pin.change and vault.secret.renew).
	PhoneKey    []byte `json:"phone_key,omitempty"`
	SecretVault string `json:"secret_vault,omitempty"`
	Epoch       uint64 `json:"epoch,omitempty"`
	// Outbox holds the deposits to the vault made while a batch was
	// handled with Config.Persist set, until the relay accepts them.
	Outbox []OutboxEntry `json:"outbox,omitempty"`
	// Paired is what device.paired told this device (Paired).
	Paired *Paired `json:"paired,omitempty"`
	// RefusedTokens are the tokens for the vault's mailbox that it
	// refused (token_revoked), RefusedJTI the held token's jti once the
	// device is refused under it (§8.6, round.go).
	RefusedTokens []RefusedMark `json:"refused_tokens,omitempty"`
	RefusedJTI    string        `json:"refused_jti,omitempty"`
	// PairingPending: this device started a handshake (pairing,
	// enrollment, recovery) and has not had its device.paired or
	// device.pair.rejected yet. A device.paired arriving otherwise, once
	// the device has its id, is dropped (§6.7).
	PairingPending bool `json:"pairing_pending,omitempty"`
}

// Paired is what device.paired told this device (VAULT-MESSAGING §6.7,
// the §10.3 row), recorded when the message is handled and kept in the
// state, so that a device restarted after a crash can still read it.
// The standing token it carried is in the vault record.
type Paired struct {
	DeviceID string `json:"device_id"`
	Role     string `json:"role,omitempty"`
	VaultID  string `json:"vault_id,omitempty"`
	// Release and ReleaseNumber are what the message named. The floor
	// for unlocks is Alt's Release and ReleaseNumber, which device.paired
	// raises and never lowers: callers take the floor from Alt.
	Release       string `json:"release,omitempty"`
	ReleaseNumber uint64 `json:"release_number,omitempty"`
	// SessionExpiresAt is the end of the first access session, when the
	// owner approved the pairing of a desktop or agent with one (§6.8);
	// zero without one.
	SessionExpiresAt time.Time `json:"session_expires_at"`
	// Transfer, CredentialVersion and UserGUID: a transfer's new app
	// only (§6.7.1).
	Transfer          bool   `json:"transfer,omitempty"`
	CredentialVersion uint64 `json:"credential_version,omitempty"`
	UserGUID          string `json:"user_guid,omitempty"`
	// ReceivedAt is when the device handled device.paired (its clock).
	ReceivedAt time.Time `json:"received_at"`
}

// OutboxEntry is one deposit to the vault waiting in State.Outbox: an
// envelope already sealed, deposited on the vault token held when it
// is sent.
type OutboxEntry struct {
	// Kind: "hs.fin", "hs.resp", "token" (a standing token for the
	// vault: relay.token.issued; in a state saved before "token.re", also
	// a relay.token.refresh reply), "token.re" (a relay.token.refresh
	// reply), "refresh" (a relay.token.refresh request), "hs.confirm" or
	// "".
	Kind     string    `json:"kind,omitempty"`
	RelayURL string    `json:"relay_url"`
	Mailbox  string    `json:"mailbox"`
	Payload  []byte    `json:"payload"`
	Created  time.Time `json:"created"`

	seq uint64 // in memory: the order it was queued in (Device.nextSeq)
}

// outboxMaxAge bounds how long an outbox entry is retried: a vault
// refuses durable messages whose ts is more than 16 days old (§8.4).
// outboxCap bounds the outbox: past it, the oldest entry is dropped.
const (
	outboxMaxAge = 16 * 24 * time.Hour
	outboxCap    = 64
	// maxRetryAfter bounds a relay's retry_after (seconds).
	maxRetryAfter = 3600
)

// VaultRecord is what the device knows about its vault.
type VaultRecord struct {
	IK       []byte                 `json:"ik"`
	KEM      []byte                 `json:"kem"`
	RelayURL string                 `json:"relay_url"`
	Mailbox  string                 `json:"mailbox"`
	RelayPK  []byte                 `json:"relay_pk"`
	Token    string                 `json:"token,omitempty"`
	TokenExp time.Time              `json:"token_exp,omitempty"`
	Sessions handshake.KeyringState `json:"sessions"`
	Suite    uint8                  `json:"suite"`
	// Confirmed is the device's confirmed epoch with the vault (0.86.0,
	// §6.3.1 "Responder"): the newest under which the vault sent anything
	// but hs.fin. Nil: the current epoch.
	Confirmed []byte `json:"confirmed,omitempty"`
	// ConfirmAt is when the device last sent (queued) hs.confirm to the
	// vault (§6.3.1 "Responder": again 12 days after it while its epoch
	// is unconfirmed, vettid.org #554).
	ConfirmAt time.Time `json:"confirm_at,omitzero"`
	// Chain is the vault's identity links this device has followed
	// (§3.4, S8): a rekey's or identity.rotate's leading links in it are
	// not followed again.
	Chain []json.RawMessage `json:"chain,omitempty"`
}

// Features are this client's receiving-side capabilities (0.86.0,
// §6.3.1 "Deployment", §10.2): sent in device.features after each epoch
// it activates and in the inner features field of every message to its
// vault. hs_confirm: it confirms the vault's rekeys with hs.confirm and
// keeps its confirmed epoch (the responder half); a device initiates no
// rekey, so the initiator half does not arise. relay_follow is not
// implemented.
func Features() []string { return []string{handshake.CapConfirm} }

// Device is one owner device. Its keys, its sessions and the messages it
// has handled stay in memory until Close, which wipes them; call Close when
// done with it (after Save, if the state is to be kept).
type Device struct {
	mu  sync.Mutex
	cfg Config
	st  *State

	// unlockID is the vault's name for the unlock this device last made
	// (0.29.0, release L, §10.2 "Locks"): from the enroll, unlock or
	// recovery-open result, memory only. "" for a release before L, or
	// before any unlock: the device then locks unbound (LockVault).
	unlockID string
	// reconfirmed is when hs.confirm was last sent again (memory only).
	reconfirmed time.Time

	// leashStatus caches an agent's LEASH status statements by grant id
	// (memory only; refreshed before they expire, §10.11).
	leashStatus map[string]*cachedStatus
	leashGrants json.RawMessage // the leash.grant.updated body with the highest grant_seq
	leashSeq    uint64          // its grant_seq (0 before the first numbered one)

	ik       ed25519.PrivateKey
	kem      *suite.PrivateKey
	relayKey ed25519.PrivateKey
	own      *relayclient.Client

	keyring  *handshake.Keyring
	ini      *handshake.Initiator
	sas      string // the SAS of the last pairing handshake (0.10.3)
	hsFailed bool   // the last hs.resp aborted the handshake
	awaiting []*handshake.Responder
	pruned   time.Time // the last pruneSeen
	// asked holds the ids of the requests sent and not yet answered, in
	// memory: a send or resend of an id arms it, the vault's answer disarms it.
	asked map[string]time.Time // id -> when it is disarmed
	// awaitingSince is when each awaiting responder was created.
	awaitingSince []time.Time
	events        []*envelope.Inner
	pending       *pendingUnlock
	lastUTK       UTK

	// sem (capacity 1) serializes every Poll (collect, handle, Persist,
	// deposits, acks) and every outbox flush; taking it honours the
	// caller's context.
	sem chan struct{}
	// wake is closed and replaced (mu held) at the end of every Poll and
	// when Run stops: waiting calls wait on it while Run collects.
	wake chan struct{}
	// running: Run collects; runDone is closed when it stops.
	running bool
	runDone chan struct{}
	// batching is set (with mu held) while a batch is handled for
	// Persist: deposits go to the outbox instead of the relay.
	batching bool
	// nextSeq numbers outbox entries as they are queued; savedSeq is the
	// highest a successful Persist (or the loaded state) holds: only
	// entries up to it are deposited, so that nothing leaves before it
	// is saved. Entries are found by their number, never by position,
	// so removing some (startPairing) cannot shift what a flush tried.
	nextSeq, savedSeq uint64
	// dirty: a handled batch is not saved yet (its Persist failed); the
	// next Poll calls Persist again before collecting. held keeps the
	// responses and events of unsaved batches from the waiting calls.
	dirty bool
	held  []*envelope.Inner
	// closed is set by Close; closeCtx is cancelled by it, which ends a
	// poll, deposit or wait in progress (Close, d.mu).
	closed      bool
	closeCtx    context.Context
	closeStop   context.CancelFunc
	closeDone   chan struct{} // closed once Close has wiped
	wipePending bool          // Close ran during a callback: the next release wipes
	callbacks   atomic.Int32  // Persist, PersistBatch or RunError calls in progress
	// outboxFails counts consecutive transient outbox failures;
	// outboxNext is when the outbox may be tried again (§8.6 backoff).
	outboxFails int
	outboxNext  time.Time
	// finErr: this pairing's hs.fin left the outbox without being
	// deposited. refused: the vault's mailbox answered token_revoked.
	finErr  error
	refused error
	// persistErr is the last Persist error while the device is dirty.
	persistErr error

	// §8.6 round (round.go), memory only. refusedErr: the relay's refusal
	// that opened the round. roundTry: the jti of the round's one more
	// try. collectN numbers the collects; roundN is collectN when the
	// round opened. openedAt: this Device's start; unsureAt: its last
	// collect that failed, was sent more than once or brought a batch not
	// stored. roundReadAt: the last read of an open round. heldRefresh:
	// the vault's relay.token.refresh requests held back, the newest kept
	// across batches. stateGen counts changes to the round's stored state
	// (saveLocked). unlinked: device.unlinked came.
	refusedErr       error
	roundTry         string
	collectN, roundN uint64
	openedAt         time.Time
	unsureAt         time.Time
	roundReadAt      time.Time
	heldRefresh      []heldReq
	stateGen         uint64
	unlinked         bool
}

func (c *Config) defaults() {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 60 * time.Second}
	}
	if c.PollWait == 0 {
		c.PollWait = 2 * time.Second
	}
	c.RelayURL = strings.TrimRight(c.RelayURL, "/")
}

// New creates a device with fresh keys and registers its mailbox.
func New(ctx context.Context, cfg Config) (*Device, error) {
	d, err := Generate(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := d.own.Register(ctx); err != nil {
		return nil, err
	}
	return d, nil
}

// Generate creates a device with fresh keys without registering its
// mailbox (in-process tests; New registers).
func Generate(cfg Config) (*Device, error) {
	cfg.defaults()
	st := &State{Role: cfg.Role, Name: cfg.Name, RelayURL: cfg.RelayURL}
	for _, p := range []*[]byte{&st.IKSeed, &st.KEMSeed, &st.RelaySeed} {
		b, err := suite.RandomBytes(32)
		if err != nil {
			return nil, err
		}
		*p = b
	}
	return open(cfg, st)
}

// Load restores a device from Save output.
func Load(cfg Config, data []byte) (*Device, error) {
	cfg.defaults()
	var st State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, err
	}
	if cfg.Role == "" {
		cfg.Role, cfg.Name = st.Role, st.Name
	}
	if cfg.RelayURL == "" {
		cfg.RelayURL = st.RelayURL
	}
	return open(cfg, &st)
}

func open(cfg Config, st *State) (*Device, error) {
	if st.Seen == nil {
		st.Seen = map[string]time.Time{}
	}
	if st.SeenInner == nil {
		st.SeenInner = map[string]time.Time{}
	}
	d := &Device{cfg: cfg, st: st, sem: make(chan struct{}, 1), wake: make(chan struct{}),
		ik: ed25519.NewKeyFromSeed(st.IKSeed), relayKey: ed25519.NewKeyFromSeed(st.RelaySeed)}
	d.closeCtx, d.closeStop = context.WithCancel(context.Background())
	var err error
	if d.kem, err = suite.NewPrivateKey(st.KEMSeed); err != nil {
		return nil, err
	}
	d.own = d.relayClient(st.RelayURL)
	for i := range st.Outbox {
		d.nextSeq++
		st.Outbox[i].seq = d.nextSeq
	}
	d.savedSeq = d.nextSeq
	d.keyring = &handshake.Keyring{}
	if st.Vault != nil {
		if d.keyring, err = handshake.ImportKeyring(st.Vault.Sessions); err != nil {
			return nil, err
		}
	}
	if st.Outgoing != nil {
		if d.ini, err = handshake.RestoreInitiator(*st.Outgoing, d.ik); err != nil {
			return nil, err
		}
	}
	stale := false
	for i, a := range st.Awaiting {
		if st.Vault == nil || !bytes.Equal(a.VerifyIK, st.Vault.IK) {
			// H5 (§3.4.1 "A device or agent and its vault's links"): an
			// answer pinned to an ik that is no longer the vault's, as a
			// state saved before the drop could hold, is not taken up.
			stale = true
			continue
		}
		r, err := handshake.RestoreResponder(a)
		if err != nil {
			return nil, err
		}
		d.awaiting = append(d.awaiting, r)
		since := cfg.Now()
		if i < len(st.AwaitingSince) {
			since = st.AwaitingSince[i]
		}
		d.awaitingSince = append(d.awaitingSince, since)
	}
	if stale {
		d.exportAwaiting()
	}
	d.openedAt = cfg.Now()
	if d.settledLocked() {
		// Refused under the token held, in an earlier run (§8.6).
		d.refused = fmt.Errorf("%w: %w", ErrRefused, &relayclient.Error{Status: 403, Code: "token_revoked"})
	}
	return d, nil
}

func (d *Device) relayClient(url string) *relayclient.Client {
	c := relayclient.New(url, d.relayKey)
	c.HTTP, c.Now = d.cfg.HTTP, d.cfg.Now
	return c
}

// Save returns the device state (secret). ErrClosed once the Device is
// closed: its keys are wiped.
func (d *Device) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrClosed
	}
	d.export()
	return json.Marshal(d.st)
}

// dropOutgoingSnapshot wipes and drops the stored snapshot of a handshake
// that ended (its eph seed, K_s, n_I, and the hs.init body with a
// transfer's unlock secret), rather than leave it until the next export.
// d.mu is held.
func (d *Device) dropOutgoingSnapshot() {
	wipeBytes(reflect.ValueOf(d.st.Outgoing))
	d.st.Outgoing = nil
}

func (d *Device) export() {
	// The snapshots replaced hold key material: wiped, not left behind.
	if d.st.Vault != nil {
		wipeBytes(reflect.ValueOf(&d.st.Vault.Sessions))
		d.st.Vault.Sessions = d.keyring.Export()
	}
	wipeBytes(reflect.ValueOf(d.st.Outgoing))
	d.st.Outgoing = nil
	if d.ini != nil {
		if s, err := d.ini.Export(); err == nil {
			d.st.Outgoing = &s
		}
	}
	d.exportAwaiting()
}

// testExportAwaitingHook, set only by tests, runs at each exportAwaiting.
var testExportAwaitingHook func()

// exportAwaiting replaces the stored responder snapshots with those of the
// responders still awaiting hs.fin, the old ones wiped. d.mu is held.
func (d *Device) exportAwaiting() {
	if testExportAwaitingHook != nil {
		testExportAwaitingHook()
	}
	wipeBytes(reflect.ValueOf(d.st.Awaiting))
	d.st.Awaiting, d.st.AwaitingSince = nil, nil
	for i, r := range d.awaiting {
		if s, err := r.Export(); err == nil {
			d.st.Awaiting = append(d.st.Awaiting, s)
			d.st.AwaitingSince = append(d.st.AwaitingSince, d.awaitingSince[i])
		}
	}
}

// RelayAddr returns the device's relay address.
func (d *Device) RelayAddr() handshake.RelayAddr {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return handshake.RelayAddr{} // the key is wiped
	}
	return d.relayAddrLocked()
}

// signShare signs a call share with the identity key, under the lock:
// Close wipes the key under it.
func (d *Device) signShare(m []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrClosed
	}
	return callwire.SignShare(d.ik, m)
}

// borrowRelay returns a relay client for url with its own copy of the
// relay key, for a transfer that runs without the lock (a blob), and a
// done that wipes the copy. Close wipes the Device's key, not the copy,
// and cuts the transfer short through ctx's bound.
func (d *Device) borrowRelay(url string) (*relayclient.Client, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, nil, ErrClosed
	}
	key := append(ed25519.PrivateKey(nil), d.relayKey...)
	c := relayclient.New(url, key)
	c.HTTP, c.Now = d.cfg.HTTP, d.cfg.Now
	return c, func() { wipeKey(key); c.Key = nil }, nil
}

// relayAddrLocked is RelayAddr; d.mu is held.
func (d *Device) relayAddrLocked() handshake.RelayAddr {
	pk := append(ed25519.PublicKey(nil), d.relayKey.Public().(ed25519.PublicKey)...)
	return handshake.RelayAddr{URL: d.st.RelayURL, Mailbox: relayauth.MailboxID(pk), PK: pk}
}

// IdentityKey returns the device's ik.
// After Close it returns nil: the key is wiped.
func (d *Device) IdentityKey() ed25519.PublicKey {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	return d.identityKeyLocked()
}

// identityKeyLocked is IdentityKey; d.mu is held.
func (d *Device) identityKeyLocked() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), d.ik.Public().(ed25519.PublicKey)...)
}

// KEMKey returns the device's static KEM key.
func (d *Device) KEMKey() *suite.PublicKey { return d.kem.Public() }

// VaultID returns the vault id once known.
func (d *Device) VaultID() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.VaultID
}

// Paired returns what device.paired told this device, and false before
// it arrived. After AwaitPaired it holds that message's fields, e.g. the
// first access session's end (Paired.SessionExpiresAt).
func (d *Device) Paired() (Paired, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Paired == nil {
		return Paired{}, false
	}
	return *d.st.Paired, true
}

// DeviceID returns the id the vault assigned (from device.paired).
func (d *Device) DeviceID() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.DeviceID
}

// OpenToken mints a one-shot open token for the device's mailbox, for the
// vault's first deposit at enrollment (§7.1: ≤ 10 min).
func (d *Device) OpenToken() (string, error) {
	d.mu.Lock() // the relay key is used under the lock: Close wipes it under the lock
	defer d.mu.Unlock()
	if d.closed {
		return "", ErrClosed
	}
	return d.own.MintOpenToken(d.st.RelayURL, 10*time.Minute, "")
}

// VaultMailbox returns the relay URL and mailbox id of the vault this
// device is paired with ("" before pairing).
func (d *Device) VaultMailbox() (url, mailbox string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st.Vault == nil {
		return "", ""
	}
	return d.st.Vault.RelayURL, d.st.Vault.Mailbox
}

func (d *Device) vaultPeerAddr() (url, mailbox string, pk ed25519.PublicKey) {
	v := d.st.Vault
	return v.RelayURL, v.Mailbox, v.RelayPK
}

// vaultTokenTTL is the life of a standing token this device gives the
// vault.
const vaultTokenTTL = 30 * 24 * time.Hour

// mintForVault issues a standing token for the vault (sub = vault relay
// key), carried in a handshake; IssuedExp follows it.
func (d *Device) mintForVault() (string, error) {
	_, _, pk := d.vaultPeerAddr()
	tok, err := d.own.MintToken(relayauth.EncodeKey(pk), d.st.RelayURL, relayclient.TokenOptions{TTL: vaultTokenTTL})
	if err == nil {
		d.st.IssuedExp = d.cfg.Now().Add(vaultTokenTTL - time.Minute)
	}
	return tok, err
}

// issueToVault mints a standing token for the vault and sends it (typ,
// re, status as sendToken). IssuedExp moves on only when the send is
// taken or queued: a token lost to a refusal (§8.6) is minted again.
func (d *Device) issueToVault(ctx context.Context, typ, re, status string) error {
	_, _, pk := d.vaultPeerAddr()
	tok, err := d.own.MintToken(relayauth.EncodeKey(pk), d.st.RelayURL, relayclient.TokenOptions{TTL: vaultTokenTTL})
	if err != nil {
		return err
	}
	if _, err := d.sendToken(ctx, typ, tok, re, status); err != nil {
		return err
	}
	d.st.IssuedExp = d.cfg.Now().Add(vaultTokenTTL - time.Minute)
	return nil
}

// heldFromVault validates a token the vault issued to this device.
func (d *Device) heldFromVault(tok string) (time.Time, error) {
	v := d.st.Vault
	msg, err := relayauth.VerifyToken(tok, v.RelayPK)
	if err != nil {
		return time.Time{}, ErrToken
	}
	c, err := relayauth.ParseClaims(msg)
	if err != nil || c.Iss != v.Mailbox || c.Sub != relayauth.EncodeKey(d.relayKey.Public().(ed25519.PublicKey)) {
		return time.Time{}, ErrToken
	}
	return c.Exp, nil
}

func (d *Device) setVaultFromPrincipal(pr handshake.Principal) {
	// A new vault record: no answer to the one it replaces stays waiting,
	// nor its hs.resp in the outbox (H5, as at an ik change).
	for _, r := range d.awaiting {
		r.Abort()
	}
	d.awaiting, d.awaitingSince = nil, nil
	d.exportAwaiting()
	d.removeOutbox(func(o OutboxEntry) bool { return o.Kind == "hs.resp" })
	d.dropVaultLocked()
	d.newVaultRecordLocked()
	d.st.Vault = &VaultRecord{IK: pr.IK, KEM: pr.KEM.Bytes(), RelayURL: pr.Relay.URL, Mailbox: pr.Relay.Mailbox, RelayPK: pr.Relay.PK}
}

func (d *Device) policy() handshake.Policy { return handshake.PolicyVaultToDevice }

// AwaitEnrolled waits for vault.enrolled (§11.3), sealed to this device's
// KEM key and deposited on its open token, and pins the vault bundle. Dev
// builds carry no attestation; real apps verify it here (phase V3/V6).
func (d *Device) AwaitEnrolled(ctx context.Context) error {
	in, err := d.waitFor(ctx, func(in *envelope.Inner) bool { return in.Type == "vault.enrolled" })
	dropped(in) // handleEnrolled has kept what it needs; the body holds the vault token
	return err
}

// CompleteEnrollment runs the first app's handshake (purpose app, ctx =
// vault id) and waits for device.paired.
func (d *Device) CompleteEnrollment(ctx context.Context) error {
	if d.isClosed() {
		return ErrClosed
	}
	d.mu.Lock()
	if d.st.Vault == nil || d.st.Vault.Token == "" {
		perr := d.notPairedLocked() // read under the lock
		d.mu.Unlock()
		return perr
	}
	err := d.startInit(handshake.PurposeApp, d.st.VaultID, d.st.Vault.Token, nil)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	// The hs.fin first: if it is refused for good, the vault never sends
	// device.paired (ErrHandshakeUnsent, ErrRefused).
	if _, err := d.awaitHandshake(ctx); err != nil {
		return err
	}
	return d.awaitPaired(ctx)
}

// Pair starts pairing from a QR / link shown by an already paired app
// (§6.7). The vault answers hs.init at once; Pair completes the handshake
// (hs.fin) and returns the SAS to compare (0.10.3). Then call AwaitPaired,
// which waits for the owner's approval (device.paired).
func (d *Device) Pair(ctx context.Context, link string) (string, error) {
	if d.isClosed() {
		return "", ErrClosed
	}
	return d.PairAttested(ctx, link, nil)
}

// PairAttested is Pair for an app with a device attestation key: hs.init
// carries device_attest over the challenge DevattChallenge(hs.init id, "",
// hs.init ts) (§6.7, §11.7).
func (d *Device) PairAttested(ctx context.Context, link string, att Attester) (string, error) {
	if d.isClosed() {
		return "", ErrClosed
	}
	if err := d.startPairing(ctx, link, att); err != nil {
		return "", err
	}
	return d.awaitHandshake(ctx)
}

// awaitHandshake waits until the vault's hs.resp completed the handshake
// and returns its SAS.
func (d *Device) awaitHandshake(ctx context.Context) (string, error) {
	var sas string
	var err error
	done := func() bool {
		if d.ini != nil {
			return false
		}
		finErr, finQueued := d.finErr, d.queued("hs.fin")
		switch {
		case d.hsFailed || d.sas == "":
			err = ErrProtocol
		case finErr != nil:
			err = finErr
		case finQueued:
			return false
		default:
			// The hs.fin is deposited (with Config.Persist: after the
			// batch that made it was saved), so the vault can finish the
			// handshake the SAS belongs to.
			sas = d.sas
		}
		return true
	}
	if werr := d.waitUntil(ctx, done); werr != nil {
		return "", werr
	}
	return sas, err
}

func (d *Device) startPairing(ctx context.Context, link string, att Attester) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	ctx, cancel := d.bound(ctx) // Close ends the claim fetch and the deposit
	defer cancel()
	if d.refused != nil {
		// Before anything else: fetching the claim would spend the
		// owner's single-use link, and opening it would replace the vault
		// record, whose mailbox may still hold the device.unlinked a
		// refused device acts on (§8.6). A re-pairing uses a new Device.
		return d.refused
	}
	q, err := invite.ParseLink(link)
	if err != nil {
		return err
	}
	want := map[string]invite.Kind{"app": invite.KindApp, "desktop": invite.KindDesktop, "agent": invite.KindAgent}[d.st.Role]
	if q.Kind != want {
		return ErrProtocol
	}
	blob, err := d.relayClient(q.Relay).GetClaim(ctx, q.ClaimID)
	if err != nil {
		return err
	}
	b, err := invite.OpenBundle(blob, q, d.cfg.Now())
	if err != nil {
		return err
	}
	return d.pairFromBundleLocked(b, att)
}

// PairBundle starts pairing from a pairing code's claim bundle (§6.7.2):
// the bundle JSON the caller opened after redeeming the code on relay.
// relay must already be in canonical form (the code's r, §6.7.2); one
// that is not is the caller's error (ErrProtocol), refused before
// anything else and never made canonical here. It is for a desktop or an
// agent, the roles a code pairs. It checks what the link path checks once
// a bundle is opened: the bundle parses strictly, its kind is the
// device's role, remote is false and exp has not passed. It also requires
// the vault's relay URL in the bundle, in canonical form, to be relay
// (chosen; not in the spec). Then it runs the handshake as Pair does and
// returns the SAS; call AwaitPaired next. One call per bundle: a second
// call with the same bundle replaces the earlier handshake, so the caller
// drops the bundle (and wipes it) after one call.
func (d *Device) PairBundle(ctx context.Context, bundle []byte, relay string) (string, error) {
	if d.isClosed() {
		return "", ErrClosed
	}
	if err := d.startPairingBundle(ctx, bundle, relay); err != nil {
		return "", err
	}
	return d.awaitHandshake(ctx)
}

func (d *Device) startPairingBundle(ctx context.Context, bundle []byte, relay string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	if cr, err := paircode.CanonicalRelay(relay); err != nil || cr != relay {
		return ErrProtocol // the caller passes the code's canonical r
	}
	if d.refused != nil {
		// As in startPairing: the vault record, and the mailbox it names,
		// stay as they are. A re-pairing uses a new Device.
		return d.refused
	}
	if err := ctx.Err(); err != nil {
		// As the link path's claim fetch: a cancelled caller spends no
		// open token.
		return err
	}
	want := map[string]string{"desktop": "desktop", "agent": "agent"}[d.st.Role]
	if want == "" {
		return ErrProtocol // an app never pairs by code (§6.7.2)
	}
	b, err := invite.ParseBundle(bundle)
	if err != nil {
		return err
	}
	if b.Kind != want {
		return invite.ErrKind
	}
	if b.Remote {
		return invite.ErrBundle // ParseBundle refuses it too
	}
	if !d.cfg.Now().Before(b.Exp) {
		return invite.ErrExpired
	}
	// The vault keeps its relay URL as provisioned and makes the code's r
	// canonical, so the two are compared in canonical form.
	if cr, err := paircode.CanonicalRelay(b.Vault.Relay.URL); err != nil || cr != relay {
		return invite.ErrBundle
	}
	return d.pairFromBundleLocked(b, nil)
}

// pairFromBundleLocked pairs from an opened bundle: it takes the vault
// from the bundle and deposits hs.init on the bundle's open token. d.mu
// is held.
func (d *Device) pairFromBundleLocked(b *invite.Bundle, att Attester) error {
	var err error
	d.setVaultFromPrincipal(b.Vault)
	profile := strictjson.NewBuilder().String("name", d.st.Name).Bytes()
	var da *altchan.DeviceAttest
	var id string
	now := d.cfg.Now().UTC().Truncate(time.Millisecond)
	if att != nil && d.st.Role == "app" {
		if id, err = envelope.NewULID(now); err != nil {
			return err
		}
		ch, err := altchan.DevattChallenge(id, "", envelope.FormatTS(now))
		if err != nil {
			return err
		}
		if da, err = att.Attest(ch); err != nil {
			return err
		}
		d.keepChain(da)
	}
	var apiKey []byte
	if d.st.Role == "app" {
		// An app pairs only as a transfer's new app: its hs.init carries
		// its app key (0.15.0, §6.2, §6.7.1).
		if _, apiKey, err = d.appKeyLocked(); err != nil {
			return err
		}
	}
	return d.startInitWith(handshake.Purpose(d.st.Role), b.InviteID, b.Token, profile, da, id, now, apiKey)
}

// AwaitPaired waits for device.paired, which the vault sends at the
// owner's approval with the device's standing token (§6.7, 0.10.3), or
// device.pair.rejected, the owner's rejection (0.10.5), which ends the
// wait with ErrPairRejected.
func (d *Device) AwaitPaired(ctx context.Context) error { return d.awaitPaired(ctx) }

func (d *Device) awaitPaired(ctx context.Context) error {
	in, err := d.waitFor(ctx, func(in *envelope.Inner) bool {
		return in.Type == "device.paired" || in.Type == devicePairRejected
	})
	if err != nil {
		return err
	}
	// handle recorded the device id, vault id, release and token; the body
	// (device.paired holds the standing token) is wiped once checked.
	defer dropped(in)
	if in.Type == devicePairRejected {
		return ErrPairRejected
	}
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return ErrProtocol
	}
	wipeParsed(o)
	return nil
}

// startInit sends hs.init to the vault on depositToken.
func (d *Device) startInit(purpose handshake.Purpose, ctxID, depositToken string, profile json.RawMessage) error {
	return d.startInitWith(purpose, ctxID, depositToken, profile, nil, "", d.cfg.Now(), nil)
}

// testInitiatorHook, set only by tests, sees each handshake this device
// begins and the unlock secret it was given (wiped by then), before it is
// deposited.
var testInitiatorHook func(ini *handshake.Initiator, secret []byte)

func (d *Device) startInitWith(purpose handshake.Purpose, ctxID, depositToken string, profile json.RawMessage, da *altchan.DeviceAttest, id string, now time.Time,
	apiKey []byte) error {
	if d.closed { // d.mu is held
		return ErrClosed
	}
	if d.refused != nil {
		// This device's relay key is refused by the vault's mailbox, and a
		// re-pairing must use a new relay key (§6.7): a new Device.
		return d.refused
	}
	// An earlier pairing's hs.fin still waiting must neither fail nor
	// delay this one.
	d.removeOutbox(func(o OutboxEntry) bool { return o.Kind == "hs.fin" })
	// Nothing from an earlier handshake on this Device (an aborted hs.resp,
	// its SAS, a dropped hs.fin) carries over to this one.
	d.sas, d.hsFailed, d.finErr = "", false, nil
	v := d.st.Vault
	ek, err := suite.ParsePublicKey(v.KEM)
	if err != nil {
		return err
	}
	tok, err := d.mintForVault()
	if err != nil {
		return err
	}
	var secret []byte
	if apiKey != nil && purpose == handshake.PurposeApp {
		// A transfer's new phone (release R, §11.14.10): a new phone key,
		// and its secret of epoch 1 in the hs.init.
		if err := d.newPhoneKeyLocked(d.st.VaultID); err != nil {
			return err
		}
		secret = d.unlockSecretLocked(1)
	}
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: purpose, Ctx: ctxID, Identity: d.ik, StaticKEM: d.kem.Public(), Relay: d.relayAddrLocked(),
		Token: tok, Profile: profile, ResponderIK: v.IK, ResponderEK: ek, ResponderRelayKey: v.RelayPK,
		Policy: d.policy(), Now: now, ID: id, DeviceAttest: da, APIKey: apiKey, UnlockSecret: secret,
		Features: Features(),
	})
	suite.Wipe(secret) // the Initiator keeps a copy of its own
	if err != nil {
		return err
	}
	if testInitiatorHook != nil {
		testInitiatorHook(ini, secret)
	}
	dctx, cancel := d.bound(context.Background()) // Close ends it
	defer cancel()
	if _, err := d.relayClient(v.RelayURL).Deposit(dctx, v.Mailbox, depositToken, ini.Envelope()); err != nil {
		ini.Abort() // never kept: its keys and secrets go now
		return err
	}
	if d.ini != nil {
		// A retry replaces the earlier handshake: its keys, its hs.init
		// (with a transfer's unlock secret) and its stored snapshot go.
		d.ini.Abort()
		d.dropOutgoingSnapshot()
	}
	d.ini = ini
	d.st.PairingPending = true
	return nil
}

// Response is a decoded response.
type Response struct {
	Inner *envelope.Inner
}

// OK reports whether the response status is ok.
func (r *Response) OK() bool { return r.Inner.Status == envelope.StatusOK }

// ErrorCode returns the error code of an error response.
func (r *Response) ErrorCode() string {
	if r.Inner.Error == nil {
		return ""
	}
	return r.Inner.Error.Code
}

// Body returns the response body.
func (r *Response) Body() json.RawMessage { return r.Inner.Body }

// Send seals a message to the vault in the current epoch and deposits it.
// It returns the inner id.
func (d *Device) Send(ctx context.Context, typ string, body json.RawMessage) (string, error) {
	return d.SendWithID(ctx, "", typ, body)
}

// SendWithID is Send with a caller-chosen inner id (a retransmission reuses
// the id, §5.3).
func (d *Device) SendWithID(ctx context.Context, id, typ string, body json.RawMessage) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sendLocked(ctx, id, typ, body, "", "")
}

// sendToken sends a standing token for the vault (§10.3) and wipes the
// body it built; the sealed envelope keeps no reference to it, and
// sealing wipes the copies it makes. d.mu is held.
func (d *Device) sendToken(ctx context.Context, typ, tok, re, status string) (string, error) {
	body := strictjson.NewBuilder().String("kind", "standing").String("token", tok).Bytes()
	defer func() {
		suite.Wipe(body)
		if testWipedHook != nil {
			testWipedHook("token reply", body)
		}
	}()
	return d.sendLocked(ctx, "", typ, body, re, status)
}

func (d *Device) sendLocked(ctx context.Context, id, typ string, body json.RawMessage, re, status string) (string, error) {
	return d.sendFull(ctx, id, typ, body, re, status, time.Time{})
}

func (d *Device) sendFull(ctx context.Context, id, typ string, body json.RawMessage, re, status string, exp time.Time) (_ string, err error) {
	if d.closed {
		return "", ErrClosed
	}
	ctx, cancel := d.bound(ctx) // Close ends a deposit in progress
	defer cancel()
	v := d.st.Vault
	if v == nil || v.Token == "" || d.keyring.Current() == nil {
		return "", d.notPairedLocked()
	}
	now := d.cfg.Now()
	if id == "" {
		var err error
		if id, err = envelope.NewULID(now); err != nil {
			return "", err
		}
	}
	in := &envelope.Inner{ID: id, Type: typ, TS: now, Exp: exp, Body: body, Re: re, Status: status, Features: Features()}
	raw, err := d.keyring.Current().Seal(in)
	if err != nil {
		return "", err
	}
	if re == "" {
		// §8.2: the vault answers a retransmission with its cached
		// response, which has the same inner id as the first answer; the
		// resend arms the id so that this answer reaches the caller. After
		// a restart the caller must resend, not only wait: a replay
		// collected before the resend is dropped. The id stays armed until
		// the earlier of exp plus the clock skew and askedKeep, so that
		// events sent with an exp do not pile up.
		if d.asked == nil {
			d.asked = map[string]time.Time{}
		}
		until := now.Add(askedKeep)
		if u := exp.Add(envelope.MaxClockSkewFuture); !exp.IsZero() && u.Before(until) {
			until = u
		}
		prev, had := d.asked[id]
		d.asked[id] = until
		defer func() {
			// A failed send leaves the arm of an earlier send of this id.
			if err != nil {
				if had {
					d.asked[id] = prev
				} else {
					delete(d.asked, id)
				}
			}
		}()
	}
	if err = d.depositVault(ctx, outboxKind(typ, re), v.RelayURL, v.Mailbox, v.Token, raw); err != nil {
		return "", err
	}
	return id, nil
}

// Request sends a request and waits for its response (§8.1). The response
// is the caller's: it wipes the body once done (envelope.Inner.Wipe).
func (d *Device) Request(ctx context.Context, typ string, body json.RawMessage) (*Response, error) {
	id, err := d.Send(ctx, typ, body)
	if err != nil {
		return nil, err
	}
	return d.AwaitResponse(ctx, id)
}

// AwaitResponse waits for the response to request id. The response is the
// caller's: it wipes the body once done (envelope.Inner.Wipe).
func (d *Device) AwaitResponse(ctx context.Context, id string) (*Response, error) {
	in, err := d.waitFor(ctx, func(in *envelope.Inner) bool { return in.Re == id })
	if err != nil {
		return nil, err
	}
	return &Response{Inner: in}, nil
}

// testRequestHook, set only by tests, sees each request body Op wiped.
var testRequestHook func([]byte)

func wipeRequest(b []byte) {
	suite.Wipe(b)
	if testRequestHook != nil {
		testRequestHook(b)
	}
}

// takeObject parses a message's body into an Object the caller owns, and
// wipes the message, which is not handed on.
func takeObject(in *envelope.Inner) (strictjson.Object, error) {
	defer dropped(in)
	return strictjson.ParseObject(in.Body)
}

// do is Op for a caller that needs nothing from the response: the parsed
// body is wiped.
func (d *Device) do(ctx context.Context, typ string, v any) error {
	o, err := d.Op(ctx, typ, v)
	wipeParsed(o)
	return err
}

// dropOp wipes the parsed body of a credential operation whose caller
// needs nothing from it, and destroys its reply key, if any.
func dropOp(o strictjson.Object, rk *suite.PrivateKey, _ string, err error) error {
	wipeParsed(o)
	if rk != nil {
		rk.Destroy()
	}
	return err
}

// opError is the OpError of a refused response. It keeps its own copy of
// the body, and the response is wiped.
func opError(typ string, r *Response) *OpError {
	defer dropped(r.Inner)
	return &OpError{Type: typ, Code: r.ErrorCode(), Body: append(json.RawMessage(nil), r.Body()...)}
}

// bodyField is a WaitEvent predicate: the body's string member name is
// want. The copies its parse makes are wiped.
func bodyField(name, want string) func(json.RawMessage) bool {
	return func(b json.RawMessage) bool {
		o, err := strictjson.ParseObject(b)
		if err != nil {
			return false
		}
		defer wipeParsed(o)
		v, _ := o.String(name)
		return v == want
	}
}

// WaitEvent waits for an event of the given type (and optional predicate
// on its body), returning it. Events seen earlier are searched first.
// The event is the caller's: it wipes the body once done
// (envelope.Inner.Wipe).
func (d *Device) WaitEvent(ctx context.Context, typ string, pred func(json.RawMessage) bool) (*envelope.Inner, error) {
	return d.waitFor(ctx, func(in *envelope.Inner) bool {
		return in.Type == typ && in.Re == "" && (pred == nil || pred(in.Body))
	})
}

// Events returns and clears the buffered events. A response may be queued
// twice (the first answer and a replay of it, §8.2): key on Re.
func (d *Device) Events() []*envelope.Inner {
	d.mu.Lock()
	defer d.mu.Unlock()
	ev := d.events
	d.events = nil
	return ev
}

// waitFor waits until match accepts a received message, which is
// removed from the buffer and returned.
func (d *Device) waitFor(ctx context.Context, match func(*envelope.Inner) bool) (*envelope.Inner, error) {
	var got *envelope.Inner
	err := d.waitUntil(ctx, func() bool {
		for i, ev := range d.events {
			if match(ev) {
				d.events = append(d.events[:i:i], d.events[i+1:]...)
				got = ev
				return true
			}
		}
		return false
	})
	return got, err
}

// waitUntil waits until done (called with mu held) reports true. While
// Run collects, it waits for Run's Polls (VAULT-MESSAGING §8.1: one
// collector, which dispatches); otherwise it collects itself, as before
// Run existed. Either way done is checked again after every Poll, and a
// waiter that had to wait for another's Poll checks it again before
// collecting, so it never long-polls for a message already buffered.
func (d *Device) waitUntil(ctx context.Context, done func() bool) error {
	ctx, cancel := d.bound(ctx) // Close ends a wait, and its backoff
	defer cancel()
	fails := 0
	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return ErrClosed
		}
		if done() {
			d.mu.Unlock()
			return nil
		}
		if d.running {
			wake, stopped := d.wake, d.runDone
			d.mu.Unlock()
			select {
			case <-wake:
			case <-stopped:
			case <-ctx.Done():
				return d.waitErr(ctx)
			}
			continue
		}
		d.mu.Unlock()
		if err := d.waitErr(ctx); err != nil {
			return err
		}
		hit := false
		err := d.poll(ctx, func() bool {
			hit = done()
			return hit || d.running
		})
		if hit {
			return nil
		}
		if errors.Is(err, ErrClosed) || d.closing() {
			return ErrClosed
		}
		if err == nil || ctx.Err() != nil {
			fails = 0
			continue
		}
		// A failed Poll (relay or Persist error): back off as Run does,
		// but not past what it waits for: another caller's Poll may
		// handle it meanwhile (its end wakes the waiters), and a Run
		// started meanwhile takes the polls over.
		fails++
		delay := PollBackoff(fails, err)
		if testBackoff > 0 {
			delay = testBackoff
		}
		// The wake read with done and running in one locked section: a
		// Poll ending between them would otherwise be missed.
		d.mu.Lock()
		wake, hit, running := d.wake, done(), d.running
		d.mu.Unlock()
		if hit {
			return nil
		}
		if running {
			continue // Run polls now: wait for it above
		}
		t := time.NewTimer(delay)
	backoff:
		for {
			select {
			case <-t.C:
				break backoff
			case <-wake:
				d.mu.Lock()
				hit, running := done(), d.running
				wake = d.wake
				d.mu.Unlock()
				if hit {
					t.Stop()
					return nil
				}
				if running {
					t.Stop()
					break backoff
				}
			case <-ctx.Done():
				t.Stop()
				return d.waitErr(ctx)
			}
		}
	}
}

// acquire takes sem, or returns the context's error.
func (d *Device) acquire(ctx context.Context) error {
	if d.isClosed() {
		return ErrClosed
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	select {
	case d.sem <- struct{}{}:
		if d.isClosed() { // closed while waiting: Close takes sem next
			d.release()
			return ErrClosed
		}
		return nil
	case <-ctx.Done():
		if d.closing() {
			return ErrClosed
		}
		return ctx.Err()
	}
}

// ErrClosed is returned by a Device's operations once it is closed.
var ErrClosed = errors.New("client: device closed")

// inCallback runs a Persist, PersistBatch or RunError callback, counted so
// that a Close from it does not wait for itself; the count is kept right
// if the callback panics.
func (d *Device) inCallback(f func()) {
	d.callbacks.Add(1)
	defer d.callbacks.Add(-1)
	f()
}

// dropVaultLocked drops the vault record, wiping its last sessions
// snapshot (session keys) first. d.mu is held.
func (d *Device) dropVaultLocked() {
	if d.st.Vault != nil {
		wipeBytes(reflect.ValueOf(&d.st.Vault.Sessions))
	}
	d.st.Vault = nil
}

// notPairedLocked is ErrNotPaired, or ErrClosed once the Device is closed
// (Close drops the vault record). d.mu is held.
func (d *Device) notPairedLocked() error {
	if d.closed {
		return ErrClosed
	}
	return ErrNotPaired
}

// testBackoff, set only by tests, replaces a waiting call's backoff after
// a failed Poll.
var testBackoff time.Duration

// waitErr is ctxErr, or ErrClosed if Close ended the wait.
func (d *Device) waitErr(ctx context.Context) error {
	err := d.ctxErr(ctx)
	if err != nil && d.closing() {
		return ErrClosed
	}
	return err
}

// closing reports whether Close has begun (its context is cancelled
// before it sets closed).
func (d *Device) closing() bool { return d.closeCtx != nil && d.closeCtx.Err() != nil }

// isClosed reports whether Close was called.
func (d *Device) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// bound returns ctx cut short by Close, and its cancel.
func (d *Device) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	if d.closeCtx == nil {
		return ctx, func() {}
	}
	c, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.closeCtx, cancel)
	return c, func() { stop(); cancel() }
}

// Close ends the Device and wipes what it holds in memory: the messages
// handled and not yet taken (held and buffered events), the agent's
// grants, the session keys, the handshakes in progress, the device's own
// keys, and every byte slice of its state (seeds, the app key, the phone
// key, the credential copy, the outbox). The vault, recovery, credential
// and handshake state are dropped with them.
//
// To keep the state, stop Run (end its context), Save, then Close: a
// message Run handles between Save and Close is acknowledged but not
// saved. Save returns ErrClosed after Close.
//
// Close cuts short a Poll, deposit, transfer or wait in progress, waits
// for Run to return, and wipes. Afterwards every method with an error
// result returns ErrClosed. Of the getters, IdentityKey returns nil,
// RelayAddr, Alt and LeashGrants empty values; the public ones (KEMKey,
// the ids, Paired) keep theirs. A second Close waits for the first to
// finish. A Persist due after Close is skipped: that batch stays unacked
// and is delivered again to whoever opens the saved state.
//
// From a Persist, PersistBatch or RunError callback (or while one runs on
// any goroutine), Close does not wait for the Poll or Run that called it:
// it returns at once, possibly before the wipe, which is done when that
// Poll ends (or at once if no Poll holds the Device). A second Close then
// does not wait for the wipe either.
//
// Close must not be called from a WaitEvent predicate, an Attester,
// Config.HTTP or Config.Now: they run while the Device is locked, and
// Close would wait for that lock.
//
// What Close cannot reach: Go strings (tokens, ids); key copies already
// handed out (the *ecdsa.PrivateKey from AppKey, and the one in a
// MemberAPI from APIFor); what the KEM library keeps inside its key
// values beyond the seed Destroy wipes; and copies encoding/json made in
// its pooled buffers (Save).
func (d *Device) Close() error {
	if d.closeStop != nil {
		d.closeStop() // ends a poll, deposit, transfer or wait in progress
	}
	d.mu.Lock()
	if d.closed {
		done := d.closeDone
		d.mu.Unlock()
		if d.callbacks.Load() == 0 && done != nil {
			<-done
		}
		return nil
	}
	d.closed = true
	d.closeDone = make(chan struct{})
	if d.wake != nil {
		d.wakeLocked()
	}
	running, runDone := d.running, d.runDone
	if d.callbacks.Load() > 0 {
		// Waiting for the Poll or Run that may be the caller would never
		// end. Under d.mu, as release checks: take the semaphore if no
		// Poll holds it and wipe now, or leave the wipe to that Poll's
		// release.
		now := d.sem == nil
		if !now {
			select {
			case d.sem <- struct{}{}:
				now = true
			default:
				d.wipePending = true
			}
		}
		d.mu.Unlock()
		if now {
			d.wipe()
		}
		return nil
	}
	d.mu.Unlock()
	if testCloseWaitHook != nil {
		testCloseWaitHook()
	}
	if running {
		<-runDone
	}
	if d.sem != nil {
		d.sem <- struct{}{} // no Poll runs from here on; never released
	}
	d.mu.Lock()
	d.wipePending = false
	d.mu.Unlock()
	d.wipe()
	return nil
}

// testCloseWaitHook, set only by tests, runs in Close once closed is set,
// before it waits for Run and the poll semaphore.
var testCloseWaitHook func()

// wipe wipes what the Device holds (Close). The caller holds the poll
// semaphore, so no Poll runs, and keeps it.
func (d *Device) wipe() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, in := range d.held {
		in.Wipe()
	}
	for _, in := range d.events {
		in.Wipe()
	}
	d.held, d.events = nil, nil
	suite.Wipe(d.leashGrants)
	d.leashGrants, d.leashStatus = nil, nil
	if d.keyring != nil {
		d.keyring.Destroy()
	}
	if d.ini != nil {
		d.ini.Abort()
		d.ini = nil
	}
	for _, r := range d.awaiting {
		r.Abort()
	}
	d.awaiting, d.awaitingSince = nil, nil
	wipeKey(d.ik)
	wipeKey(d.relayKey) // the relay client's key, the same bytes
	// Dropped too: crypto/ed25519 caches each key's expanded form for as
	// long as the key's bytes stay referenced.
	d.ik, d.relayKey = nil, nil
	if d.own != nil {
		d.own.Key = nil
	}
	if d.kem != nil {
		d.kem.Destroy()
	}
	if d.st != nil {
		wipeBytes(reflect.ValueOf(d.st))
		// Dropped, not left zeroed: a zero public key verifies forged
		// signatures, and nothing is to use them now.
		d.st.Vault, d.st.Recovery, d.st.Alt, d.st.Credential = nil, nil, nil, nil
		d.st.Outgoing, d.st.Awaiting, d.st.AwaitingSince, d.st.Outbox = nil, nil, nil, nil
		d.st.UTKs, d.st.AttestChain = nil, nil
	}
	if d.closeDone != nil {
		close(d.closeDone)
	}
}

// wipeBytes zeroes every byte slice reachable from v (through pointers,
// structs, slices and maps): the device state's secrets, whatever field
// holds them. State has no pointer cycles; a byte array held as a map
// value (not addressable) is skipped.
func wipeBytes(v reflect.Value) {
	if v.Type() == reflect.TypeFor[time.Time]() {
		return // its location may be shared (time.Local)
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			wipeBytes(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			wipeBytes(v.Field(i))
		}
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := v.Bytes()
			suite.Wipe(b[:cap(b)]) // to capacity: a shorter slice may hide older bytes
			return
		}
		for i := range v.Len() {
			wipeBytes(v.Index(i))
		}
	case reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 && v.CanAddr() {
			suite.Wipe(v.Slice(0, v.Len()).Bytes())
			return
		}
		for i := range v.Len() {
			wipeBytes(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			wipeBytes(v.MapIndex(k))
		}
	}
}

// release gives back the poll semaphore, or, if Close ran during a
// callback of this Poll, wipes and keeps it.
func (d *Device) release() {
	if testReleaseHook != nil {
		testReleaseHook()
	}
	// The check and the hand-back are one step under d.mu: a Close from a
	// callback, which sets wipePending and tries the semaphore under d.mu,
	// either sees it free (and wipes) or leaves the wipe to this release.
	d.mu.Lock()
	if !d.wipePending {
		<-d.sem // never blocks: the caller holds the slot
		d.mu.Unlock()
		return
	}
	d.wipePending = false
	d.mu.Unlock()
	d.wipe() // the semaphore is kept: no Poll runs after the wipe
}

// testReleaseHook, set only by tests, runs as release begins.
var testReleaseHook func()

// wakeLocked wakes the waiting calls. d.mu is held.
func (d *Device) wakeLocked() {
	close(d.wake)
	d.wake = make(chan struct{})
}

// Run collects from the device's mailbox and dispatches what arrives
// until ctx ends, and returns ctx's error (ErrRunning if it already
// runs). While it runs, the waiting calls (Request, AwaitResponse,
// WaitEvent, Op, LeashPresent, the pairing waits) wait for its Polls
// instead of collecting themselves, so concurrent callers do not take
// each other's messages (§8.1). Each Poll is a long poll of
// Config.PollWait. A Poll error goes to Config.RunError, and Run polls
// again after a backoff (full jitter from 0.25 s, doubling, capped at
// 30 s), which a successful Poll resets: after a Persist error that is
// the retry, and a refused device keeps collecting (§8.6). When Run
// stops, waiting calls go back to collecting themselves.
//
// Messages handled but not yet taken (buffered events, and responses and
// events of a batch whose save failed) stay in the Device after Run stops:
// the next Poll, or a waiting call's own, saves and delivers them. A
// caller wipes the bodies it takes once done with them (envelope.Inner.Wipe).
func (d *Device) Run(ctx context.Context) (err error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return ErrClosed
	}
	if d.running {
		d.mu.Unlock()
		return ErrRunning
	}
	d.running, d.runDone = true, make(chan struct{})
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.running = false
		close(d.runDone)
		d.wakeLocked()
		d.mu.Unlock()
	}()
	ctx, cancel := d.bound(ctx) // Close ends it
	defer cancel()
	defer func() {
		if d.closing() {
			err = ErrClosed
		}
	}()
	fails := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := d.poll(ctx, nil)
		if err == nil {
			fails = 0
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if f := d.cfg.RunError; f != nil {
			d.inCallback(func() { f(err) })
		}
		fails++
		t := time.NewTimer(PollBackoff(fails, err))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

// Poll collects once from the device's mailbox and processes what arrived.
// With Config.Persist (or PersistBatch) set, it first deposits what waits
// in the outbox, then handles the batch, calls Persist (or PersistBatch),
// deposits the batch's outbox entries and acknowledges the batch; a save
// error is returned and leaves the batch unacknowledged. Polls never overlap: a Poll waits for
// the one in progress (or for ctx to end).
// While Run runs, Poll returns ErrRunning: Run is the one collector.
func (d *Device) Poll(ctx context.Context) error {
	d.mu.Lock()
	running := d.running
	d.mu.Unlock()
	if running {
		return ErrRunning
	}
	if err := d.poll(ctx, nil); err != nil {
		if d.closing() {
			return ErrClosed
		}
		return err
	}
	return nil
}

// poll is Poll; skip (called with mu held, once sem is taken) ends it
// early without collecting, for a waiter whose message arrived during
// the Poll it waited for.
func (d *Device) poll(ctx context.Context, skip func() bool) error {
	ctx, cancel := d.bound(ctx) // Close ends a long poll
	defer cancel()
	if err := d.acquire(ctx); err != nil {
		return err
	}
	defer d.release()
	if skip != nil {
		d.mu.Lock()
		ok := skip()
		d.mu.Unlock()
		if ok {
			return nil
		}
	}
	defer func() {
		d.mu.Lock()
		d.wakeLocked()
		d.mu.Unlock()
	}()
	if d.persists() {
		return d.pollPersist(ctx)
	}
	d.mu.Lock()
	d.tickConfirmLocked(ctx)
	d.mu.Unlock()
	ferr := d.flushOutboxLocked(ctx) // a state saved under Persist may still hold some
	if err := d.roundPauseLocked(ctx); err != nil {
		return errors.Join(ferr, err)
	}
	d.mu.Lock()
	before := d.refused
	d.mu.Unlock()
	// In a round (§8.6), up to roundBatches reads at once. The outbox's
	// one more try under a newer token (step 3) goes at the next Poll's
	// start.
	for reads := 1; ; reads++ {
		msgs, r, err := d.collect(ctx, reads)
		if err != nil {
			return errors.Join(ferr, &collectError{err})
		}
		for _, m := range msgs {
			// Unlocked by defer, so that a panic in handle unwinds through
			// poll's deferred wake and release instead of deadlocking.
			unacked := false
			func() {
				d.mu.Lock()
				defer d.mu.Unlock()
				unacked = d.handle(ctx, m)
			}()
			if unacked {
				continue // §6.5: redelivered once the epoch is established; §8.6: held back
			}
			_ = d.own.Ack(ctx, m.MsgID)
		}
		d.mu.Lock()
		extra := d.takeHeldRefreshes()
		again := d.afterReadLocked(r, len(msgs), reads)
		d.mu.Unlock()
		for _, id := range extra {
			_ = d.own.Ack(ctx, id)
		}
		if !again {
			break
		}
	}
	d.mu.Lock()
	if before == nil && d.refused != nil {
		// A deposit made while handling (a rekey's hs.resp, a token)
		// was refused in this Poll.
		ferr = errors.Join(ferr, d.refused)
	}
	d.mu.Unlock()
	return ferr
}

// pollPersist is Poll with Config.Persist or PersistBatch: save before
// acknowledging
// (§8.3). A message of the batch that is collected again, after a
// Persist error or a crash between Persist and the acks, is skipped by
// the msg_id dedupe (State.Seen, saved with the batch's effects) and
// acknowledged after the next Persist.
//
// After a Persist error the device is dirty: the next Poll calls Persist
// again first, before collecting, so the batch's deposits (a pairing's
// hs.fin) need not wait for the relay to deliver the batch again. Until
// a batch is saved, its responses and events are held back from the
// waiting calls, so nothing is reported to the caller that a crash
// could still undo.
//
// The returned error joins the Persist error, the collect error and the
// outbox's terminal deposit errors (ErrRefused, ErrOutboxDropped);
// transient deposit failures are retried later and not returned.
func (d *Device) pollPersist(ctx context.Context) error {
	d.mu.Lock()
	d.tickConfirmLocked(ctx)
	dirty := d.dirty
	d.mu.Unlock()
	if dirty {
		if err := d.saveLocked(); err != nil {
			return err
		}
	}
	ferr := d.flushOutboxLocked(ctx)
	if err := d.roundPauseLocked(ctx); err != nil {
		return d.saveDirty(errors.Join(ferr, err))
	}
	d.mu.Lock()
	before := d.refused
	d.mu.Unlock()
	// In a round (§8.6), up to roundBatches reads at once. A batch that
	// brings a newer token is saved, and the outbox's one more try under
	// it (step 3) goes right after.
	for reads := 1; ; reads++ {
		msgs, r, err := d.collect(ctx, reads)
		if err != nil {
			return d.saveDirty(errors.Join(ferr, &collectError{err}))
		}
		var unacked map[string]bool
		if len(msgs) > 0 {
			var fresh bool
			fresh, unacked = d.handleBatch(ctx, msgs)
			// A batch of messages already handled and saved (a redelivery
			// after a crash between Persist and the acks) changes nothing
			// to save.
			if fresh {
				if err := d.saveLocked(); err != nil {
					// Not acked: its lease hides the batch, a newer token
					// in it too, as after a collect with no answer.
					d.mu.Lock()
					d.unsureAt = d.cfg.Now()
					d.mu.Unlock()
					return errors.Join(ferr, err)
				}
				ferr = errors.Join(ferr, d.flushOutboxLocked(ctx))
			}
		}
		d.mu.Lock()
		extra := d.takeHeldRefreshes()
		d.mu.Unlock()
		for _, id := range extra {
			if _, ok := unacked[id]; ok {
				delete(unacked, id) // acked below: only the newest stays
			} else {
				_ = d.own.Ack(ctx, id) // held back in an earlier batch
			}
		}
		for _, m := range msgs {
			if unacked[m.MsgID] {
				continue // §6.5: redelivered once the epoch is established; §8.6: held back
			}
			// Acked also when its answer was refused (§8.6 "A refused answer
			// does not block the mailbox").
			_ = d.own.Ack(ctx, m.MsgID)
		}
		d.mu.Lock()
		again := d.afterReadLocked(r, len(msgs), reads)
		d.mu.Unlock()
		if !again {
			break
		}
	}
	d.mu.Lock()
	if before == nil && d.refused != nil {
		ferr = errors.Join(ferr, d.refused) // the round settled in this Poll
	}
	d.mu.Unlock()
	return d.saveDirty(ferr)
}

// saveDirty saves a dirty state before Poll returns ferr: a mark or a
// settled refusal (§8.6) made outside a batch's save (by the flush at
// the Poll's start, or a read), so that a caller that stops now (a
// refused connector) finds it at its next start. sem is held, d.mu is
// not.
func (d *Device) saveDirty(ferr error) error {
	d.mu.Lock()
	dirty := d.dirty
	d.mu.Unlock()
	if dirty {
		if err := d.saveLocked(); err != nil {
			ferr = errors.Join(ferr, err)
		}
	}
	return ferr
}

// handleBatch handles a batch for Persist, unless all of it is already
// handled and saved, and reports whether it handled any and which of
// them were left unacked (§6.5). The device
// lock is released and batching reset by defer, so a panic in handle
// unwinds cleanly. The caller holds sem.
func (d *Device) handleBatch(ctx context.Context, msgs []relayclient.Message) (bool, map[string]bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	fresh := false
	for _, m := range msgs {
		_, seen := d.st.Seen[m.MsgID]
		fresh = fresh || !seen
	}
	if !fresh {
		return false, nil
	}
	wasDirty := d.dirty
	d.batching, d.dirty = true, true
	defer func() { d.batching = false }()
	var unacked map[string]bool
	handled := false
	for _, m := range msgs {
		_, seen := d.st.Seen[m.MsgID]
		if d.handle(ctx, m) {
			if unacked == nil {
				unacked = map[string]bool{}
			}
			unacked[m.MsgID] = true
		} else if !seen {
			handled = true
		}
	}
	if !handled {
		// Only messages left unacked for redelivery (§6.5): nothing of
		// the batch to save.
		d.dirty = wasDirty
	}
	return handled, unacked
}

// persists reports whether a save hook is set (Config.Persist or
// Config.PersistBatch): Poll and Deliver then save before acknowledging.
func (d *Device) persists() bool { return d.cfg.Persist != nil || d.cfg.PersistBatch != nil }

// saveLocked calls Persist (or PersistBatch, with the held responses and
// events) with the state; sem is held. On success the outbox entries it
// holds may be deposited and the held responses and events reach the
// waiting calls; on failure the device stays dirty.
func (d *Device) saveLocked() error {
	d.mu.Lock()
	if d.closed { // the state is wiped: not saved; the batch stays unacked and is redelivered
		d.mu.Unlock()
		return ErrClosed
	}
	d.export()
	state, err := json.Marshal(d.st)
	queued, gen := d.nextSeq, d.stateGen
	batch := append([]*envelope.Inner(nil), d.held...)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if d.cfg.PersistBatch != nil {
		d.inCallback(func() { err = d.cfg.PersistBatch(state, batch) })
	} else {
		d.inCallback(func() { err = d.cfg.Persist(state) })
	}
	suite.Wipe(state)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		d.dirty = true
		d.persistErr = fmt.Errorf("client: persist: %w", err)
		return d.persistErr
	}
	// A mark, refusal or token set while Persist ran isn't in this save.
	d.dirty, d.persistErr = d.stateGen != gen, nil
	d.savedSeq = queued
	d.events = append(d.events, d.held...)
	d.held = nil
	return nil
}

// emit hands a handled message to the waiting calls, or holds it while
// its batch is not saved. d.mu is held.
func (d *Device) emit(in *envelope.Inner) {
	if d.batching || d.dirty {
		d.held = append(d.held, in)
		return
	}
	d.events = append(d.events, in)
}

// PersistError returns the last Persist (or PersistBatch) error while
// what the device has handled is not saved (nil once a Persist succeeds). The waiting calls
// also return it, joined to their context's error, when their context
// ends while it is set.
func (d *Device) PersistError() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.persistErr
}

// ctxErr is ctx's error, joined to the last Persist error if what the
// device handled is not saved: a caller whose wait ended learns why
// nothing arrived.
func (d *Device) ctxErr(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if perr := d.PersistError(); perr != nil {
		return errors.Join(err, perr)
	}
	return err
}

// Refused returns the ErrRefused error once the vault's mailbox has
// refused this device (§8.6: a token_revoked, and a round that found no
// newer token), nil before. It is kept in the state, so a Device loaded
// from it is refused at once; a later valid token from the vault clears
// it (nil again).
func (d *Device) Refused() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refused
}

// outboxKind classifies a message for the outbox (OutboxEntry.Kind).
func outboxKind(typ, re string) string {
	switch {
	case typ == "relay.token.issued":
		return "token"
	case typ == "relay.token.refresh" && re != "":
		return "token.re"
	case typ == "relay.token.refresh":
		return "refresh"
	case typ == handshake.TypeConfirm:
		return "hs.confirm"
	}
	return ""
}

// depositVault deposits an envelope into the vault's mailbox, or, while
// a batch is handled for Persist, puts it in the outbox. A token_revoked
// answer opens a round (§8.6, round.go): while it is open nothing goes
// and ErrRoundOpen is returned; once the device is refused it sends
// nothing and returns that refusal. d.mu is held.
func (d *Device) depositVault(ctx context.Context, kind, relayURL, mailbox, token string, payload []byte) error {
	if d.closed { // d.mu is held
		return ErrClosed
	}
	if d.refused != nil {
		return d.refused
	}
	if d.inRound() && !d.batching {
		return ErrRoundOpen
	}
	if d.batching {
		d.queueLocked(OutboxEntry{Kind: kind, RelayURL: relayURL, Mailbox: mailbox,
			Payload: append([]byte(nil), payload...), Created: d.cfg.Now()})
		return nil
	}
	_, err := d.relayClient(relayURL).Deposit(ctx, mailbox, token, payload)
	if relayclient.IsCode(err, "token_revoked") {
		return d.revokedLocked(kind, token, err)
	}
	if err == nil {
		d.tookDepositLocked(token)
	}
	return err
}

// queueLocked appends an entry to the outbox. A "token", "token.re" or
// "refresh" entry replaces the waiting ones of its kind: only the newest
// standing token for the vault of each kind, and one refresh request, are
// worth sending. Past
// outboxCap entries the oldest is dropped. d.mu is held.
func (d *Device) queueLocked(e OutboxEntry) {
	if e.Kind == "token" || e.Kind == "token.re" || e.Kind == "refresh" {
		d.removeOutbox(func(o OutboxEntry) bool { return o.Kind == e.Kind })
	}
	d.nextSeq++
	e.seq = d.nextSeq
	d.st.Outbox = append(d.st.Outbox, e)
	for len(d.st.Outbox) > outboxCap {
		if d.st.Outbox[0].Kind == "hs.fin" {
			d.finErr = ErrHandshakeUnsent
		}
		d.st.Outbox = d.st.Outbox[1:]
	}
}

// removeOutbox removes the entries drop selects. d.mu is held.
func (d *Device) removeOutbox(drop func(OutboxEntry) bool) {
	var kept []OutboxEntry
	for _, o := range d.st.Outbox {
		if !drop(o) {
			kept = append(kept, o)
		}
	}
	d.st.Outbox = kept
}

// dropOutboxLocked empties the outbox (the vault record is gone).
func (d *Device) dropOutboxLocked() {
	d.removeOutbox(func(OutboxEntry) bool { return true })
}

// queued reports whether an outbox entry of the kind waits. d.mu is held.
func (d *Device) queued(kind string) bool {
	for _, o := range d.st.Outbox {
		if o.Kind == kind {
			return true
		}
	}
	return false
}

// flushOutboxLocked deposits the saved outbox entries in order (an entry from
// a batch whose Persist failed waits for the next successful one), on
// the vault token held now, and returns the terminal errors.
//
//   - Accepted: the entry leaves the outbox.
//   - Refused with token_revoked: a round opens (§8.6, round.go); the
//     entry and the rest wait, and nothing goes while it is open. When
//     the device is refused, each hs.resp and the newest token of each
//     kind stay, every other entry is dropped, and nothing more is sent.
//   - Refused with another client error than 429: the entry is dropped,
//     the error returned wrapped in ErrOutboxDropped.
//   - 429, 5xx or a transport error: it and the rest stay, and the
//     outbox is not tried again before a backoff (full jitter from
//     0.25 s doubling, capped at 30 s, or the relay's retry_after if
//     longer; §8.6).
//   - Dropped without a deposit: an entry older than outboxMaxAge, or
//     one whose relay URL or mailbox is no longer the vault record's
//     (or with no vault record).
//
// A dropped hs.fin fails the pairing's awaitHandshake (ErrHandshakeUnsent
// or the refusal). A removal is saved with the next Persist, so an entry
// deposited just before a crash is deposited again: the vault drops the
// second hs.resp or hs.fin of a handshake it has finished and dedupes
// the rest by their inner id (§8.2). sem is held.
func (d *Device) flushOutboxLocked(ctx context.Context) error {
	now := d.cfg.Now()
	d.mu.Lock()
	var out []OutboxEntry
	for _, e := range d.st.Outbox {
		if e.seq <= d.savedSeq {
			out = append(out, e)
		}
	}
	if len(out) == 0 || now.Before(d.outboxNext) || d.refused != nil || d.inRound() {
		d.mu.Unlock()
		return nil
	}
	var url, mailbox, tok string
	if v := d.st.Vault; v != nil {
		url, mailbox, tok = v.RelayURL, v.Mailbox, v.Token
	}
	d.mu.Unlock()
	var errs []error
	var revoked error
	revokedKind := ""
	// finErrs: why a tried hs.fin was dropped, by entry number.
	finErrs := map[uint64]error{}
	drop := func(e OutboxEntry, err error) {
		if e.Kind == "hs.fin" {
			finErrs[e.seq] = ErrHandshakeUnsent
			if errors.Is(err, ErrRefused) {
				finErrs[e.seq] = err
			} else if err != nil {
				finErrs[e.seq] = fmt.Errorf("%w: %w", ErrHandshakeUnsent, err)
			}
		}
	}
	i, sent, backoff := 0, false, time.Duration(0)
loop:
	for ; i < len(out); i++ {
		e := out[i]
		if tok == "" || e.RelayURL != url || e.Mailbox != mailbox || now.Sub(e.Created) > outboxMaxAge {
			drop(e, nil)
			continue
		}
		_, err := d.relayClient(e.RelayURL).Deposit(ctx, e.Mailbox, tok, e.Payload)
		var re *relayclient.Error
		switch {
		case err == nil:
			sent = true
		case relayclient.IsCode(err, "token_revoked"):
			revoked, revokedKind = err, e.Kind
			break loop
		case errors.As(err, &re) && re.Status >= 400 && re.Status < 500 && re.Status != http.StatusTooManyRequests:
			errs = append(errs, fmt.Errorf("%w (%s): %w", ErrOutboxDropped, e.Kind, err))
			drop(e, err)
		default:
			backoff = retryAfter(err)
			break loop
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Remove the entries tried (sent or dropped), by number: the outbox
	// may have changed meanwhile. A dropped hs.fin fails its pairing
	// only if it is still waiting (a new pairing removes an older one).
	tried := map[uint64]bool{}
	for _, e := range out[:i] {
		tried[e.seq] = true
	}
	for _, e := range d.st.Outbox {
		if err := finErrs[e.seq]; err != nil && tried[e.seq] {
			d.finErr = err
		}
	}
	d.removeOutbox(func(o OutboxEntry) bool { return tried[o.seq] })
	if sent {
		d.tookDepositLocked(tok)
	}
	if revoked != nil {
		// The entry refused and the rest wait: for the round, or kept
		// or dropped by the refusal.
		if err := d.revokedLocked(revokedKind, tok, revoked); errors.Is(err, ErrRefused) {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}
	switch {
	case i < len(out): // a transient failure
		d.outboxFails++
		wait := outboxBackoff(d.outboxFails)
		if backoff > wait {
			wait = backoff
		}
		d.outboxNext = now.Add(wait)
	case sent:
		d.outboxFails, d.outboxNext = 0, time.Time{}
	}
	return errors.Join(errs...)
}

// collectError marks a poll's error from its collect (beside any from the
// outbox flush it joins): PollBackoff takes the relay's wait from it only.
type collectError struct{ err error }

func (e *collectError) Error() string { return e.err.Error() }
func (e *collectError) Unwrap() error { return e.err }

// PollBackoff is the wait after n consecutive failed polls (n from 1),
// err the last poll's error: the backoff, or the retry_after of the
// poll's collect when the relay refused it with a 429 or a 500–599 (at most
// maxRetryAfter), when that is longer. An outbox deposit's refusal in the
// same poll does not set it: it concerns another mailbox. The relay
// client waits out only a short retry_after itself and returns a longer
// one, so a caller that loops on Poll waits this between failures.
func PollBackoff(n int, err error) time.Duration {
	var ce *collectError
	if !errors.As(err, &ce) {
		return outboxBackoff(n)
	}
	return max(outboxBackoff(n), retryAfter(ce.err))
}

// retryAfter is a relay error's retry_after, at most maxRetryAfter
// seconds: 0 without one, and for a status other than 429 or 500–599
// (a retry_after means a wait only on those, RELAY-PROTOCOL §7.2).
func retryAfter(err error) time.Duration {
	var re *relayclient.Error
	if !errors.As(err, &re) || re.RetryAfter <= 0 ||
		re.Status != http.StatusTooManyRequests && (re.Status < 500 || re.Status > 599) {
		return 0
	}
	return time.Duration(min(re.RetryAfter, maxRetryAfter)) * time.Second
}

// outboxBackoff is the wait after n consecutive transient failures:
// full jitter over 0.25 s × 2ⁿ⁻¹, capped at 30 s (§8.6).
func outboxBackoff(n int) time.Duration {
	c := 250 * time.Millisecond << min(n-1, 7)
	if c > 30*time.Second {
		c = 30 * time.Second
	}
	return rand.N(c) + 1
}

// Deliver processes one message as if collected (in-process tests).
// With Config.Persist or PersistBatch it is handled as a batch of one:
// saved (the error,
// if any, is PersistError, and the next Poll saves again), then its
// deposits are made.
func (d *Device) Deliver(ctx context.Context, m relayclient.Message) {
	if d.isClosed() {
		return
	}
	ctx, cancel := d.bound(ctx) // Close ends its deposits
	defer cancel()
	if !d.persists() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.closed { // checked again under the lock: Close may have run since
			return
		}
		d.handle(ctx, m)
		return
	}
	if err := d.acquire(ctx); err != nil {
		return
	}
	defer d.release()
	func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.batching, d.dirty = true, true
		defer func() { d.batching = false }()
		d.handle(ctx, m)
	}()
	if d.saveLocked() == nil {
		_ = d.flushOutboxLocked(ctx)
	}
}

// testHandleHook, set only by tests, runs at the start of handle.
var testHandleHook func(relayclient.Message)

// testDropHook, set only by tests, sees each opened message that is
// dropped, after its body is wiped.
var testDropHook func(*envelope.Inner)

// testWipedHook, set only by tests, sees a buffer the client wiped: what
// it held ("opened plaintext", "token reply") and the buffer.
var testWipedHook func(what string, b []byte)

// testParsedHook, set only by tests, sees a body's parsed members once
// wipeParsed has wiped them.
var testParsedHook func(strictjson.Object)

// wipeParsed wipes the members parsed out of a body that carries a token.
func wipeParsed(o strictjson.Object) {
	o.Wipe()
	if testParsedHook != nil {
		testParsedHook(o)
	}
}

// dropped wipes the body of an opened message that is not handed on.
func dropped(in *envelope.Inner) {
	in.Wipe()
	if testDropHook != nil && in != nil {
		testDropHook(in)
	}
}

// handle processes one collected message. Classification is by sender and
// recipient kid only (§13.6). It reports whether the message is to be left
// unacked and not marked seen: one of a new epoch that arrived before its
// hs.fin (§6.5), which the relay delivers again.
func (d *Device) handle(ctx context.Context, m relayclient.Message) (unacked bool) {
	if testHandleHook != nil {
		testHandleHook(m)
	}
	if _, seen := d.st.Seen[m.MsgID]; seen {
		return false
	}
	now := d.cfg.Now()
	d.st.Seen[m.MsgID] = now
	d.pruneSeen(now)
	sender, ok := relayauth.DecodeKey(m.Sender)
	if !ok {
		return false
	}
	env, err := envelope.Parse(m.Payload)
	if err != nil {
		return false
	}
	v := d.st.Vault
	if env.Mode() == envelope.ModeSealed {
		switch {
		case env.RecipientKid().Equal(d.kem.Public().Kid()):
			d.handleEnrolled(env, sender)
		case d.ini != nil && env.RecipientKid().Equal(d.ini.EphKid()):
			d.handleResp(ctx, m.Payload, sender)
		}
		return false
	}
	if v == nil || !suite.EqualPublic(sender, v.RelayPK) {
		return // §6.3: only the vault's relay key may send to a device
	}
	d.pruneAwaiting(now)
	in, ep, err := d.keyring.Open(env, now)
	if err != nil {
		for i, r := range d.awaiting {
			rk, sk := r.Kids()
			if env.RecipientKid().Equal(rk) && env.SenderKid().Equal(sk) {
				fr, err := r.HandleFin(m.Payload, sender, now)
				if err == nil {
					d.dropAwaiting(i)
					d.establishRekey(ctx, fr.Epoch, now)
					dropped(fr.Inner) // only its epoch is kept
				}
				if errors.Is(err, handshake.ErrType) {
					// A message of the new epoch before hs.fin: the epoch
					// is not established, so it is neither handled nor
					// acknowledged (§6.5, §8.3).
					delete(d.st.Seen, m.MsgID)
					return true
				}
				return false
			}
		}
		return false
	}
	// A message dropped here (a duplicate, one refused for the clock, one
	// out of place) has its body wiped. Only one handed on keeps it: an
	// emitted one, which the caller owns, and an hs.init, which the rekey's
	// handshake goes on reading (its body holds public keys and links).
	handed := false
	defer func() {
		if !handed {
			dropped(in)
		}
	}()
	if in.ID != "" {
		// §8.2: the inner id, per principal (here the vault only). A
		// duplicate, a retransmitted hs.init included, is skipped, and its
		// msg_id is acked as usual.
		if _, dup := d.st.SeenInner[in.ID]; dup {
			// A response to a request sent (or resent) and not yet
			// answered is delivered to its caller; any other duplicate is
			// skipped.
			if _, waiting := d.asked[in.Re]; in.Re == "" || !waiting {
				return false
			}
		}
	}
	if in.Type != handshake.TypeFin {
		d.noteConfirmed(ctx, ep, now)
	}
	if in.Type == handshake.TypeInit {
		if d.holdsBack() {
			// §8.6: its hs.resp couldn't go out, and the vault doesn't
			// send the same hs.init again: unacked, not seen; the relay
			// hands it out again after its lease.
			delete(d.st.Seen, m.MsgID)
			return true
		}
		handed = true
		d.handleRekey(ctx, m.Payload, in, ep, sender, now)
		return false
	}
	if in.Type == handshake.TypeConfirm {
		return false // not a request: never answered (a device initiates no rekey)
	}
	if err := in.CheckTime(now, in.Exp.IsZero()); err != nil {
		return false
	}
	if in.Type == "relay.token.refresh" && in.Re == "" && d.holdsBack() {
		// §8.6, as an hs.init above; of several, only the one delivered
		// last stays unacked (takeHeldRefreshes).
		delete(d.st.Seen, m.MsgID)
		d.holdRefreshLocked(m.MsgID, in.ID)
		return true
	}
	// Recorded only once the time check has passed, so that a message
	// refused for the clock is handled when delivered again.
	d.recordInner(in, now)
	if in.Type == "device.unlinked" && in.Re == "" {
		d.unlinkedLocked() // ends a round at once (§8.6)
	}
	if in.Re != "" {
		delete(d.asked, in.Re)
	}
	switch in.Type {
	case devicePairRejected:
		// §6.7 (0.10.5): only while pairing, under the handshake's epoch.
		// The device stops waiting and drops the handshake state and the
		// request token; it sends nothing back (the token is denylisted).
		if in.Re != "" || d.st.DeviceID != "" {
			return false
		}
		d.keyring = &handshake.Keyring{}
		d.dropVaultLocked()
		d.sas, d.st.PairingPending = "", false
		d.dropOutboxLocked()
	case "device.paired":
		// §6.7 "Late and duplicate": the vault sends it once per pairing.
		// Once this device has its id, one arriving without a handshake
		// of this device waiting for it (a replay under a new msg_id, or a
		// late one) is dropped: it changes no token, id or release.
		if d.st.DeviceID != "" && !d.st.PairingPending {
			return false
		}
		d.st.PairingPending = false
		// The device's standing token (§10.3, 0.10.3) replaces the request
		// token of the pairing's hs.resp, before maintain() looks at it.
		if o, err := strictjson.ParseObject(in.Body); err == nil {
			defer wipeParsed(o) // the standing token's copy
			if tok, ok, _ := o.OptString("token"); ok {
				if exp, err := d.heldFromVault(tok); err == nil {
					d.st.Vault.Token, d.st.Vault.TokenExp = tok, exp
				}
			}
			// A transferred app learns the member's user_guid here
			// (§6.7.1, 0.17.0); it has no redeem or claim.
			if tr, err := o.Bool("transfer"); err == nil && tr {
				if g, ok, _ := o.OptString("user_guid"); ok && validUserGUID(g) {
					d.st.UserGUID = g
				}
			}
			// The device id, vault id and release are recorded here,
			// not by AwaitPaired, so that Config.Persist saves them with
			// the token before device.paired is acknowledged.
			d.st.DeviceID, _ = o.String("device_id")
			if v, _ := o.String("vault_id"); v != "" {
				d.st.VaultID = v
			}
			// The release the vault runs under (§10.3), the floor for
			// unlocks (Alt): raised, never lowered.
			if r, ok, _ := o.OptString("release"); ok && len(r) == 96 {
				if n, _, err := o.OptUint("release_number", 1, strictjson.MaxSafeInteger); err == nil && n > 0 {
					if a := d.alt(); n > a.ReleaseNumber {
						a.Release, a.ReleaseNumber = r, n
					}
				}
			}
			d.st.Paired = pairedFrom(o, now)
			d.sendFeatures(ctx) // §10.2: after each epoch it activates (0.86.0: hs_confirm)
		}
	case "relay.token.issued":
		d.storeVaultToken(in.Body)
	case "relay.token.refresh":
		if in.Re == "" {
			_ = d.issueToVault(ctx, in.Type, in.ID, envelope.StatusOK)
			return false
		}
		d.storeVaultToken(in.Body)
	case "identity.rotate":
		d.followRotation(in.Body)
	case "leash.grant.updated":
		if in.Re == "" && d.newerGrantSet(in.Body) {
			suite.Wipe(d.leashGrants)                                // the set it replaces
			d.leashGrants = append(json.RawMessage(nil), in.Body...) // the agent's current grants (§10.11); d.mu is held
		}
	}
	handed = true
	d.emit(in)
	d.maintain(ctx, now)
	return false
}

func (d *Device) handleEnrolled(env *envelope.Envelope, sender ed25519.PublicKey) {
	padded, _, err := envelope.OpenSealed(env, d.kem)
	if err != nil {
		return
	}
	defer func() {
		suite.Wipe(padded) // the whole plaintext; DecodeInner copies out of it
		if testWipedHook != nil {
			testWipedHook("opened plaintext", padded)
		}
	}()
	in, err := envelope.DecodeInner(padded, envelope.ModeSealed)
	if err != nil {
		return
	}
	// Wiped unless emitted: vault.enrolled carries the vault token.
	handed := false
	defer func() {
		if !handed {
			dropped(in)
		}
	}()
	if in.Type != "vault.enrolled" {
		return
	}
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return
	}
	defer wipeParsed(o) // the token's copy
	bundle, err := o.Base64("vault_bundle", -1)
	if err != nil {
		return
	}
	bo, err := strictjson.ParseObject(bundle)
	if err != nil {
		return
	}
	if v, err := bo.Uint("v", 1, 1); err != nil || v != 1 {
		return
	}
	if s, err := bo.Uint("suite", 2, 2); err != nil || s != 2 {
		return
	}
	pr, err := handshake.ParsePrincipal(bo)
	if err != nil || !suite.EqualPublic(sender, pr.Relay.PK) {
		return
	}
	if !d.checkEnrolledAttestation(o, bundle) {
		return
	}
	vid, err := o.String("vault_id")
	if err != nil {
		return
	}
	tok, err := o.String("token")
	if err != nil {
		return
	}
	d.setVaultFromPrincipal(pr)
	exp, err := d.heldFromVault(tok)
	if err != nil {
		d.dropVaultLocked()
		return
	}
	d.st.Vault.Token, d.st.Vault.TokenExp = tok, exp
	d.st.VaultID = vid
	if a := d.st.Alt; a != nil && a.EnrollNonce != nil {
		// §11.3 "App state": the release and state_seq.
		if len(a.EnrollPCRs) >= 96 {
			a.Release, a.ReleaseNumber = a.EnrollPCRs[:96], a.EnrollNumber
		}
		if ss, err := o.Uint("state_seq", 0, strictjson.MaxSafeInteger); err == nil && ss > a.StateSeq {
			a.StateSeq = ss
		}
		a.EnrollNonce, a.EnrollPCRs, a.EnrollNumber = nil, "", 0
	}
	handed = true
	d.emit(in)
}

// checkEnrolledAttestation verifies vault.enrolled's attestation (§11.3):
// nonce = the app's nonce, user_data = SHA-256("vettid/vms/2/vault" ||
// vault_bundle), and the PCRs of the enclave the request was sealed to.
// Without Trust (development) a missing attestation is accepted.
func (d *Device) checkEnrolledAttestation(o strictjson.Object, bundle []byte) bool {
	t := d.cfg.Trust
	if t == nil {
		return true
	}
	a := d.st.Alt
	if a == nil || a.EnrollNonce == nil {
		return false
	}
	doc, err := o.Base64("attestation", -1)
	if err != nil {
		return false
	}
	nd, err := nitro.Verify(doc, t.NitroRoots)
	if err != nil {
		return false
	}
	ud := altchan.VaultUserData(bundle)
	ms := nd.Measurements()
	return nd.CheckNonce(a.EnrollNonce) == nil && nd.CheckUserData(ud[:]) == nil &&
		suite.Equal([]byte(ms.PCR0+ms.PCR1+ms.PCR2), []byte(a.EnrollPCRs)) &&
		nd.CheckFresh(d.cfg.Now(), MaxAttestationAge, attestationSkew) == nil
}

func (d *Device) handleResp(ctx context.Context, raw []byte, sender ed25519.PublicKey) {
	now := d.cfg.Now()
	res, err := d.ini.HandleResp(raw, sender, now)
	if err != nil {
		if d.ini.Done() { // aborted (§6.3); Export would marshal the hs.init again
			d.ini, d.hsFailed = nil, true
			d.dropOutgoingSnapshot()
		}
		return
	}
	// The hs.resp the initiator hands on carries the request token; the
	// device reads what it needs from res.Resp, then wipes it.
	defer dropped(res.Inner)
	d.ini, d.sas = nil, res.SAS
	d.dropOutgoingSnapshot()
	if res.Resp.Token != "" {
		if exp, err := d.heldFromVault(res.Resp.Token); err == nil {
			d.st.Vault.Token, d.st.Vault.TokenExp = res.Resp.Token, exp
		}
	}
	if res.Epoch.Suite() > d.st.Vault.Suite {
		d.st.Vault.Suite = res.Epoch.Suite()
	}
	d.keyring.Activate(res.Epoch, now)
	v := d.st.Vault
	if err := d.depositVault(ctx, "hs.fin", v.RelayURL, v.Mailbox, v.Token, res.Fin); err != nil {
		// The vault cannot finish this handshake: awaitHandshake fails
		// instead of returning a SAS.
		if errors.Is(err, ErrRefused) {
			d.finErr = err
		} else {
			d.finErr = fmt.Errorf("%w: %w", ErrHandshakeUnsent, err)
		}
	}
}

// testRekeyRefusedHook, set only by tests, sees each rekey whose answer
// Respond refused, before it is discarded.
var testRekeyRefusedHook func(*handshake.PendingInit)

// handleRekey answers a vault-initiated rekey (§6.5).
func (d *Device) handleRekey(ctx context.Context, raw []byte, in *envelope.Inner, ep *handshake.Epoch, sender ed25519.PublicKey, now time.Time) {
	if d.keyring.Current() != ep && !d.isConfirmed(ep) {
		// §6.3.1: a rekey under the confirmed epoch while it is not current
		// is accepted as if current.
		return
	}
	pi, err := handshake.AcceptRekey(raw, in, ep, now)
	if err != nil {
		return
	}
	v := d.st.Vault
	links := pi.Init().Rotations
	known := d.knownFor(links)
	if len(links) > 0 {
		// §3.4.1 Table B (ik_rollback): links that return to a key the
		// vault left refuse the hs.init before it is answered, as
		// followLinks would refuse to follow them.
		if _, _, n, err := handshake.ResolveChainKnown(v.IK, known, links); err == nil && goesBack(v.IK, known, links[n:]) {
			if testRekeyRefusedHook != nil {
				testRekeyRefusedHook(pi)
			}
			pi.Discard()
			return
		}
	}
	resp, env, err := pi.Respond(handshake.ResponderConfig{
		Identity: d.ik, Policy: d.policy(), PinnedSuite: v.Suite, CollectSender: sender,
		RecordRelayKey: v.RelayPK, KnownInitiatorIK: v.IK, KnownInitiatorChain: known, Now: now, Features: Features(),
	})
	if err != nil {
		if testRekeyRefusedHook != nil {
			testRekeyRefusedHook(pi)
		}
		pi.Discard() // K_s, a copy of the epoch's rk, which Respond keeps on a refusal
		return
	}
	// S8: the vault's links the rekey carried were checked by Respond (a
	// chain from the stored ik to from.ik); a device follows them now (the
	// vault's rekey is authenticated by the session it travels in).
	d.followLinks(pi.Init().Rotations)
	if err := d.depositVault(ctx, "hs.resp", v.RelayURL, v.Mailbox, v.Token, env); err != nil {
		resp.Abort()
		return
	}
	// Recorded once hs.resp is deposited (or queued), so that a failed
	// deposit leaves the vault's retransmission to be answered.
	d.recordInner(in, now)
	d.awaiting = append(d.awaiting, resp)
	d.awaitingSince = append(d.awaitingSince, now)
}

// seenKeep is how long the dedupe sets are kept (§8.2); ephemeral
// messages (§8.5) are kept for ephemeralKeep only.
const (
	seenKeep      = 16 * 24 * time.Hour
	ephemeralKeep = 10 * time.Minute
	// askedKeep is how long the vault caches a response for a resend
	// (its ResponseRetention, §8.2).
	askedKeep = 24 * time.Hour
)

// pruneSeen drops expired entries of the two dedupe sets. It runs at most
// once a minute, so a batch does not scan them for each message.
func (d *Device) pruneSeen(now time.Time) {
	if !d.pruned.IsZero() && !now.Before(d.pruned) && now.Sub(d.pruned) < time.Minute {
		return
	}
	d.pruned = now
	for k, t := range d.st.Seen {
		if now.Sub(t) > seenKeep {
			delete(d.st.Seen, k)
		}
	}
	for k, t := range d.st.SeenInner {
		if now.Sub(t) > seenKeep {
			delete(d.st.SeenInner, k)
		}
	}
	for k, t := range d.asked {
		if now.After(t) {
			delete(d.asked, k)
		}
	}
}

// recordInner records a handled message's inner id (§8.2). One with an
// `exp` is kept until the later of ephemeralKeep (§8.5) and the time
// after which CheckTime refuses it, since a retransmission after that is
// refused anyway; the entry is dated so that pruneSeen drops it then.
func (d *Device) recordInner(in *envelope.Inner, now time.Time) {
	if in.ID == "" {
		return
	}
	if !in.Exp.IsZero() {
		until := now.Add(ephemeralKeep)
		if u := in.Exp.Add(envelope.MaxClockSkewFuture); u.After(until) {
			until = u
		}
		now = until.Add(-seenKeep)
	}
	d.st.SeenInner[in.ID] = now
}

// dropAwaiting removes the i-th responder awaiting hs.fin, and with it
// its stored snapshot (wiped), rather than leave it until the next export.
func (d *Device) dropAwaiting(i int) {
	d.removeAwaiting(i)
	d.exportAwaiting()
}

// removeAwaiting takes responder i out of memory; the caller re-exports.
func (d *Device) removeAwaiting(i int) {
	d.awaiting = append(d.awaiting[:i:i], d.awaiting[i+1:]...)
	d.awaitingSince = append(d.awaitingSince[:i:i], d.awaitingSince[i+1:]...)
}

// pruneAwaiting aborts the responders whose hs.fin has not come within
// the durable lifetime: hs.fin would fail the time check (§8.4), and
// their epoch's messages must not stay unacked for it (§6.5).
func (d *Device) pruneAwaiting(now time.Time) {
	dropped := false
	for i := len(d.awaiting) - 1; i >= 0; i-- {
		if now.Sub(d.awaitingSince[i]) > envelope.MaxDurableAge {
			d.awaiting[i].Abort()
			d.removeAwaiting(i)
			dropped = true
		}
	}
	if dropped {
		d.exportAwaiting() // once, after the loop
	}
}

func (d *Device) storeVaultToken(body json.RawMessage) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return
	}
	defer wipeParsed(o) // the token's copy
	tok, err := o.String("token")
	if err != nil {
		return
	}
	if kind, _, _ := o.OptString("kind"); kind != "" && kind != "standing" {
		return
	}
	if exp, err := d.heldFromVault(tok); err == nil {
		d.takeTokenLocked(tok, exp)
	}
}

func (d *Device) followRotation(body json.RawMessage) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return
	}
	r, err := handshake.ParseRotation(o["rotation"])
	if err != nil {
		return
	}
	links := []*handshake.Rotation{r}
	// S8 (0.86.0): `rotations` carries the whole chain since the epoch's
	// signer, so a device that missed an earlier identity.rotate follows.
	if arr, ok, err := o.OptArray("rotations"); err == nil && ok && len(arr) > 0 {
		links = links[:0]
		for _, raw := range arr {
			x, err := handshake.ParseRotation(raw)
			if err != nil {
				return
			}
			links = append(links, x)
		}
	}
	d.followLinks(links)
}

// followLinks follows the vault's links past those already followed.
func (d *Device) followLinks(links []*handshake.Rotation) {
	v := d.st.Vault
	known := d.knownFor(links)
	final, kem, n, err := handshake.ResolveChainKnown(v.IK, known, links)
	if err != nil || n == len(links) || goesBack(v.IK, known, links[n:]) {
		return
	}
	v.IK = final
	if kem != nil {
		v.KEM = kem.Bytes()
	}
	for _, r := range links[n:] {
		v.Chain = append(v.Chain, r.Marshal())
	}
	d.dropAnswersPinnedElsewhere(final)
}

// dropAnswersPinnedElsewhere is H5 for a device (§3.4.1 "A device or
// agent and its vault's links"): in the write that changes the vault's
// ik, every answer awaiting hs.fin pinned to another ik is dropped, with
// its hs.resp if it waits in the outbox. Its hs.fin could otherwise move
// the device to an epoch an old copy of the vault made. An answer that
// pins ik stays: a rekey whose links made the change answers under it.
// Every hs.resp still in the outbox goes: each answers an hs.init judged
// before the change, so it is pinned to an earlier ik (the vault's ik
// never returns to a key it left, goesBack), and the answer that made the
// change is queued only after this.
func (d *Device) dropAnswersPinnedElsewhere(ik []byte) {
	dropped := false
	for i := len(d.awaiting) - 1; i >= 0; i-- {
		if !bytes.Equal(d.awaiting[i].PinnedIK(), ik) {
			d.awaiting[i].Abort()
			d.removeAwaiting(i)
			dropped = true
		}
	}
	if dropped {
		d.exportAwaiting()
	}
	d.removeOutbox(func(o OutboxEntry) bool { return o.Kind == "hs.resp" })
}

// goesBack reports whether links, followed from ik after the followed
// links known, reach a key the chain has left: an old_ik of known, ik
// itself, or a new_ik of an earlier link among them (§3.4.1 Table B,
// ik_rollback).
func goesBack(ik []byte, known, links []*handshake.Rotation) bool {
	left := [][]byte{ik}
	for _, r := range known {
		left = append(left, r.OldIK)
	}
	for _, r := range links {
		for _, k := range left {
			if bytes.Equal(k, r.NewIK) {
				return true
			}
		}
		left = append(left, r.NewIK)
	}
	return false
}

// knownFor returns the followed links to resolve links against. A device
// that followed the vault's earlier rotations before it kept its chain
// (before 4bdad44) has none recorded; then a leading part of links that
// is a valid chain ending at the stored ik counts as followed, and is
// recorded (review RR2 L7).
func (d *Device) knownFor(links []*handshake.Rotation) []*handshake.Rotation {
	v := d.st.Vault
	known := d.chain()
	if len(links) == 0 || handshake.KnownPrefix(known, links) > 0 || bytes.Equal(links[0].OldIK, v.IK) {
		return known
	}
	for i := 1; i < len(links); i++ {
		if !bytes.Equal(links[i].OldIK, v.IK) {
			continue
		}
		for j, r := range links[:i] {
			if r.Verify() != nil || j > 0 && !bytes.Equal(r.OldIK, links[j-1].NewIK) {
				return known
			}
		}
		if !bytes.Equal(links[i-1].NewIK, v.IK) {
			return known
		}
		for _, r := range links[:i] {
			v.Chain = append(v.Chain, r.Marshal())
		}
		return d.chain()
	}
	return known
}

func (d *Device) chain() []*handshake.Rotation {
	var out []*handshake.Rotation
	for _, raw := range d.st.Vault.Chain {
		if r, err := handshake.ParseRotation(raw); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// RenewVaultToken mints a fresh standing token for the vault to deposit to
// this device's mailbox and sends it as relay.token.issued (§7.2), now,
// whatever the current token's age. The old app does this at a transfer's
// approval (TransferApproveSigner).
func (d *Device) RenewVaultToken(ctx context.Context) error {
	if d.isClosed() {
		return ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed { // checked again under the lock: Close may have run since
		return ErrClosed
	}
	if d.st.Vault == nil || d.keyring.Current() == nil {
		return d.notPairedLocked()
	}
	return d.issueToVault(ctx, "relay.token.issued", "", "")
}

// maintain refreshes tokens in both directions (§7.2).
func (d *Device) maintain(ctx context.Context, now time.Time) {
	v := d.st.Vault
	if v == nil || d.keyring.Current() == nil {
		return
	}
	if !d.st.IssuedExp.IsZero() && d.st.IssuedExp.Sub(now) < 10*24*time.Hour {
		_ = d.issueToVault(ctx, "relay.token.issued", "", "")
	}
	if v.TokenExp.Sub(now) < 3*24*time.Hour && now.Before(v.TokenExp) {
		_, _ = d.sendLocked(ctx, "", "relay.token.refresh", json.RawMessage(`{}`), "", "")
	}
}

// pairedFrom reads device.paired's fields (§10.3). A member that is
// missing or malformed is left zero.
func pairedFrom(o strictjson.Object, now time.Time) *Paired {
	p := &Paired{ReceivedAt: now.UTC()}
	p.DeviceID, _ = o.String("device_id")
	p.Role, _, _ = o.OptString("role")
	p.VaultID, _, _ = o.OptString("vault_id")
	if r, ok, _ := o.OptString("release"); ok && len(r) == 96 {
		if n, _, err := o.OptUint("release_number", 1, strictjson.MaxSafeInteger); err == nil {
			p.Release, p.ReleaseNumber = r, n
		}
	}
	if s, ok, _ := o.OptString("session_expires_at"); ok {
		if t, err := envelope.ParseTS(s); err == nil {
			p.SessionExpiresAt = t
		}
	}
	if tr, err := o.Bool("transfer"); err == nil && tr {
		p.Transfer = true
		p.CredentialVersion, _, _ = o.OptUint("credential_version", 0, strictjson.MaxSafeInteger)
		if g, ok, _ := o.OptString("user_guid"); ok && validUserGUID(g) {
			p.UserGUID = g
		}
	}
	return p
}

// validUserGUID checks a user_guid from device.paired (§6.7.1, 0.17.0):
// 1–128 printable ASCII characters, so that it fits the unlock's signing
// string (§11.4).
func validUserGUID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// UnlockID returns the vault's name for this device's latest unlock
// (0.29.0, release L, §10.2 "Locks"), "" when the vault announced none.
func (d *Device) UnlockID() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.unlockID
}

// LockVault sends vault.lock over the relay (§10.2): bound to this
// device's unlock when the vault announced its unlock_id (release L), so
// that a late copy cannot lock a newer unlock; unbound otherwise. The
// vault answers {} and locks, or stale_lock: this device's unlock is
// over and nothing was locked (Code(err) == "stale_lock").
//
// A desktop does not unlock: it locks with the value from vault.status
// (§10.2 "Locks", "Other owner devices").
func (d *Device) LockVault(ctx context.Context) error {
	body := json.RawMessage(`{}`)
	id := d.UnlockID()
	d.mu.Lock()
	desktop := d.st.Role == "desktop"
	d.mu.Unlock()
	if id == "" && desktop {
		st, err := d.Op(ctx, "vault.status", nil)
		defer wipeParsed(st) // the response body, parsed: nothing here keeps a slice of it
		if err != nil {
			return err
		}
		if v, ok, err := st.OptString("unlock_id"); err == nil && ok && altchan.ValidUnlockID(v) {
			id = v
		}
	}
	if id != "" {
		body = strictjson.NewBuilder().String("unlock_id", id).Bytes()
	}
	err := d.do(ctx, "vault.lock", body)
	return err
}
