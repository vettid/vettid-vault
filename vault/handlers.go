package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Feature is a feature area (§10): it declares its types and handles them.
// Load and Save carry its data inside DEK-encrypted state.
type Feature interface {
	Name() string
	Types() []TypeSpec
	Handler
	Load(data json.RawMessage) error
	Save() (json.RawMessage, error)
}

// Required is a feature that other features call directly (credential,
// items, LEASH, the wallet, …): when its part of the state does not read,
// the unlock is refused, writing nothing, because not running it would leave
// the others calling it as if it were empty (§3.3, 0.88.17, owner decision
// 2026-11-11). The feed is Required too: everything writes its notices to
// it, some once only, and none may be dropped. A feature that is not
// Required is not run instead.
type Required interface {
	RequiredAtUnlock() bool
}

// Handler handles one decrypted, authorized, deduplicated inner plaintext
// (VAULT-PLAN §2: Handler(ctx, Session, Inner)). For a request type it
// returns the response body, or a *HandlerError for an error response.
type Handler interface {
	Handle(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error)
}

// TypeSpec registers one inner `type`.
type TypeSpec struct {
	Type string
	// Request types get a response with the same type (§8.1).
	Request bool
	// DeviceRequest types are requests from an owner device and plain
	// messages from a connection, which are never answered (0.98.0:
	// call.update is "D→V (req), V↔V", §10.10 "Changing a call"). Request
	// is then false.
	DeviceRequest bool
	// Ephemeral types are acked after handling, deduped in memory for
	// 10 minutes and require `exp` (§8.5). Everything else is durable.
	Ephemeral bool
	// From lists the principal kinds allowed to send this type: "app",
	// "desktop", "agent", "connection".
	From []string
	// Volatile requests have responses that are never cached or written
	// to vault state (§8.2): responses that would carry secret values in
	// the clear, and (0.32.0) large reads that change no state, such as
	// message.list and message.get. The response is deposited from memory
	// only (lost on a crash), and a retransmission is executed again. No
	// answer to such a request is cached, errors included. A request held
	// for an approval is kept (a retransmission while it waits is a
	// duplicate), and its answer is volatile too. Only for types whose sole
	// side effects are audit and feed entries, and (0.89.0) the fetch record
	// of connection.authenticate.document, a set to which running it again
	// adds nothing.
	Volatile bool
	// DesktopApproval requests from a desktop are held until an owner app
	// approves them (§6.8 step-up). Apps are never held.
	DesktopApproval bool
	// Shape, if set, checks a request's shape before the credential and
	// the hold (bad_request otherwise; §10.5.1 "Compatibility").
	Shape func(body []byte) bool
	// AgentPolicy types are decided by the AgentPolicy feature for every
	// agent request, even though agents are listed in From (agent.request,
	// §10.11): it allows, refers to an app or refuses each one.
	AgentPolicy bool
	// Connections says which kinds of connection may send this type when
	// "connection" is in From (§6.4 "Service connections", 0.69.0): the
	// zero value is person connections only, so a type that says nothing is
	// dropped from a service. Upkeep and profile.update are PeersBoth; a
	// service-only type (vote.*, §10.19) is PeersService.
	Connections PeerClass
}

// PeerClass is the kind of connection a type may arrive from (§6.4).
type PeerClass uint8

const (
	// PeersPerson: connections that are not services (the default).
	PeersPerson PeerClass = iota
	// PeersBoth: person and service connections.
	PeersBoth
	// PeersService: service connections only.
	PeersService
)

// HandlerError is an error response (§5.3 `error`). Body, if set, is the
// response body (e.g. exists{connection_id}, §10.1).
type HandlerError struct {
	Code    string
	Message string
	Body    json.RawMessage
}

func (e *HandlerError) Error() string { return "vault: " + e.Code }

// Errorf-free constructors for common error responses.
var (
	errNotFound   = &HandlerError{Code: "not_found"}
	errBadRequest = &HandlerError{Code: "bad_request"}
	errClaim      = &HandlerError{Code: "claim_unavailable"}
)

// NewError returns an error response with a code and a non-secret message.
func NewError(code, msg string) error { return &HandlerError{Code: code, Message: msg} }

// LimitError is the `limit` error response (§10.1): since 0.21.0 its body
// names the limit, {limit, max}, where max is the bound (a count, or bytes
// for a *_size limit). The names are the table of §10.1.
func LimitError(name string, max int) error {
	return &HandlerError{Code: "limit", Body: limitBody(name, max, -1)}
}

// LimitSizeError is the `limit` error response of a size limit (§10.1,
// 0.21.0): {limit, max, size}, size being the size the refused request
// would have reached as the vault counted it.
func LimitSizeError(name string, max, size int) error {
	return &HandlerError{Code: "limit", Body: limitBody(name, max, size)}
}

// IsLimit reports whether err is a `limit` error response.
func IsLimit(err error) bool {
	var he *HandlerError
	return errors.As(err, &he) && he.Code == "limit"
}

func limitBody(name string, max, size int) json.RawMessage {
	b := strictjson.NewBuilder().String("limit", name).Uint("max", uint64(max))
	if size >= 0 {
		b.Uint("size", uint64(size))
	}
	return b.Bytes()
}

// LimitName returns the name a `limit` error carries ("" for any other
// error).
func LimitName(err error) string {
	he, ok := err.(*HandlerError)
	if !ok || he.Code != "limit" {
		return ""
	}
	o, perr := strictjson.ParseObject(he.Body)
	if perr != nil {
		return ""
	}
	n, _ := o.String("limit")
	return n
}

// BackoffError is the `backoff` error response (§10.1): since 0.17.0 its
// body is {retry_after}, the whole seconds (rounded up, at least 1) until
// the backoff that refused the request ends, as in the unlock result.
func BackoffError(left time.Duration) error {
	s := uint64(1)
	if left > time.Second {
		s = uint64((left + time.Second - 1) / time.Second)
	}
	return &HandlerError{Code: "backoff", Body: strictjson.NewBuilder().Uint("retry_after", s).Bytes()}
}

type typeEntry struct {
	spec    TypeSpec
	handler Handler
}

func (t *typeEntry) allows(kind string) bool { return t.spec.Allows(kind) }

// request reports whether a message of this type from a sender of kind is
// a request, answered with a response (§8.1): always for a Request type;
// for a DeviceRequest type only from a device, never from a connection.
func (t *typeEntry) request(kind string) bool {
	return t.spec.Request || t.spec.DeviceRequest && kind != KindConnection
}

// Optional features the core refuses something without (0.26.0,
// §11.10.8, "Not listed means not registered"): the feature packages'
// names.
const (
	featureLeash    = "leash"
	featureLocation = "location"
)

// hasFeature reports whether the image registered the named feature.
func (m *Manager) hasFeature(name string) bool { return m.featureNames[name] }

func (m *Manager) addFeature(f Feature) {
	m.features = append(m.features, f)
	if m.featureNames == nil {
		m.featureNames = map[string]bool{}
	}
	m.featureNames[f.Name()] = true
	if r, ok := f.(CallRinger); ok {
		m.ringers = append(m.ringers, r)
	}
	for _, ts := range f.Types() {
		m.register(ts, f)
	}
}

func (m *Manager) register(ts TypeSpec, h Handler) {
	if m.registry == nil {
		m.registry = map[string]*typeEntry{}
	}
	if !envelope.ValidType(ts.Type) {
		panic("vault: invalid type " + ts.Type)
	}
	if _, dup := m.registry[ts.Type]; dup {
		panic("vault: type registered twice: " + ts.Type)
	}
	m.registry[ts.Type] = &typeEntry{spec: ts, handler: h}
}

// Session is what a handler sees: the principal that sent the message and
// the effects it may cause. It is valid only during Handle (or during an
// ActivitySink or ConnectionObserver callback).
type Session struct {
	m     *Manager // nil for sessions built with NewSession
	peer  *Peer    // the sender's record (core handlers); nil otherwise
	host  Host
	from  PeerInfo
	ctx   context.Context
	now   time.Time
	inner *envelope.Inner
	// relayAt is the relay's time of the message being handled (its
	// deposited_at); zero when unknown (tests, internal activity).
	relayAt time.Time
	// epoch is the epoch the message opened under (core handlers).
	epoch *handshake.Epoch
	// cacheBody, if set, is the body the request's answer is cached with instead of the one sent (CacheResponseAs).
	cacheBody json.RawMessage
	sentOnce  bool   // CacheResponseAsSentOnce: the answer is deposited from memory only
	holdCall  string // CacheResponseAsHeldForCall: the answer is held in memory for this call
	// agentRefusal and approval are set by the AgentPolicy while it decides
	// an agent's request (RefuseAgentWith, FlagApproval, ApprovalPrevious,
	// NoteApproval).
	agentRefusal *HandlerError
	approval     Approval
	// approved is set while an app-approved held request runs (runHeld),
	// heldNote to the note its referral was held with (HeldNote).
	approved bool
	heldNote json.RawMessage
	// round: built for a batch that followed no collect that returned (a
	// housekeeping round, the idle collector's, one whose every collect
	// failed, held messages released without a poll, a hand-off).
	round bool
	// horizon: the time by which everything the vault had in the batch's
	// collector's mailboxes has been handled (zero: now; HandledThrough).
	horizon time.Time
	// collectGap: CollectGap.
	collectGap time.Duration
	// heldFrom: HeldFrom.
	heldFrom time.Time
}

// Approval is what an agent request's referral is held with besides the
// request (VAULT-MESSAGING §10.11, 0.42.0 and 0.85.3): the flags and the
// previous pin the approval shows (approval.pending{flags,
// previous_sha256, previous_path}), and the policy's own note, which the
// app never sees and the handler reads back when the approval runs it.
type Approval struct {
	Flags          []string
	PreviousSHA256 string
	PreviousPath   string
	Note           json.RawMessage
	// Proxy is what approval.pending{proxy} shows for an agent's
	// item.proxy (§10.11, 0.92.0): the values the vault will send.
	Proxy *ApprovalProxy
	// Folders is what approval.pending{folders} shows for an agent's
	// item.run with a cwd, inputs or an output (§10.11, 0.93.0).
	Folders *ApprovalFolders
	// Git and GitPins are what approval.pending{git, git_pins} shows for an
	// agent's item.run (§10.11 "Git transfers", 0.101.0): its transfer,
	// and the transfer pins that apply again once a program pin is
	// approved.
	Git     *ApprovalGit
	GitPins []ApprovalGitPin
	// replaces is the approval a re-referral replaces (set by runHeld only).
	replaces string
}

// ApprovalGit is approval.pending{git} (§10.11 "Git transfers"): the
// transfer's op, url, branch and the git entry's user.
type ApprovalGit struct {
	Op     string `json:"op"`
	URL    string `json:"url"`
	Branch string `json:"branch"`
	User   string `json:"user"`
}

// ApprovalGitPin is one of approval.pending{git_pins}.
type ApprovalGitPin struct {
	Op     string `json:"op"`
	URL    string `json:"url"`
	Branch string `json:"branch"`
}

func (a Approval) clone() Approval {
	a.Flags = append([]string(nil), a.Flags...)
	a.Note = append(json.RawMessage(nil), a.Note...)
	if a.Proxy != nil {
		p := *a.Proxy
		a.Proxy = &p
	}
	if a.Folders != nil {
		f := a.Folders.clone()
		a.Folders = &f
	}
	if a.Git != nil {
		g := *a.Git
		a.Git = &g
	}
	a.GitPins = append([]ApprovalGitPin(nil), a.GitPins...)
	return a
}

// ApprovalProxy is approval.pending{proxy} (§6.8, §10.11, 0.92.0): an
// agent's item.proxy's bound host as the item's settings spell it, the
// header's name and the prefix ("" when none, always sent).
type ApprovalProxy struct {
	Host   string `json:"host"`
	Header string `json:"header"`
	Prefix string `json:"prefix"`
}

// ApprovalFolders is approval.pending{folders} (§6.8, §10.11, 0.93.0): the
// folders entries an agent's item.run matched, from the held settings:
// Cwd for its cwd and Output for its output folder, each absent when the
// run has none ({} for a run with inputs only).
type ApprovalFolders struct {
	Cwd    *ApprovalFolder `json:"cwd,omitempty"`
	Output *ApprovalFolder `json:"output,omitempty"`
}

// ApprovalFolder is one folders entry {path, write}.
type ApprovalFolder struct {
	Path  string `json:"path"`
	Write bool   `json:"write"`
}

func (f ApprovalFolders) clone() ApprovalFolders {
	if f.Cwd != nil {
		c := *f.Cwd
		f.Cwd = &c
	}
	if f.Output != nil {
		o := *f.Output
		f.Output = &o
	}
	return f
}

// ReferAgainError is what a handler running an approved agent request
// returns to have the request held again for a new approval instead of
// answered (§10.11 0.85.3: a run whose pin no longer matches the one now
// recorded is referred again; the value is never sent on the old one).
type ReferAgainError struct{ Approval Approval }

func (e *ReferAgainError) Error() string { return "referred again" }

// ReferAgain returns a ReferAgainError for a. Only a handler running an
// app-approved agent request (Approved) may return it; anywhere else the
// request is answered internal.
func ReferAgain(a Approval) error { return &ReferAgainError{Approval: a.clone()} }

// RefuseAgentWith names the error an AgentDeny decision is answered with,
// instead of forbidden (VAULT-MESSAGING §10.11, 0.42.0: way_not_allowed
// with its body). Only an AgentPolicy calls it, during AgentDecision; an
// error that is not a *HandlerError is ignored (the answer stays
// forbidden). It changes nothing for another decision.
func (s *Session) RefuseAgentWith(err error) {
	var he *HandlerError
	if errors.As(err, &he) {
		s.agentRefusal = he
	}
}

// FlagApproval sets the flags of the approval an AgentAsk decision holds
// the request for (approval.pending{flags}, §10.11, 0.42.0). Only an
// AgentPolicy calls it, during AgentDecision; it changes nothing for
// another decision.
func (s *Session) FlagApproval(flags []string) { s.approval.Flags = append([]string(nil), flags...) }

// ApprovalPrevious sets the previous pin the approval of an AgentAsk
// decision shows (approval.pending{previous_sha256, previous_path},
// §10.11, 0.85.3: program_changed). Only an AgentPolicy calls it, during
// AgentDecision.
func (s *Session) ApprovalPrevious(sha256, path string) {
	s.approval.PreviousSHA256, s.approval.PreviousPath = sha256, path
}

// NoteApproval keeps note with the request an AgentAsk decision holds, for
// the handler to read back (HeldNote) when an app approves it: what the
// policy decided it under. It is never sent to anyone. Only an
// AgentPolicy calls it, during AgentDecision.
func (s *Session) NoteApproval(note json.RawMessage) {
	s.approval.Note = append(json.RawMessage(nil), note...)
}

// ProxyApproval sets what the approval of an agent's item.proxy shows
// (approval.pending{proxy}, §10.11, 0.92.0): the host, header and prefix
// the vault decided on and will send. Only an AgentPolicy calls it,
// during AgentDecision.
func (s *Session) ProxyApproval(p ApprovalProxy) {
	s.approval.Proxy = &p
}

// FoldersApproval sets what the approval of an agent's item.run with a
// cwd, inputs or an output shows (approval.pending{folders}, §10.11,
// 0.93.0): the folders entries it matched. Only an AgentPolicy calls it,
// during AgentDecision.
func (s *Session) FoldersApproval(f ApprovalFolders) {
	c := f.clone()
	s.approval.Folders = &c
}

// GitApproval sets what the approval of an agent's item.run shows for git
// (approval.pending{git, git_pins}, §10.11 "Git transfers"): its transfer
// (nil: none) and the transfer pins (none: no git_pins). Only an
// AgentPolicy calls it, during AgentDecision.
func (s *Session) GitApproval(g *ApprovalGit, pins []ApprovalGitPin) {
	if g != nil {
		c := *g
		s.approval.Git = &c
	}
	s.approval.GitPins = append([]ApprovalGitPin(nil), pins...)
}

// AgentRefusal and ApprovalFlags return what RefuseAgentWith and
// FlagApproval set (nil if nothing), and HeldApproval all that a referral
// would be held with (flags, previous pin, proxy, note): for tests of an
// AgentPolicy.
func (s *Session) AgentRefusal() *HandlerError { return s.agentRefusal }
func (s *Session) ApprovalFlags() []string     { return append([]string(nil), s.approval.Flags...) }
func (s *Session) HeldApproval() Approval      { return s.approval.clone() }

// Approved reports whether the request being handled is a held request an
// app approved (approval.decide), as opposed to one sent and allowed at
// once. HeldNote returns the note its referral was held with (nil if
// none, or if not Approved).
func (s *Session) Approved() bool            { return s.approved }
func (s *Session) HeldNote() json.RawMessage { return append(json.RawMessage(nil), s.heldNote...) }

// CacheResponseAs makes the answer to the request being handled cached (§8.2: a retransmission is answered from
// the cache, not executed again) with body instead of the body the handler returns, which is sent once as it is.
// For an answer that holds something the vault must not keep in its state (VAULT-MESSAGING §10.10, 0.90.15: a TURN
// credential); body must be a valid answer to the same request.
func (s *Session) CacheResponseAs(body json.RawMessage) { s.cacheBody = body }

// CacheResponseAsSentOnce is CacheResponseAs for an answer whose secret
// must not be in saved state at all (0.94.0 §6.7.2: a pairing code;
// 0.97.0 §8.2: an agent's item.get, item.run or item.proxy value): the
// answer the handler returns is sealed and deposited once, from memory,
// never in the stored outbox, and its body is wiped once sealed, so the
// handler returns a slice of its own. A lost deposit is answered from the
// cached copy on retransmission.
func (s *Session) CacheResponseAsSentOnce(body json.RawMessage) {
	s.cacheBody, s.sentOnce = body, true
}

// CacheResponseAsHeldForCall is CacheResponseAs for a call.start answer
// carrying a TURN credential (0.97.0 §10.10, owner decision b, GC
// #19349): the answer the handler returns is held in memory for callID,
// never in the stored outbox, and deposited after the batch's flush in
// the mailbox's order, again with the outbox's backoff while the call
// lasts (CallKeeper). A retransmission while the vault still holds the
// call gets that answer again; after a lock or stop, body (the copy
// without the credential, withheld: true).
func (s *Session) CacheResponseAsHeldForCall(body json.RawMessage, callID string) {
	s.cacheBody, s.holdCall = body, callID
}

// HeldForCall is the call whose answer is held in memory
// (CacheResponseAsHeldForCall), or "".
func (s *Session) HeldForCall() string { return s.holdCall }

// CachedResponseBody returns the body set by CacheResponseAs (nil: the answer is cached as sent).
func (s *Session) CachedResponseBody() json.RawMessage { return s.cacheBody }

// SentOnce reports whether the answer is deposited once from memory only (CacheResponseAsSentOnce).
func (s *Session) SentOnce() bool { return s.sentOnce }

// Host is what a Session acts on. The Manager implements it for the
// messages it dispatches; tests of feature packages supply their own.
// Every method is called with the vault's lock held.
type Host interface {
	VaultID() string
	Connection(id string) (PeerInfo, bool)
	Connections() []PeerInfo
	// SendToConnection queues a durable message to an active connection.
	SendToConnection(id, typ string, body json.RawMessage, now time.Time) error
	// NotifyDevices sends a durable event to every owner app and desktop
	// except the device `except` ("" for none).
	NotifyDevices(typ string, body json.RawMessage, except string, now time.Time)
	NewID(now time.Time) string
	// Record passes an activity to the audit log and the feed.
	Record(a Activity, now time.Time)
	// SetConnectionProfile replaces a connection's shared profile (§10.8).
	SetConnectionProfile(id string, profile json.RawMessage, now time.Time) error
	// RotateIdentity rotates the vault's ik and kem (§3.4) within the
	// current batch.
	RotateIdentity(now time.Time) error
	Settings() Settings
	SetSettings(Settings)
	// CompleteRecovery makes a recovering device an ordinary app and ends
	// the recovery (§11.11.5).
	CompleteRecovery(deviceID string, now time.Time) error
	// IdentityKey is the vault's current identity public key (§3.2).
	IdentityKey() ed25519.PublicKey
	// Device returns an active owner device by id that may receive
	// messages now (a desktop or agent only within its access session).
	Device(id string) (PeerInfo, bool)
	// PairedDevice returns an active owner device by id, with or without
	// an access session.
	PairedDevice(id string) (PeerInfo, bool)
	// Send sends a message to one principal (an active connection or owner
	// device) with options (an `exp`, or memory-only delivery).
	Send(to, typ string, body json.RawMessage, o SendOptions, now time.Time) error
	// SendCallSignal sends a call's call.ice, (0.98.0) call.update or call.end to its
	// device, also to a desktop whose access session has expired or ended: the
	// call outlives the session (§6.8, 0.88.13). The hold's and a
	// suspension's rules still apply.
	SendCallSignal(to, typ string, body json.RawMessage, o SendOptions, now time.Time) error
	// DeletionPending reports whether the vault's deletion is marked and not
	// yet finished (§12.5). Every host answers it, so no feature sends
	// during a deletion for want of the method.
	DeletionPending() bool
	// SendRequest sends a request to an active connection and registers it,
	// so that its response reaches the feature as a ResponseObserver
	// (0.81.2, the vote feature's vote.cast and vote.status). It returns the
	// request's inner id.
	SendRequest(to, typ string, body json.RawMessage, now time.Time) (string, error)
	// DepositTimes are the relay's times (ms) of the deposits of the request
	// with that inner id, from the msg_ids the relay returned; none when no
	// deposit's answer arrived (BALLOT-PROTOCOL 0.15.0 §4.2).
	DepositTimes(innerID string) []int64
	// OwnIdentityKeys are the vault's identity key and the earlier ones of
	// its rotation chain (§3.4), current first.
	OwnIdentityKeys() []ed25519.PublicKey
	// NotifyDevicesWith is NotifyDevices with options.
	NotifyDevicesWith(typ string, body json.RawMessage, except string, o SendOptions, now time.Time)
	// SignICEConfig signs a call's ICE configuration with the vault's
	// identity key (§10.10); it signs nothing that does not parse as one.
	SignICEConfig(config []byte) ([]byte, error)
	// VouchCallShare signs a device's call key-exchange share with the
	// vault's identity key (callwire.VouchMessage, §10.10); it signs
	// nothing that is not a share message.
	VouchCallShare(deviceIK ed25519.PublicKey, m []byte) ([]byte, error)
	// CreateIntroInvite makes a remote connection invitation for an
	// introduction (§10.15): accepted only from expectIK, its pending
	// request marked introduced_by.
	CreateIntroInvite(ctx context.Context, expectIK []byte, introBy string, now time.Time) (inviteID, link string, err error)
	// AcceptInviteLink accepts a connection invitation link as
	// connection.invite.accept does and returns the new connection's id;
	// introBy is the introducer's connection id (§10.15), or "".
	AcceptInviteLink(ctx context.Context, link, introBy string, now time.Time) (string, error)
	// CancelInvite revokes an outstanding invitation (§6.4).
	CancelInvite(id string, now time.Time)
	// SignLeashStatus signs a LEASH status statement with the vault's
	// current identity key (§10.11); it signs nothing that does not parse
	// as one.
	SignLeashStatus(statement []byte) ([]byte, error)
	// RotationsFrom returns the vault's identity.rotate statements from
	// ik to its current identity key (none if ik is current); ok is false
	// if ik is not on its chain.
	RotationsFrom(ik []byte) (chain []json.RawMessage, ok bool)
	// OwnerLastActive is the latest LastActiveAt of the vault's active app
	// and desktop devices (not agents); zero if none (§9.2).
	OwnerLastActive() time.Time
}

// SendOptions qualify one outbound message.
type SendOptions struct {
	// Exp is the message's `exp` (§5.3); required for ephemeral types
	// (§8.5). Zero for none.
	Exp time.Time
	// MemoryOnly deposits the message from memory after the batch's flush,
	// behind queued deposits to the same mailbox, once and best effort: it
	// never reaches vault state (ephemeral types such as call.ice, §8.5).
	MemoryOnly bool
	// AfterWrite (with MemoryOnly, 0.101.4 §8.3): it goes only after a
	// state write has stored what the vault holds now (a receipt for a
	// message just taken in), never during a refused write's backoff; a
	// failed write keeps it for the next one, a lock or crash loses it.
	AfterWrite bool
	// Call (0.97.0 §10.10) holds a V→D call.offer carrying a TURN
	// credential in memory for that call_id, never in the stored outbox:
	// deposited after the batch's flush in the mailbox's order, again with
	// the outbox's backoff while the call rings and its exp has not
	// passed (CallKeeper), and lost at a lock or stop. To owner apps and
	// desktops only.
	Call string
	// Kind limits a fan-out (NotifyDevicesWith) to owner devices of one
	// kind ("" for all): a desktop's message.new leaves out what only the
	// app gets (§10.5.1 "Desktops").
	Kind string
}

// NewSession returns a session for a message from `from`, acting on h. It
// is how feature tests drive handlers; the Manager builds its own.
func NewSession(ctx context.Context, h Host, from PeerInfo, now time.Time, in *envelope.Inner) *Session {
	return &Session{host: h, from: from, ctx: ctx, now: now, inner: in}
}

// NewRoundSession returns the session of a housekeeping round on h, one in
// which no collect returned (Collected is false): for feature tests.
func NewRoundSession(ctx context.Context, h Host, now time.Time) *Session {
	return &Session{host: h, ctx: ctx, now: now, round: true}
}

// NewHeldSession returns the session of a batch on h whose collector still
// holds back a message brought by a collect that started at horizon, or
// whose mailbox was last collected then (HandledThrough): for feature
// tests.
func NewHeldSession(ctx context.Context, h Host, now, horizon time.Time) *Session {
	return &Session{host: h, ctx: ctx, now: now, horizon: horizon}
}

// Collected reports whether the batch this session's Tick or BatchEnd
// belongs to followed a collect of the current mailbox that returned (an
// empty poll counts), where devices' keep-alives arrive. It is false for a
// round the vault runs while its collects fail (Run's housekeeping rounds,
// the idle collector's), for a batch of messages an earlier poll brought (a
// collector's held ones, a hand-off), and for one that only an old
// mailbox's poll returned during a relay-key rotation (also while the
// current mailbox is not collected at all, RK14 step 1): no poll of the
// current mailbox returned, so work that judges a device's silence by how
// recently the vault collected (call liveness) must not count it.
func (s *Session) Collected() bool { return !s.round }

// CollectGap is, for a batch that is a collect (Collected), the longest
// time one of the mailboxes a relay-key rotation's collector collects went
// without a collect that returned (an old mailbox whose relay asked to wait,
// or whose collects failed), ended by a collect since the last such batch;
// zero when none ended. Messages deposited there meanwhile may be past
// their exp once collected (§3.4.1): work that judges a device's silence
// starts its count again, as after any gap in collecting.
func (s *Session) CollectGap() time.Duration {
	if s.round {
		return 0
	}
	return s.collectGap
}

// SetCollectGap sets CollectGap (tests of feature packages).
func (s *Session) SetCollectGap(d time.Duration) { s.collectGap = d }

// HandledThrough is the time by which every message the vault had in its
// mailboxes has been handled: the session's time, or earlier during a
// relay-key rotation, whose collector holds messages back for their order
// (§3.4.1 "Order of processing": the 90 s freshness window, an old
// mailbox's retry_after or failing collects): the start of the earliest
// collect that brought one still held, of any mailbox, and of each
// mailbox's latest batch that proved it drained (RELAY-PROTOCOL 0.14.3
// §6.3; a mailbox's gap still ends at any short batch). Every message
// collected before it has been given to a batch by the batch's end (one
// not acked comes again; a held message's exp is judged at its collect's
// start), so work that judges a device's
// silence (call liveness) judges it at this time: a held keep-alive, or
// one waiting in an old mailbox not collected again, does not count as
// silence, and other held traffic does not put the judgement off.
func (s *Session) HandledThrough() time.Time {
	if !s.horizon.IsZero() && s.horizon.Before(s.now) {
		return s.horizon
	}
	return s.now
}

// PeerInfo is a read-only view of a principal.
type PeerInfo struct {
	ID      string
	Kind    string
	Name    string
	State   string
	IK      []byte // its current identity key
	Profile json.RawMessage
	// Recovering: an app registered by recovery that has not yet
	// authenticated with the credential password (§11.11.5).
	Recovering bool
	// RotationPending: a connection whose current epoch was made before
	// the vault's latest ik rotation; the profile.update with the new ik
	// waits for the epoch under it (§10.8, 0.18.0).
	RotationPending bool
	// ForkSuspended: a connection suspended on fork evidence (§6.6). It is
	// sent nothing, and only a new invitation, which replaces it, ends it.
	ForkSuspended bool
	// ConflictSuspended: a connection suspended on a rotation conflict
	// (two successors of one key, release R, §3.4): nothing is sent to or
	// accepted from it until the conflict is resolved, which it can be.
	ConflictSuspended bool
	// Alias is a connection's owner alias (connection.update, §10.4).
	Alias string
	// PeerKind is a connection's stored peer_kind ("service" or "", §6.4).
	PeerKind string
	// SessionExpires is when a desktop's or an agent's access session
	// ends (§6.8); zero when it has none.
	SessionExpires time.Time
}

// IsService reports whether the peer is a service connection (§6.4).
func (i PeerInfo) IsService() bool { return i.Kind == KindConnection && i.PeerKind == "service" }

func info(p *Peer) PeerInfo {
	if p == nil {
		return PeerInfo{}
	}
	i := PeerInfo{ID: p.ID, Kind: p.Kind, Name: p.Name, State: p.State, IK: append([]byte(nil), p.IK...), Profile: p.Profile, Recovering: p.Recovering, PeerKind: p.PeerKind}
	if p.Meta != nil {
		i.Alias = p.Meta.Alias
	}
	i.ForkSuspended = p.Kind == KindConnection && p.Fork != nil
	i.ConflictSuspended = p.Kind == KindConnection && p.Conflict != nil
	if needsAccess(p.Kind) && p.Access != nil {
		i.SessionExpires = p.Access.Expires
	}
	return i
}

// From returns the sending principal (zero for vault-internal activity).
func (s *Session) From() PeerInfo { return s.from }

// RelayTime returns the relay's time of the message being handled (when it
// was deposited), or the processing time if the relay's is unknown. The
// vote feature records it as received_ms and bounds a proposal's anchor
// timestamp by it (VAULT-MESSAGING §10.19.4 step 6).
func (s *Session) RelayTime() time.Time {
	if s.relayAt.IsZero() {
		return s.now
	}
	return s.relayAt
}

// RelayTimeKnown reports whether the relay's time of the message is known
// (its deposited_at was present and valid). A rule that compares with the
// relay's time is skipped when it is not (VAULT-MESSAGING 0.81.1).
func (s *Session) RelayTimeKnown() bool { return !s.relayAt.IsZero() }

// SetRelayTime sets RelayTime (the Manager, and tests of feature packages).
func (s *Session) SetRelayTime(t time.Time) { s.relayAt = t }

// HeldFrom is, for a message a relay-key rotation's collector held back for
// its order (§3.4.1), the start by the vault's clock of the collect that
// brought it. An ephemeral message's exp was judged then, so it may be
// handled after its exp; any other's was judged at its batch's start, as
// one handled as collected, so it may be handled after its exp only within
// that batch (a handler that takes exp as the life of what it makes checks
// it again at HandledAt). Zero for a message handled as collected.
func (s *Session) HeldFrom() time.Time { return s.heldFrom }

// SetHeldFrom sets HeldFrom (the Manager, and tests of feature packages).
func (s *Session) SetHeldFrom(t time.Time) { s.heldFrom = t }

// Now returns the processing time.
func (s *Session) Now() time.Time { return s.now }

// HandledAt is the vault's clock read now, while this message is handled; Now is the batch's start. For a time a
// feature compares with times taken the same way (a call's silence, from its answer and keep-alives), so a long
// batch does not shorten it. A session no Manager built asks its host (HandlingClock), else has only Now.
func (s *Session) HandledAt() time.Time {
	if s.m != nil && s.m.now != nil {
		return s.m.now()
	}
	if h, ok := s.host.(HandlingClock); ok {
		if t := h.HandledAt(); !t.IsZero() {
			return t
		}
	}
	return s.now
}

// HandlingClock is a test host's clock for Session.HandledAt (zero: the session's time).
type HandlingClock interface{ HandledAt() time.Time }

// CallsSTUN is the channel's STUN URLs for when no issuer answer has given any (Options.CallsSTUN, the release
// constant calls_stun); nil without them, or for a session no Manager built. The caller must not change them.
func (s *Session) CallsSTUN() []string {
	if s.m == nil {
		return nil
	}
	return s.m.opt.CallsSTUN
}

// CallsIssuer is the channel's calling-service issuer (Options.Calls); nil without one, or for a session no
// Manager built.
func (s *Session) CallsIssuer() CallsIssuer {
	if s.m == nil {
		return nil
	}
	return s.m.opt.Calls
}

// Context returns the request context.
func (s *Session) Context() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

// VaultID returns the vault id.
func (s *Session) VaultID() string { return s.host.VaultID() }

// Connection returns a connection by id.
func (s *Session) Connection(id string) (PeerInfo, bool) { return s.host.Connection(id) }

// Connections lists the connections, sorted by id.
func (s *Session) Connections() []PeerInfo { return s.host.Connections() }

// ErrNoSession is returned when a principal has no usable session.
var ErrNoSession = errors.New("vault: no session with that principal")

// SendToConnection queues a durable message to an active connection, in one
// deposit under that connection's session (§9.3).
func (s *Session) SendToConnection(id, typ string, body json.RawMessage) error {
	return s.host.SendToConnection(id, typ, body, s.now)
}

// KeptDeleted tells the vault that the member deleted message messageID
// to connection conn locally (§8.3 "A local delete"): a copy kept for a
// relay-key rotation's telling (§3.4.2 RK14 step 3) stays, audited only.
func (s *Session) KeptDeleted(conn, messageID string) {
	if h, ok := s.host.(interface{ KeptDeleted(conn, messageID string) }); ok {
		h.KeptDeleted(conn, messageID)
	}
}

// NotifyDevices sends a durable event to every owner device except the
// sender of the current message (§9.1: side effects reach the owner's other
// devices as events).
func (s *Session) NotifyDevices(typ string, body json.RawMessage) {
	s.host.NotifyDevices(typ, body, s.from.ID, s.now)
}

// NotifyAllDevices sends a durable event to every owner device.
func (s *Session) NotifyAllDevices(typ string, body json.RawMessage) {
	s.host.NotifyDevices(typ, body, "", s.now)
}

// NotifyDevicesWith sends an event to every owner app and desktop except
// `except` ("" for none), with options.
func (s *Session) NotifyDevicesWith(typ string, body json.RawMessage, except string, o SendOptions) {
	s.host.NotifyDevicesWith(typ, body, except, o, s.now)
}

// Send sends a message to one principal: an active connection or an
// active owner device.
func (s *Session) Send(to, typ string, body json.RawMessage, o SendOptions) error {
	return s.host.Send(to, typ, body, o, s.now)
}

// SendCallSignal sends a call's call.ice, (0.98.0) call.update or call.end to the
// call's device, within its access session or not (§6.8, 0.88.13).
func (s *Session) SendCallSignal(to, typ string, body json.RawMessage, o SendOptions) error {
	return s.host.SendCallSignal(to, typ, body, o, s.now)
}

// SendRequest sends a request to an active connection; its response is
// handed to the features that implement ResponseObserver. It returns the
// request's inner id.
func (s *Session) SendRequest(to, typ string, body json.RawMessage) (string, error) {
	return s.host.SendRequest(to, typ, body, s.now)
}

// DepositTimes are the relay's times (ms) of the deposits of the request
// with that inner id (SendRequest's id): an answer that claims another time
// for it is no answer (BALLOT-PROTOCOL 0.15.0 §4.2).
func (s *Session) DepositTimes(innerID string) []int64 { return s.host.DepositTimes(innerID) }

// OwnIdentityKeys are the vault's identity key and the earlier ones of its
// rotation chain, current first.
func (s *Session) OwnIdentityKeys() []ed25519.PublicKey { return s.host.OwnIdentityKeys() }

// Device returns an active owner device that may receive messages now.
func (s *Session) Device(id string) (PeerInfo, bool) { return s.host.Device(id) }

// PairedDevice returns an active owner device, with or without an access
// session (§6.8).
func (s *Session) PairedDevice(id string) (PeerInfo, bool) { return s.host.PairedDevice(id) }

// IdentityKey returns the vault's current identity public key.
func (s *Session) IdentityKey() ed25519.PublicKey { return s.host.IdentityKey() }

// SignICEConfig signs an ICE configuration (callwire format) with the
// vault's identity key.
func (s *Session) SignICEConfig(config []byte) ([]byte, error) { return s.host.SignICEConfig(config) }

// CreateIntroInvite makes an introduction's invitation (§10.15).
func (s *Session) CreateIntroInvite(expectIK []byte, introBy string) (string, string, error) {
	return s.host.CreateIntroInvite(s.Context(), expectIK, introBy, s.now)
}

// AcceptInviteLink accepts a connection invitation link (§6.4). Sent by a
// connection (an introduction's link, §10.15), the outgoing request is
// marked introduced_by that connection.
func (s *Session) AcceptInviteLink(link string) (string, error) {
	by := ""
	if s.from.Kind == KindConnection {
		by = s.from.ID
	}
	return s.host.AcceptInviteLink(s.Context(), link, by, s.now)
}

// CancelInvite revokes an outstanding invitation.
func (s *Session) CancelInvite(id string) { s.host.CancelInvite(id, s.now) }

// SignLeashStatus signs a LEASH status statement with the vault's ik.
func (s *Session) SignLeashStatus(statement []byte) ([]byte, error) {
	return s.host.SignLeashStatus(statement)
}

// RotationsFrom returns the vault's rotation chain from ik.
func (s *Session) RotationsFrom(ik []byte) ([]json.RawMessage, bool) { return s.host.RotationsFrom(ik) }

// OwnerLastActive returns when an owner app or desktop was last active
// (§9.2 presence).
func (s *Session) OwnerLastActive() time.Time { return s.host.OwnerLastActive() }

// VouchCallShare signs a device's call key-exchange share (§10.10).
func (s *Session) VouchCallShare(deviceIK ed25519.PublicKey, m []byte) ([]byte, error) {
	return s.host.VouchCallShare(deviceIK, m)
}

// InnerID returns the id of the message being handled ("" outside Handle).
func (s *Session) InnerID() string {
	if s.inner == nil {
		return ""
	}
	return s.inner.ID
}

// SyncEvent sends sync.event{kind, members...} to the owner's other
// devices (§10.1). members is a JSON object or nil.
func (s *Session) SyncEvent(kind string, members []byte) {
	b := []byte(`{"kind":`)
	b = append(b, strictjson.MarshalString(kind)...)
	if len(members) > 2 {
		b = append(append(b, ','), members[1:]...)
	} else {
		b = append(b, '}')
	}
	s.NotifyDevices("sync.event", b)
}

// NewID returns a fresh ULID.
func (s *Session) NewID() string { return s.host.NewID(s.now) }

// Record records an activity in the audit log and/or the feed (§10.9).
func (s *Session) Record(a Activity) { s.host.Record(a, s.now) }

// SetConnectionProfile replaces a connection's shared profile (§10.8).
func (s *Session) SetConnectionProfile(id string, profile json.RawMessage) error {
	return s.host.SetConnectionProfile(id, profile, s.now)
}

// RotateIdentity rotates the vault's ik and kem (§3.4); the batch's flush
// persists it.
func (s *Session) RotateIdentity() error { return s.host.RotateIdentity(s.now) }

// CompleteRecovery ends the recovery of the sending device (§11.11.5).
func (s *Session) CompleteRecovery() error { return s.host.CompleteRecovery(s.from.ID, s.now) }

// Settings returns the owner's settings (§10.8).
func (s *Session) Settings() Settings { return s.host.Settings() }

// Activity is something that happened in the vault, for the audit log and
// the feed (§10.9). It never carries content, secret values or keys.
type Activity struct {
	Kind         string
	ConnectionID string
	// Name is the connection's display name, else its first and last name
	// (noticeName), when the activity was recorded, for a feed item that
	// names a connection which may be gone
	// by the time it is shown (card GC #6875). Vault-local.
	Name     string
	DeviceID string
	Ref      string
	// Reason is the feed item's reason (§10.9): relay_moved on a
	// connection.stale item (§3.4.2 RK14), else empty.
	Reason    string
	Direction string // "in", "out" or ""
	Audit     bool   // record in the audit log
	Feed      bool   // create a feed item
	Priority  string // feed priority ("" = normal)
	// AskBatch marks the feed item of a connection's ask that reached the
	// member (§10.4.1, 0.23.0): asks of one connection within 10 minutes
	// of the first form one batch, one feed item with `count`.
	AskBatch bool
	// Count (0.101.4), if more than 1, is how many messages this one
	// activity stands for in a batched feed item.
	Count int
	// Batch, if set, batches feed items of this kind for one connection
	// within Batch of the first into one item with `count` (card GC #6875:
	// the "not delivered" notice, an hour).
	Batch time.Duration
	// BatchWhileActive (with Batch): the batch goes on only while its item
	// is still active (not read, archived or deleted), and each item it
	// stands for updates the item's ref to its own (§10.10 "Missed calls
	// merge", C2 V5).
	BatchWhileActive bool
	// Key is the feed item's internal match key, stored with it and never
	// sent (a key conflict's: its old_ik and its two candidates).
	Key string
	// Replace, if set (with Key), names kinds (space-separated) whose
	// latest feed item of this connection with the same Key (not deleted),
	// or the latest of the new item's own kind with it, the new item
	// replaces in place: the same item id, active again with the new time,
	// kind, priority and ref (0.100.5 §3.4 "Order": a refused resolve
	// replaces the conflict's item or an earlier refusal's; rule C "Relay
	// links": so does a relay fork). With none, a new item is added.
	Replace string
}

// ActivitySink is implemented by features that keep activity (the audit
// log and the feed).
type ActivitySink interface {
	RecordActivity(s *Session, a Activity)
}

// ResponseObserver is implemented by a feature that sends requests to a
// connection (Session.SendRequest) and handles the answers. Response is
// called with the answering connection as the session's sender and the
// response as `in` (Status ok or error, Re the request's id, Body); it
// reports whether it took the response. A response to a request the vault
// no longer knows (after a restart) is dropped, as any response that
// matches no request (§8.1).
type ResponseObserver interface {
	Response(s *Session, in *envelope.Inner) bool
}

// ReferralReturner is a policy feature that counts an agent's referrals:
// ReferralNotHeld gives one back when the vault did not hold the request
// it referred (§7.5: no room).
type ReferralReturner interface {
	ReferralNotHeld(s *Session)
}

// WithdrawMatcher is a feature that takes a contact's withdrawals (a grant
// revoked, a share stopped, a challenge withdrawn, an introduction closed):
// Withdraws reports whether typ is one of them and, if so, whether its body
// names something the feature still holds for the sender. VAULT-MESSAGING
// §7.5: a withdrawal that matches always passes the state's limit; one
// that does not is dropped and leaves nothing. Called with no lock of the
// feature's held.
type WithdrawMatcher interface {
	// Withdraws reports whether typ is one of the feature's withdrawals,
	// whether it names something the feature still holds for the sender,
	// and the one id it names ("" if the body names none), which a
	// withdrawal that matches nothing leaves as its take-back mark (§8.4).
	Withdraws(s *Session, typ string, body []byte) (ref string, is, matches bool)
}

// HeldAnswerFor reports whether the connection conn has a held answer of
// type typ for ref (§10.4.1).
func (s *Session) HeldAnswerFor(conn, typ, ref string) bool {
	if s == nil || s.m == nil {
		return false
	}
	p := s.m.st.Connections[conn]
	if p == nil || p.Asks == nil {
		return false
	}
	for _, h := range p.Asks.Held {
		if h.Type == typ && h.Ref == ref {
			return true
		}
	}
	return false
}

// TickObserver is implemented by features with work that is due by the
// clock (the vote feature's sending schedule, its checks). Tick is called
// each time the vault processes a batch, held included, locked never, and
// in the housekeeping rounds Run makes while its collects fail
// (Session.Collected is false there).
type TickObserver interface {
	Tick(s *Session)
}

// BatchEndObserver is implemented by features with clock work that must
// see the batch's messages first (call liveness: a keep-alive in the batch
// counts before the silence is judged). BatchEnd is called after a batch's
// messages are handled and before the state is written, held included,
// locked never; also in housekeeping rounds, with no messages
// (Session.Collected false).
type BatchEndObserver interface {
	BatchEnd(s *Session)
}

// RecoveryObserver is told when a recovery completes (§11.11.5).
type RecoveryObserver interface {
	RecoveryCompleted(s *Session)
}

// ConnectionObserver is implemented by features that act when a
// connection becomes active (profile.update on activation, §9.3).
type ConnectionObserver interface {
	ConnectionAdded(s *Session, connectionID string)
}

// CredentialGate is implemented by the credential feature: a vault without
// a credential is restricted (§3.5.7).
type CredentialGate interface {
	// CredentialReady: the vault has a credential and its holder (§3.5.9).
	CredentialReady() bool
	// CredentialExists: the vault has a credential, held or not (a vault
	// with a credential can be recovered, §11.11.1).
	CredentialExists() bool
}

// CredentialBackupCopy is implemented by the credential feature: whether
// the vault keeps a backup copy of the current blob (0.16.0, §3.5.6), so
// whether it can be recovered.
type CredentialBackupCopy interface {
	HasBackupCopy() bool
}

// allowedWithoutCredential are the types a restricted vault still accepts
// (§3.5.7).
var allowedWithoutCredential = map[string]bool{"vault.status": true, "vault.lock": true, "vault.delete": true, "credential.utk.get": true,
	"credential.create": true, "credential.version": true, "relay.token.issued": true, "relay.token.refresh": true,
	"relay.address.update": true, TypeDeviceFeatures: true}

// hasGate reports whether a credential feature is present.
func (m *Manager) hasGate() bool {
	for _, f := range m.features {
		if _, ok := f.(CredentialGate); ok {
			return true
		}
	}
	return false
}

// credentialReady reports whether no gate restricts the vault. A holder
// that names no live app is no holder (§3.5.9, 0.52.0).
func (m *Manager) credentialReady() bool {
	for _, f := range m.features {
		if g, ok := f.(CredentialGate); ok && !g.CredentialReady() {
			return false
		}
	}
	return m.holderLive()
}

// backupCopy reports whether the vault keeps a backup copy of its
// credential (0.16.0): false without a credential feature that says so.
func (m *Manager) backupCopy() bool {
	for _, f := range m.features {
		if b, ok := f.(CredentialBackupCopy); ok {
			return b.HasBackupCopy()
		}
	}
	return false
}

// credentialExists reports whether the vault has a credential (or no gate).
func (m *Manager) credentialExists() bool {
	for _, f := range m.features {
		if g, ok := f.(CredentialGate); ok && !g.CredentialExists() {
			return false
		}
	}
	return true
}

// SettingsObserver is implemented by features that act on a settings
// change (the credential drops its kept copy when backup is turned off).
type SettingsObserver interface {
	SettingsChanged(s *Session, next Settings)
}

// ConnectionRemovedObserver is implemented by features that keep data per
// connection and act when a connection is removed or blocked (§7.4).
type ConnectionRemovedObserver interface {
	ConnectionRemoved(s *Session, connectionID string)
}

// AgentDecision is an AgentPolicy's answer for one request.
type AgentDecision int

// Agent decisions.
const (
	AgentDeny  AgentDecision = iota // forbidden
	AgentAllow                      // within the agent's grants
	AgentAsk                        // held for an owner app's approval (§6.8)
)

// AgentPolicy is the LEASH hook (§6.8, §10.11): it decides an agent's
// request of an owner type (one that desktops may send) that the type's
// own roles do not give agents, and every agent request of a type marked
// TypeSpec.AgentPolicy. Without an AgentPolicy feature, agents get nothing
// beyond their listed types. App-only types are never offered to it.
// AgentDecision may record what it allowed (rate counting, audit); it is
// also asked again, when an app approves a referred request, whether a
// grant still covers it.
type AgentPolicy interface {
	AgentDecision(s *Session, typ string, body json.RawMessage) AgentDecision
}

// AgentGrantor is implemented by the LEASH feature: an agent's initial
// grants come with its pairing approval (device.pair.approve{grants},
// §6.7, §10.3). PrepareAgentGrants checks and signs them at the approval
// (for the agent's identity key; a *HandlerError such as
// credential_locked is answered as is) and returns what AgentPaired
// installs in the flush that completes the pairing, for the agent with
// identity key agentIK (the one the grants were signed for, §10.11).
type AgentGrantor interface {
	PrepareAgentGrants(s *Session, agentIK []byte, grants json.RawMessage) (json.RawMessage, error)
	AgentPaired(s *Session, agentID string, agentIK []byte, prepared json.RawMessage)
}

// AgentCoverage is optionally implemented by the AgentPolicy feature: when
// an app approves a referred agent request, it says whether a grant still
// covers it, without counting it as a new request (§6.8).
type AgentCoverage interface {
	AgentCovered(s *Session, typ string, body json.RawMessage) bool
}

// AppOnlyForms is optionally implemented by a feature whose step-up types
// have forms only an app may send (a critical item's credential operation
// or an agent's share rule, §10.7, §10.12): the runtime refuses such a
// request from a desktop with forbidden instead of holding it (§6.8).
type AppOnlyForms interface {
	AppOnly(typ string, body json.RawMessage) bool
}

// ReadOnlyForms is optionally implemented by a feature whose step-up
// types have read-only forms (item.put and item.tag with dry_run, §10.7,
// 0.21.0): a desktop's request in such a form is handled at once, without
// an app's approval (§6.8). AppOnlyForms is checked first.
type ReadOnlyForms interface {
	ReadOnly(typ string, body json.RawMessage) bool
}

// DeviceRemovedObserver is implemented by features that keep data per
// owner device and act when a device is unlinked (§7.4: an agent's LEASH
// grants are revoked).
type DeviceRemovedObserver interface {
	DeviceRemoved(s *Session, deviceID string)
}

// AccessEndedObserver is implemented by features that act when a desktop's
// or agent's access is ended on purpose (device.session.end, §6.8), not
// when it expires: the calls feature ends that device's call in progress
// (0.88.13, owner decision 2026-11-11).
type AccessEndedObserver interface {
	AccessEnded(s *Session, deviceID string)
}

// HandshakeProfiler supplies the display name of the vault's hs.init
// profile, beside the account's names (§6.2, 0.18.0), and its invite hint
// name (§6.4).
type HandshakeProfiler interface {
	DisplayName() string
}

// StateChanged marks the vault's state as changed outside a handler (a feature's clock work at a batch's end,
// BatchEndObserver), so that it is written at the next flush.
func (s *Session) StateChanged() {
	if s.m != nil {
		s.m.dirty = true
	} else if h, ok := s.host.(interface{ StateChanged() }); ok {
		h.StateChanged()
	}
}

// DeletionPending reports whether the vault's deletion is marked and not
// yet finished (§12.5): features send nothing more of their own.
func (s *Session) DeletionPending() bool { return s.host.DeletionPending() }

// AppFeature reports whether the last features list of the member's app carries name (0.89.0; false on a host
// that does not know).
func (s *Session) AppFeature(name string) bool {
	if h, ok := s.host.(interface{ AppFeature(string) bool }); ok {
		return h.AppFeature(name)
	}
	return false
}

// Zeroizer is implemented by features that hold secrets in memory outside
// their saved state (the credential unlock window, §3.5.3); the vault calls
// it when it locks or zeroizes.
type Zeroizer interface {
	Zeroize()
}

// Allows reports whether a principal kind may send a type (§10.1).
func (t TypeSpec) Allows(kind string) bool {
	for _, k := range t.From {
		if k == kind {
			return true
		}
	}
	return false
}

// featureReq is a request a feature sent and awaits the answer to.
type featureReq struct {
	peer, typ string
	at        time.Time
}

// featureReqTTL is how long an unanswered feature request is remembered.
const featureReqTTL = 25 * time.Hour
