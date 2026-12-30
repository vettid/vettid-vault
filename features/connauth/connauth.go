// Package connauth is member authentication between connections
// (VAULT-MESSAGING §10.4, connection.authenticate.*): one vault asks a
// connection to prove that its member is present now; the member approves
// in their app, and their vault signs the challenge with the member's
// credential key (§3.5.1), which exists only inside the Protean Credential
// and is usable only during an unlock window the member opened with their
// password (§3.5.3).
//
// The §6 handshake (with the SAS) already authenticates the peer *vault*;
// this proves the *member*. The requester pins the peer's credential
// public key at the first success and reports a change.
//
// Ported from vettid.dev's connection-authenticate handlers: the identity
// key that lived in the old credential is now the credential key; the
// password travels to the vault through credential.unlock (UTK-sealed)
// rather than in the approve request; the signed string is binary and
// binds both vaults' identity keys instead of owner-space GUIDs; the
// verify-state cache becomes the per-connection state of this feature.
package connauth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/credwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Limits. The wire (the signed message, the bodies, the nonce and
// context sizes, the challenge's lifetime) is vms/peerwire's.
const (
	MaxPendingOut = 8 // per connection
	MaxPendingIn  = 4 // per connection
	// MaxLongLivedIn (0.82.0, §10.4.1) is how many received challenges per
	// connection may live longer than peerwire.ConnAuthChallengeTTL after
	// arrival, within MaxPendingIn.
	MaxLongLivedIn = 2
)

// KeyUser gives access to the credential key during the unlock window
// (credential.Feature.UseKey, §3.5.3).
type KeyUser interface {
	UseKey(now time.Time, ttl time.Duration) (ed25519.PrivateKey, bool)
}

// Challenge is an outstanding challenge, sent or received.
type Challenge struct {
	ID      string    `json:"id"`
	Conn    string    `json:"conn"`
	Nonce   []byte    `json:"nonce"`
	Context string    `json:"context,omitempty"`
	Exp     time.Time `json:"exp"`
	// Purpose is peerwire.PurposeSignIn, peerwire.PurposeApproval or ""
	// (0.65.0).
	Purpose string `json:"purpose,omitempty"`
	// MatchCode (0.79.0) is display only, never signed: a valid code of a
	// sign-in challenge, "" otherwise.
	MatchCode string `json:"match_code,omitempty"`
	// Long (0.82.0) marks a received challenge kept for more than
	// peerwire.ConnAuthChallengeTTL after it arrived; it counts toward
	// MaxLongLivedIn for as long as it is held.
	Long bool `json:"long,omitempty"`
	// Document (0.89.0, §10.4 "Approval documents") is the checked document of an approval challenge from a
	// service, kept (sealed, as vault state) with the ask and erased when it closes; nil for none.
	Document []byte `json:"document,omitempty"`
	// DocumentRequired: the challenge was document_required (not signed).
	DocumentRequired bool `json:"document_required,omitempty"`
	// Fetched are the devices that fetched the document (connection.authenticate.document), kept with the ask:
	// only the approving device's own fetch counts.
	Fetched []string `json:"fetched,omitempty"`
}

// docHash is the challenge's document's d.
func (c *Challenge) docHash() [32]byte { return sha256.Sum256(c.Document) }

// State is the last outcome with one connection.
type State struct {
	Key        []byte    `json:"key,omitempty"` // the pinned credential key
	VerifiedAt time.Time `json:"verified_at,omitempty"`
	LastResult string    `json:"last_result,omitempty"` // "authenticated" or the failure reason
	LastAt     time.Time `json:"last_at,omitempty"`
}

type data struct {
	Out    map[string]*Challenge `json:"out"`
	In     map[string]*Challenge `json:"in"`
	States map[string]*State     `json:"states"`
	// Chain is this vault's own credential-key rotation statements, oldest
	// first (at most credwire.MaxKeyChain).
	Chain []json.RawMessage `json:"chain,omitempty"`
	// Shown is, per connection, the credential key this vault last signed
	// a response with: the key that connection pinned, or one before it if
	// it followed a delivered chain since (VAULT-MESSAGING §10.4).
	Shown map[string][]byte `json:"shown,omitempty"`
	// Delivered is, per connection, the key the last chain sent to it
	// since that response leads to: at a statement, a chain is not sent
	// again until a later statement extends it (RotatedBody, for a
	// ballot, ignores it). Cleared when a response is signed.
	Delivered map[string][]byte `json:"delivered,omitempty"`
	// Ended (§8.4, 0.101.10) are the received challenges that ended
	// (signed, denied, withdrawn, expired), by id, kept for
	// vault.TakenBackMargin after they ended: a withdraw for one (a second
	// one, or one crossing the member's answer) is known and leaves no
	// take-back mark. At most endedMax a connection.
	Ended map[string]EndedIn `json:"ended,omitempty"`
}

// EndedIn is an ended received challenge: its connection and when it is
// forgotten.
type EndedIn struct {
	Conn  string    `json:"conn"`
	Until time.Time `json:"until"`
}

// endIn ends the received challenge c at now: it leaves In and stays known
// in Ended.
func (f *Feature) endIn(c *Challenge, now time.Time) {
	delete(f.d.In, c.ID)
	f.ended(c.ID, c.Conn, now)
}

// endedMax bounds Ended for one connection: past it the soonest
// forgotten goes (a withdraw for it may then leave a take-back mark).
const endedMax = 32

// ended keeps id, a challenge of conn's that ended or was dropped at now,
// known for vault.TakenBackMargin, at most endedMax a connection.
func (f *Feature) ended(id, conn string, now time.Time) {
	if f.d.Ended == nil {
		f.d.Ended = map[string]EndedIn{}
	}
	f.d.Ended[id] = EndedIn{Conn: conn, Until: now.Add(vault.TakenBackMargin).UTC().Truncate(time.Millisecond)}
	for {
		n, first := 0, ""
		for k, e := range f.d.Ended {
			if e.Conn != conn {
				continue
			}
			n++
			if first == "" || e.Until.Before(f.d.Ended[first].Until) || e.Until.Equal(f.d.Ended[first].Until) && k < first {
				first = k
			}
		}
		if n <= endedMax {
			return
		}
		delete(f.d.Ended, first)
	}
}

// Feature implements vault.Feature and vault.ConnectionRemovedObserver.
type Feature struct {
	mu   sync.Mutex
	keys KeyUser
	d    data
	// respObs are told of every signed response.
	respObs []ResponseObserver
}

// New returns the feature; keys is the credential feature.
func New(keys KeyUser) *Feature {
	return &Feature{keys: keys, d: data{Out: map[string]*Challenge{}, In: map[string]*Challenge{}, States: map[string]*State{},
		Shown: map[string][]byte{}, Delivered: map[string][]byte{}}}
}

var (
	apps   = []string{vault.KindApp}
	owners = []string{vault.KindApp, vault.KindDesktop}
	conns  = []string{vault.KindConnection}
)

// Name implements vault.Feature.
func (f *Feature) Name() string { return "connauth" }

// Types implements vault.Feature.
func (f *Feature) Types() []vault.TypeSpec {
	return []vault.TypeSpec{
		{Type: "connection.authenticate.request", Request: true, From: owners},
		{Type: "connection.authenticate.approve", Request: true, From: apps},
		// (0.89.0) The document of an open approval: the same devices, sessions and held state as pending.list.
		// Volatile (§8.2): the answer is never cached, so the document is not kept in the response cache after the
		// ask closes ("erased when the ask closes"); a retransmission fetches again, and the fetch record it adds
		// to is a set, so running it twice changes nothing.
		{Type: "connection.authenticate.document", Request: true, Volatile: true, From: owners},
		{Type: "connection.authenticate.deny", Request: true, From: owners},
		{Type: "connection.authenticate.list", Request: true, From: owners},
		{Type: peerwire.TypeConnAuthChallenge, From: conns, Connections: vault.PeersBoth}, // a service's needs a known purpose (vault.dispatch)
		{Type: peerwire.TypeConnAuthResponse, From: conns},
		{Type: peerwire.TypeConnAuthRotated, From: conns},
		{Type: peerwire.TypeConnAuthWithdraw, From: conns, Connections: vault.PeersBoth},
	}
}

// RequiredAtUnlock implements vault.Required: other features call this one
// directly, so a state of it that does not read refuses the unlock
// (VAULT-MESSAGING §3.3, 0.88.17).
func (f *Feature) RequiredAtUnlock() bool { return true }

// Load implements vault.Feature.
func (f *Feature) Load(raw json.RawMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := data{}
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.Out == nil {
		d.Out = map[string]*Challenge{}
	}
	if d.In == nil {
		d.In = map[string]*Challenge{}
	}
	if d.States == nil {
		d.States = map[string]*State{}
	}
	if d.Shown == nil {
		d.Shown = map[string][]byte{}
	}
	if d.Delivered == nil {
		d.Delivered = map[string][]byte{}
	}
	f.d = d
	return nil
}

// Save implements vault.Feature.
func (f *Feature) Save() (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return json.Marshal(f.d)
}

var (
	errBad      = vault.NewError("bad_request", "")
	errNotFound = vault.NewError("not_found", "")
	errLocked   = vault.NewError("credential_locked", "")
	errConn     = vault.NewError("connection_unavailable", "")
	// errMoveUnfinished: a sign-in while a transfer's credential key
	// statement is held (§11.14.10): the move to this phone finishes at
	// its first unlock from storage, and only then do the connections
	// learn the new key.
	errMoveUnfinished = vault.NewError("transfer_incomplete", "")
	// errNotFetched (0.89.0): an approval with the document's hash from a device that has not fetched it.
	errNotFetched = vault.NewError("document_not_fetched", "")
	// errUpdateRequired (0.89.0): an approval without the document's hash on a document_required challenge.
	errUpdateRequired = vault.NewError("update_required", "")
)

// wire is the challenge's body.
func (c *Challenge) wire() *peerwire.ConnAuthChallenge {
	return &peerwire.ConnAuthChallenge{RequestID: c.ID, Nonce: c.Nonce, Context: c.Context, Purpose: c.Purpose, MatchCode: c.MatchCode}
}

// BatchEnd implements vault.BatchEndObserver: closed asks expire at each batch's end too, not only at the next
// connauth message, so that an expired approval's document leaves the vault's state promptly ("erased when the ask
// closes", §10.4 "Approval documents").
func (f *Feature) BatchEnd(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.expire(s.Now()) {
		s.StateChanged() // written at the next flush, also on a vault with nothing else to write
	}
}

// Handle implements vault.Handler.
func (f *Feature) Handle(_ context.Context, s *vault.Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire(s.Now())
	switch in.Type {
	case "connection.authenticate.request":
		return f.request(s, in.Body)
	case peerwire.TypeConnAuthChallenge:
		return nil, f.challenge(s, in)
	case "connection.authenticate.approve":
		return f.approve(s, in.Body)
	case "connection.authenticate.document":
		return f.document(s, in.Body)
	case "connection.authenticate.deny":
		return f.deny(s, in.Body)
	case peerwire.TypeConnAuthResponse:
		return nil, f.response(s, in.Body)
	case "connection.authenticate.list":
		return f.list(), nil
	case peerwire.TypeConnAuthRotated:
		return nil, f.rotated(s, in.Body)
	case peerwire.TypeConnAuthWithdraw:
		f.withdraw(s, in.Body)
		return nil, nil
	}
	return nil, vault.NewError("unsupported_type", "")
}

// expire drops the closed challenges; it reports whether it dropped any.
func (f *Feature) expire(now time.Time) bool {
	dropped := false
	for id, c := range f.d.Out {
		if !now.Before(c.Exp) {
			delete(f.d.Out, id)
			dropped = true
		}
	}
	for _, c := range f.d.In {
		if !now.Before(c.Exp) {
			f.endIn(c, c.Exp)
			dropped = true
		}
	}
	for id, e := range f.d.Ended {
		if !now.Before(e.Until) {
			delete(f.d.Ended, id)
			dropped = true
		}
	}
	return dropped
}

func count(m map[string]*Challenge, conn string) int {
	n := 0
	for _, c := range m {
		if c.Conn == conn {
			n++
		}
	}
	return n
}

func optContext(o strictjson.Object) (string, error) {
	v, _, err := o.OptString("context")
	if err != nil || len(v) > peerwire.ConnAuthMaxContext {
		return "", errBad
	}
	return v, nil
}

// request: an owner device asks a connection's member to authenticate.
func (f *Feature) request(s *vault.Session, body []byte) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	conn, err := o.String("connection_id")
	if err != nil || conn == "" {
		return nil, errBad
	}
	ctxt, err := optContext(o)
	if err != nil {
		return nil, err
	}
	// An owner device names only a purpose this version knows (chosen:
	// §10.4 says a receiver treats an unknown one as absent, and is
	// silent on a request's).
	purpose, ok, err := o.OptString("purpose")
	if err != nil || ok && !peerwire.KnownPurpose(purpose) {
		return nil, errBad
	}
	if p, ok := s.Connection(conn); !ok || p.State != vault.PeerActive {
		return nil, errNotFound
	}
	if count(f.d.Out, conn) >= MaxPendingOut {
		return nil, vault.LimitError("auth_challenges", MaxPendingOut)
	}
	wc, err := peerwire.NewConnAuthChallenge(s.NewID(), ctxt)
	if err != nil {
		return nil, vault.NewError("internal", "")
	}
	wc.Purpose = purpose
	// A malformed code, or one without a sign-in purpose, is ignored (0.79.0).
	wc.MatchCode = peerwire.OptMatchCode(o, purpose)
	c := &Challenge{ID: wc.RequestID, Conn: conn, Nonce: wc.Nonce, Context: ctxt, Purpose: purpose, MatchCode: wc.MatchCode,
		Exp: s.Now().Add(peerwire.ConnAuthChallengeTTL).UTC().Truncate(time.Millisecond)}
	if err := s.Send(conn, peerwire.TypeConnAuthChallenge, wc.Marshal(), vault.SendOptions{Exp: c.Exp}); err != nil {
		return nil, errConn
	}
	f.d.Out[c.ID] = c
	s.Record(vault.Activity{Kind: "connection.authenticate.requested", ConnectionID: conn, Ref: c.ID, Direction: "out", Audit: true})
	return strictjson.NewBuilder().String("request_id", c.ID).String("exp", envelope.FormatTS(c.Exp)).Bytes(), nil
}

// challenge: a connection asks our member to authenticate; the owner's
// apps and desktops are told (only an app can approve).
func (f *Feature) challenge(s *vault.Session, in *envelope.Inner) error {
	wc, err := peerwire.ParseConnAuthChallenge(in.Body)
	if err != nil {
		return errBad
	}
	c := &Challenge{ID: wc.RequestID, Nonce: wc.Nonce, Context: wc.Context, Purpose: wc.Purpose, MatchCode: wc.MatchCode}
	conn := s.From().ID
	now := s.Now()
	if !s.HeldFrom().IsZero() && !in.Exp.IsZero() && !s.HandledAt().Before(in.Exp) {
		// Held back for its order during a relay-key rotation (§3.4.1) and
		// handled after its exp (the vault judged it at its batch's start;
		// the handler runs later): it arrives dead (no ask, no bucket, no
		// notice; its §7.3 rate is charged as for any message). Its id
		// stays known as ended (§8.4): a withdraw for it leaves no mark.
		if envelope.ValidULID(c.ID) {
			f.ended(c.ID, conn, now)
		}
		return nil
	}
	// §10.4 "Approval documents" (0.89.0): document and document_required count only on an approval challenge from
	// a service connection, and are ignored on any other. A document that fails the checks drops the challenge,
	// audited, before anything else: no answer, no bucket, no place.
	if wc.HasDocument() && c.Purpose == peerwire.PurposeApproval && s.From().IsService() {
		doc, reason := wc.CheckDocument()
		if reason != "" {
			s.Record(vault.Activity{Kind: "drop.approval_document", ConnectionID: conn, Ref: conn + " " + reason, Audit: true})
			f.ended(c.ID, conn, now)
			return nil
		}
		c.Document, c.DocumentRequired = doc.Bytes(), doc.Required()
	}
	if _, dup := f.d.In[c.ID]; dup {
		return nil
	}
	if s.TakenBack(peerwire.TypeConnAuthWithdraw, c.ID) {
		return nil // §8.4: withdrawn before it arrived: no ask, no answer
	}
	if count(f.d.In, conn) >= MaxPendingIn {
		s.Record(vault.Activity{Kind: "drop.authenticate_limit", ConnectionID: conn, Audit: true})
		f.ended(c.ID, conn, now)
		return nil
	}
	c.Conn = conn
	// The lifetime (0.82.0, §10.4): the envelope's exp, at most 10 minutes
	// after arrival, or 24 hours for an approval from a service connection
	// (§6.4), of which at most MaxLongLivedIn are held per connection (a
	// further one is clamped to 10 minutes, not dropped). A longer exp is
	// clamped, never dropped; there is no allowance for clock skew.
	limit := peerwire.ConnAuthChallengeTTL
	if c.Purpose == peerwire.PurposeApproval && s.From().IsService() && f.countLong(conn) < MaxLongLivedIn {
		limit = peerwire.ApprovalChallengeMaxTTL
	}
	c.Exp = now.Add(limit).UTC().Truncate(time.Millisecond)
	if !in.Exp.IsZero() && in.Exp.Before(c.Exp) {
		c.Exp = in.Exp
	}
	c.Long = c.Exp.After(now.Add(peerwire.ConnAuthChallengeTTL))
	// A received challenge is an ask (§10.4.1, 0.23.0): mute, pause, the
	// cooldown (any challenge with the same purpose, 0.65.0; none for an
	// approval, 0.83.10), the pending
	// caps and the purpose's rate bucket. A suppressed one is answered
	// `denied`, later, by the vault.
	v := s.Ask(conn, vault.Ask{Source: f.Name(), Ref: c.ID, Idents: []string{askIdent(c.Purpose)}, Pending: count(f.d.In, conn),
		Bucket: c.Purpose, BucketPending: f.countPurpose(conn, c.Purpose), Exp: c.Exp,
		AnswerType: peerwire.TypeConnAuthResponse, Answer: peerwire.DeniedConnAuth(c.ID).Marshal()})
	if !v.Passed() {
		f.ended(c.ID, conn, now) // suppressed: answered later, by the vault; a withdraw for it is known
		return nil
	}
	f.d.In[c.ID] = c
	s.NotifyDevicesWith("connection.authenticate.pending", c.pendingBody(), "", vault.SendOptions{Exp: c.Exp})
	s.Record(vault.Activity{Kind: "connection.authenticate.requested", ConnectionID: conn, Ref: c.ID, Direction: "in", Audit: true,
		Feed: true, Priority: "high", AskBatch: true})
	return nil
}

// Withdraws implements vault.WithdrawMatcher: a withdrawal matches an open
// challenge from the sender, or a held answer to one (§7.5).
func (f *Feature) Withdraws(s *vault.Session, typ string, body []byte) (ref string, is, matches bool) {
	if typ != peerwire.TypeConnAuthWithdraw {
		return "", false, false
	}
	id, ok := peerwire.ParseConnAuthWithdraw(body)
	if !ok {
		return "", true, false
	}
	conn := s.From().ID
	if s.HeldAnswerFor(conn, peerwire.TypeConnAuthResponse, id) {
		return "", true, true
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.d.In[id]; c != nil && c.Conn == conn {
		return "", true, true
	}
	// §8.4: an id the vault knows (open from another, ended, or its own)
	// leaves no take-back mark.
	e, ended := f.d.Ended[id]
	ended = ended && s.Now().Before(e.Until) // by the time, not the last sweep
	if f.d.In[id] != nil || f.d.Out[id] != nil || ended || !envelope.ValidULID(id) {
		return "", true, false // known, or not an id a challenge can have (a ULID)
	}
	return id, true, false
}

// withdraw: the challenger will no longer accept a challenge (0.80.0,
// §10.4 "Withdrawing a challenge"). The id is matched only against the
// open challenges received on the connection the message arrived on. An
// id that is unknown, decided, expired, withdrawn or never opened is
// ignored in silence, and nothing is ever sent back. A match closes the ask
// as withdrawn: it frees its pending slot, still counts toward the rate,
// starts no cooldown and counts toward no pause. A held neutral answer of
// a suppressed challenge with that id is dropped silently.
func (f *Feature) withdraw(s *vault.Session, body []byte) {
	id, ok := peerwire.ParseConnAuthWithdraw(body)
	if !ok {
		return
	}
	conn := s.From().ID
	s.DropHeld(conn, peerwire.TypeConnAuthResponse, id)
	c := f.d.In[id]
	if c == nil || c.Conn != conn {
		return
	}
	f.endIn(c, s.Now())
	s.Record(vault.Activity{Kind: "connection.authenticate.withdrawn", ConnectionID: conn, Ref: id, Direction: "in", Audit: true})
	s.SyncEvent("connection.authenticate.decided", strictjson.NewBuilder().String("request_id", id).Bool("approved", false).Bool("withdrawn", true).Bytes())
}

// pendingBody is the body of the connection.authenticate.pending event
// (§10.4), and of the `authenticate` entry of pending.list (§10.4.2),
// which repeats it exactly.
func (c *Challenge) pendingBody() []byte {
	b := strictjson.NewBuilder().String("connection_id", c.Conn).String("request_id", c.ID).String("exp", envelope.FormatTS(c.Exp))
	if c.Context != "" {
		b.String("context", c.Context)
	}
	if c.Purpose != "" {
		b.String("purpose", c.Purpose)
	}
	if c.MatchCode != "" {
		b.String("match_code", c.MatchCode)
	}
	if c.Document != nil {
		// Never the document itself (connection.authenticate.document fetches it).
		d := c.docHash()
		b.Base64("document_sha256", d[:]).Uint("document_size", uint64(len(c.Document)))
		if c.DocumentRequired {
			b.Bool("document_required", true)
		}
	}
	return b.Bytes()
}

// document: an owner device fetches an open approval's document (0.89.0). The answer is the document whenever
// pending.list lists the ask for that device; not_found for an unknown, decided, expired or withdrawn request_id,
// and for a challenge without a document. The unlock window is not needed. The fetching device is recorded with
// the ask.
func (f *Feature) document(s *vault.Session, body []byte) (json.RawMessage, error) {
	id, err := requestID(body)
	if err != nil {
		return nil, err
	}
	c := f.d.In[id]
	if c == nil || c.Document == nil || !s.Now().Before(c.Exp) {
		return nil, errNotFound
	}
	if dev := s.From().ID; !slices.Contains(c.Fetched, dev) {
		c.Fetched = append(c.Fetched, dev)
	}
	return strictjson.NewBuilder().Base64("document", c.Document).Bytes(), nil
}

// OpenAsks implements vault.PendingAskSource (§10.4.2): the received
// challenges still open. It changes nothing.
func (f *Feature) OpenAsks(now time.Time) []vault.PendingAsk {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []vault.PendingAsk
	for _, c := range f.d.In {
		if now.Before(c.Exp) {
			out = append(out, vault.PendingAsk{Kind: vault.PendingAuthenticate, ID: c.ID, Exp: c.Exp, Body: c.pendingBody()})
		}
	}
	return out
}

// AskIdent is the identity for the §10.4.1 cooldown of a challenge
// without a purpose: any such challenge from the connection.
const AskIdent = "auth"

// askIdent is a challenge's cooldown identity (0.65.0): any challenge
// with the same purpose (an approval's is never cooled, 0.83.10). The buckets' names are the purposes
// (vault.AskBucketSignIn, vault.AskBucketApproval, "" for none).
func askIdent(purpose string) string {
	if purpose == "" {
		return AskIdent
	}
	return AskIdent + ":" + purpose
}

// countLong counts the long-lived challenges held from conn (expired and
// withdrawn ones are gone from the map).
func (f *Feature) countLong(conn string) int {
	n := 0
	for _, c := range f.d.In {
		if c.Conn == conn && c.Long {
			n++
		}
	}
	return n
}

// countPurpose counts the connection's received challenges with purpose
// that wait for the member.
func (f *Feature) countPurpose(conn, purpose string) int {
	n := 0
	for _, c := range f.d.In {
		if c.Conn == conn && c.Purpose == purpose {
			n++
		}
	}
	return n
}

// PendingAsks implements vault.AskSource: the connection's challenges
// waiting for the member.
func (f *Feature) PendingAsks(conn string, now time.Time) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.d.In {
		if c.Conn == conn && now.Before(c.Exp) {
			n++
		}
	}
	return n
}

func requestID(body []byte) (string, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return "", errBad
	}
	id, err := o.String("request_id")
	if err != nil || id == "" {
		return "", errBad
	}
	return id, nil
}

// documentHash reads an approval's optional document_sha256 (0.89.0): 32 bytes of standard base64, or nil when
// absent; malformed is bad_request.
func documentHash(body []byte) ([]byte, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	if !o.Has("document_sha256") {
		return nil, nil
	}
	d, err := o.Base64("document_sha256", sha256.Size)
	if err != nil {
		return nil, errBad
	}
	return d, nil
}

// approve: the member signs the challenge with the credential key, which
// is usable only within the unlock window (§3.5.3).
func (f *Feature) approve(s *vault.Session, body []byte) (json.RawMessage, error) {
	id, err := requestID(body)
	if err != nil {
		return nil, err
	}
	c := f.d.In[id]
	if c == nil {
		return nil, errNotFound
	}
	peer, ok := s.Connection(c.Conn)
	if !ok || peer.State != vault.PeerActive {
		delete(f.d.In, id)
		return nil, errConn
	}
	// §10.4 "Approving" (0.89.0): after not_found, the decision table; every row that answers a code leaves the
	// challenge open and signs nothing.
	sent, err := documentHash(body)
	if err != nil {
		return nil, err
	}
	docForm := false
	switch {
	case c.Document == nil && sent != nil:
		return nil, errBad
	case c.Document != nil && sent != nil:
		d := c.docHash()
		if subtle.ConstantTimeCompare(sent, d[:]) != 1 {
			return nil, errBad
		}
		if !slices.Contains(c.Fetched, s.From().ID) {
			return nil, errNotFetched
		}
		docForm = true
	case c.Document != nil && c.DocumentRequired:
		return nil, errUpdateRequired
	}
	if s.KeyRotationHeld() {
		// A transfer's statement is held until the new phone's first
		// unlock from storage (§11.14.10): a response signed with the new
		// key now would reach the connection with no chain from the key it
		// pinned (the statement is not in the chain yet), so it would see a
		// key change. The challenge stays open; the member approves it
		// again once the move has finished.
		return nil, errMoveUnfinished
	}
	if f.keys == nil {
		return nil, errLocked
	}
	key, ok := f.keys.UseKey(s.Now(), s.Settings().UnlockTTL())
	if !ok {
		return nil, errLocked
	}
	pub := key.Public().(ed25519.PublicKey)
	var seg []*credwire.KeyRotation
	if prev := f.d.Shown[c.Conn]; len(prev) > 0 && !suite.EqualPublic(prev, pub) {
		seg = f.segment(prev) // lets the requester follow rotations it missed
	}
	var r *peerwire.ConnAuthResponse
	if docForm {
		// The kept document is checked again for this challenge before anything is signed over it: only a
		// checked document can be (it was checked at arrival; state could have been tampered with since only by
		// whoever can write it, but the signature must never rest on that).
		checked, reason := peerwire.CheckDocumentBytes(c.Document, c.Context, c.DocumentRequired)
		if reason != "" {
			return nil, vault.NewError("internal", "")
		}
		r, err = peerwire.SignConnAuthDocument(key, peer.IK, s.IdentityKey(), c.wire(), checked, s.Now(), seg)
	} else {
		r, err = peerwire.SignConnAuth(key, peer.IK, s.IdentityKey(), c.wire(), s.Now(), seg)
	}
	if err != nil {
		return nil, vault.NewError("internal", "")
	}
	if err := s.SendToConnection(c.Conn, peerwire.TypeConnAuthResponse, r.Marshal()); err != nil {
		return nil, errConn
	}
	f.d.Shown[c.Conn] = append([]byte(nil), pub...)
	delete(f.d.Delivered, c.Conn)
	for _, o := range f.respObs {
		o.ResponseSigned(s, c.Conn)
	}
	f.endIn(c, s.Now())
	s.Record(vault.Activity{Kind: "connection.authenticate.signed", ConnectionID: c.Conn, Ref: id, Direction: "out", Audit: true})
	if docForm {
		// The member's record of exactly what they signed; the document itself is not kept.
		d := c.docHash()
		s.Record(vault.Activity{Kind: "connection.authenticate.document_signed", ConnectionID: c.Conn,
			Ref: id + " " + hex.EncodeToString(d[:]), Direction: "out", Audit: true})
	}
	s.SyncEvent("connection.authenticate.decided", strictjson.NewBuilder().String("request_id", id).Bool("approved", true).Bytes())
	return nil, nil
}

func (f *Feature) deny(s *vault.Session, body []byte) (json.RawMessage, error) {
	id, err := requestID(body)
	if err != nil {
		return nil, err
	}
	c := f.d.In[id]
	if c == nil {
		return nil, errNotFound
	}
	f.endIn(c, s.Now())
	_ = s.SendToConnection(c.Conn, peerwire.TypeConnAuthResponse, peerwire.DeniedConnAuth(id).Marshal())
	s.Record(vault.Activity{Kind: "connection.authenticate.denied", ConnectionID: c.Conn, Ref: id, Direction: "out", Audit: true})
	s.AskDeclinedIn(c.Conn, c.Purpose, []string{askIdent(c.Purpose)}) // §10.4.1; a sign-in's: 1 hour, no pause (0.65.0); an approval's: none (0.83.10)
	s.SyncEvent("connection.authenticate.decided", strictjson.NewBuilder().String("request_id", id).Bool("approved", false).Bytes())
	return nil, nil
}

// response: the connection's answer to our challenge. The signature must
// verify over the challenge under the key it names; the key is pinned at
// the first success and a change is reported.
func (f *Feature) response(s *vault.Session, body []byte) error {
	r, err := peerwire.ParseConnAuthResponse(body)
	if err != nil {
		return errBad
	}
	conn := s.From().ID
	c := f.d.Out[r.RequestID]
	if c == nil || c.Conn != conn {
		return nil // §8.1: matches no pending request
	}
	delete(f.d.Out, r.RequestID)
	st := f.d.States[conn]
	if st == nil {
		st = &State{}
		f.d.States[conn] = st
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	st.LastAt = now
	reason, changed := "", false
	switch {
	case r.Status == peerwire.ConnAuthDenied:
		reason = "denied"
	default:
		peer, _ := s.Connection(conn)
		if peerwire.VerifyConnAuthResponse(r, s.IdentityKey(), peer.IK, c.wire()) != nil {
			reason = "bad_signature"
			break
		}
		// A key other than the pinned one is a change unless a valid chain of
		// rotation statements leads from the pin to it (§10.4).
		changed = peerwire.PinnedKeyChanged(st.Key, r.Key, r.Rotations)
		st.Key, st.VerifiedAt = append([]byte(nil), r.Key...), now
	}
	st.LastResult = "authenticated"
	if reason != "" {
		st.LastResult = reason
	}
	b := strictjson.NewBuilder().String("connection_id", conn).String("request_id", c.ID).Bool("authenticated", reason == "")
	if reason != "" {
		b.String("reason", reason)
	} else {
		b.Base64("key", r.Key).Bool("key_changed", changed)
		// Exactly when the verified signature commits to it (0.65.0).
		if r.Purpose != "" {
			b.String("purpose", r.Purpose)
		}
	}
	s.NotifyAllDevices("connection.authenticate.result", b.Bytes())
	kind := "connection.authenticated"
	if reason != "" {
		kind = "connection.authenticate_failed"
	}
	s.Record(vault.Activity{Kind: kind, ConnectionID: conn, Ref: c.ID, Direction: "in", Audit: true})
	return nil
}

func (f *Feature) list() json.RawMessage {
	ids := make([]string, 0, len(f.d.States))
	for id := range f.d.States {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	arr := []byte{'['}
	for i, id := range ids {
		st := f.d.States[id]
		b := strictjson.NewBuilder().String("connection_id", id)
		if len(st.Key) > 0 {
			b.Base64("key", st.Key).String("verified_at", envelope.FormatTS(st.VerifiedAt))
		}
		if st.LastResult != "" {
			b.String("last_result", st.LastResult).String("last_at", envelope.FormatTS(st.LastAt))
		}
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, b.Bytes()...)
	}
	return strictjson.NewBuilder().Raw("states", append(arr, ']')).Bytes()
}

// ConnectionRemoved implements vault.ConnectionRemovedObserver.
func (f *Feature) ConnectionRemoved(_ *vault.Session, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.d.States, id)
	delete(f.d.Shown, id)
	delete(f.d.Delivered, id)
	for k, c := range f.d.Out {
		if c.Conn == id {
			delete(f.d.Out, k)
		}
	}
	for k, c := range f.d.In {
		if c.Conn == id {
			delete(f.d.In, k)
		}
	}
	for k, e := range f.d.Ended {
		if e.Conn == id {
			delete(f.d.Ended, k)
		}
	}
}

// SignedInKey is the credential key this vault last signed a response with
// for the connection: the key the connection pinned, or one before it if
// it followed a delivered chain since (nil: it never signed in). It is what the vote feature needs before it signs a ballot
// (VAULT-MESSAGING §10.19.5).
func (f *Feature) SignedInKey(conn string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.d.Shown[conn]...)
}

// RotatedBody is the connection.authenticate.rotated body that leads the
// connection from the key it pinned (the one this vault last signed a
// response with) to the current one, or nil (§10.4). The vote feature
// queues it before a ballot it sends (§10.19.5), whether or not the chain
// went out when the statement was made: a deposit the peer never
// processed (it was offline past the relay's message TTL) is then made
// good. A peer that already followed the chain ignores the repeat, which
// ends at the key it pins.
func (f *Feature) RotatedBody(conn string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if seg := f.segment(f.d.Shown[conn]); len(seg) > 0 {
		return peerwire.ConnAuthRotatedBody(seg)
	}
	return nil
}

// owed is the chain from the key the connection was last signed a response
// with to the current key (§10.4), unless it was sent already when a
// statement was made (statement-time delivery only; RotatedBody does not
// skip it).
func (f *Feature) owed(conn string) []*credwire.KeyRotation {
	seg := f.segment(f.d.Shown[conn])
	if len(seg) == 0 || suite.EqualPublic(f.d.Delivered[conn], seg[len(seg)-1].New) {
		return nil
	}
	return seg
}

// ResponseObserver is told when the vault has signed an authentication
// response for a connection (the vote feature sends a waiting ballot at
// once). It runs inside the connauth handler and must not call back into
// this feature.
type ResponseObserver interface {
	ResponseSigned(s *vault.Session, conn string)
}

// AddResponseObserver registers an observer (at construction).
func (f *Feature) AddResponseObserver(o ResponseObserver) { f.respObs = append(f.respObs, o) }

// chain parses the stored own statements.
func (f *Feature) chain() []*credwire.KeyRotation {
	out := make([]*credwire.KeyRotation, 0, len(f.d.Chain))
	for _, raw := range f.d.Chain {
		if r, err := credwire.ParseKeyRotation(raw); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// segment returns the own statements from the key from to the current
// key (none if empty).
func (f *Feature) segment(from []byte) []*credwire.KeyRotation {
	return credwire.ChainFrom(f.chain(), from)
}

// CredentialKeyRotated implements credential.KeyRotationObserver: the
// statement is kept, and every active connection that pinned an earlier
// key of this member gets the chain from that key (§10.4).
func (f *Feature) CredentialKeyRotated(s *vault.Session, r *credwire.KeyRotation) {
	f.CredentialKeyRotations(s, []*credwire.KeyRotation{r})
}

// CredentialKeyRotations implements credential.KeyRotationBatchObserver:
// the statements are kept in order, and every active connection that
// pinned an earlier key gets one chain, from the key it was last signed a
// response with to the last one (§10.4): a transfer's held statements, and
// a rotation's own after them, go as one chain (§11.14.10), since a
// receiver follows a chain only from its pinned key.
func (f *Feature) CredentialKeyRotations(s *vault.Session, rs []*credwire.KeyRotation) {
	if len(rs) == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range rs {
		f.d.Chain = append(f.d.Chain, r.Marshal())
	}
	if n := len(f.d.Chain); n > credwire.MaxKeyChain {
		f.d.Chain = append([]json.RawMessage(nil), f.d.Chain[n-credwire.MaxKeyChain:]...)
	}
	conns := make([]string, 0, len(f.d.Shown))
	for id := range f.d.Shown {
		conns = append(conns, id)
	}
	sort.Strings(conns)
	for _, id := range conns {
		if p, ok := s.Connection(id); !ok || p.State != vault.PeerActive {
			continue // RotatedBody gives it the chain later (the vote feature queues it before a ballot)
		}
		if seg := f.owed(id); len(seg) > 0 {
			if s.SendToConnection(id, peerwire.TypeConnAuthRotated, peerwire.ConnAuthRotatedBody(seg)) == nil {
				f.d.Delivered[id] = append([]byte(nil), seg[len(seg)-1].New...)
			}
		}
	}
}

// rotated: a connection whose member's key we pinned rotated it. A chain
// that verifies from the pin moves the pin; anything else leaves the pin
// unchanged (and the next authentication under the new key reports
// key_changed).
func (f *Feature) rotated(s *vault.Session, body []byte) error {
	chain, err := peerwire.ParseConnAuthRotated(body)
	if err != nil {
		return errBad
	}
	conn := s.From().ID
	st := f.d.States[conn]
	if st == nil || len(st.Key) == 0 {
		return nil // nothing pinned
	}
	if len(chain) > 0 && suite.EqualPublic(chain[len(chain)-1].New, st.Key) {
		// A chain that only ends at the pinned key: a repeated delivery
		// (the vote feature queues the chain before each ballot) or one
		// overtaken by a response that already moved the pin. Nothing has
		// changed: no audit, no key event (VAULT-MESSAGING 0.83.11).
		return nil
	}
	end, err := credwire.FollowChain(st.Key, chain)
	if err != nil {
		s.Record(vault.Activity{Kind: "connection.authenticate.rotation_rejected", ConnectionID: conn, Direction: "in", Audit: true})
		return nil
	}
	st.Key = end
	s.NotifyAllDevices("connection.authenticate.key", strictjson.NewBuilder().String("connection_id", conn).Base64("key", end).Bytes())
	s.Record(vault.Activity{Kind: "connection.authenticate.key_rotated", ConnectionID: conn, Direction: "in", Audit: true})
	return nil
}
