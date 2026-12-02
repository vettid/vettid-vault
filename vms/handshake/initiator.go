package handshake

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// EpochCtx encodes an epoch id as hs.init `ctx` for rekey and reconnect
// (standard base64, §5.3).
func EpochCtx(id [suite.EpochIDSize]byte) string { return base64.StdEncoding.EncodeToString(id[:]) }

// InitiatorConfig configures an hs.init.
type InitiatorConfig struct {
	Purpose Purpose
	// Ctx is the invite id, pairing id or connection reference. For rekey
	// it is set to EpochCtx(Current.ID()) when empty; for reconnect it must
	// be EpochCtx of the stored last epoch id.
	Ctx string

	Identity  ed25519.PrivateKey // ik_I
	StaticKEM *suite.PublicKey   // from.kem: the initiator's static ek
	Relay     RelayAddr          // from.relay

	Token          string
	ReconnectToken string
	Suites         []int // default [2]
	Profile        json.RawMessage
	Rotations      []*Rotation // reconnect: own rotations since the last epoch; rekey (S8): since the epoch's signer
	// KnownResponderChain is the responder's rotation chain already
	// followed; its leading links in the answer are not followed again.
	KnownResponderChain []*Rotation
	DeviceAttest        *altchan.DeviceAttest // purpose app (§6.7)
	APIKey              []byte                // a transfer's new app: its app key (0.15.0, §6.2)
	UnlockSecret        []byte                // a transfer's new app: its unlock secret (0.33.0, release R)
	// RelayLinks (0.90.0 §6.2, §3.4.2 RK8): a reconnect deposited with a
	// key earlier than Relay.PK carries the signed relay links from the
	// deposit key up to Relay.PK.
	RelayLinks []*RelayLink

	// AnonymousSender sets hs.init sender_kid to all-zero instead of the
	// kid of StaticKEM (§6.2).
	AnonymousSender bool

	ResponderIK       ed25519.PublicKey // pinned ik_R, or the stored ik for rekey/reconnect
	ResponderEK       *suite.PublicKey  // ek_R (not used for rekey)
	ResponderRelayKey ed25519.PublicKey // relay key on record for R: the expected collect sender of hs.resp

	Current     *Epoch // rekey only: the epoch hs.init travels in; K_s = its rk
	PinnedSuite uint8
	Policy      Policy

	// Features (0.86.0, §5.3, §10.8) is the inner `features` list that
	// hs.init and hs.fin carry; nil for none.
	Features []string

	// Inner metadata. Zero values are generated (ULID, current time).
	ID    string
	FinID string
	Now   time.Time
}

// Initiator is the initiator side of one handshake.
type Initiator struct {
	mu   sync.Mutex
	cfg  InitiatorConfig
	body *Init
	eph  *suite.PrivateKey
	env  []byte
	th1  [32]byte
	ks   []byte
	nI   []byte // the SAS nonce n_I, committed in hs.init (0.10.3)
	done bool
	// verifyOnly: restored without an identity key (RestoreInitiatorVerifyOnly),
	// or made so in place (DropIdentity); an hs.resp is verified and nothing
	// is signed: no hs.fin.
	verifyOnly bool
}

// SignsWith reports whether the handshake signs (its hs.fin) with k: a
// rotated identity key is wiped only once no handshake does.
func (i *Initiator) SignsWith(k ed25519.PrivateKey) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(k) == ed25519.PrivateKeySize && !i.verifyOnly && !i.done && subtle.ConstantTimeCompare(i.cfg.Identity, k) == 1
}

func innerMeta(id string, now time.Time) (string, time.Time, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if id == "" {
		var err error
		if id, err = envelope.NewULID(now); err != nil {
			return "", now, err
		}
	}
	return id, now, nil
}

// NewInitiator builds and seals hs.init. It generates a fresh ephemeral KEM
// key for forward secrecy (§6.5) and, for a purpose with a SAS, the nonce
// n_I that hs.init commits to (§6.2, 0.10.3).
func NewInitiator(cfg InitiatorConfig) (*Initiator, error) {
	if len(cfg.Identity) != ed25519.PrivateKeySize || cfg.StaticKEM == nil ||
		len(cfg.ResponderIK) != ed25519.PublicKeySize || len(cfg.ResponderRelayKey) != ed25519.PublicKeySize {
		return nil, ErrConfig
	}
	if cfg.Suites == nil {
		cfg.Suites = []int{int(suite.Suite2)}
	}
	if cfg.Policy == (Policy{}) {
		return nil, ErrConfig
	}
	rekey := cfg.Purpose == PurposeRekey
	if rekey {
		if cfg.Current == nil {
			return nil, ErrConfig
		}
		want := EpochCtx(cfg.Current.ID())
		if cfg.Ctx == "" {
			cfg.Ctx = want
		} else if cfg.Ctx != want {
			return nil, ErrCtx
		}
	} else if cfg.ResponderEK == nil || cfg.Current != nil {
		return nil, ErrConfig
	}
	id, now, err := innerMeta(cfg.ID, cfg.Now)
	if err != nil {
		return nil, err
	}
	cfg.ID, cfg.Now = id, now

	eph, err := suite.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	var nI, commit []byte
	if cfg.Purpose.HasSAS() {
		// n_I is fixed before hs.init is built (§6.2).
		if nI, err = suite.RandomBytes(SASNonceSize); err != nil {
			eph.Destroy()
			return nil, err
		}
		c := SASCommit(nI)
		commit = c[:]
	}
	body := &Init{
		Purpose: cfg.Purpose,
		Ctx:     cfg.Ctx,
		From: Principal{
			IK:    cfg.Identity.Public().(ed25519.PublicKey),
			KEM:   cfg.StaticKEM,
			Relay: cfg.Relay,
		},
		Eph:            eph.Public(),
		Token:          cfg.Token,
		ReconnectToken: cfg.ReconnectToken,
		Suites:         cfg.Suites,
		Profile:        cfg.Profile,
		Rotations:      cfg.Rotations,
		RelayLinks:     cfg.RelayLinks,
		DeviceAttest:   cfg.DeviceAttest,
		// Copies of their own, wiped when the handshake ends (abortLocked):
		// the caller may wipe its own as soon as NewInitiator returns.
		APIKey:       cp(cfg.APIKey),
		UnlockSecret: cp(cfg.UnlockSecret),
		SASCommit:    commit,
	}
	// The Initiator uses only its own copies (body): it names none of the
	// caller's, which stay the caller's to wipe.
	cfg.APIKey, cfg.UnlockSecret = nil, nil
	i := &Initiator{cfg: cfg, body: body, eph: eph, nI: nI}
	// fail ends the half-built handshake on any error from here: its eph,
	// n_I, K_s and the copies of the app key and unlock secret go with it.
	fail := func(err error) (*Initiator, error) {
		if testNewInitiatorFailHook != nil {
			testNewInitiatorFailHook(i)
		}
		i.Abort()
		return nil, err
	}
	bj, err := body.Marshal()
	if err != nil {
		return fail(err)
	}
	// Wiped once sealed, on every path: it may hold the app key, the unlock
	// secret and tokens; the Initiator keeps only the sealed envelope.
	defer wipeBody(TypeInit, bj)
	in := &envelope.Inner{ID: cfg.ID, Type: TypeInit, TS: cfg.Now, Body: bj, Features: cfg.Features}

	if rekey {
		// §6.2: on rekey, hs.init travels in session mode under the current
		// epoch, and K_s is that epoch's rk.
		if i.ks, err = cfg.Current.rkCopy(); err != nil {
			return fail(err)
		}
		if i.env, err = cfg.Current.Seal(in); err != nil {
			return fail(err)
		}
	} else {
		senderKid := cfg.StaticKEM.Kid()
		if cfg.AnonymousSender {
			senderKid = suite.Anonymous
		}
		env, exp, err := envelope.SealInner(in, cfg.ResponderEK, senderKid)
		if err != nil {
			return fail(err)
		}
		i.env = env
		if i.ks, err = exp.Export(suite.LabelHsKs, suite.KeySize); err != nil {
			return fail(err)
		}
	}
	i.th1 = Th1(i.env)
	return i, nil
}

// Envelope returns hs.init, ready to deposit.
func (i *Initiator) Envelope() []byte { return append([]byte(nil), i.env...) }

// Th1 returns th1, which also decides simultaneous rekeys (§6.5).
func (i *Initiator) Th1() [32]byte { return i.th1 }

// EphKid returns the kid that hs.resp will carry as recipient_kid.
func (i *Initiator) EphKid() suite.Kid { return i.body.Eph.Kid() }

// Body returns the hs.init body. Once the handshake has ended (Done), its
// APIKey and UnlockSecret are nil: they were wiped.
func (i *Initiator) Body() *Init { return i.body }

// testNewInitiatorFailHook, set only by tests, sees the half-built
// Initiator of a NewInitiator that fails, just before it is aborted.
var testNewInitiatorFailHook func(*Initiator)

// ResponderRelayKey is the relay key the handshake expects hs.resp to be
// deposited with (InitiatorConfig.ResponderRelayKey): the responder's relay
// key on record when the handshake began.
func (i *Initiator) ResponderRelayKey() ed25519.PublicKey {
	i.mu.Lock() // DropIdentity rewrites cfg
	defer i.mu.Unlock()
	return append(ed25519.PublicKey(nil), i.cfg.ResponderRelayKey...)
}

// DropIdentity makes a live handshake evidence only, as
// RestoreInitiatorVerifyOnly makes a restored one: it keeps its ephemeral
// key, th1 and hs.init, so HandleResp still opens and verifies an hs.resp
// (sig_R) and returns its epoch, but it signs nothing and makes no hs.fin.
// It holds no identity key: its configuration becomes exactly the fields a
// restore keeps (the identity, the relay, the tokens, the rotations and the
// rest of the hs.init's own settings dropped). It cannot fail.
func (i *Initiator) DropIdentity() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.verifyOnly = true
	c := i.cfg
	i.cfg = InitiatorConfig{Purpose: c.Purpose, Suites: c.Suites, PinnedSuite: c.PinnedSuite, Policy: c.Policy,
		ResponderIK: c.ResponderIK, ResponderRelayKey: c.ResponderRelayKey, KnownResponderChain: c.KnownResponderChain,
		Features: c.Features}
}

// Abort destroys the handshake state. Any later HandleResp fails.
func (i *Initiator) Abort() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.abortLocked()
}

func (i *Initiator) abortLocked() {
	i.done = true
	// The identity key is the caller's (it shares its array): dropped, so
	// an ended handshake keeps nothing of it reachable (Go's ed25519 keeps
	// its expanded key while the array is).
	i.cfg.Identity = nil
	if i.eph != nil {
		i.eph.Destroy()
		i.eph = nil
	}
	suite.Wipe(i.ks)
	i.ks = nil
	suite.Wipe(i.nI)
	i.nI = nil
	if i.body != nil {
		// The app key and unlock secret the hs.init carried (the
		// Initiator's own copies): nothing needs them once it ends.
		suite.Wipe(i.body.APIKey)
		suite.Wipe(i.body.UnlockSecret)
		i.body.APIKey, i.body.UnlockSecret = nil, nil
	}
}

// Done reports whether the handshake has ended (completed or aborted): what
// a caller asks after a failed HandleResp, without Export, which would
// marshal the hs.init body (its secrets) again.
func (i *Initiator) Done() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.done
}

// Result is the outcome of a completed handshake on the initiator side.
type Result struct {
	// Epoch is the new, active epoch. For a rekey, activate it in the
	// session's Keyring (which retires the previous epoch's send key).
	Epoch *Epoch
	// Fin is hs.fin, sealed in the new epoch, ready to deposit.
	Fin []byte
	// Resp is the decrypted hs.resp body (tokens, chosen suite).
	Resp *Resp
	// ResponderIK is the key sig_R verified under: the pinned key, or the
	// key a reconnect's rotation chain leads to. Store it.
	ResponderIK ed25519.PublicKey
	// ResponderKEM is the KEM key announced by the last rotation, if any.
	ResponderKEM *suite.PublicKey
	// Inner is the hs.resp inner plaintext.
	Inner *envelope.Inner
	// SAS is the short authentication string for a purpose with a SAS
	// (§6.3, 0.10.3), "" otherwise. It exists only now, after sig_R
	// verified; hs.fin reveals n_I to the responder.
	SAS string
}

// Wipe wipes the hs.resp's inner plaintext (its tokens) once the caller has
// taken what it keeps from the result.
func (r *Result) Wipe() {
	if r != nil {
		r.Inner.Wipe()
	}
}

// HandleResp processes hs.resp. collectSender is the relay `sender` of the
// deposit; it must be R's relay key on record (§6.3). sig_R is verified
// before any epoch key is used.
//
// A message that does not decrypt under eph (wrong sender, malformed,
// wrong key) is rejected and the handshake stays pending, so unauthenticated
// junk cannot cancel it. Once a message has decrypted, any failure, and in
// particular a sig_R that does not verify, aborts the handshake (§6.3:
// "MUST abort") and destroys its state.
func (i *Initiator) HandleResp(raw []byte, collectSender ed25519.PublicKey, now time.Time) (*Result, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.done {
		return nil, ErrDone
	}
	res, decrypted, err := i.handleResp(raw, collectSender, now)
	if err != nil {
		if decrypted {
			i.abortLocked()
		}
		return nil, err
	}
	i.abortLocked() // success also ends the state: wipe eph and K_s
	return res, nil
}

func (i *Initiator) handleResp(raw []byte, collectSender ed25519.PublicKey, now time.Time) (*Result, bool, error) {
	if !suite.EqualPublic(collectSender, i.cfg.ResponderRelayKey) {
		return nil, false, ErrSender
	}
	env, err := envelope.Parse(raw)
	if err != nil {
		return nil, false, err
	}
	if env.Mode() != envelope.ModeSealed {
		return nil, false, envelope.ErrWrongMode
	}
	if !env.SenderKid().IsAnonymous() {
		return nil, false, ErrSenderKid
	}
	padded, exp, err := envelope.OpenSealed(env, i.eph)
	if err != nil {
		return nil, false, err
	}
	defer suite.Wipe(padded)
	res, err := i.completeResp(env, padded, exp, now)
	return res, true, err
}

// testDropHook, set only by tests, sees an opened hs.resp that
// completeResp drops, once its body is wiped.
var testDropHook func(*envelope.Inner)

func (i *Initiator) completeResp(env *envelope.Envelope, padded []byte, exp suite.Exporter, now time.Time) (*Result, error) {
	ke, err := exp.Export(suite.LabelHsKe, suite.KeySize)
	if err != nil {
		return nil, err
	}
	defer suite.Wipe(ke)
	in, err := envelope.DecodeInner(padded, envelope.ModeSealed)
	if err != nil {
		return nil, err
	}
	// hs.resp carries the request token: wiped unless the Result hands it on.
	handed := false
	defer func() {
		if !handed {
			in.Wipe()
			if testDropHook != nil {
				testDropHook(in)
			}
		}
	}()
	if in.Type != TypeResp {
		return nil, ErrType
	}
	if err := in.CheckTime(now, true); err != nil {
		return nil, err
	}
	resp, err := ParseResp(in.Body, i.cfg.Purpose)
	if err != nil {
		return nil, err
	}
	if err := suite.CheckChosen(resp.Suite, i.cfg.Suites, i.cfg.PinnedSuite); err != nil {
		return nil, err
	}
	verifyIK := i.cfg.ResponderIK
	var newKEM *suite.PublicKey
	if i.cfg.Purpose == PurposeReconnect || i.cfg.Purpose == PurposeRekey && len(resp.Rotations) > 0 {
		// A rekey's hs.resp carries the links since the epoch's signer
		// (0.85.0 S8), as a reconnect's does since its ctx.
		if verifyIK, newKEM, _, err = ResolveChainKnown(i.cfg.ResponderIK, i.cfg.KnownResponderChain, resp.Rotations); err != nil {
			return nil, err
		}
	}
	th := Th(i.env, env.Header())
	sched, err := DeriveSchedule(i.ks, ke, i.th1, th)
	if err != nil {
		return nil, err
	}
	defer sched.Destroy()
	// §6.3: I MUST verify sig_R before using any epoch key.
	if err := VerifyResp(verifyIK, th, resp.Sig); err != nil {
		return nil, ErrSigResp
	}
	var sas string
	if i.cfg.Purpose.HasSAS() {
		if sas, err = SAS(sched.PRK, th, i.nI, resp.SASNonce); err != nil {
			return nil, err
		}
	}
	epoch := newEpoch(sched, RoleInitiator, uint8(resp.Suite), i.cfg.Policy, now)
	if i.verifyOnly {
		// Evidence only (RestoreInitiatorVerifyOnly, or DropIdentity): sig_R verified, no
		// sig_I and no hs.fin. The caller activates nothing.
		handed = true
		return &Result{Epoch: epoch, Resp: resp, ResponderIK: verifyIK, ResponderKEM: newKEM, Inner: in, SAS: sas}, nil
	}
	sigI, err := SignFin(i.cfg.Identity, th)
	if err != nil {
		epoch.Destroy()
		return nil, err
	}
	fb, err := (&Fin{Sig: sigI, SASNonce: i.nI}).Marshal(i.cfg.Purpose)
	if err != nil {
		epoch.Destroy()
		return nil, err
	}
	defer wipeBody(TypeFin, fb) // it carries n_I

	finID, finNow, err := innerMeta(i.cfg.FinID, now)
	if err != nil {
		epoch.Destroy()
		return nil, err
	}
	fin, err := epoch.Seal(&envelope.Inner{ID: finID, Type: TypeFin, TS: finNow, Body: fb, Features: i.cfg.Features})
	if err != nil {
		epoch.Destroy()
		return nil, err
	}
	handed = true
	return &Result{Epoch: epoch, Fin: fin, Resp: resp, ResponderIK: verifyIK, ResponderKEM: newKEM, Inner: in, SAS: sas}, nil
}
