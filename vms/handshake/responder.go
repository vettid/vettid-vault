package handshake

import (
	"crypto/ed25519"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// KeyLookup returns the static KEM private key (current or retired) whose
// kid is kid, or nil. It must return at most one key: a receiver never
// trial-decrypts under other keys (§4.4).
type KeyLookup func(kid suite.Kid) *suite.PrivateKey

// PendingInit is a decrypted, validated hs.init that the responder has not
// answered yet. Since 0.10.3 a vault answers at once (§6.4, §6.7): the SAS
// exists only after hs.fin, and approval follows the handshake.
type PendingInit struct {
	mu    sync.Mutex
	env   []byte
	inner *envelope.Inner
	body  *Init
	ks    []byte
	th1   [32]byte
	used  bool
}

// OpenInit decrypts a sealed-mode hs.init (every purpose except rekey). The
// static key is chosen by recipient_kid through lookup; when the sender
// names itself (non-zero sender_kid), the kid must be that of from.kem.
func OpenInit(raw []byte, lookup KeyLookup, now time.Time) (*PendingInit, error) {
	env, err := envelope.Parse(raw)
	if err != nil {
		return nil, err
	}
	if env.Mode() != envelope.ModeSealed {
		return nil, envelope.ErrWrongMode
	}
	sk := lookup(env.RecipientKid())
	if sk == nil {
		return nil, ErrNoKey
	}
	padded, exp, err := envelope.OpenSealed(env, sk)
	if err != nil {
		return nil, err
	}
	defer suite.Wipe(padded)
	in, err := envelope.DecodeInner(padded, envelope.ModeSealed)
	if err != nil {
		return nil, err
	}
	var body *Init
	kept := false
	defer func() { dropUnkept(kept, in, body) }()
	if in.Type != TypeInit {
		return nil, ErrType
	}
	if err := in.CheckTime(now, true); err != nil {
		return nil, err
	}
	if body, err = ParseInit(in.Body); err != nil {
		return nil, err
	}
	if body.Purpose == PurposeRekey {
		return nil, ErrPurpose // rekeys travel in session mode
	}
	if sk := env.SenderKid(); !sk.IsAnonymous() && !sk.Equal(body.From.KEM.Kid()) {
		return nil, ErrSenderKid
	}
	ks, err := exp.Export(suite.LabelHsKs, suite.KeySize)
	if err != nil {
		return nil, err
	}
	kept = true
	return newPending(raw, in, body, ks)
}

// dropUnkept drops an hs.init's inner plaintext and parsed body that were
// not kept in a PendingInit (an error after they were opened).
func dropUnkept(kept bool, in *envelope.Inner, body *Init) {
	if !kept {
		dropInit(in, body)
	}
}

// dropInit wipes an hs.init's inner plaintext and its parsed body's
// secrets, either of which may be nil: every hs.init this package opens or
// parses and does not hand on goes through it.
func dropInit(in *envelope.Inner, body *Init) {
	if testDropInitHook != nil {
		testDropInitHook(in, body)
	}
	in.Wipe()
	body.Wipe()
}

// testDropInitHook, set only by tests, sees each hs.init dropInit drops,
// before it is wiped.
var testDropInitHook func(in *envelope.Inner, body *Init)

// OpenRekeyInit decrypts a session-mode hs.init with purpose rekey under the
// session's current epoch; K_s is that epoch's rk (§6.2). Rekeys are
// accepted only under the current epoch, whose rk is the only one kept.
func OpenRekeyInit(raw []byte, current *Epoch, now time.Time) (*PendingInit, error) {
	if current == nil {
		return nil, ErrConfig
	}
	env, err := envelope.Parse(raw)
	if err != nil {
		return nil, err
	}
	if env.Mode() != envelope.ModeSession {
		return nil, envelope.ErrWrongMode
	}
	in, err := current.Open(env)
	if err != nil {
		return nil, err
	}
	var body *Init
	kept := false
	defer func() { dropUnkept(kept, in, body) }()
	if in.Type != TypeInit {
		return nil, ErrType
	}
	if err := in.CheckTime(now, true); err != nil {
		return nil, err
	}
	if body, err = ParseInit(in.Body); err != nil {
		return nil, err
	}
	if body.Purpose != PurposeRekey {
		return nil, ErrPurpose
	}
	if body.Ctx != EpochCtx(current.ID()) {
		return nil, ErrCtx
	}
	ks, err := current.rkCopy()
	if err != nil {
		return nil, err
	}
	kept = true
	return newPending(raw, in, body, ks)
}

func newPending(raw []byte, in *envelope.Inner, body *Init, ks []byte) (*PendingInit, error) {
	p := &PendingInit{env: append([]byte(nil), raw...), inner: in, body: body, ks: ks}
	p.th1 = Th1(p.env)
	return p, nil
}

// Init returns the hs.init body. `profile` in it is self-asserted (§6.4).
func (p *PendingInit) Init() *Init { return p.body }

// Inner returns the hs.init inner plaintext.
func (p *PendingInit) Inner() *envelope.Inner { return p.inner }

// Th1 returns th1.
func (p *PendingInit) Th1() [32]byte { return p.th1 }

// Discard wipes the pending state: at a rejection or expiry, and once the
// caller has answered (Respond) and taken what it keeps. Init and Inner
// then read as wiped.
func (p *PendingInit) Discard() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used = true
	suite.Wipe(p.ks)
	p.ks = nil
	// The hs.init's plaintext and its parsed secrets (a transfer's app key
	// and unlock secret): a caller that keeps one has copied it.
	p.inner.Wipe()
	p.body.Wipe()
}

// ResponderConfig configures hs.resp. Since 0.10.3 Respond is not the
// approval: hs.resp carries only a request token where approval is needed
// (§6.4, §6.7, §7.1), and the runtime activates the epoch at approval.
type ResponderConfig struct {
	Identity       ed25519.PrivateKey // ik_R
	Token          string
	ReconnectToken string
	Rotations      []*Rotation // reconnect: own rotations since the last epoch
	// Relay and RelayLinks (0.90.0 §6.2, §3.4.2 RK8): an answer to a
	// reconnect deposited with a key earlier than Relay.PK announces it
	// with the signed relay links from the deposit key up to it.
	Relay       *RelayAddr
	RelayLinks  []*RelayLink
	PinnedSuite uint8
	Policy      Policy

	// CollectSender is the relay `sender` of the hs.init deposit. It MUST
	// equal from.relay.pk (§6.3), unless LinkedSender.
	CollectSender ed25519.PublicKey
	// LinkedSender (0.90.0 §3.4.1 Table A, §3.4.2 RK8): a reconnect hs.init
	// whose relay_links connect CollectSender to from.relay.pk, verified
	// here, is accepted from CollectSender, and the hs.fin is expected
	// from it too. The caller sets it only with relay-key rotation on, and
	// has judged CollectSender a key it keeps for the peer.
	LinkedSender bool
	// RecordRelayKey is the relay key on record for the peer. Required for
	// rekey and reconnect, where the sender must also equal it (§6.3,
	// §6.6).
	RecordRelayKey ed25519.PublicKey
	// KnownInitiatorIK is the stored ik of the peer. Required for rekey
	// (from.ik must equal it) and reconnect (from.ik must be reached from it
	// through a valid rotation chain, §6.6).
	KnownInitiatorIK ed25519.PublicKey
	// KnownInitiatorChain is the rotation chain already followed for the
	// peer. A reconnect's leading links in it are not followed again
	// (ResolveChainKnown).
	KnownInitiatorChain []*Rotation
	// ExpectedCtx, if set, must equal hs.init ctx. Required for reconnect:
	// EpochCtx of the stored last epoch id (§6.6).
	ExpectedCtx string
	// Features (0.86.0, §5.3) is the inner `features` list hs.resp carries.
	Features []string

	ID  string
	Now time.Time
}

// Responder is the responder side after hs.resp, awaiting hs.fin.
type Responder struct {
	mu       sync.Mutex
	sched    *Schedule
	verifyIK ed25519.PublicKey
	sender   ed25519.PublicKey
	suiteID  uint8
	policy   Policy
	purpose  Purpose
	// commit and nR are sas_commit from hs.init and the responder's n_R,
	// for a purpose with a SAS (0.10.3).
	commit []byte
	nR     []byte
	done   bool
}

// Respond checks the initiator against the record (rekey, reconnect),
// negotiates the suite, and builds hs.resp sealed to the initiator's
// ephemeral key, with sig_R over th. It returns the state that awaits
// hs.fin, and hs.resp ready to deposit.
func (p *PendingInit) Respond(cfg ResponderConfig) (*Responder, []byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return nil, nil, ErrDone
	}
	if len(cfg.Identity) != ed25519.PrivateKeySize || cfg.Policy == (Policy{}) {
		return nil, nil, ErrConfig
	}
	verifyIK, err := p.checkInitiator(cfg)
	if err != nil {
		return nil, nil, err
	}
	chosen, err := suite.Negotiate(p.body.Suites, cfg.PinnedSuite)
	if err != nil {
		return nil, nil, err
	}
	var nR []byte
	if p.body.Purpose.HasSAS() {
		// n_R is chosen only now, after hs.init has been opened (§6.2).
		if nR, err = suite.RandomBytes(SASNonceSize); err != nil {
			return nil, nil, err
		}
	}
	id, now, err := innerMeta(cfg.ID, cfg.Now)
	if err != nil {
		return nil, nil, err
	}
	sealer, err := envelope.NewSealer(p.body.Eph, suite.Anonymous)
	if err != nil {
		return nil, nil, err
	}
	ke, err := sealer.Export(suite.LabelHsKe, suite.KeySize)
	if err != nil {
		return nil, nil, err
	}
	defer suite.Wipe(ke)
	th := Th(p.env, sealer.Header())
	sched, err := DeriveSchedule(p.ks, ke, p.th1, th)
	if err != nil {
		return nil, nil, err
	}
	sig, err := SignResp(cfg.Identity, th)
	if err != nil {
		sched.Destroy()
		return nil, nil, err
	}
	resp := &Resp{Token: cfg.Token, ReconnectToken: cfg.ReconnectToken, Suite: int(chosen), Rotations: cfg.Rotations, SASNonce: nR, Sig: sig,
		Relay: cfg.Relay, RelayLinks: cfg.RelayLinks}
	rb, err := resp.Marshal(p.body.Purpose)
	if err != nil {
		sched.Destroy()
		return nil, nil, err
	}
	// Wiped once sealed, on every path: it holds the request and reconnect
	// tokens; the Responder keeps only what it needs for hs.fin.
	defer wipeBody(TypeResp, rb)
	padded, err := envelope.EncodeInner(&envelope.Inner{ID: id, Type: TypeResp, TS: now, Body: rb, Features: cfg.Features}, envelope.ModeSealed)
	if err != nil {
		sched.Destroy()
		return nil, nil, err
	}
	defer suite.Wipe(padded)
	out, err := sealer.Seal(padded)
	if err != nil {
		sched.Destroy()
		return nil, nil, err
	}
	p.used = true
	suite.Wipe(p.ks)
	p.ks = nil
	// The hs.fin is expected from the hs.init's deposit key: from.relay.pk
	// itself unless the hs.init's relay links were accepted (LinkedSender).
	return &Responder{sched: sched, verifyIK: verifyIK, sender: append(ed25519.PublicKey(nil), cfg.CollectSender...), suiteID: chosen, policy: cfg.Policy,
		purpose: p.body.Purpose, commit: append([]byte(nil), p.body.SASCommit...), nR: nR}, out, nil
}

// checkInitiator applies §6.3 and §6.6 and returns the key sig_I must
// verify under.
func (p *PendingInit) checkInitiator(cfg ResponderConfig) (ed25519.PublicKey, error) {
	b := p.body
	// §6.3: the collect sender MUST equal from.relay.pk for hs.init,
	// unless (RK8) a reconnect's relay links connect it to from.relay.pk.
	if cfg.LinkedSender && b.Purpose == PurposeReconnect && len(b.RelayLinks) > 0 {
		if VerifyRelayChain(cfg.CollectSender, b.From.Relay.PK, b.RelayLinks) != nil {
			return nil, ErrSender
		}
	} else if !suite.EqualPublic(cfg.CollectSender, b.From.Relay.PK) {
		return nil, ErrSender
	}
	if cfg.ExpectedCtx != "" && cfg.ExpectedCtx != b.Ctx {
		return nil, ErrCtx
	}
	switch b.Purpose {
	case PurposeRekey:
		if !suite.EqualPublic(cfg.CollectSender, cfg.RecordRelayKey) {
			return nil, ErrSender
		}
		if len(b.Rotations) == 0 {
			if !suite.EqualPublic(b.From.IK, cfg.KnownInitiatorIK) {
				return nil, ErrIdentity
			}
			return b.From.IK, nil
		}
		// 0.85.0 S8: from.ik is the stored ik or reached from it through
		// the links the hs.init carries (Table B "Current" or "Reached").
		final, kem, _, err := ResolveChainKnown(cfg.KnownInitiatorIK, cfg.KnownInitiatorChain, b.Rotations)
		if err != nil {
			return nil, err
		}
		if !suite.EqualPublic(final, b.From.IK) || kem != nil && !kem.Equal(b.From.KEM) {
			return nil, ErrIdentity
		}
		return b.From.IK, nil
	case PurposeReconnect:
		// §6.6: accept only if the sender is the relay key on record (the
		// reconnect token's sub), from.ik is the stored ik or reached from
		// it by a valid chain, and (in HandleFin) sig_I verifies under it.
		if cfg.ExpectedCtx == "" {
			return nil, ErrConfig
		}
		if !suite.EqualPublic(cfg.CollectSender, cfg.RecordRelayKey) {
			return nil, ErrSender
		}
		final, kem, _, err := ResolveChainKnown(cfg.KnownInitiatorIK, cfg.KnownInitiatorChain, b.Rotations)
		if err != nil {
			return nil, err
		}
		if !suite.EqualPublic(final, b.From.IK) {
			return nil, ErrIdentity
		}
		if kem != nil && !kem.Equal(b.From.KEM) {
			return nil, ErrIdentity
		}
		return b.From.IK, nil
	default:
		// New peer or device: trust on first use, under approval and SAS.
		return b.From.IK, nil
	}
}

// Kids returns (recipient_kid, sender_kid) that hs.fin carries, so the
// runtime can route it to this pending responder.
func (r *Responder) Kids() (recipient, sender suite.Kid) {
	return r.sched.KidI2R, r.sched.KidR2I
}

// CollectSender is the relay key the hs.init was deposited with, which
// HandleFin expects hs.fin to be deposited with too.
func (r *Responder) CollectSender() ed25519.PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append(ed25519.PublicKey(nil), r.sender...)
}

// PinnedIK is the initiator's ik this answer is pinned to: the key the
// hs.fin's sig_I must verify under.
func (r *Responder) PinnedIK() ed25519.PublicKey {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append(ed25519.PublicKey(nil), r.verifyIK...)
}

// Abort destroys the pending state.
func (r *Responder) Abort() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = true
	r.sched.Destroy()
}

// FinResult is the outcome of a valid hs.fin on the responder side.
type FinResult struct {
	// Epoch is the established epoch (§6.3). It is active at once for
	// rekeys, reconnects and handshakes answered without approval; for a
	// connection, pairing or transfer the runtime activates it at approval.
	Epoch *Epoch
	// Inner is the hs.fin inner plaintext.
	Inner *envelope.Inner
	// SAS is the short authentication string for a purpose with a SAS,
	// "" otherwise (§6.3, 0.10.3).
	SAS string
}

// testFinFailHook, set only by tests, sees the opened inner HandleFin
// refused, once wiped.
var testFinFailHook func(in *envelope.Inner)

// HandleFin processes hs.fin: it decrypts it with the pending epoch's i2r
// key, verifies sig_I and then, for a purpose with a SAS, the commitment
// to n_I; only then is the epoch established (§6.3). A message that does
// not decrypt, is malformed or whose sig_I does not verify leaves the
// pending state as it is, so that a forged message cannot cancel a genuine
// handshake. An hs.fin whose sig_I verifies but whose n_I does not open
// sas_commit can only come from the initiator: the handshake is aborted
// and ErrSASCommit returned.
func (r *Responder) HandleFin(raw []byte, collectSender ed25519.PublicKey, now time.Time) (*FinResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return nil, ErrDone
	}
	if !suite.EqualPublic(collectSender, r.sender) {
		return nil, ErrSender
	}
	env, err := envelope.Parse(raw)
	if err != nil {
		return nil, err
	}
	if env.Mode() != envelope.ModeSession {
		return nil, envelope.ErrWrongMode
	}
	// A not-yet-established epoch, used only to decrypt and check hs.fin.
	pending := newEpoch(r.sched, RoleResponder, r.suiteID, r.policy, now)
	var in *envelope.Inner
	fail := func(err error) (*FinResult, error) {
		pending.Destroy()
		in.Wipe() // an opened message refused here (one of the new epoch before hs.fin, §6.5) is dropped
		if testFinFailHook != nil && in != nil {
			testFinFailHook(in)
		}
		return nil, err
	}
	in, err = pending.Open(env)
	if err != nil {
		return fail(err)
	}
	if in.Type != TypeFin {
		return fail(ErrType)
	}
	if err := in.CheckTime(now, true); err != nil {
		return fail(err)
	}
	fin, err := ParseFin(in.Body, r.purpose)
	if err != nil {
		return fail(err)
	}
	if err := VerifyFin(r.verifyIK, r.sched.Th, fin.Sig); err != nil {
		return fail(ErrSigFin)
	}
	var sas string
	if r.purpose.HasSAS() {
		if !CheckSASCommit(r.commit, fin.SASNonce) {
			// Signed by the initiator: abort and destroy the state (§6.3).
			r.done = true
			r.sched.Destroy()
			return fail(ErrSASCommit)
		}
		if sas, err = SAS(r.sched.PRK, r.sched.Th, fin.SASNonce, r.nR); err != nil {
			return fail(err)
		}
	}
	r.done = true
	r.sched.Destroy()
	return &FinResult{Epoch: pending, Inner: in, SAS: sas}, nil
}
