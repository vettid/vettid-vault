package handshake

import (
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Snapshots let the vault runtime persist sessions and in-flight handshakes
// in DEK-encrypted vault state (§3.3) and restore them after a lock or
// restart. Every snapshot holds secret key material: store it only inside
// encrypted state, and never log it (the types redact themselves).

// EpochState is the persistent form of an Epoch.
type EpochState struct {
	suite.Redacted
	ID      []byte    `json:"id"`
	Role    Role      `json:"role"`
	Suite   uint8     `json:"suite"`
	Policy  Policy    `json:"policy,omitzero"`
	Created time.Time `json:"created,omitzero"`
	SendKey []byte    `json:"send_key,omitempty"` // nil once retired
	// The send kids are absent from a retired epoch's slim form (Keyring.
	// Export): with no send key nothing is sealed or read back under them.
	SendSenderKid    []byte `json:"send_sender_kid,omitempty"`
	SendRecipientKid []byte `json:"send_recipient_kid,omitempty"`
	RecvKey          []byte `json:"recv_key"`
	RecvKid          []byte `json:"recv_kid"`
	RecvSenderKid    []byte `json:"recv_sender_kid"`
	RK               []byte `json:"rk,omitempty"` // nil once retired
	LastSeq          uint64 `json:"last_seq"`
	Sent             uint64 `json:"sent,omitempty"`
	Received         uint64 `json:"received,omitempty"`
}

// Wipe wipes the state's keys (send, receive and rk), for a snapshot
// replaced by a newer one or dropped.
func (s *EpochState) Wipe() {
	if s == nil {
		return
	}
	for _, b := range [][]byte{s.SendKey, s.RecvKey, s.RK} {
		suite.Wipe(b)
	}
	s.SendKey, s.RecvKey, s.RK = nil, nil, nil
}

func cp(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

func kidOf(b []byte) (suite.Kid, error) {
	var k suite.Kid
	if len(b) != suite.KidSize {
		return k, ErrConfig
	}
	copy(k[:], b)
	return k, nil
}

// Export returns the epoch's persistent state.
func (e *Epoch) Export() EpochState {
	e.mu.Lock()
	defer e.mu.Unlock()
	return EpochState{
		ID: cp(e.id[:]), Role: e.role, Suite: e.suiteID, Policy: e.policy, Created: e.created,
		SendKey: cp(e.sendKey), SendSenderKid: cp(e.sendSenderKid[:]), SendRecipientKid: cp(e.sendRecipientKid[:]),
		RecvKey: cp(e.recvKey), RecvKid: cp(e.recvKid[:]), RecvSenderKid: cp(e.recvSenderKid[:]),
		RK: cp(e.rk), LastSeq: e.lastSeq, Sent: e.sent, Received: e.received,
	}
}

// ImportEpoch restores an epoch.
func ImportEpoch(s EpochState) (*Epoch, error) {
	if len(s.ID) != suite.EpochIDSize || len(s.RecvKey) != suite.KeySize ||
		(s.SendKey != nil && len(s.SendKey) != suite.KeySize) || (s.RK != nil && len(s.RK) != suite.KeySize) ||
		(s.Role != RoleInitiator && s.Role != RoleResponder) || suite.Check(int(s.Suite), 0) != nil {
		return nil, ErrConfig
	}
	e := &Epoch{role: s.Role, suiteID: s.Suite, policy: s.Policy, created: s.Created,
		sendKey: cp(s.SendKey), recvKey: cp(s.RecvKey), rk: cp(s.RK),
		lastSeq: s.LastSeq, sent: s.Sent, received: s.Received}
	copy(e.id[:], s.ID)
	var err error
	if s.SendKey != nil || s.RK != nil || s.SendSenderKid != nil || s.SendRecipientKid != nil {
		// A slim retired epoch has none of these (slim); any other has both kids.
		if e.sendSenderKid, err = kidOf(s.SendSenderKid); err != nil {
			return nil, err
		}
		if e.sendRecipientKid, err = kidOf(s.SendRecipientKid); err != nil {
			return nil, err
		}
	}
	if e.recvKid, err = kidOf(s.RecvKid); err != nil {
		return nil, err
	}
	if e.recvSenderKid, err = kidOf(s.RecvSenderKid); err != nil {
		return nil, err
	}
	return e, nil
}

// KeyringState is the persistent form of a Keyring.
type KeyringState struct {
	Current *EpochState    `json:"current,omitempty"`
	Retired []RetiredState `json:"retired,omitempty"`
	// Pending is an initiator's pending epoch (0.86.0, §6.3.1).
	Pending *EpochState `json:"pending,omitempty"`
}

// Wipe wipes every epoch's keys in the state (see EpochState.Wipe).
func (s *KeyringState) Wipe() {
	if s == nil {
		return
	}
	s.Current.Wipe()
	s.Pending.Wipe()
	for i := range s.Retired {
		s.Retired[i].Epoch.Wipe()
	}
}

// RetiredState is a retired epoch (receive key only) and its expiry.
type RetiredState struct {
	Epoch EpochState `json:"epoch"`
	Until time.Time  `json:"until"`
}

// Export returns the keyring's persistent state.
func (k *Keyring) Export() KeyringState {
	k.mu.Lock()
	defer k.mu.Unlock()
	var s KeyringState
	if k.current != nil {
		c := k.current.Export()
		s.Current = &c
	}
	if k.pending != nil {
		p := k.pending.Export()
		s.Pending = &p
	}
	for _, r := range k.retired {
		s.Retired = append(s.Retired, RetiredState{Epoch: slim(r.e.Export()), Until: r.until})
	}
	return s
}

// slim is a retired epoch's stored form (VAULT-MESSAGING §7.5): one that
// keeps neither its send key nor its rk is only read with, so what
// receiving does not use (its policy, its time made, its send kids and
// counters) is left out. One that keeps either is stored whole.
func slim(s EpochState) EpochState {
	if s.SendKey != nil || s.RK != nil {
		return s
	}
	s.Policy, s.Created, s.SendSenderKid, s.SendRecipientKid, s.Sent, s.Received = Policy{}, time.Time{}, nil, nil, 0, 0
	return s
}

// ImportKeyring restores a keyring.
func ImportKeyring(s KeyringState) (*Keyring, error) {
	k := &Keyring{}
	if s.Current != nil {
		e, err := ImportEpoch(*s.Current)
		if err != nil {
			return nil, err
		}
		k.current = e
	}
	if s.Pending != nil {
		e, err := ImportEpoch(*s.Pending)
		if err != nil {
			return nil, err
		}
		k.pending = e
	}
	for _, r := range s.Retired {
		e, err := ImportEpoch(r.Epoch)
		if err != nil {
			return nil, err
		}
		k.retired = append(k.retired, retiredEpoch{e: e, until: r.Until})
	}
	return k, nil
}

// InitiatorState is the persistent form of an Initiator awaiting hs.resp.
// The identity key is not included: pass it to RestoreInitiator.
type InitiatorState struct {
	suite.Redacted
	Purpose           Purpose `json:"purpose"`
	Suites            []int   `json:"suites"`
	PinnedSuite       uint8   `json:"pinned_suite"`
	Policy            Policy  `json:"policy"`
	ResponderIK       []byte  `json:"responder_ik"`
	ResponderRelayKey []byte  `json:"responder_relay_key"`
	EphSeed           []byte  `json:"eph_seed"`
	Env               []byte  `json:"env"`
	Ks                []byte  `json:"ks"`
	NI                []byte  `json:"n_i,omitempty"` // the SAS nonce (0.10.3)
	Th1               []byte  `json:"th1"`
	Body              []byte  `json:"body"`
	// KnownResponderChain is the responder's rotation chain already
	// followed (a reconnect, §6.6: the initiator keeps it across a
	// restart), as identity.rotate statements.
	KnownResponderChain []json.RawMessage `json:"known_responder_chain,omitempty"`
	// Features is the inner `features` list hs.fin carries (0.86.0).
	Features []string `json:"features,omitempty"`
}

// Wipe wipes the state's secrets: the ephemeral seed, K_s, n_I and the
// hs.init body (which may carry the app key and the unlock secret), for a
// state taken only to be used at once (RestoreInitiator copies them).
func (s *InitiatorState) Wipe() {
	for _, b := range [][]byte{s.EphSeed, s.Ks, s.NI, s.Body} {
		suite.Wipe(b)
	}
	s.EphSeed, s.Ks, s.NI, s.Body = nil, nil, nil, nil
}

// Export returns the initiator's persistent state, or ErrDone after it
// completed or aborted.
func (i *Initiator) Export() (InitiatorState, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.done || i.eph == nil {
		return InitiatorState{}, ErrDone
	}
	seed, err := i.eph.Seed()
	if err != nil {
		return InitiatorState{}, err
	}
	body, err := i.body.Marshal()
	if err != nil {
		return InitiatorState{}, err
	}
	var known []json.RawMessage
	for _, r := range i.cfg.KnownResponderChain {
		known = append(known, r.MarshalKnown()) // a compact known link in its own form
	}
	return InitiatorState{
		Purpose: i.cfg.Purpose, Suites: append([]int(nil), i.cfg.Suites...), PinnedSuite: i.cfg.PinnedSuite,
		Policy: i.cfg.Policy, ResponderIK: cp(i.cfg.ResponderIK), ResponderRelayKey: cp(i.cfg.ResponderRelayKey),
		EphSeed: seed, Env: cp(i.env), Ks: cp(i.ks), NI: cp(i.nI), Th1: cp(i.th1[:]), Body: body,
		KnownResponderChain: known, Features: append([]string(nil), i.cfg.Features...),
	}, nil
}

// RestoreInitiator rebuilds an Initiator awaiting hs.resp. The identity
// must be the key the hs.init named (ErrIdentity otherwise).
func RestoreInitiator(s InitiatorState, identity ed25519.PrivateKey) (*Initiator, error) {
	if len(identity) != ed25519.PrivateKeySize {
		return nil, ErrConfig
	}
	return restoreInitiator(s, identity)
}

// RestoreInitiatorVerifyOnly rebuilds an Initiator that holds no identity
// key: HandleResp verifies an hs.resp (sig_R) and returns its epoch, inner
// message and fields, but signs nothing and returns no hs.fin (Result.Fin
// is nil). It keeps a handshake as evidence only, whatever identity key
// its hs.init named (a rekey of a replaced line after a rotation, §6.6).
func RestoreInitiatorVerifyOnly(s InitiatorState) (*Initiator, error) {
	return restoreInitiator(s, nil)
}

func restoreInitiator(s InitiatorState, identity ed25519.PrivateKey) (*Initiator, error) {
	if len(s.Th1) != 32 || len(s.Ks) != suite.KeySize ||
		len(s.ResponderIK) != ed25519.PublicKeySize || len(s.ResponderRelayKey) != ed25519.PublicKeySize {
		return nil, ErrConfig
	}
	eph, err := suite.NewPrivateKey(s.EphSeed)
	if err != nil {
		return nil, err
	}
	body, err := ParseInit(s.Body)
	if err != nil || !body.Eph.Equal(eph.Public()) || body.Purpose.HasSAS() && !CheckSASCommit(body.SASCommit, s.NI) {
		eph.Destroy()
		dropInit(nil, body)
		return nil, ErrConfig
	}
	if identity != nil && !suite.EqualPublic(body.From.IK, identity.Public().(ed25519.PublicKey)) {
		// The hs.init named another identity key (it was sent before a
		// rotation, §3.4): hs.fin signed with this one would not verify
		// at the responder, which binds the key the hs.init named.
		eph.Destroy()
		dropInit(nil, body)
		return nil, ErrIdentity
	}
	var known []*Rotation
	for _, raw := range s.KnownResponderChain {
		r, err := ParseKnown(raw)
		if err != nil {
			eph.Destroy()
			dropInit(nil, body)
			return nil, ErrConfig
		}
		known = append(known, r)
	}
	i := &Initiator{
		cfg: InitiatorConfig{Purpose: s.Purpose, Suites: s.Suites, PinnedSuite: s.PinnedSuite, Policy: s.Policy,
			Identity: identity, ResponderIK: cp(s.ResponderIK), ResponderRelayKey: cp(s.ResponderRelayKey),
			KnownResponderChain: known, Features: s.Features},
		body: body, eph: eph, env: cp(s.Env), ks: cp(s.Ks), nI: cp(s.NI),
		verifyOnly: identity == nil,
	}
	copy(i.th1[:], s.Th1)
	return i, nil
}

// PendingState is the persistent form of a PendingInit awaiting approval.
type PendingState struct {
	suite.Redacted
	Env   []byte `json:"env"`
	Inner []byte `json:"inner"` // the hs.init inner plaintext JSON
	Ks    []byte `json:"ks"`
}

// Export returns the pending hs.init's persistent state.
func (p *PendingInit) Export() (PendingState, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.used {
		return PendingState{}, ErrDone
	}
	mode := envelope.ModeSealed
	if p.body.Purpose == PurposeRekey {
		mode = envelope.ModeSession
	}
	in, err := p.inner.Marshal(mode)
	if err != nil {
		return PendingState{}, err
	}
	return PendingState{Env: cp(p.env), Inner: in, Ks: cp(p.ks)}, nil
}

// RestorePending rebuilds a PendingInit.
func RestorePending(s PendingState) (*PendingInit, error) {
	if len(s.Ks) != suite.KeySize {
		return nil, ErrConfig
	}
	mode := envelope.ModeSealed
	in, err := envelope.ParseInner(s.Inner, mode)
	if err != nil {
		if in, err = envelope.ParseInner(s.Inner, envelope.ModeSession); err != nil {
			return nil, ErrConfig
		}
	}
	body, err := ParseInit(in.Body)
	if err != nil {
		dropInit(in, nil)
		return nil, err
	}
	return newPending(s.Env, in, body, cp(s.Ks))
}

// ResponderState is the persistent form of a Responder awaiting hs.fin.
type ResponderState struct {
	suite.Redacted
	Ks, Ke, PRK, KI2R, KR2I, RK []byte
	Th1, Th                     []byte
	KidI2R, KidR2I              []byte
	EpochID                     []byte
	VerifyIK                    []byte  `json:"verify_ik"`
	Sender                      []byte  `json:"sender"`
	Suite                       uint8   `json:"suite"`
	Policy                      Policy  `json:"policy"`
	Purpose                     Purpose `json:"purpose,omitempty"`
	SASCommit                   []byte  `json:"sas_commit,omitempty"` // from hs.init (0.10.3)
	NR                          []byte  `json:"n_r,omitempty"`        // our SAS nonce (0.10.3)
}

// Wipe wipes the state's secrets (the key schedule, rk and n_R), for a
// snapshot replaced by a newer one or dropped.
func (s *ResponderState) Wipe() {
	if s == nil {
		return
	}
	for _, b := range [][]byte{s.Ks, s.Ke, s.PRK, s.KI2R, s.KR2I, s.RK, s.NR} {
		suite.Wipe(b)
	}
	s.Ks, s.Ke, s.PRK, s.KI2R, s.KR2I, s.RK, s.NR = nil, nil, nil, nil, nil, nil, nil
}

// Export returns the responder's persistent state.
func (r *Responder) Export() (ResponderState, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.done {
		return ResponderState{}, ErrDone
	}
	s := r.sched
	return ResponderState{
		Ks: cp(s.Ks), Ke: cp(s.Ke), PRK: cp(s.PRK), KI2R: cp(s.KI2R), KR2I: cp(s.KR2I), RK: cp(s.RK),
		Th1: cp(s.Th1[:]), Th: cp(s.Th[:]), KidI2R: cp(s.KidI2R[:]), KidR2I: cp(s.KidR2I[:]), EpochID: cp(s.EpochID[:]),
		VerifyIK: cp(r.verifyIK), Sender: cp(r.sender), Suite: r.suiteID, Policy: r.policy,
		Purpose: r.purpose, SASCommit: cp(r.commit), NR: cp(r.nR),
	}, nil
}

// RestoreResponder rebuilds a Responder awaiting hs.fin.
func RestoreResponder(s ResponderState) (*Responder, error) {
	for _, b := range [][]byte{s.Ks, s.Ke, s.PRK, s.KI2R, s.KR2I, s.RK, s.Th1, s.Th} {
		if len(b) != 32 {
			return nil, ErrConfig
		}
	}
	if len(s.EpochID) != suite.EpochIDSize || len(s.VerifyIK) != ed25519.PublicKeySize || len(s.Sender) != ed25519.PublicKeySize {
		return nil, ErrConfig
	}
	if !s.Purpose.Valid() || s.Purpose.HasSAS() && (len(s.SASCommit) != SASNonceSize || len(s.NR) != SASNonceSize) {
		return nil, ErrConfig
	}
	sc := &Schedule{Ks: cp(s.Ks), Ke: cp(s.Ke), PRK: cp(s.PRK), KI2R: cp(s.KI2R), KR2I: cp(s.KR2I), RK: cp(s.RK)}
	copy(sc.Th1[:], s.Th1)
	copy(sc.Th[:], s.Th)
	copy(sc.EpochID[:], s.EpochID)
	var err error
	if sc.KidI2R, err = kidOf(s.KidI2R); err != nil {
		return nil, err
	}
	if sc.KidR2I, err = kidOf(s.KidR2I); err != nil {
		return nil, err
	}
	return &Responder{sched: sc, verifyIK: cp(s.VerifyIK), sender: cp(s.Sender), suiteID: s.Suite, policy: s.Policy,
		purpose: s.Purpose, commit: cp(s.SASCommit), nR: cp(s.NR)}, nil
}

// AcceptRekey builds a PendingInit from a session-mode hs.init that the
// runtime already opened (through its Keyring) under epoch e. It applies
// the same checks as OpenRekeyInit without decrypting twice: purpose rekey,
// ctx equal to e's id, and K_s = e's rk. e must be the current epoch.
func AcceptRekey(raw []byte, in *envelope.Inner, e *Epoch, now time.Time) (*PendingInit, error) {
	if in.Type != TypeInit {
		return nil, ErrType
	}
	if err := in.CheckTime(now, true); err != nil {
		return nil, err
	}
	body, err := ParseInit(in.Body)
	if err != nil {
		return nil, err
	}
	kept := false
	defer func() { // in is the caller's: it wipes it
		if !kept {
			dropInit(nil, body)
		}
	}()
	if body.Purpose != PurposeRekey {
		return nil, ErrPurpose
	}
	if body.Ctx != EpochCtx(e.ID()) {
		return nil, ErrCtx
	}
	ks, err := e.rkCopy()
	if err != nil {
		return nil, err
	}
	kept = true
	return newPending(raw, in, body, ks)
}

// Purpose returns the handshake purpose of the initiator.
func (i *Initiator) Purpose() Purpose {
	i.mu.Lock() // DropIdentity rewrites cfg
	defer i.mu.Unlock()
	return i.cfg.Purpose
}

// ExportSendOnly returns the epoch's sending half only: the send key and
// kids and the send counter, with no receive key and no rekey secret. It
// is for a message the vault must still seal to a device that has been
// removed (a transfer's pending unlink, VAULT-MESSAGING §11.14.10): such
// a copy can seal one more message in the epoch, and nothing else.
func (e *Epoch) ExportSendOnly() (EpochState, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.sendKey == nil {
		return EpochState{}, ErrEpochRetired
	}
	return EpochState{
		ID: cp(e.id[:]), Role: e.role, Suite: e.suiteID, Policy: e.policy, Created: e.created,
		SendKey: cp(e.sendKey), SendSenderKid: cp(e.sendSenderKid[:]), SendRecipientKid: cp(e.sendRecipientKid[:]),
		RecvKid: cp(e.recvKid[:]), RecvSenderKid: cp(e.recvSenderKid[:]), LastSeq: e.lastSeq, Sent: e.sent,
	}, nil
}

// ImportSendOnly restores a sending half exported by ExportSendOnly. The
// epoch can Seal; Open answers ErrEpochRetired. A state with a receive key
// or a rekey secret is refused, so that a full epoch is never restored
// through this path.
func ImportSendOnly(s EpochState) (*Epoch, error) {
	if len(s.ID) != suite.EpochIDSize || len(s.SendKey) != suite.KeySize || s.RecvKey != nil || s.RK != nil ||
		(s.Role != RoleInitiator && s.Role != RoleResponder) || suite.Check(int(s.Suite), 0) != nil {
		return nil, ErrConfig
	}
	e := &Epoch{role: s.Role, suiteID: s.Suite, policy: s.Policy, created: s.Created,
		sendKey: cp(s.SendKey), lastSeq: s.LastSeq, sent: s.Sent}
	copy(e.id[:], s.ID)
	var err error
	if e.sendSenderKid, err = kidOf(s.SendSenderKid); err != nil {
		return nil, err
	}
	if e.sendRecipientKid, err = kidOf(s.SendRecipientKid); err != nil {
		return nil, err
	}
	if e.recvKid, err = kidOf(s.RecvKid); err != nil {
		return nil, err
	}
	if e.recvSenderKid, err = kidOf(s.RecvSenderKid); err != nil {
		return nil, err
	}
	return e, nil
}
