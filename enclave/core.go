package enclave

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/devattest"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/manifest"
	"github.com/vettid/vettid-vault/vms/nitro"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// CoreDeps are what a vault's enroll and unlock logic needs. In the
// enclave (D4) a Core runs inside the vault's own process, and every
// dependency reaches the supervisor over the vault's channel; in tests and
// development (LocalHost) they are in-process.
type CoreDeps struct {
	Config Config
	// Meas are the enclave's PCRs (from the NSM, through the supervisor).
	Meas  nitro.Measurements
	Store store.Store
	KMS   KMS
	// AttestRecipient returns an attestation document binding the
	// Recipient public key (DER) for KMS (§11.10.2).
	AttestRecipient func(publicKey []byte) ([]byte, error)
	// AttestVault returns the vault.enrolled attestation: user_data =
	// SHA-256("vettid/vms/2/vault" || bundle), nonce (§11.3).
	AttestVault func(bundle, nonce []byte) ([]byte, error)
	StatusList  func() *devattest.StatusList
	// Vault is the template for the vault's options.
	Vault     vault.Options
	Features  func() []vault.Feature
	Lifecycle func(vault.LifecycleEvent)
	Now       func() time.Time
	// Log, if set, records what a job did where the answer does not say
	// (a delete_resume's outcome, 0.51.0); values carry no secrets.
	Log func(msg string, args ...any)
}

// Core runs enroll and unlock (§11.3, §11.4, §11.10.4) for requests the
// outer instance has already decrypted and bound (Job). It owns the
// vault's secrets and its KMS Recipient key.
type Core struct {
	d    CoreDeps
	cfg  Config
	meas nitro.Measurements
	st   store.Store
	kms  KMS
	rcpt *recipient
	now  func() time.Time
}

// NewCore checks the dependencies and creates the Recipient key.
func NewCore(d CoreDeps) (*Core, error) {
	if d.Vault.RelayKeyRotation && !d.Vault.RelayKeyRotationUnfinished {
		// The vault's own relay-key rotation is not finished: no enclave
		// runs it (the vault refuses it too, at every create and open).
		return nil, vault.ErrRelayKeyRotationUnfinished
	}
	if d.Store == nil || d.KMS == nil || d.AttestRecipient == nil || d.AttestVault == nil || d.Config.DeviceAttest == nil ||
		!manifest.ValidPCR(d.Meas.PCR0) || d.Meas.IsDebug() {
		return nil, ErrConfig
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Config.KDF == nil {
		d.Config.KDF = vault.DefaultKDF
	}
	r, err := newRecipient()
	if err != nil {
		return nil, err
	}
	return &Core{d: d, cfg: d.Config, meas: d.Meas, st: d.Store, kms: d.KMS, rcpt: r, now: d.Now}, nil
}

func (c *Core) release() vault.Release {
	return vault.Release{PCR0: c.meas.PCR0, Number: c.cfg.ReleaseNumber}
}

// Open runs an enroll or unlock job and returns the sealed result (or
// random bytes of its size) and the unlocked manager, if the vault is now
// open. The caller runs the manager. marker reports the clear marker of
// the answer: a recovery register whose sealed result is {"ok": true}
// (recovery_registered, §11.11.3, 0.10.6), a recovery request the vault
// refused (recovery_unavailable, §11.11.2, 0.16.0), an unlock that
// cancelled a recovery (recovery_cancelled with its id, 0.49.0), or a
// named cancel that cancelled nothing (recovery_not_current, 0.49.0).
func (c *Core) Open(ctx context.Context, j *Job) (res []byte, m *vault.Manager, marker Marker) {
	switch j.Op {
	case OpEnroll:
		res = c.enroll(ctx, j, &m)
	case OpUnlock:
		res, marker = c.unlock(ctx, j, &m)
	case OpRecovery:
		res, marker = c.recoveryRequest(ctx, j)
	case OpRecoveryCancel:
		marker = c.recoveryCancel(ctx, j)
	case OpRecoveryRegister:
		res, marker = c.recoveryRegister(ctx, j)
	case OpRecoveryOpen:
		res, marker = c.recoveryOpen(ctx, j, &m)
	case OpDeleteResume:
		c.deleteResume(ctx, j)
	default:
		res = opaque()
	}
	return res, m, marker
}

// UserIndexKey is the store key of the enclave's member index object.
func UserIndexKey(userGUID string) string { return store.UserKey(userHash(userGUID)) }

func (c *Core) statusList() *devattest.StatusList {
	if c.d.StatusList == nil {
		return nil
	}
	return c.d.StatusList()
}

// verifyManifest checks the served manifest the host supplied (doc)
// against the hash and serial in the sealed request (0.10.0, M1) and under
// the pinned keys, applies the serial rule, and finds this release's
// entry, which must match the embedded release number and the measured
// PCR1 and PCR2. Every failure is the result code manifest.
func (c *Core) verifyManifest(doc []byte, sha256Hex string, serial, serialSeen uint64) (*manifest.Manifest, *manifest.Release, error) {
	m, err := manifest.VerifyByHash(doc, sha256Hex, serial, c.cfg.ManifestKeys)
	if err != nil {
		return nil, nil, err
	}
	if err := m.CheckSerial(serialSeen); err != nil {
		return nil, nil, err
	}
	own, ok := m.ByPCR0(c.meas.PCR0)
	if !ok || own.Number != c.cfg.ReleaseNumber || own.PCR1 != c.meas.PCR1 || own.PCR2 != c.meas.PCR2 {
		return nil, nil, manifest.ErrNoRelease
	}
	return m, own, nil
}

func entryOf(r *manifest.Release) vault.ReleaseEntry {
	return vault.ReleaseEntry{PCR0: r.PCR0, Number: r.Number, Status: r.Status, SealKey: r.SealKey}
}

// vaultOptions builds a vault's options for this instance and release.
func (c *Core) vaultOptions(sealer vault.Sealer) vault.Options {
	o := c.d.Vault
	o.Store, o.Sealer, o.Release = c.st, sealer, c.release()
	o.Now = c.now
	if c.d.Features != nil {
		o.Features = c.d.Features()
	}
	o.Lifecycle = c.emit
	// Release R (§11.10.8): the recovery constants.
	o.RecoveryWaitUnit, o.RecoveryQuiet = c.cfg.Recovery.WaitUnit, c.cfg.Recovery.Quiet
	o.RecoveryCounterLock = c.cfg.Recovery.CounterLock
	o.RecoveryNotOffered = !c.cfg.Recovery.Offered
	// VAULT-MESSAGING 0.100.24 (§10.10, §11.10.8): the STUN URLs while no issuer answer since the unlock has listed any.
	o.CallsSTUN = c.cfg.CallsSTUN
	// 0.43.0 (STAGING-TIME-SCALE): the time scale, 1 in production.
	o.TimeScale = TimeScaleOf(c.cfg)
	pol := c.cfg.DeviceAttest
	o.DeviceAttest = func(d *altchan.DeviceAttest, ch [32]byte, now time.Time) (json.RawMessage, error) {
		b, err := devattest.VerifyAttest(pol, d, ch, now, c.statusList())
		if err != nil {
			return nil, err
		}
		return c.marshalBinding(b)
	}
	// 0.27.0 (§11.7.1): the pinned signers and their classes, for what
	// the vault reports (device.list, the transfer's pending, audits).
	o.AndroidSigners = nil
	for _, sg := range pol.AndroidSigners {
		o.AndroidSigners = append(o.AndroidSigners, vault.SignerPin{Digest: hex.EncodeToString(sg.Digest), Class: sg.Class})
	}
	return o
}

// marshalBinding encodes a device binding for the sealed header. With
// Config.Before027 (tests only) the signer is left out, as releases
// before 0.27.0 wrote it.
func (c *Core) marshalBinding(b *devattest.Binding) (json.RawMessage, error) {
	if c.cfg.Before027 {
		nb := *b
		nb.Signer, nb.SignerClass = "", ""
		b = &nb
	}
	return json.Marshal(b)
}

// checkSigner applies §11.7.1 to an Android key whose signature has just
// verified: a key without a recorded signer is bound from the request's
// chain if it brought one (a chain that fails is an attestation failure);
// then the recorded signer must be pinned by this release, or the key be
// unbound where the release still accepts that (staging S10). chain is
// nil for a release approval, which never binds.
func (c *Core) checkSigner(b *devattest.Binding, chain [][]byte) (*devattest.Binding, error) {
	if c.cfg.Before027 {
		return b, nil // tests only: a release from before the rule
	}
	pol := c.cfg.DeviceAttest
	if b.Platform == altchan.PlatformAndroid && b.Signer == "" && len(chain) > 0 {
		nb, err := devattest.BindSigner(pol, b, chain)
		if err != nil {
			return nil, vault.ErrDeviceAttestation
		}
		b = nb
	}
	if reason := devattest.CheckSigner(pol, b); reason != "" {
		return nil, &vault.SignerRefused{Reason: reason}
	}
	return b, nil
}

// deleteResume runs a delete_resume for a vault that does not run on the
// instance (0.51.0, §12.5): vault.ResumeDelete decides from the header
// sealed to this release, unsealed here, and the store; `deleted` is
// reported only when it erased. There is no answer to seal.
func (c *Core) deleteResume(ctx context.Context, j *Job) {
	sealer := c.sealerFor("", c.meas.PCR0)
	defer sealer.Destroy()
	what := vault.ResumeDelete(ctx, c.st, sealer, c.meas.PCR0, j.VaultID, j.UserGUID)
	if c.d.Log != nil {
		c.d.Log("delete_resume", "vault_id", j.VaultID, "outcome", what)
	}
	if what == vault.ResumeFinished || what == vault.ResumeErased {
		c.emit(vault.LifecycleEvent{Event: "deleted", VaultID: j.VaultID, Release: c.meas.PCR0, VaultVersion: c.meas.PCR0,
			StateVersion: vault.StateVersion})
	}
}

func (c *Core) emit(ev vault.LifecycleEvent) {
	if c.d.Lifecycle != nil {
		c.d.Lifecycle(ev)
	}
}

// userHash is the store key component for a member (hex SHA-256).
func userHash(guid string) string {
	h := sha256.Sum256([]byte("vettid/vms/2/user\x00" + guid))
	return hex.EncodeToString(h[:])
}

func (c *Core) enroll(ctx context.Context, q *Job, started **vault.Manager) []byte {
	inner := q.Inner
	now := c.now()
	o, err := strictjson.ParseObject(inner.Body)
	if err != nil {
		return opaque()
	}
	kem, err := altchan.EnrollKEM(o)
	if err != nil {
		return opaque()
	}
	answer := func(r *altchan.EnrollResult) []byte {
		env, err := altchan.SealResult(kem, altchan.TypeEnrollResult, q.RequestID, r.Marshal(), now)
		if err != nil {
			return opaque()
		}
		return env
	}
	fail := func(code string) []byte { return answer(&altchan.EnrollResult{Code: code}) }
	r, err := altchan.ParseEnrollRequest(o)
	if err != nil || handshake.ValidateRelayAddr(handshake.RelayAddr{URL: r.Relay.URL, Mailbox: r.Relay.Mailbox, PK: r.Relay.PK}) != nil {
		return fail("bad_request")
	}
	if r.UserGUID != q.UserGUID || r.RequestID != q.RequestID || !suite.Equal(r.APIKey, q.AppKey) {
		return opaque() // binding (§11.3; app.api_key since 0.15.0): a redirected request is rejected
	}
	if _, err := vault.ParseAccountSnapshot(q.Account); err != nil {
		// §11.5 (0.18.0): every vault holds the account's names from its
		// first moment (§10.8).
		return fail("bad_request")
	}
	m, own, err := c.verifyManifest(q.Manifest, r.ManifestSHA256, r.ManifestSerial, 0)
	if err != nil || own.Status != manifest.StatusActive {
		return fail("manifest") // enrollment goes only to an active release
	}
	ch, err := altchan.DevattChallenge(q.RequestID, "", envelope.FormatTS(inner.TS))
	if err != nil {
		return fail("bad_request")
	}
	b, err := devattest.VerifyAttest(c.cfg.DeviceAttest, r.Attest, ch, now, c.statusList())
	if err != nil {
		return fail("attestation")
	}
	binding, err := c.marshalBinding(b) // with the signer: the vault's binding from its first header (§11.7.1)
	if err != nil {
		return fail("retry")
	}
	if !c.inNamespace(own.SealKey) {
		return fail("release_key")
	}
	replace, code := c.checkExisting(ctx, q, own.SealKey, now)
	if code != "" {
		return fail(code)
	}
	rec, err := c.checkKey(ctx, m, own)
	if err != nil {
		return fail("release_key")
	}
	kdf, err := c.cfg.KDF()
	if err != nil {
		return fail("retry")
	}
	sealer := c.sealerFor(own.SealKey, c.meas.PCR0)
	nonce := r.Nonce
	mgr, err := vault.Create(ctx, vault.CreateParams{
		Options: c.vaultOptions(sealer), VaultID: q.VaultID, UserGUID: q.UserGUID, PIN: r.PIN, UnlockSecret: r.UnlockSecret, KDF: kdf,
		RelayURL: c.cfg.RelayURL, Provisional: true, ManifestSerial: m.Serial, SealKeyVerified: rec, Replace: replace,
		Account: q.Account,
		App: &vault.EnrollApp{Name: r.Name, IK: r.IK, KEM: r.KEM, OpenToken: r.OpenToken, RequestID: q.RequestID,
			Relay:       vault.PeerRelay{URL: r.Relay.URL, Mailbox: r.Relay.Mailbox, PK: r.Relay.PK},
			Attestation: binding, APIKey: r.APIKey,
			Attest: func(bundle []byte) ([]byte, error) {
				return c.d.AttestVault(bundle, nonce)
			}},
	})
	if err != nil {
		sealer.Destroy()
		if errors.Is(err, store.ErrConflict) {
			return fail("vault_exists")
		}
		return fail("retry")
	}
	c.indexUser(ctx, q.UserGUID, q.VaultID)
	ak, seq := mgr.AppKey() // §11.5 (0.15.0): the app key on enrolled and unlocked
	c.emit(vault.LifecycleEvent{Event: "enrolled", VaultID: q.VaultID, Release: c.meas.PCR0, VaultVersion: c.meas.PCR0, StateVersion: vault.StateVersion,
		AppKey: ak, AppKeySeq: seq})
	c.emit(vault.LifecycleEvent{Event: "unlocked", VaultID: q.VaultID, Release: c.meas.PCR0, VaultVersion: c.meas.PCR0, StateVersion: vault.StateVersion,
		AppKey: ak, AppKeySeq: seq})
	*started = mgr
	// 0.29.0, release L (§10.2 "Locks", §11.3): the name of the opening.
	return answer(&altchan.EnrollResult{OK: true, VaultID: q.VaultID, UnlockID: mgr.UnlockID()})
}

// checkExisting applies §11.3 "Provisional vaults" and "Re-enrollment".
// The API reuses a member's vault_id, so an enrollment may name a vault
// that exists: it is refused with vault_exists if that vault is confirmed,
// provisional for less than 24 h, or sealed to another release (the
// enclave cannot tell), and otherwise replaced (the returned versions make
// the new objects overwrite the old ones). The same rule applies through
// the enclave's member index to another vault_id of the same member.
func (c *Core) checkExisting(ctx context.Context, q *Job, ownKey string, now time.Time) (*vault.Replace, string) {
	// replaceable reports whether vault id may be replaced, with the
	// versions of its state and this release's header.
	replaceable := func(id string) (*vault.Replace, bool, error) {
		_, sv, err := c.st.Get(ctx, store.StateKey(id))
		if errors.Is(err, store.ErrNotFound) {
			if _, hv, herr := c.st.Get(ctx, store.HeaderKey(id, c.meas.PCR0)); herr == nil {
				return &vault.Replace{Header: hv}, true, nil // a header without state: a broken enrollment
			}
			return nil, true, nil
		}
		if err != nil {
			return nil, false, err
		}
		hblob, hv, err := c.st.Get(ctx, store.HeaderKey(id, c.meas.PCR0))
		if err != nil {
			return nil, false, nil // sealed to another release: cannot tell, refuse
		}
		s := c.sealerFor(ownKey, c.meas.PCR0)
		defer s.Destroy()
		h, err := vault.PeekHeader(ctx, s, hblob, id, c.meas.PCR0)
		// The window as the header records it (0.43.0: scaled for a
		// vault created by a scaled release, real time before).
		if err != nil || !h.Provisional || now.Before(h.ProvisionalUntil()) {
			return nil, false, nil
		}
		return &vault.Replace{State: sv, Header: hv}, true, nil
	}
	rep, ok, err := replaceable(q.VaultID)
	if err != nil {
		return nil, "retry"
	}
	if !ok {
		return nil, "vault_exists"
	}
	idx, _, err := c.st.Get(ctx, store.UserKey(userHash(q.UserGUID)))
	if errors.Is(err, store.ErrNotFound) {
		return rep, ""
	}
	if err != nil {
		return nil, "retry"
	}
	prev := string(idx)
	if prev == q.VaultID {
		return rep, ""
	}
	if !validID(prev) {
		return nil, "vault_exists"
	}
	if _, ok, err := replaceable(prev); err != nil {
		return nil, "retry"
	} else if !ok {
		return nil, "vault_exists"
	}
	return rep, ""
}

func (c *Core) indexUser(ctx context.Context, guid, vaultID string) {
	k := store.UserKey(userHash(guid))
	if _, err := c.st.Put(ctx, k, []byte(vaultID), ""); errors.Is(err, store.ErrConflict) {
		if _, v, err := c.st.Get(ctx, k); err == nil {
			_, _ = c.st.Put(ctx, k, []byte(vaultID), v)
		}
	}
}

// unlock runs an unlock job. The marker is recovery_cancelled with the
// cancelled recovery's id only for a result that is ok with
// recovery_cancelled (0.49.0, §11.5): the vault sets RecoveryCancelled
// once the PIN matched, before the writes that store the cancel, so a
// failed unlock that set it carries no marker.
func (c *Core) unlock(ctx context.Context, q *Job, started **vault.Manager) ([]byte, Marker) {
	inner := q.Inner
	now := c.now()
	o, err := strictjson.ParseObject(inner.Body)
	if err != nil {
		return opaque(), Marker{}
	}
	r, err := altchan.ParseUnlockRequest(o)
	if err != nil {
		return opaque(), Marker{}
	}
	if r.UserGUID != q.UserGUID || r.VaultID != q.VaultID || r.RequestID != q.RequestID {
		return opaque(), Marker{} // redirected (§11.6)
	}
	ts := envelope.FormatTS(inner.TS)
	ch, err := altchan.DevattChallenge(q.RequestID, q.VaultID, ts)
	if err != nil {
		return opaque(), Marker{}
	}
	toPCR0 := ""
	if r.Update != nil {
		toPCR0 = r.Update.To
	}
	signing, err := altchan.UnlockSigningString(altchan.UnlockFields{UserGUID: r.UserGUID, VaultID: r.VaultID,
		RequestID: r.RequestID, TS: ts, ETKKid: q.ETKKid, MinStateSeq: r.MinStateSeq, MinHeaderSeq: r.MinHeaderSeq,
		PIN: r.PIN, Token: r.Token, ManifestSHA256: r.ManifestSHA256, ToPCR0: toPCR0, CancelRecovery: r.CancelRecovery,
		UnlockSecret: r.UnlockSecret})
	if err != nil {
		return opaque(), Marker{}
	}
	pol := c.cfg.DeviceAttest
	list := c.statusList()
	var man *manifest.Manifest
	var preCounter, unlockCounter uint32
	sealer := c.sealerFor("", c.meas.PCR0)
	p := vault.AltUnlockParams{
		Options: c.vaultOptions(sealer), VaultID: q.VaultID, UserGUID: q.UserGUID, DeviceIK: r.DeviceIK, PIN: r.PIN, UnlockSecret: r.UnlockSecret,
		MinStateSeq: r.MinStateSeq, MinHeaderSeq: r.MinHeaderSeq, DeviceToken: r.Token, CancelRecovery: r.CancelRecovery,
		Account: q.Account,
	}
	p.VerifyDevice = func(k *vault.UnlockKey) (json.RawMessage, error) {
		if !ed25519.Verify(ed25519.PublicKey(k.IK), []byte(signing), r.Sig) {
			return nil, vault.ErrDeviceSig
		}
		var b devattest.Binding
		if len(k.Attestation) == 0 || json.Unmarshal(k.Attestation, &b) != nil {
			return nil, vault.ErrDeviceAttestation
		}
		preCounter = b.Counter
		nb, err := devattest.VerifyAssertion(pol, &b, r.Assertion, devattest.ForChallenge(ch), b.Counter, now, list)
		if err != nil {
			return nil, vault.ErrDeviceAttestation
		}
		unlockCounter = nb.Counter
		// 0.27.0 (§11.7.1): after the signature and the assertion
		// verified, the key's recorded signer must be pinned by this
		// release (signer_refused, decided before the PIN).
		if nb, err = c.checkSigner(nb, r.Assertion.Chain); err != nil {
			return nil, err
		}
		return json.Marshal(nb)
	}
	p.Manifest = func(seen uint64) (*vault.ManifestView, error) {
		m, own, err := c.verifyManifest(q.Manifest, r.ManifestSHA256, r.ManifestSerial, seen)
		if err != nil {
			return nil, err
		}
		if sealer.OpenedKey() != own.SealKey {
			return nil, manifest.ErrNoRelease // the header is not under this release's listed key
		}
		man = m
		return &vault.ManifestView{Serial: m.Serial, Own: entryOf(own), Lookup: func(pcr0 string) (vault.ReleaseEntry, bool) {
			e, ok := m.ByPCR0(pcr0)
			if !ok {
				return vault.ReleaseEntry{}, false
			}
			return entryOf(e), true
		}}, nil
	}
	p.OwnKeyCheck = func(ctx context.Context, own vault.ReleaseEntry) (*vault.SealKeyRecord, error) {
		e, ok := man.ByPCR0(own.PCR0)
		if !ok || !c.inNamespace(e.SealKey) {
			return nil, vault.ErrSealKeyNamespace
		}
		return c.checkKey(ctx, man, e)
	}
	p.SealerFor = func(ctx context.Context, t vault.ReleaseEntry) (vault.Sealer, *vault.SealKeyRecord, error) {
		e, ok := man.ByPCR0(t.PCR0)
		if !ok || !c.inNamespace(e.SealKey) {
			return nil, nil, vault.ErrSealKeyNamespace
		}
		rec, err := c.checkKey(ctx, man, e)
		if err != nil {
			return nil, nil, vault.ErrSealKey
		}
		return c.sealerFor(e.SealKey, e.PCR0), rec, nil
	}
	if u := r.Update; u != nil {
		p.Update = &vault.UpdateRequest{To: u.To, ToRelease: u.ToRelease, VerifyApproval: func(k *vault.UnlockKey) (json.RawMessage, error) {
			var b devattest.Binding
			if man == nil || json.Unmarshal(k.Attestation, &b) != nil {
				return nil, vault.ErrDeviceAttestation
			}
			s, err := altchan.ApprovalSigningString(q.VaultID, q.RequestID, c.meas.PCR0, u.To, u.ToRelease, man.Serial)
			if err != nil {
				return nil, vault.ErrDeviceAttestation
			}
			nb, err := devattest.VerifyAssertion(pol, &b, u.Approval, devattest.ForString(s), preCounter, now, list)
			if err != nil || b.Platform == altchan.PlatformIOS && nb.Counter == unlockCounter {
				return nil, vault.ErrDeviceAttestation
			}
			// 0.27.0 (§11.7.1): an approval is the other operation that
			// verifies a device-key signature; the same rule. (The
			// unlock that carries it has already applied it to this key.)
			if nb, err = c.checkSigner(nb, nil); err != nil {
				return nil, err
			}
			if nb.Counter < b.Counter {
				nb.Counter = b.Counter
			}
			return json.Marshal(nb)
		}}
	}
	mgr, out := vault.UnlockAlt(ctx, p)
	for _, ev := range out.Events {
		c.emit(ev)
	}
	if out.Drop {
		sealer.Destroy()
		return opaque(), Marker{}
	}
	kem, err := suite.ParsePublicKey(out.DeviceKEM)
	if err != nil {
		sealer.Destroy()
		if mgr != nil {
			_ = mgr.Lock(ctx)
		}
		return opaque(), Marker{}
	}
	res := &altchan.UnlockResult{OK: out.OK, Code: out.Code, StateSeq: out.StateSeq, HeaderSeq: out.HeaderSeq,
		RetryAfter: uint64((out.RetryAfter + time.Second - 1) / time.Second), Token: out.Token,
		Release: c.meas.PCR0, ReleaseNumber: c.cfg.ReleaseNumber, ReleaseStatus: out.Release.Status, ManifestSerial: out.Serial,
		RecoveryCancelled: out.RecoveryCancelled, VaultBundle: out.VaultBundle, CredentialBackup: out.CredentialBackup}
	if u := out.Update; u != nil {
		res.Update = &altchan.UpdateResult{To: u.To, Result: u.Result, Code: u.Code}
	}
	if mgr != nil {
		*started = mgr
		if res.OK && res.Token != "" {
			// 0.29.0, release L (§11.4): present whenever the vault
			// resumed; the name of this unlock (§10.2 "Locks").
			res.UnlockID = mgr.UnlockID()
		}
	} else {
		sealer.Destroy()
	}
	env, err := altchan.SealResult(kem, altchan.TypeUnlockResult, q.RequestID, res.Marshal(), now)
	if err != nil {
		return opaque(), Marker{}
	}
	var mk Marker
	if id := out.CancelledMarker(); id != "" {
		mk = Marker{Code: CodeRecoveryCancelled, CancelledRecoveryID: id}
	}
	return env, mk
}
