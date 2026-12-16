package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"github.com/vettid/vettid-vault/vms/recovery"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Unlock result codes (§11.4, §11.9, §11.10.4).
const (
	CodeBadPIN        = "bad_pin"
	CodeBackoff       = "backoff"
	CodeUnknownDevice = "unknown_device"
	CodeAttestation   = "attestation"
	CodeRollback      = "state_rollback"
	CodeMissing       = "vault_missing"
	CodeManifest      = "manifest"
	CodeWrongRelease  = "wrong_release"
	CodeReleaseKey    = "release_key"
	CodeRetry         = "retry"
	// Release R (§11.4, §11.14.1, §11.14.2).
	CodeBadRequest         = "bad_request"
	CodeDeviceSecret       = "device_secret"
	CodeTransferIncomplete = "transfer_incomplete"
	// Release 29 (§6.3.1 "No upgrade", §11.4): a state without
	// messaging_release 29 or more is not started.
	CodeStateUnsupported = "state_unsupported"
	// §3.3 (0.88.17): the state opened, but a feature others call directly
	// could not read its part (damaged, or a later release's). Nothing is
	// written; unlike state_unsupported the vault is not to be set up again:
	// a release that reads it opens it.
	CodeStateUnreadable = "state_unreadable"
)

// Release update results and refusal codes (§11.4, §11.10.4).
const (
	UpdateMoved     = "moved"
	UpdateRefused   = "refused"
	UpdateAbandoned = "abandoned"

	RefuseTarget    = "target"
	RefuseDowngrade = "downgrade"
	RefuseApproval  = "approval"
	RefuseSealKey   = "seal_key"
	RefusePending   = "pending"
	RefuseWrite     = "write"
)

// Errors the enclave's callbacks return.
var (
	// ErrDeviceSig: the unlock signature does not verify under device_ik.
	// The request is dropped (there is no authenticated device to answer).
	ErrDeviceSig = errors.New("vault: unlock signature invalid")
	// ErrDeviceAttestation: the device assertion or approval failed.
	ErrDeviceAttestation = errors.New("vault: device attestation failed")
	// ErrSealKeyNamespace: the target's seal_key is outside the pinned
	// account and region (§11.10.2).
	ErrSealKeyNamespace = errors.New("vault: sealing key outside the pinned namespace")
	// ErrSealKey: the target key failed the §11.10.7 checks.
	ErrSealKey = errors.New("vault: sealing key failed its policy check")
)

// ReleaseEntry is the part of a manifest entry the vault needs.
type ReleaseEntry struct {
	PCR0    string
	Number  uint64
	Status  string
	SealKey string
}

// ManifestView is a verified manifest (§11.10.1) as the vault sees it.
type ManifestView struct {
	Serial uint64
	Own    ReleaseEntry
	Lookup func(pcr0 string) (ReleaseEntry, bool)
}

// UpdateRequest is a release_update in an unlock (§11.10.3).
type UpdateRequest struct {
	To        string
	ToRelease uint64
	// VerifyApproval checks the approval under the attested device key of
	// the unlock key (the enclave builds the approval string with its own
	// PCR0 as from_pcr0) and returns the updated binding.
	VerifyApproval func(k *UnlockKey) (json.RawMessage, error)
}

// AltUnlockParams is an alternate-channel unlock (§11.4), after the enclave
// decrypted the request and checked its binding, freshness and replay.
type AltUnlockParams struct {
	Options
	VaultID  string
	UserGUID string
	DeviceIK ed25519.PublicKey
	PIN      string
	// UnlockSecret is the phone's unlock secret (release R, §11.14.1): 32
	// bytes, or the unlock is answered bad_request before any work on the
	// PIN.
	UnlockSecret []byte
	MinStateSeq  uint64
	MinHeaderSeq uint64
	// DeviceToken is the fresh standing token for the device's mailbox
	// (sub = the vault's relay key).
	DeviceToken string
	// VerifyDevice checks the unlock signature and the device assertion
	// with the unlock key found for DeviceIK and returns the updated
	// binding. It returns ErrDeviceSig or ErrDeviceAttestation.
	VerifyDevice func(k *UnlockKey) (json.RawMessage, error)
	// Manifest verifies the request's manifest against the serial the
	// header has seen (§11.10.4 step 1).
	Manifest func(serialSeen uint64) (*ManifestView, error)
	// OwnKeyCheck runs §11.10.7 on the running release's sealing key when
	// the header has no record of it verified by this release.
	OwnKeyCheck func(ctx context.Context, own ReleaseEntry) (*SealKeyRecord, error)
	// SealerFor returns a sealer for another release after checking its
	// key (§11.10.7); errors are ErrSealKeyNamespace or ErrSealKey.
	SealerFor func(ctx context.Context, target ReleaseEntry) (Sealer, *SealKeyRecord, error)
	Update    *UpdateRequest
	// CancelRecovery: the unlock also cancels a pending recovery
	// (§11.11.4); without it, a device other than the recovery's own is
	// refused with recovery_pending while a recovery is in progress.
	CancelRecovery bool
	// Account is the queue message's account snapshot (0.15.0, §11.13),
	// applied after a successful unlock; nil for none.
	Account []byte

	pinOnly bool // Unlock: no device, manifest or release checks
}

// UpdateOutcome is the `update` member of the result.
type UpdateOutcome struct {
	To     string
	Result string
	Code   string
}

// AltUnlockOutcome is what the enclave seals into vault.unlock.result.
type AltUnlockOutcome struct {
	OK   bool
	Code string
	// Drop is set when no authenticated device can be answered (unknown
	// header or device key, bad signature): the enclave returns bytes
	// indistinguishable from a sealed result.
	Drop       bool
	DeviceKEM  []byte
	StateSeq   uint64
	HeaderSeq  uint64
	RetryAfter time.Duration
	Release    ReleaseEntry
	Serial     uint64
	Token      string
	Update     *UpdateOutcome
	Events     []LifecycleEvent
	// RecoveryCancelled: this unlock cancelled a recovery (§11.11.4).
	// It is set as soon as the PIN matched; the cancel is stored only when
	// OK is also set.
	RecoveryCancelled bool
	// CancelledRecoveryID is the id of the recovery it cancelled (0.49.0,
	// §11.5), set with RecoveryCancelled.
	CancelledRecoveryID string
	// VaultBundle is set for the recovered app (§11.11.5).
	VaultBundle []byte
	// CredentialBackup is set with VaultBundle: the credential.backup
	// setting (§11.11.5 step 1, 0.10.6).
	CredentialBackup *bool

	cause error
}

func (o *AltUnlockOutcome) err() error {
	if o.cause != nil {
		return o.cause
	}
	switch o.Code {
	case CodeBadPIN:
		return ErrBadPIN
	case CodeBackoff:
		return ErrBackoff
	case CodeRollback:
		return ErrRollback
	case CodeMissing:
		return ErrMissing
	case CodeWrongRelease:
		return ErrRelease
	}
	return ErrHeader
}

// cancelledID is the recovery this unlock cancelled, for a result that is
// ok with recovery_cancelled (the cancel stored), and "" otherwise
// (0.49.0, §11.5).
func (o *AltUnlockOutcome) cancelledID() string {
	if o.OK && o.RecoveryCancelled {
		return o.CancelledRecoveryID
	}
	return ""
}

// CancelledMarker is the id for the answer's clear recovery_cancelled
// marker (0.49.0, §11.5): set only for a result that is ok with
// recovery_cancelled, which is when the write that ended the recovery is
// stored.
func (o *AltUnlockOutcome) CancelledMarker() string { return o.cancelledID() }

func (o *AltUnlockOutcome) fail(code string, cause error) *AltUnlockOutcome {
	o.OK, o.Code, o.cause = false, code, cause
	return o
}

func (o *AltUnlockOutcome) drop(cause error) *AltUnlockOutcome {
	o.Drop = true
	return o.fail(CodeUnknownDevice, cause)
}

func lifecycle(o Options, event, vaultID, release string) LifecycleEvent {
	return LifecycleEvent{Event: event, VaultID: vaultID, Release: release, VaultVersion: o.Release.PCR0, StateVersion: StateVersion}
}

// findUnlockKey looks up device_ik among the unlock keys in constant time
// per key.
func findUnlockKey(h *Header, ik ed25519.PublicKey) *UnlockKey {
	var found *UnlockKey
	for i := range h.UnlockKeys {
		if suite.EqualPublic(h.UnlockKeys[i].IK, ik) {
			found = &h.UnlockKeys[i]
		}
	}
	// Release R (§11.14.2): the new phone of a transfer or recovery whose
	// step 3 is not stored is in the `next` part.
	if found == nil && h.Next != nil && h.Next.App != nil && suite.EqualPublic(h.Next.App.IK, ik) {
		found = h.Next.App
	}
	return found
}

// resetCount resets the PIN count to 0 (§11.8: a right PIN resets it,
// whatever the outcome) after a right PIN whose unlock did not end ok. The
// header is read again: only if it is still the one the count stored (its
// version, its count) is it written back, with header_seq + 1, conditional
// on that version; a header written since (a reset, a move) is left as it
// is. A write that fails leaves the count raised: one failure more than the
// member made, the safe side. Its header_seq may equal that of a manager
// header write that failed (not stored): the write is conditional on the
// counted header's version, so a header that write did store is never
// overwritten.
func resetCount(ctx context.Context, p AltUnlockParams, hkey string, countedVer store.Version, counted Backoff,
	out *AltUnlockOutcome) {
	blob, ver, err := p.Store.Get(ctx, hkey)
	if err != nil || ver != countedVer {
		return
	}
	h, err := unsealHeader(ctx, p.Sealer, blob, p.VaultID, p.Release.PCR0)
	if err != nil || h.Backoff.Failures != counted.Failures || !h.Backoff.NotBefore.Equal(counted.NotBefore) {
		return
	}
	h.Backoff = Backoff{}
	h.HeaderSeq++
	b, err := sealHeader(ctx, p.Sealer, h)
	if err != nil {
		return
	}
	if _, err := p.Store.Put(ctx, hkey, b, ver); err == nil && h.HeaderSeq > out.HeaderSeq {
		out.HeaderSeq = h.HeaderSeq // stored: the phone's floor may follow it
	}
}

// UnlockAlt runs an unlock in the order of §11.4 and §11.10.4: header,
// identity, unlock key and signature, device assertion, backoff, header
// rollback, manifest, DEK and state, state rollback, then the release
// rules (pending move, wrong release, update, confirmation). It returns
// the running manager when the vault resumes.
func UnlockAlt(ctx context.Context, p AltUnlockParams) (*Manager, *AltUnlockOutcome) {
	p.Options.defaults()
	now := p.Now()
	out := &AltUnlockOutcome{}
	own := p.Release
	if !validRelease(own) || p.Store == nil || p.Sealer == nil {
		return nil, out.drop(ErrHeader)
	}
	if p.Options.relayRotationRefused() {
		return nil, out.drop(ErrRelayKeyRotationUnfinished)
	}
	hkey := store.HeaderKey(p.VaultID, own.PCR0)
	if !store.ValidKey(hkey) {
		return nil, out.drop(ErrMissing)
	}
	hblob, hver, err := p.Store.Get(ctx, hkey)
	if err != nil {
		return nil, out.drop(ErrMissing) // no header sealed to this release: no device to answer
	}
	hdr, err := unsealHeader(ctx, p.Sealer, hblob, p.VaultID, own.PCR0)
	if err != nil {
		return nil, out.drop(ErrHeader)
	}
	if hdr.Deleting {
		// A deletion was interrupted (§12.5): finish it, never open.
		suite.Wipe(hdr.Pepper)
		if EraseStored(ctx, p.Store, p.VaultID, hdr.UserGUID, nil, own.PCR0, "", "") == nil {
			// §12.5 "Convergence" (0.32.0): reported deleted, so that the
			// parent sweeps the attachment objects (VAULT-HOST-PROTOCOL P15).
			out.Events = append(out.Events, lifecycle(p.Options, "deleted", p.VaultID, own.PCR0))
		}
		return nil, out.drop(ErrDeleted)
	}
	out.HeaderSeq = hdr.HeaderSeq
	var key *UnlockKey
	if !p.pinOnly {
		if hdr.UserGUID != p.UserGUID {
			return nil, out.drop(ErrHeader) // redirected request (§11.6)
		}
		if key = findUnlockKey(hdr, p.DeviceIK); key == nil {
			return nil, out.drop(ErrHeader)
		}
		out.DeviceKEM = key.KEM
		before, _ := signerOf(key.Attestation)
		nb, err := p.VerifyDevice(key)
		var refused *SignerRefused
		if errors.As(err, &refused) {
			// §11.7.1 (0.27.0): the signature and the assertion verified,
			// so this is the bound app itself, and it is answered inside
			// the uniform sealed result. Decided before the PIN: the
			// backoff is neither counted nor reset. No alarm, nothing
			// reported to the host. One header-log entry per 24 hours,
			// audited at the next unlock that succeeds. A header older
			// than the app has seen (the rollback check below, which this
			// answer comes before) is never written forward: the entry
			// is then not logged.
			if hdr.HeaderSeq >= p.MinHeaderSeq && hdr.logSignerRefused(now, refused.Reason) {
				hdr.HeaderSeq++
				if b, err := sealHeader(ctx, p.Sealer, hdr); err == nil {
					if _, err := p.Store.Put(ctx, hkey, b, hver); err == nil {
						out.HeaderSeq = hdr.HeaderSeq
					}
				}
			}
			return nil, out.fail(CodeSignerRefused, nil)
		}
		if errors.Is(err, ErrDeviceSig) || err != nil && !errors.Is(err, ErrDeviceAttestation) {
			return nil, out.drop(err)
		}
		if err != nil {
			return nil, out.fail(CodeAttestation, err)
		}
		key.Attestation = nb // persisted with the next header write
		if after, class := signerOf(nb); before == "" && after != "" {
			// A key enrolled before 0.27.0 was bound from its chain
			// (§11.7.1): audited with the header log's entries.
			c, _ := p.Options.signerClass(after, class)
			hdr.logRecovery(now, kindSignerBound, c)
		}
		if hdr.Recovery != nil && !hdr.isRecoveryKey(key.IK) && !p.CancelRecovery {
			return nil, out.fail(CodeRecoveryPending, nil) // not a PIN attempt
		}
	}
	if len(p.UnlockSecret) != recovery.SecretSize {
		return nil, out.fail(CodeBadRequest, nil) // release R: no PIN-only path (§11.14.1)
	}
	if now.Before(hdr.Backoff.NotBefore) {
		out.RetryAfter = hdr.Backoff.NotBefore.Sub(now)
		return nil, out.fail(CodeBackoff, nil)
	}
	if hdr.HeaderSeq < p.MinHeaderSeq {
		return nil, out.fail(CodeRollback, nil)
	}
	var mv *ManifestView
	if !p.pinOnly {
		if mv, err = p.Manifest(hdr.ManifestSerial); err != nil || mv.Own.PCR0 != own.PCR0 || mv.Own.Number != own.Number {
			return nil, out.fail(CodeManifest, err) // not a PIN failure, not counted
		}
		out.Release, out.Serial = mv.Own, mv.Serial
		if mv.Serial > hdr.ManifestSerial {
			hdr.ManifestSerial = mv.Serial // recorded at the next header write
		}
	}
	sblob, sver, err := p.Store.Get(ctx, store.StateKey(p.VaultID))
	if err != nil {
		return nil, out.fail(CodeMissing, err)
	}
	stateVer, ok := StateDEKVersion(sblob)
	if !ok {
		return nil, out.fail(CodeMissing, ErrState) // a 0x01 state is refused (§11.14.14)
	}
	// What is decided before the PIN (the phone's secret, the header and
	// the state belonging together) is answered before the attempt counts.
	if code := openDEKPrecheck(hdr, p.UnlockSecret, p.VaultID, stateVer); code != "" {
		return nil, out.fail(code, nil)
	}
	// §11.8 (VAULT-MESSAGING 0.90.8; owner decision a, 2026-11-13): the
	// attempt is counted before the PIN is tested. The header with the
	// failure count raised by one is stored, conditional on the header
	// read, and only then is the PIN tried: a write that fails tests
	// nothing (retry, not a PIN failure), so a host that fails header
	// writes learns nothing of a PIN it is not counted for. A right PIN
	// resets the count in the unlock's own header write.
	hdr.Backoff.Failures++
	hdr.Backoff.NotBefore = now.Add(backoffFor(hdr.Backoff.Failures))
	hdr.HeaderSeq++
	b, err := sealHeader(ctx, p.Sealer, hdr)
	if err != nil {
		return nil, out.fail(CodeRetry, err)
	}
	if hver, err = p.Store.Put(ctx, hkey, b, hver); err != nil {
		return nil, out.fail(CodeRetry, err) // the answer keeps the seq read (§11.4, §13.2)
	}
	out.HeaderSeq = hdr.HeaderSeq // stored: it raises the phone's floor
	op := openDEK(hdr, p.PIN, p.UnlockSecret, p.VaultID, stateVer)
	if op.code == "" {
		// A right PIN resets the count to 0 whatever ends this unlock: an
		// ok in its own header write; anything else (a state that does not
		// read, a release decision, a write that fails) in a header-only
		// write, unless a later header write already reset it.
		counted, countedVer := hdr.Backoff, hver
		defer func() {
			if !out.OK {
				resetCount(ctx, p, hkey, countedVer, counted, out)
			}
		}()
	}
	switch op.code {
	case "":
	case CodeBadPIN:
		out.RetryAfter = backoffFor(hdr.Backoff.Failures)
		return nil, out.fail(CodeBadPIN, ErrBadPIN)
	default:
		// Decided with a right PIN (a pair superseded by a stored
		// replacement, a transfer not completed): the count is reset to 0,
		// in a write of its own. If that write fails the raised count
		// stays: one counted failure more than the member made, the safe
		// side.
		hdr.Backoff = Backoff{}
		hdr.HeaderSeq++
		if b, err := sealHeader(ctx, p.Sealer, hdr); err == nil {
			if _, err := p.Store.Put(ctx, hkey, b, hver); err == nil {
				out.HeaderSeq = hdr.HeaderSeq
			}
		}
		return nil, out.fail(op.code, nil)
	}
	dek := op.dek
	pt, blobSeq, err := decryptState(dek, p.VaultID, sblob)
	if err != nil {
		op.wipe()
		return nil, out.fail(CodeMissing, ErrState)
	}
	var st State
	err = json.Unmarshal(pt, &st)
	suite.Wipe(pt)
	if err != nil || st.VaultID != p.VaultID || st.StateSeq != blobSeq {
		dropRefused(&st, &op)
		return nil, out.fail(CodeMissing, ErrState)
	}
	if st.StateSeq < hdr.StateSeq || st.StateSeq < p.MinStateSeq {
		dropRefused(&st, &op)
		return nil, out.fail(CodeRollback, ErrRollback)
	}
	st.init()
	if st.Deleting != nil {
		// 0.51.0 (§12.5 "A state that records deleting never runs"): the
		// marking flush stored the state and perhaps not the header. The
		// vault is not started: the deletion is finished with the keys the
		// state holds, answered as for a missing vault, and no unlocked
		// is reported.
		suite.Wipe(op.dek1)
		suite.Wipe(op.uk)
		m := newManager(p.Options, &st, hdr, dek)
		m.stateVer, m.headerVer = sver, hver
		m.finishMarked(ctx)
		return nil, out.drop(ErrDeleted)
	}
	if !stateSupported(&st) {
		// R29-U1 (§6.3.1 "No upgrade: release 29 starts clean"): after
		// §12.5's deleting check: no state write and no header write but
		// §11.8's reset of the PIN count (resetCount), nothing sent, no
		// unlocked, locked again.
		dropRefused(&st, &op)
		out.StateSeq = st.StateSeq // as state_unreadable: the state read, not run
		return nil, out.fail(CodeStateUnsupported, ErrStateUnsupported)
	}
	if st.SealedRelease == "" {
		st.SealedRelease = hdr.SealedRelease
	}
	m := newManager(p.Options, &st, hdr, dek)
	// A feature others call directly that could not read its part
	// (m.requiredUnreadable) is refused in resume, after the release
	// decisions (§11.10.4: a stale header is still wrong_release); an
	// approved move, and a pending move's completion, still go through
	// with the part carried unchanged (GC #8621 a).
	m.stateVer, m.headerVer = sver, hver
	m.unlockKey, m.unlockSecret = op.uk, append([]byte(nil), p.UnlockSecret...)
	switch op.mode {
	case openCurrentDrop:
		m.dropNext(now) // the old phone or PIN unlocked first (§11.14.2)
	case openPromote, openComplete:
		// The state is under DEK_1 (promote: step 3 is done at this
		// unlock's flush), or a PIN change or a new secret whose step 2
		// was not stored is completed from the `next` part.
		m.repl = &replacement{next: hdr.Next, dek1: op.dek1, uk1: append([]byte(nil), op.uk...), secret1: append([]byte(nil), p.UnlockSecret...)}
		var appKeyFn func()
		if op.mode == openComplete || hdr.Next.AppKey != nil {
			appKeyFn = m.replacementPromoteFn(hdr.Next)
		}
		// VAULT-MESSAGING 0.63.2 (§11.14.2, §11.14.6 "A lost ok"): an
		// unlock that completes step 3 of a recovery's replacement ends
		// the recovery record, whichever is current, as the repeated
		// open's step 3 does: in the same sealed header write as step 3,
		// which persist makes only after step 2 (the state under DEK_1)
		// is stored. The completion's activity is already in that state.
		endsRecovery := op.mode == openPromote && hdr.Next.Reason == ReplaceRecovery
		if appKeyFn != nil || endsRecovery {
			m.repl.promoteFn = func() {
				if appKeyFn != nil {
					appKeyFn()
				}
				if endsRecovery {
					m.hdr.Recovery = nil
				}
			}
		}
	}
	// The stored header holds this attempt's count (§11.8, counted before
	// the test): always written back reset, a PIN-only unlock too.
	m.hadFailures = true
	hdr.Backoff = Backoff{} // a correct PIN resets the backoff (§11.8)
	if p.CancelRecovery && key != nil && hdr.Recovery != nil && !hdr.isRecoveryKey(key.IK) {
		out.CancelledRecoveryID = hdr.Recovery.ID
		hdr.cancelRecovery(now, "recovery.cancelled")
		out.RecoveryCancelled = true
	}
	out.StateSeq = st.StateSeq
	if p.pinOnly {
		if st.ReleaseMove != nil || st.SealedRelease != own.PCR0 {
			m.zeroize()
			return nil, out.fail(CodeWrongRelease, nil)
		}
		return m.resume(ctx, p, out, now)
	}
	return m.releaseRules(ctx, p, key, mv, out, now)
}

// releaseRules applies §11.10.4 steps 2-8 and the confirmation and
// abandonment rules to an opened vault.
func (m *Manager) releaseRules(ctx context.Context, p AltUnlockParams, key *UnlockKey, mv *ManifestView, out *AltUnlockOutcome, now time.Time) (*Manager, *AltUnlockOutcome) {
	own := p.Release
	st := m.st
	pending := st.ReleaseMove
	switch {
	case pending != nil && pending.To == own.PCR0:
		if m.requiredUnreadable && p.Update != nil {
			// §3.3 (owner decision 2026-11-12, GC #8689 a): this release
			// cannot read a part either, so the move is not confirmed; an
			// approved update to a later release still goes on from here.
			if mm, o, moved := m.moveOnUnconfirmed(ctx, p, key, mv, out); moved {
				return mm, o
			}
		}
		// Confirmation at the new release: from this flush on the move is
		// final; then the old header is deleted.
		old := pending.From
		st.ReleaseMove = nil
		st.SealedRelease = own.PCR0
		m.moveDecided = true
		mm, o := m.resume(ctx, p, out, now)
		if o.OK && old != "" && old != own.PCR0 {
			deleteHeader(ctx, p.Store, p.VaultID, old)
		}
		return mm, o
	case st.SealedRelease != own.PCR0:
		// A stale header served to a release the vault has left.
		m.zeroize()
		return nil, out.fail(CodeWrongRelease, ErrRelease)
	case pending != nil:
		if u := p.Update; u != nil && u.To == own.PCR0 && u.ToRelease == own.Number {
			nb, err := u.VerifyApproval(key)
			if err == nil {
				// Abandon the unconfirmed move and run under this release.
				key.Attestation = nb
				target := pending.To
				st.ReleaseMove = nil
				m.moveDecided = true
				out.Update = &UpdateOutcome{To: own.PCR0, Result: UpdateAbandoned}
				mm, o := m.resume(ctx, p, out, now)
				if o.OK {
					deleteHeader(ctx, p.Store, p.VaultID, target)
					o.Events = append(o.Events, lifecycle(p.Options, "moved", p.VaultID, own.PCR0))
				}
				return mm, o
			}
		}
		// Never resume with a pending move: complete it (step 7).
		entry, ok := mv.Lookup(pending.To)
		if !ok || entry.Number != pending.ToRelease {
			m.zeroize()
			return nil, out.fail(CodeManifest, nil)
		}
		return m.completeMove(ctx, p, entry, out)
	}
	u := p.Update
	if u == nil {
		return m.resume(ctx, p, out, now)
	}
	// Step 4: check the update; a refusal still unlocks.
	refuse := func(code string) (*Manager, *AltUnlockOutcome) {
		out.Update = &UpdateOutcome{To: u.To, Result: UpdateRefused, Code: code}
		return m.resume(ctx, p, out, now)
	}
	entry, ok := mv.Lookup(u.To)
	if !ok || entry.Status != "active" || entry.Number != u.ToRelease {
		return refuse(RefuseTarget)
	}
	if u.ToRelease <= own.Number {
		return refuse(RefuseDowngrade)
	}
	nb, err := u.VerifyApproval(key)
	if err != nil {
		return refuse(RefuseApproval)
	}
	key.Attestation = nb
	sealer, rec, err := p.SealerFor(ctx, entry)
	if errors.Is(err, ErrSealKeyNamespace) {
		return refuse(RefuseTarget)
	}
	if err != nil {
		return refuse(RefuseSealKey)
	}
	// §3.3 (owner decision 2026-11-11, GC #8621 a): a part this release
	// cannot read does not hold back an approved move. The move is
	// recorded and sealed for the next release with the part carried
	// unchanged (it was not loaded, so it is written back as stored); no
	// feature runs, nothing is sent, no unlocked. Only resume refuses.
	// Step 6: record the move. From here on the vault does not resume
	// under this release.
	st.ReleaseMove = &ReleaseMove{To: entry.PCR0, ToRelease: entry.Number, From: own.PCR0, ManifestSerial: mv.Serial,
		ApprovedBy: key.DeviceID}
	m.syncUnlockKeysWith(key)
	if err := m.persist(ctx, false); err != nil {
		if errors.Is(err, ErrSplitBrain) {
			return nil, out.fail(CodeRetry, err)
		}
		st.ReleaseMove = nil
		return refuse(RefuseWrite)
	}
	return m.completeMoveWith(ctx, p, entry, sealer, rec, out)
}

// moveOnUnconfirmed takes an approved update from the release a recorded
// move went to, before that release has confirmed it, when a Required
// part does not read here (§3.3, GC #8689 a): the move is recorded again
// for the later release, from the release the vault is still sealed at,
// and the header sealed for it, with the part carried unchanged and the
// header's credential bits as stored. Nothing is confirmed, opened or
// sent. moved is false when the update does not hold (another release,
// not active, not later, an approval that does not verify, no sealer):
// the caller then refuses state_unreadable as before, with nothing
// written. This release's own header is left: an unlock here answers
// wrong_release, and the vault's deletion sweeps it.
func (m *Manager) moveOnUnconfirmed(ctx context.Context, p AltUnlockParams, key *UnlockKey, mv *ManifestView, out *AltUnlockOutcome) (*Manager, *AltUnlockOutcome, bool) {
	own, st, u := p.Release, m.st, p.Update
	pending := st.ReleaseMove
	entry, ok := mv.Lookup(u.To)
	if !ok || entry.Status != "active" || entry.Number != u.ToRelease || u.ToRelease <= own.Number {
		return nil, nil, false
	}
	nb, err := u.VerifyApproval(key)
	if err != nil {
		return nil, nil, false
	}
	sealer, rec, err := p.SealerFor(ctx, entry)
	if err != nil {
		return nil, nil, false
	}
	key.Attestation = nb
	st.ReleaseMove = &ReleaseMove{To: entry.PCR0, ToRelease: entry.Number, From: pending.From, ManifestSerial: mv.Serial,
		ApprovedBy: key.DeviceID}
	m.syncUnlockKeysWith(key)
	if err := m.persist(ctx, false); err != nil {
		if d, ok := sealer.(interface{ Destroy() }); ok {
			d.Destroy()
		}
		if errors.Is(err, ErrSplitBrain) {
			m.zeroize()
			return nil, out.fail(CodeRetry, err), true
		}
		st.ReleaseMove = pending
		mm, o := m.refuseUnreadable(out)
		return mm, o, true
	}
	mm, o := m.completeMoveWith(ctx, p, entry, sealer, rec, out)
	return mm, o, true
}

// completeMove is step 7 for a move recorded earlier.
func (m *Manager) completeMove(ctx context.Context, p AltUnlockParams, entry ReleaseEntry, out *AltUnlockOutcome) (*Manager, *AltUnlockOutcome) {
	sealer, rec, err := p.SealerFor(ctx, entry)
	if err != nil {
		m.zeroize()
		return nil, out.fail(CodeReleaseKey, err)
	}
	// Persist the iOS counter and manifest serial before sealing onward.
	if err := m.writeHeader(ctx); err != nil {
		m.zeroize()
		return nil, out.fail(CodeRetry, err)
	}
	return m.completeMoveWith(ctx, p, entry, sealer, rec, out)
}

// completeMoveWith seals the header to the target release (§11.10.4 step
// 7) and locks without collecting (step 8).
func (m *Manager) completeMoveWith(ctx context.Context, p AltUnlockParams, entry ReleaseEntry, sealer Sealer, rec *SealKeyRecord, out *AltUnlockOutcome) (*Manager, *AltUnlockOutcome) {
	defer m.zeroize()
	if d, ok := sealer.(interface{ Destroy() }); ok {
		defer d.Destroy()
	}
	nh := *m.hdr
	nh.UnlockKeys = append([]UnlockKey(nil), m.hdr.UnlockKeys...)
	nh.HeaderSeq++
	nh.SealedRelease = entry.PCR0
	nh.StateSeq = m.st.StateSeq
	nh.SealKeyVerified = rec
	if out.Serial > nh.ManifestSerial {
		nh.ManifestSerial = out.Serial
	}
	b, err := sealHeader(ctx, sealer, &nh)
	if err != nil {
		return nil, out.fail(CodeRetry, err)
	}
	key := store.HeaderKey(p.VaultID, entry.PCR0)
	_, err = p.Store.Put(ctx, key, b, "")
	if errors.Is(err, store.ErrConflict) {
		// Only admitted enclaves can seal to this key and moves only go
		// forward: an existing object is a leftover of this same move.
		if _, v, gerr := p.Store.Get(ctx, key); gerr == nil {
			_, err = p.Store.Put(ctx, key, b, v)
		}
	}
	if err != nil {
		return nil, out.fail(CodeRetry, err)
	}
	out.OK, out.Code = true, ""
	out.HeaderSeq, out.StateSeq = nh.HeaderSeq, m.st.StateSeq
	out.Update = &UpdateOutcome{To: entry.PCR0, Result: UpdateMoved}
	mv := lifecycle(p.Options, "moved", p.VaultID, entry.PCR0)
	// 0.49.0 (§11.5): a completed move emits no unlocked; its moved event
	// carries the recovery this unlock cancelled, now stored in the
	// header sealed to the target release.
	mv.CancelledRecoveryID = out.cancelledID()
	out.Events = append(out.Events, mv)
	return nil, out
}

func deleteHeader(ctx context.Context, s store.Store, vaultID, release string) {
	key := store.HeaderKey(vaultID, release)
	if !store.ValidKey(key) {
		return
	}
	if _, v, err := s.Get(ctx, key); err == nil {
		_ = s.Delete(ctx, key, v) // conditional; failure is ignored (§11.10.4)
	}
}

// syncUnlockKeysWith makes sure the verified key's updated binding is the
// one written.
func (m *Manager) syncUnlockKeysWith(k *UnlockKey) {
	if k == nil {
		return
	}
	for i := range m.hdr.UnlockKeys {
		if suite.EqualPublic(m.hdr.UnlockKeys[i].IK, k.IK) {
			m.hdr.UnlockKeys[i].Attestation = k.Attestation
		}
	}
}

// refuseUnreadable is §3.3's refusal (0.88.17, owner decision
// 2026-11-11): a feature others call directly could not read its part,
// and the vault is not run half. Answered state_unreadable after the
// release decisions, with nothing written but §11.8's reset of the PIN
// count (resetCount) and nothing sent, no unlocked,
// locked again (the keys wiped); a release that reads it opens it. What
// the unlock had changed in memory goes with the manager, the
// cancellation of a recovery included.
func (m *Manager) refuseUnreadable(out *AltUnlockOutcome) (*Manager, *AltUnlockOutcome) {
	m.zeroize()
	out.RecoveryCancelled, out.CancelledRecoveryID = false, ""
	out.Update = nil
	return nil, out.fail(CodeStateUnreadable, ErrStateUnreadable)
}

// resume starts the vault under this release: keys, sessions, relay
// registration, the device's fresh token, a header write recording the
// reset backoff, counter and manifest serial, and the result fields.
func (m *Manager) resume(ctx context.Context, p AltUnlockParams, out *AltUnlockOutcome, now time.Time) (*Manager, *AltUnlockOutcome) {
	fail := func(code string, err error) (*Manager, *AltUnlockOutcome) {
		m.zeroize()
		return nil, out.fail(code, err)
	}
	if !p.pinOnly {
		rec := m.hdr.SealKeyVerified
		if rec == nil || rec.VerifiedBy != p.Release.PCR0 || rec.KeyARN != out.Release.SealKey {
			if p.OwnKeyCheck == nil {
				return fail(CodeReleaseKey, ErrSealKey)
			}
			r, err := p.OwnKeyCheck(ctx, out.Release)
			if err != nil {
				return fail(CodeReleaseKey, err)
			}
			m.hdr.SealKeyVerified = r
		}
	}
	if m.requiredUnreadable {
		return m.refuseUnreadable(out)
	}
	// The registered phone's no_backup refusal (§11.11.5 step 1) is not
	// for a recovered phone (its recovered invite is in the state): its
	// recovery completed at the open, and this unlock is its lost ok
	// (VAULT-MESSAGING 0.63.2).
	if !p.pinOnly && m.hdr.isRecoveryKey(p.DeviceIK) && m.recoveredInvite(p.DeviceIK) == nil && !(m.hasGate() && m.credentialExists() && m.backupCopy()) {
		// §11.11.5 step 1 (0.16.0): a vault without a backup copy is not
		// recovered. The recovery and its unlock key go (as a cancel), the
		// header is written and the vault locks again before it serves
		// anything; no token, no bundle.
		m.hdr.cancelRecovery(now, "recovery.cancelled")
		if err := m.writeHeader(ctx); err != nil && errors.Is(err, ErrSplitBrain) {
			return nil, out.fail(CodeRetry, err)
		}
		out.HeaderSeq = m.storedHeaderSeq // not the seq of a write that failed
		return fail(CodeNoBackup, ErrRecoveryNoBackup)
	}
	if err := m.loadKeys(); err != nil {
		return fail(CodeMissing, err)
	}
	if err := m.restoreLive(); err != nil {
		return fail(CodeMissing, err)
	}
	m.applyRecovery(now)
	if t := m.st.Transfer; t != nil && t.State == TransferOpen && t.Inbound != "" {
		// Release R (§11.14.10): the new phone's secret was in memory only;
		// a transfer whose hs.init came before the lock starts again.
		m.abortTransfer("locked", now)
	}
	var err error
	m.relay = m.track(p.Relay(m.st.Relay.URL, m.keys.relay))
	if pr := m.st.Relay.Pending; m.relayRotation() && pr != nil {
		// §3.4 "Retrying with the same key": while a relay key is pending
		// the unlock registers no key (after the grace that would make the
		// old mailbox again); Start calls the rotate instead, with the
		// limits last registered.
		if pr.Limits != nil {
			m.limits = normalLimits(*pr.Limits)
		}
	} else if m.limits, err = m.relay.Register(withRetries(ctx)); err != nil { // not shared yet: no lock to hold up
		// The relay's retry_after of a 429 or 5xx (taken as at
		// most 3,600 s, §12.2), so the phone does not ask again
		// into the same refusal: the relay client returns a long
		// one at once instead of waiting it out.
		out.RetryAfter = relayWait(busyRetryAfter(err))
		return fail(CodeRetry, err)
	}
	m.limits = normalLimits(m.limits) // registered or stored (perhaps before the bound): bounded
	// §3.4, §11.14.6 "A lost ok": the recovered phone's bundle names the
	// mailbox the unlock's relay-key attempt made current. Not in an
	// unlock whose answer carries what only an ok reports (a release move
	// confirmed or abandoned, an update refused, a recovery cancelled, a
	// DEK replacement promoted, completed or dropped): Start's attempt
	// covers it, and the phone's next unlock carries the new address.
	if !p.pinOnly && m.recoveredInvite(p.DeviceIK) != nil && !m.moveDecided && out.Update == nil && !out.RecoveryCancelled &&
		m.repl == nil && !m.nextCleared {
		if code, wait, err := m.relayKeyBeforeBundle(ctx); code != "" {
			if m.st == nil {
				return nil, out.fail(code, err) // zeroized (a split brain)
			}
			// The floors the phone keeps from answers (§11.4, §13.2): what the
			// attempt stored, the header only as far as its put is known to
			// have stored it.
			out.RetryAfter = wait
			out.StateSeq, out.HeaderSeq = m.st.StateSeq, m.storedHeaderSeq
			return fail(code, err)
		}
	}
	if !p.pinOnly {
		m.unlockedBy = m.unlockDevice(p.DeviceIK)
		m.syncUnlockKeysWith(findUnlockKey(m.hdr, p.DeviceIK))
		for i := range m.hdr.UnlockKeys {
			if suite.EqualPublic(m.hdr.UnlockKeys[i].IK, p.DeviceIK) {
				out.Token = m.unlockTokens(&m.hdr.UnlockKeys[i], p.DeviceToken, now)
			}
		}
		if out.Token == "" && m.hdr.Next != nil && m.hdr.Next.Reason == ReplaceRecovery {
			// The recovered phone whose unlock finishes the recovery's
			// step 3 is still only in the `next` part (VAULT-MESSAGING
			// 0.63.2): its token as for any lost ok. A transfer's new
			// phone is unchanged.
			if k := findUnlockKey(m.hdr, p.DeviceIK); k != nil {
				out.Token = m.unlockTokens(k, p.DeviceToken, now)
			}
		}
		if inv := m.recoveredInvite(p.DeviceIK); inv != nil {
			// Release R, a lost ok (owner decision of 2026-10-16,
			// §11.14.6): the recovered phone's own unlock, before its
			// first handshake, carries the bundle again; also the unlock
			// that finishes its recovery's step 3 while the record is
			// still registered (0.63.2).
			out.VaultBundle = m.resumeLostOK(inv, now)
		} else if m.hdr.isRecoveryKey(p.DeviceIK) {
			out.VaultBundle = VaultBundle(handshake.Principal{IK: m.keys.ik.Public().(ed25519.PublicKey), KEM: m.keys.kem.Public(), Relay: m.ownAddr()})
			backup := true // 0.16.0: always true here (no_backup refused above)
			out.CredentialBackup = &backup
		}
		if len(p.Account) > 0 {
			m.applyAccount(p.Account, now) // §11.13: with every unlock
		}
		m.pendingUnlinkAtUnlock(now) // release R: the new phone's first unlock from storage (§11.14.10)
		m.retryPendingSucceed(ctx)
		if m.st.AnnouncedRelease != p.Release.PCR0 {
			m.st.AnnouncedRelease = p.Release.PCR0
			m.notifyDevices("sync.event", releaseEvent(p.Release), "", now)
		}
	}
	// Persist: the state (release fields, tokens) and the header (backoff
	// reset, counter, manifest serial) under this release. A PIN-only
	// (development) unlock writes the header only: it always holds this
	// attempt's count (§11.8), to reset.
	var err2 error
	switch {
	case !p.pinOnly:
		err2 = m.persist(ctx, false)
	case m.hadFailures:
		err2 = m.writeHeader(ctx)
	}
	if err := err2; err != nil {
		if errors.Is(err, ErrSplitBrain) {
			return nil, out.fail(CodeRetry, err)
		}
		return fail(CodeRetry, err)
	}
	out.OK, out.Code = true, ""
	out.StateSeq, out.HeaderSeq = m.st.StateSeq, m.hdr.HeaderSeq
	ev := lifecycle(p.Options, "unlocked", p.VaultID, p.Release.PCR0)
	ev.AppKey, ev.AppKeySeq = m.AppKey()
	// 0.49.0 (§11.5): the recovery this unlock cancelled, stored by the
	// flush above (an abandoned move's later moved event does not carry
	// it).
	ev.CancelledRecoveryID = out.cancelledID()
	out.Events = append(out.Events, ev)
	if n := m.pendingNameChange(); n != nil {
		// §11.5 (0.19.0): a still-pending name request again with every
		// unlocked report (the row's seq condition makes it idempotent).
		ne := lifecycle(p.Options, EventAccountName, p.VaultID, p.Release.PCR0)
		ne.Name = n
		out.Events = append(out.Events, ne)
	}
	return m, out
}

// unlockDevice is the device id of the app that unlocks with ik, for
// vault.unlocked (0.23.2, §10.9): the app's device record, as device.list
// lists it. The first app before its enrollment handshake and a recovered
// app before its handshake have none ("").
func (m *Manager) unlockDevice(ik ed25519.PublicKey) string {
	for _, sortedK := range sortedKeys(m.st.Devices) {
		d, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if d.Kind == KindApp && suite.EqualPublic(d.IK, ik) {
			return d.ID
		}
	}
	return ""
}

// unlockTokens handles the tokens of an unlock (§11.4): it stores the
// device's fresh standing token for its mailbox (if valid) and mints the
// standing token for the vault's mailbox that the result carries.
func (m *Manager) unlockTokens(k *UnlockKey, deviceToken string, now time.Time) string {
	var p *Peer
	for _, sortedK := range sortedKeys(m.st.Devices) {
		d, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if suite.EqualPublic(d.IK, k.IK) && d.Kind == KindApp {
			p = d
		}
	}
	if p == nil {
		// The first app before its enrollment handshake: the enrollment
		// binding names its relay key.
		inv := m.st.Invites[m.st.VaultID]
		for _, sortedK := range sortedKeys(m.st.Invites) {
			ri, sortedOK := m.st.Invites[sortedK]
			if !sortedOK {
				continue // removed earlier in this loop
			}
			if ri.CreatedBy == inviteByRecovery && ri.EnrollIK != nil && suite.EqualPublic(ri.EnrollIK, k.IK) {
				inv = ri // the recovered phone before its handshake (§11.14.6)
			}
		}
		if inv == nil || inv.EnrollIK == nil || !suite.EqualPublic(inv.EnrollIK, k.IK) {
			return ""
		}
		p = &Peer{ID: enrollDeviceID, Kind: KindApp, Relay: PeerRelay{PK: inv.EnrollRelayPK}}
	} else if deviceToken != "" {
		if ht, err := m.heldToken(deviceToken, p, TokStanding); err == nil {
			m.offerStanding(p, ht, "unlock", now) // §3.4.1 S2 at the app's unlock token too
		}
	}
	tok, issued, err := m.mintStanding(p, now, nil)
	if err != nil {
		return ""
	}
	m.st.Issued = append(m.st.Issued, issued...)
	m.dirty = true
	return tok
}

func releaseEvent(r Release) json.RawMessage {
	return json.RawMessage(`{"kind":"vault.release","release":"` + r.PCR0 + `","release_number":` + uitoa(r.Number) + `}`)
}

func uitoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// testDroppedStateHook, when set (tests), sees each decoded state an unlock
// or a recovery open refuses, after it is wiped.
var testDroppedStateHook func(*State)

// testRefusedKeysHook, when set (tests), sees the opened keys of each decoded
// state an unlock refuses, after they are wiped.
var testRefusedKeysHook func(*opened)

// dropRefused wipes what an unlock that decoded the state and then refused
// it holds: the DEK, DEK_1 and the unlock key (op.wipe), and the state
// (dropDecoded).
func dropRefused(st *State, op *opened) {
	op.wipe()
	if testRefusedKeysHook != nil {
		testRefusedKeysHook(op)
	}
	dropDecoded(st)
}

// dropDecoded wipes a state an unlock or a recovery open decoded and then
// refused (it never runs): its keys, seeds and stored plaintexts, as zeroize
// does for a running vault's state (State.wipe).
func dropDecoded(st *State) {
	st.wipe()
	if testDroppedStateHook != nil {
		testDroppedStateHook(st)
	}
}
