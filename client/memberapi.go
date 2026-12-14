package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/manifest"
)

// MemberAPI is a client for the member API's vault routes
// (MEMBER-API.md "Vault", VAULT-MESSAGING §11.1): it fetches the instance
// to seal to, posts sealed requests and polls their response slots. The
// API only ever sees opaque envelopes.
type MemberAPI struct {
	// Base is the API origin, e.g. https://vettid.org.
	Base string
	// ManifestURL, if set, is where the release manifest is served
	// (VAULT-RELEASES §3.1: the staging channel's is
	// https://staging.vettid.org/.well-known/vettid/pcr-manifest.json);
	// default: Base + /.well-known/vettid/pcr-manifest.json.
	ManifestURL string
	HTTP        *http.Client
	// Authorize adds the member session to a request (the portal's
	// routes; an app signs instead).
	Authorize func(*http.Request)
	// AppKey, if set, signs every request (X-VettID-App, 0.15.0,
	// §11.12.2) instead of Authorize; Vault names the vault the header
	// carries ("" before enrollment).
	AppKey *ecdsa.PrivateKey
	Vault  func() string
	// Now is the signing clock (default time.Now).
	Now     func() time.Time
	unbound bool // a redeem: the header's vault is empty
	// PollInterval is the slot polling interval (default 600 ms; the API
	// allows 2 polls per second).
	PollInterval time.Duration
}

// APIError is a member API error (§11.9): Code is the spec's code.
type APIError struct {
	Status     int
	Code       string
	Message    string
	Release    string
	RetryAfter int
}

func (e *APIError) Error() string { return fmt.Sprintf("member API %d %s", e.Status, e.Code) }

// EnclaveInfo is GET /api/vault/enclave.
type EnclaveInfo struct {
	InstanceID  string
	Release     string
	Descriptor  []byte
	Attestation []byte
}

// Slot is a response slot (§11.5).
type Slot struct {
	Status   string
	Envelope []byte
	Code     string
}

func (a *MemberAPI) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	var raw []byte
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		raw = b
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.Base, "/")+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case a.AppKey != nil:
		if err := a.signApp(req, raw); err != nil {
			return err
		}
	case a.Authorize != nil:
		a.Authorize(req)
	}
	hc := a.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error      string `json:"error"`
			Code       string `json:"code"`
			Message    string `json:"message"`
			Release    string `json:"release"`
			RetryAfter int    `json:"retry_after"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Code == "" {
			e.Code = e.Error
		}
		return &APIError{Status: resp.StatusCode, Code: e.Code, Message: e.Message, Release: e.Release, RetryAfter: e.RetryAfter}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

func (a *MemberAPI) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// Enclave fetches the instance to seal to (release "" = routed by the
// API; a PCR0 only to abandon an unconfirmed move, §11.10.5).
func (a *MemberAPI) Enclave(ctx context.Context, release string) (*EnclaveInfo, error) {
	p := "/api/vault/enclave"
	if release != "" {
		p += "?release=" + url.QueryEscape(release)
	}
	var r struct {
		InstanceID  string `json:"instance_id"`
		Release     string `json:"release"`
		Descriptor  string `json:"descriptor"`
		Attestation string `json:"attestation"`
	}
	if err := a.do(ctx, http.MethodGet, p, nil, &r); err != nil {
		return nil, err
	}
	d, err1 := base64.StdEncoding.DecodeString(r.Descriptor)
	at, err2 := base64.StdEncoding.DecodeString(r.Attestation)
	if err1 != nil || err2 != nil {
		return nil, errors.New("client: malformed enclave answer")
	}
	return &EnclaveInfo{InstanceID: r.InstanceID, Release: r.Release, Descriptor: d, Attestation: at}, nil
}

// startWaitTotal bounds EnclaveWait (§11.10.5): no wait begins once it
// has passed since the first ask, as in the Android and iPhone apps.
var startWaitTotal = 10 * time.Minute

// EnclaveWait is Enclave retried while the release is starting (503
// release_starting, §11.10.5), for at most startWaitTotal; then the last
// release_starting is returned.
func (a *MemberAPI) EnclaveWait(ctx context.Context, release string) (*EnclaveInfo, error) {
	began := time.Now()
	for {
		e, err := a.Enclave(ctx, release)
		var ae *APIError
		if !errors.As(err, &ae) || ae.Code != "release_starting" || time.Since(began) >= startWaitTotal {
			return e, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(startingWait(ae.RetryAfter)):
		}
	}
}

// startingWait is the wait before asking again while the release starts:
// its retry_after (at least 1 s, at most maxRetryAfter, so it never
// overflows time.Duration), and at most 2 s. §11.10.5 lets an app ask
// again sooner than the retry_after of a release_starting, at most 2 s
// later: the retry_after is the service's guess at the start time, and a
// short poll lets the member in as soon as the release is up.
func startingWait(retryAfter int) time.Duration {
	wait := time.Duration(min(max(retryAfter, 1), maxRetryAfter)) * time.Second
	return min(wait, 2*time.Second)
}

type posted struct {
	VaultID   string `json:"vault_id"`
	RequestID string `json:"request_id"`
}

// Enroll posts a sealed vault.enroll and returns the vault id the API
// assigned.
func (a *MemberAPI) Enroll(ctx context.Context, instanceID string, r *Request) (string, error) {
	var out posted
	err := a.do(ctx, http.MethodPost, "/api/vault/enroll", map[string]string{"request_id": r.RequestID, "instance_id": instanceID,
		"etk_kid": r.ETKKid, "envelope": base64.StdEncoding.EncodeToString(r.Envelope), "manifest_sha256": r.ManifestSHA256}, &out)
	return out.VaultID, err
}

// Unlock posts a sealed vault.unlock.
func (a *MemberAPI) Unlock(ctx context.Context, vaultID, instanceID string, r *Request) error {
	return a.do(ctx, http.MethodPost, "/api/vault/unlock", map[string]string{"vault_id": vaultID, "request_id": r.RequestID,
		"instance_id": instanceID, "etk_kid": r.ETKKid, "envelope": base64.StdEncoding.EncodeToString(r.Envelope),
		"manifest_sha256": r.ManifestSHA256}, nil)
}

// Lock posts a lock request (no envelope). With unlockID (release L,
// MEMBER-API 2.5.0) the lock is bound to that unlock; "" sends an
// unconditional lock.
func (a *MemberAPI) Lock(ctx context.Context, vaultID, requestID, unlockID string) error {
	body := map[string]string{"vault_id": vaultID, "request_id": requestID}
	if unlockID != "" {
		body["unlock_id"] = unlockID
	}
	return a.do(ctx, http.MethodPost, "/api/vault/lock", body, nil)
}

// Poll polls a response slot until it is no longer queued.
func (a *MemberAPI) Poll(ctx context.Context, requestID string) (*Slot, error) {
	iv := a.PollInterval
	if iv == 0 {
		iv = 600 * time.Millisecond
	}
	for {
		var r struct {
			Status   string `json:"status"`
			Envelope string `json:"envelope"`
			Code     string `json:"code"`
		}
		if err := a.do(ctx, http.MethodGet, "/api/vault/requests/"+url.PathEscape(requestID), nil, &r); err != nil {
			return nil, err
		}
		if r.Status != "queued" {
			s := &Slot{Status: r.Status, Code: r.Code}
			if r.Envelope != "" {
				b, err := base64.StdEncoding.DecodeString(r.Envelope)
				if err != nil {
					return nil, errors.New("client: malformed slot envelope")
				}
				s.Envelope = b
			}
			return s, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(iv):
		}
	}
}

// Manifest fetches the served release manifest (ManifestURL, or
// /.well-known/vettid/pcr-manifest.json at Base).
func (a *MemberAPI) Manifest(ctx context.Context) ([]byte, error) {
	u := a.ManifestURL
	if u == "" {
		u = strings.TrimRight(a.Base, "/") + "/.well-known/vettid/pcr-manifest.json"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	hc := a.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &APIError{Status: resp.StatusCode, Code: "manifest_unavailable"}
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// ErrInstanceMismatch is an enclave answer whose descriptor names another
// instance than the API routed to.
var ErrInstanceMismatch = errors.New("client: descriptor names another instance")

// retryable reports whether an alternate-channel attempt should be
// repeated with a fresh descriptor (§11.9).
func retryable(err error, s *Slot) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code == "instance_moved"
	}
	return err == nil && s != nil && (s.Status == "expired" || s.Code == "etk_unknown")
}

// refetchManifest fetches and verifies the served manifest again.
func (a *MemberAPI) refetchManifest(ctx context.Context, d *Device, t Trust) (*manifest.Manifest, error) {
	raw, err := a.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	_, m, err := d.VerifyManifest(raw, t)
	return m, err
}

// maxAttempts bounds re-seals after instance_moved, etk_unknown or expiry.
const maxAttempts = 4

func (a *MemberAPI) enclaveFor(ctx context.Context, release string, m *manifest.Manifest, enroll bool, t Trust) (*EnclaveInfo, *Enclave, error) {
	info, err := a.EnclaveWait(ctx, release)
	if err != nil {
		return nil, nil, err
	}
	e, err := VerifyEnclave(info.Descriptor, info.Attestation, m, enroll, t, time.Now())
	if err != nil {
		return nil, nil, err
	}
	if e.Descriptor.InstanceID != info.InstanceID {
		return nil, nil, ErrInstanceMismatch
	}
	return info, e, nil
}

// EnrollVia enrolls this app through the member API (§11.3): verify the
// manifest and the routed enclave, seal vault.enroll, post it, poll the
// slot and open the result. It returns the vault id the API assigned.
func (d *Device) EnrollVia(ctx context.Context, api *MemberAPI, userGUID, pin string, t Trust, att Attester) (string, *EnrollOutcome, error) {
	if d.isClosed() {
		return "", nil, ErrClosed
	}
	raw, err := api.Manifest(ctx)
	if err != nil {
		return "", nil, err
	}
	_, m, err := d.VerifyManifest(raw, t)
	if err != nil {
		return "", nil, err
	}
	refetched := false
	for attempt := 1; ; attempt++ {
		info, e, err := api.enclaveFor(ctx, "", m, true, t)
		if err != nil {
			return "", nil, err
		}
		req, err := d.BuildEnroll(userGUID, pin, e, m, att)
		if err != nil {
			return "", nil, err
		}
		vid, err := api.Enroll(ctx, info.InstanceID, req)
		var slot *Slot
		if err == nil {
			slot, err = api.Poll(ctx, req.RequestID)
		}
		if retryable(err, slot) && attempt < maxAttempts {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		if slot.Status != "done" || len(slot.Envelope) == 0 {
			return "", nil, fmt.Errorf("client: enrollment not answered (%s %s)", slot.Status, slot.Code)
		}
		r, err := d.OpenEnrollResult(slot.Envelope, req.RequestID)
		if err != nil {
			return "", nil, err
		}
		if !r.OK && r.Code == "manifest" && !refetched {
			// The host had no document for this manifest (or a stale
			// one): refetch it and retry once (§11.5, 0.10.0).
			refetched = true
			if m, err = api.refetchManifest(ctx, d, t); err != nil {
				return "", nil, err
			}
			continue
		}
		return vid, &EnrollOutcome{OK: r.OK, Code: r.Code, InstanceID: info.InstanceID}, nil
	}
}

// EnrollOutcome is the opened vault.enroll.result.
type EnrollOutcome struct {
	OK         bool
	Code       string
	InstanceID string
}

// UnlockOutcome is the opened vault.unlock.result and where it ran.
type UnlockOutcome struct {
	OK             bool
	Code           string
	StateSeq       uint64
	HeaderSeq      uint64
	ReleaseNumber  uint64
	ReleaseStatus  string
	Update         string // moved, abandoned, refused, ""
	UpdateCode     string
	InstanceID     string
	ReleaseChanged bool
	// CredentialBackup: the recovered app's unlock carries the vault's
	// credential.backup setting (§11.11.5 step 1, 0.10.6); nil otherwise.
	CredentialBackup *bool
}

// UnlockVia unlocks the vault through the member API (§11.4). release is
// "" (routed by the API) or a PCR0 (abandoning an unconfirmed move).
func (d *Device) UnlockVia(ctx context.Context, api *MemberAPI, userGUID, pin string, t Trust, att Attester, o UnlockOptions, release string) (*UnlockOutcome, error) {
	if d.isClosed() {
		return nil, ErrClosed
	}
	raw, err := api.Manifest(ctx)
	if err != nil {
		return nil, err
	}
	_, m, err := d.VerifyManifest(raw, t)
	if err != nil {
		return nil, err
	}
	refetched := false
	for attempt := 1; ; attempt++ {
		info, e, err := api.enclaveFor(ctx, release, m, false, t)
		if err != nil {
			return nil, err
		}
		req, err := d.BuildUnlock(userGUID, pin, e, m, att, o)
		if err != nil {
			return nil, err
		}
		err = api.Unlock(ctx, d.VaultID(), info.InstanceID, req)
		var slot *Slot
		if err == nil {
			slot, err = api.Poll(ctx, req.RequestID)
		}
		if retryable(err, slot) && attempt < maxAttempts {
			continue
		}
		if err != nil {
			return nil, err
		}
		if slot.Status != "done" || len(slot.Envelope) == 0 {
			return nil, fmt.Errorf("client: unlock not answered (%s %s)", slot.Status, slot.Code)
		}
		r, err := d.OpenUnlockResult(slot.Envelope)
		if err != nil {
			return nil, err
		}
		if !r.OK && r.Code == "manifest" && !refetched {
			refetched = true // as in EnrollVia: refetch and retry once
			if m, err = api.refetchManifest(ctx, d, t); err != nil {
				return nil, err
			}
			continue
		}
		out := &UnlockOutcome{OK: r.OK, Code: r.Code, StateSeq: r.StateSeq, HeaderSeq: r.HeaderSeq, ReleaseNumber: r.ReleaseNumber,
			ReleaseStatus: r.ReleaseStatus, InstanceID: info.InstanceID, ReleaseChanged: req.ReleaseChanged, CredentialBackup: r.CredentialBackup}
		if r.Update != nil {
			out.Update, out.UpdateCode = r.Update.Result, r.Update.Code
		}
		return out, nil
	}
}

// RecoveryRegister posts a sealed vault.recovery.register (§11.11.3,
// MEMBER-API "Vault recovery").
func (a *MemberAPI) RecoveryRegister(ctx context.Context, vaultID, instanceID string, r *Request) error {
	return a.do(ctx, http.MethodPost, "/api/vault/recovery/register", map[string]string{"vault_id": vaultID, "request_id": r.RequestID,
		"instance_id": instanceID, "etk_kid": r.ETKKid, "envelope": base64.StdEncoding.EncodeToString(r.Envelope)}, nil)
}

// RecoveryOpen posts a sealed recovery open (MEMBER-API 2.7.0, release R).
func (a *MemberAPI) RecoveryOpen(ctx context.Context, vaultID, instanceID string, r *Request) error {
	return a.do(ctx, http.MethodPost, "/api/vault/recovery/open", map[string]string{"vault_id": vaultID, "request_id": r.RequestID,
		"instance_id": instanceID, "etk_kid": r.ETKKid, "envelope": base64.StdEncoding.EncodeToString(r.Envelope),
		"manifest_sha256": r.ManifestSHA256}, nil)
}

// RecoveryOpenVia sends vault.recovery.open through the member API
// (release R, §11.14.6) and opens the result; on ok the phone then runs
// its first handshake (CompleteRecoveryHandshake).
func (d *Device) RecoveryOpenVia(ctx context.Context, api *MemberAPI, userGUID, pin, password string, t Trust, att Attester) (*altchan.RecoveryOpenResult, *Slot, error) {
	if d.isClosed() {
		return nil, nil, ErrClosed
	}
	raw, err := api.Manifest(ctx)
	if err != nil {
		return nil, nil, err
	}
	_, m, err := d.VerifyManifest(raw, t)
	if err != nil {
		return nil, nil, err
	}
	info, e, err := api.enclaveFor(ctx, "", m, false, t)
	if err != nil {
		return nil, nil, err
	}
	req, err := d.BuildRecoveryOpen(userGUID, pin, password, e, m, att)
	if err != nil {
		return nil, nil, err
	}
	if err := api.RecoveryOpen(ctx, d.VaultID(), info.InstanceID, req); err != nil {
		return nil, nil, err
	}
	slot, err := api.Poll(ctx, req.RequestID)
	if err != nil {
		return nil, nil, err
	}
	if slot.Status != "done" || len(slot.Envelope) == 0 {
		return nil, slot, fmt.Errorf("client: recovery open not answered (%s %s)", slot.Status, slot.Code)
	}
	r, err := d.OpenRecoveryOpenResult(slot.Envelope)
	return r, slot, err
}

// RecoveryRegisterVia registers this new app with the recovery code from
// the portal's QR through the member API (§11.11.3): verify the manifest
// and the routed enclave, seal the request, post it, poll the slot and
// open the result. The slot is returned too: its code is
// recovery_registered when the enclave said so in the clear (0.10.6),
// which the app ignores (it reads the sealed result).
func (d *Device) RecoveryRegisterVia(ctx context.Context, api *MemberAPI, userGUID string, qr *altchan.RecoveryCode, t Trust, att Attester) (*altchan.RecoveryResult, *Slot, error) {
	if d.isClosed() {
		return nil, nil, ErrClosed
	}
	raw, err := api.Manifest(ctx)
	if err != nil {
		return nil, nil, err
	}
	_, m, err := d.VerifyManifest(raw, t)
	if err != nil {
		return nil, nil, err
	}
	for attempt := 1; ; attempt++ {
		info, e, err := api.enclaveFor(ctx, "", m, false, t)
		if err != nil {
			return nil, nil, err
		}
		req, err := d.BuildRecoveryRegister(userGUID, qr, e, att)
		if err != nil {
			return nil, nil, err
		}
		err = api.RecoveryRegister(ctx, qr.VaultID, info.InstanceID, req)
		var slot *Slot
		if err == nil {
			slot, err = api.Poll(ctx, req.RequestID)
		}
		if retryable(err, slot) && attempt < maxAttempts {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if slot.Status != "done" || len(slot.Envelope) == 0 {
			return nil, slot, fmt.Errorf("client: recovery register not answered (%s %s)", slot.Status, slot.Code)
		}
		r, err := d.OpenRecoveryResult(slot.Envelope)
		return r, slot, err
	}
}

// LockVia asks the member API to lock the vault and waits for the slot:
// bound to this device's unlock when the vault announced its unlock_id
// (release L), unconditional otherwise. The slot's code (release L) says
// what the lock did: locked, not_running or stale.
func (d *Device) LockVia(ctx context.Context, api *MemberAPI) (*Slot, error) {
	if d.isClosed() {
		return nil, ErrClosed
	}
	rid, err := envelope.NewULID(time.Now())
	if err != nil {
		return nil, err
	}
	if err := api.Lock(ctx, d.VaultID(), rid, d.UnlockID()); err != nil {
		return nil, err
	}
	return api.Poll(ctx, rid)
}

// APICode returns the member API error code of err ("" if it is not one).
func APICode(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}
