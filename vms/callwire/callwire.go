// Package callwire is the wire crypto of call signalling (VAULT-MESSAGING
// §10.10, CALLING-SERVICE §6, §7): the per-call media key agreed between
// the two owner devices of a call through a hybrid KEM (MLKEM768X25519,
// suite 2), and the vault-signed ICE configuration.
//
// The media key never passes through a vault in the clear: the caller's
// device generates the ephemeral KEM key and keeps its private half, the
// answering device encapsulates to it, and the vaults only relay `ek` and
// `enc` inside their E2E sessions.
package callwire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Labels and sizes (§10.10).
const (
	LabelCall    = "vettid/vms/2/call"
	LabelCallKey = "vettid/vms/2/call-key"
	LabelICE     = "vettid/vms/2/ice"
	MediaSalt    = "vettid-call-v1"
	EKSize       = 1216
	EncSize      = 1120
	KeySize      = 32
	// ICE configuration limits.
	MaxICEServers   = 8
	MaxURLs         = 4
	MaxURL          = 512
	MaxICEField     = 512
	MaxICEConfig    = 8192
	ICEConfigFormat = 1
)

// Errors.
var (
	ErrCall      = errors.New("callwire: invalid call key material")
	ErrICEConfig = errors.New("callwire: invalid ICE configuration")
	ErrICESig    = errors.New("callwire: ICE configuration signature invalid")
	ErrICEStale  = errors.New("callwire: ICE configuration expired or for another call")
)

func callInfo(callID string) string { return LabelCall + callID }

// NewOfferKey generates the caller device's ephemeral call KEM key. Its
// public half (`ek`, 1,216 bytes) goes in call.start / call.offer.
func NewOfferKey() (*suite.PrivateKey, error) { return suite.GeneratePrivateKey() }

// mediaKey is k_call from the exporter secret K; info is call_id, and in
// form 2 (0.88.16) call_id || caller_ik || callee_ik.
func mediaKey(k []byte, info string) ([]byte, error) {
	out, err := hkdf.Key(sha256.New, k, []byte(MediaSalt), info, KeySize)
	suite.Wipe(k)
	if err != nil {
		return nil, ErrCall
	}
	return out, nil
}

// Answer is run by the answering device: it encapsulates to the caller's
// ek, bound to call_id, and returns `enc` (for call.answer) and k_call.
//
//	(enc, ctx) = SetupBaseS(ek, info = "vettid/vms/2/call" || call_id)
//	K          = ctx.Export("vettid/vms/2/call-key", 32)
//	k_call     = HKDF-SHA-256(ikm = K, salt = "vettid-call-v1", info = call_id, L = 32)
func Answer(ek []byte, callID string) (enc, kCall []byte, err error) {
	return answer(ek, callID, callID)
}

// Answer2 is Answer for a form 2 call (VAULT-MESSAGING 0.88.16): k_call is
// bound to both members' vault identity keys,
//
//	k_call = HKDF-SHA-256(ikm = K, salt = "vettid-call-v1", info = call_id || caller_ik || callee_ik, L = 32)
//
// so the two sides of a call passed on by a third vault derive different
// keys.
func Answer2(ek []byte, callID string, p Parties) (enc, kCall []byte, err error) {
	if !p.Valid() {
		return nil, nil, ErrCall
	}
	return answer(ek, callID, partiesInfo(callID, p))
}

func partiesInfo(callID string, p Parties) string {
	return callID + string(p.Caller) + string(p.Callee)
}

func answer(ek []byte, callID, info string) (enc, kCall []byte, err error) {
	if len(ek) != EKSize || callID == "" {
		return nil, nil, ErrCall
	}
	pk, err := suite.ParsePublicKey(ek)
	if err != nil {
		return nil, nil, ErrCall
	}
	enc, ctx, err := suite.SetupSender(pk, callInfo(callID))
	if err != nil {
		return nil, nil, ErrCall
	}
	k, err := ctx.Export(LabelCallKey, KeySize)
	if err != nil {
		return nil, nil, ErrCall
	}
	kCall, err = mediaKey(k, info)
	if err != nil {
		return nil, nil, err
	}
	return enc, kCall, nil
}

// Accept is run by the calling device on the answer's `enc`; it returns
// the same k_call.
func Accept(sk *suite.PrivateKey, enc []byte, callID string) ([]byte, error) {
	return accept(sk, enc, callID, callID)
}

// Accept2 is Accept for a form 2 call: the k_call of Answer2.
func Accept2(sk *suite.PrivateKey, enc []byte, callID string, p Parties) ([]byte, error) {
	if !p.Valid() {
		return nil, ErrCall
	}
	return accept(sk, enc, callID, partiesInfo(callID, p))
}

func accept(sk *suite.PrivateKey, enc []byte, callID, info string) ([]byte, error) {
	if sk == nil || len(enc) != EncSize || callID == "" {
		return nil, ErrCall
	}
	r, err := suite.SetupRecipient(enc, sk, callInfo(callID))
	if err != nil {
		return nil, ErrCall
	}
	k, err := r.Export(LabelCallKey, KeySize)
	if err != nil {
		return nil, ErrCall
	}
	return mediaKey(k, info)
}

// ICEServer is one entry of an ICE configuration (CALLING-SERVICE §6).
type ICEServer struct {
	URLs       []string
	Username   string
	Credential string
}

// ICEConfig is the vault-signed ICE configuration of one call.
type ICEConfig struct {
	CallID  string
	Exp     time.Time // whole seconds
	Servers []ICEServer
}

// ValidURL reports whether u may stand in an ICE configuration: a stun:, stuns:, turn: or turns: URL of at most
// MaxURL bytes with no spaces or control characters (VAULT-MESSAGING §10.10). The calling service's answer is held
// to the same rule (vms/callswire).
func ValidURL(u string) bool { return validURL(u) }

// ValidField reports whether s may be an ICE server's username or credential: at most MaxICEField bytes, no
// control characters (an empty one is absent).
func ValidField(s string) bool { return validField(s) }

func validURL(u string) bool {
	if u == "" || len(u) > MaxURL {
		return false
	}
	for i := 0; i < len(u); i++ {
		if u[i] <= 0x20 || u[i] >= 0x7f {
			return false
		}
	}
	for _, s := range []string{"stun:", "stuns:", "turn:", "turns:"} {
		if strings.HasPrefix(u, s) && len(u) > len(s) {
			return true
		}
	}
	return false
}

// validField refuses C0 controls and DEL only; C1 controls (U+0080-U+009F, as UTF-8) pass, as they always have for
// ICE fields: the field is opaque to the vault and to the device.
func validField(s string) bool {
	if len(s) > MaxICEField {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func (c *ICEConfig) validate() error {
	if c.CallID == "" || len(c.CallID) > 64 || c.Exp.IsZero() || len(c.Servers) > MaxICEServers {
		return ErrICEConfig
	}
	for _, s := range c.Servers {
		if len(s.URLs) == 0 || len(s.URLs) > MaxURLs || !validField(s.Username) || !validField(s.Credential) ||
			(s.Username == "") != (s.Credential == "") {
			return ErrICEConfig
		}
		for _, u := range s.URLs {
			if !validURL(u) {
				return ErrICEConfig
			}
		}
	}
	return nil
}

// Marshal returns the configuration's canonical JSON bytes:
//
//	{"v":1,"call_id":"…","exp":<unix>,"ice_servers":[{"urls":[…],"username":"…","credential":"…"}]}
//
// (username and credential only when set). These exact bytes are signed.
func (c *ICEConfig) Marshal() ([]byte, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	arr := []byte{'['}
	for i, s := range c.Servers {
		if i > 0 {
			arr = append(arr, ',')
		}
		urls := []byte{'['}
		for j, u := range s.URLs {
			if j > 0 {
				urls = append(urls, ',')
			}
			urls = append(urls, strictjson.MarshalString(u)...)
		}
		b := strictjson.NewBuilder().Raw("urls", append(urls, ']'))
		if s.Username != "" {
			b.String("username", s.Username).String("credential", s.Credential)
		}
		arr = append(arr, b.Bytes()...)
	}
	return strictjson.NewBuilder().Uint("v", ICEConfigFormat).String("call_id", c.CallID).Uint("exp", uint64(c.Exp.Unix())).
		Raw("ice_servers", append(arr, ']')).Bytes(), nil
}

// ParseICEConfig parses configuration bytes strictly; they must be in
// canonical form (Marshal of the result returns the same bytes).
func ParseICEConfig(b []byte) (*ICEConfig, error) {
	if len(b) > MaxICEConfig {
		return nil, ErrICEConfig
	}
	o, err := strictjson.ParseObject(b)
	if err != nil {
		return nil, ErrICEConfig
	}
	if v, err := o.Uint("v", ICEConfigFormat, ICEConfigFormat); err != nil || v != ICEConfigFormat {
		return nil, ErrICEConfig
	}
	c := &ICEConfig{}
	if c.CallID, err = o.String("call_id"); err != nil {
		return nil, ErrICEConfig
	}
	exp, err := o.Uint("exp", 1, 1<<40)
	if err != nil {
		return nil, ErrICEConfig
	}
	c.Exp = time.Unix(int64(exp), 0).UTC()
	arr, err := o.Array("ice_servers")
	if err != nil || len(arr) > MaxICEServers {
		return nil, ErrICEConfig
	}
	for _, raw := range arr {
		so, err := strictjson.AsObject(raw)
		if err != nil {
			return nil, ErrICEConfig
		}
		var s ICEServer
		urls, err := so.Array("urls")
		if err != nil || len(urls) > MaxURLs {
			return nil, ErrICEConfig
		}
		for _, u := range urls {
			us, err := strictjson.AsString(u)
			if err != nil {
				return nil, ErrICEConfig
			}
			s.URLs = append(s.URLs, us)
		}
		if s.Username, _, err = so.OptString("username"); err != nil {
			return nil, ErrICEConfig
		}
		if s.Credential, _, err = so.OptString("credential"); err != nil {
			return nil, ErrICEConfig
		}
		c.Servers = append(c.Servers, s)
	}
	canon, err := c.Marshal()
	if err != nil || !suite.Equal(canon, b) {
		return nil, ErrICEConfig
	}
	return c, nil
}

// SignICE signs configuration bytes with the vault's identity key:
// sig = Ed25519(ik, "vettid/vms/2/ice" || config).
func SignICE(ik ed25519.PrivateKey, config []byte) ([]byte, error) {
	return suite.Sign(ik, LabelICE, config)
}

// VerifyICE is run by an owner device: the signature by its vault's ik,
// the strict format, the call id and the expiry.
func VerifyICE(vaultIK ed25519.PublicKey, config, sig []byte, callID string, now time.Time) (*ICEConfig, error) {
	if err := suite.Verify(vaultIK, LabelICE, config, sig); err != nil {
		return nil, ErrICESig
	}
	c, err := ParseICEConfig(config)
	if err != nil {
		return nil, err
	}
	if c.CallID != callID || !now.Before(c.Exp) {
		return nil, ErrICEStale
	}
	return c, nil
}

// Key-exchange shares (§10.10). The device that makes a share (the
// caller's `ek`, the answerer's `enc`) signs it with its identity key; its
// own vault checks that signature against the paired device record and
// vouches for it to the peer vault; the peer vault and the peer device
// check both. Nobody but the members' own vaults can swap a share
// unnoticed.
const (
	LabelShare = "vettid/vms/2/call-share"
	LabelVouch = "vettid/vms/2/call-vouch"
	RoleOffer  = "offer"
	RoleAnswer = "answer"
)

// ErrShare is a share whose signatures do not verify.
var ErrShare = errors.New("callwire: key-exchange share signature invalid")

// ShareMessage is the signed bytes of a share:
//
//	role || 0x00 || call_id || 0x00 || media || 0x00 || share
//
// role is "offer" (share = ek, media = "audio" or "video") or "answer"
// (share = enc, media = "").
func ShareMessage(role, callID, media string, share []byte) []byte {
	m := make([]byte, 0, len(role)+len(callID)+len(media)+3+len(share))
	m = append(append(m, role...), 0)
	m = append(append(m, callID...), 0)
	m = append(append(m, media...), 0)
	return append(m, share...)
}

// SignShare is the device's signature: Ed25519(device ik, "vettid/vms/2/call-share" || m).
func SignShare(deviceIK ed25519.PrivateKey, m []byte) ([]byte, error) {
	return suite.Sign(deviceIK, LabelShare, m)
}

// VouchMessage is what the device's vault signs: device_ik (32) || m.
func VouchMessage(deviceIK ed25519.PublicKey, m []byte) []byte {
	return append(append([]byte(nil), deviceIK...), m...)
}

// VerifyShare checks a vouched share: the device's signature under
// deviceIK and its vault's signature (Ed25519(vault ik,
// "vettid/vms/2/call-vouch" || device_ik || m)) under vaultIK.
func VerifyShare(vaultIK, deviceIK ed25519.PublicKey, m, deviceSig, vaultSig []byte) error {
	if suite.Verify(deviceIK, LabelShare, m, deviceSig) != nil ||
		suite.Verify(vaultIK, LabelVouch, VouchMessage(deviceIK, m), vaultSig) != nil {
		return ErrShare
	}
	return nil
}

// ValidShareMessage reports whether m is exactly a share's signed bytes,
// form 1 (ShareMessage) or (C2) form 2 (OfferMessage2, AnswerMessage2):
// a known role, a call_id, the role's media, in form 2 the canonical
// lists, and a share of its size; or (0.98.0) an update's mu
// (UpdateMessage). It is what a vault agrees to vouch for.
func ValidShareMessage(m []byte) bool {
	role, rest, ok := bytes.Cut(m, []byte{0})
	if !ok {
		return false
	}
	var n, size int
	switch string(role) {
	case RoleUpdateOffer, RoleUpdateAnswer:
		_, ok := updateParties(m)
		return ok
	case RoleOffer, RoleAnswer:
		n = 2
	case RoleOffer2:
		n = 3
	case RoleAnswer2:
		n = 4
	default:
		return false
	}
	if role[0] == 'o' {
		size = EKSize
	} else {
		size = EncSize
	}
	f := make([]string, n)
	for i := range f {
		var v []byte
		if v, rest, ok = bytes.Cut(rest, []byte{0}); !ok {
			return false
		}
		f[i] = string(v)
	}
	if n > 2 {
		size += 2 * ed25519.PublicKeySize // (0.88.16) caller_ik || callee_ik before the share
	}
	if !envelope.ValidULID(f[0]) || len(rest) != size {
		return false
	}
	if role[0] == 'o' {
		if f[1] != "audio" && f[1] != "video" {
			return false
		}
	} else if f[1] != "" {
		return false
	}
	switch string(role) {
	case RoleOffer2:
		return canonicalList(f[2])
	case RoleAnswer2:
		_, ok := canonicalSuite(f[2]) // never 0: no leading zero
		return ok && canonicalList(f[3])
	}
	return true
}

// VouchingParty is the vault identity key a well-formed form 2 message
// names for the side whose vault vouches for it: the caller in an offer,
// the callee in an answer (0.88.16). A vault vouches only for a form 2
// message that names its own key there. Nil for form 1 or a malformed
// message.
func VouchingParty(m []byte) ed25519.PublicKey {
	if !ValidShareMessage(m) {
		return nil
	}
	role, _, _ := bytes.Cut(m, []byte{0})
	var share int
	switch string(role) {
	case RoleOffer2:
		share = EKSize
	case RoleAnswer2:
		share = EncSize
	default:
		return nil
	}
	end := len(m) - share // caller_ik || callee_ik end here
	if string(role) == RoleOffer2 {
		return ed25519.PublicKey(bytes.Clone(m[end-2*ed25519.PublicKeySize : end-ed25519.PublicKeySize]))
	}
	return ed25519.PublicKey(bytes.Clone(m[end-ed25519.PublicKeySize : end]))
}

// canonicalSuite reads a suite number written as list(x) writes it:
// decimal, no sign or leading zero, 1–MaxSuite.
func canonicalSuite(s string) (int, bool) {
	if s == "" || len(s) > 5 || s[0] == '0' {
		return 0, false
	}
	n := 0
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= MaxSuite
}

// canonicalList reports whether s is list(x) of a valid suites list.
func canonicalList(s string) bool {
	parts := strings.Split(s, " ")
	list := make([]int, len(parts))
	for i, p := range parts {
		n, ok := canonicalSuite(p)
		if !ok {
			return false
		}
		list[i] = n
	}
	return ValidSuites(list) == nil
}

// VerifyDeviceShare checks only the device's signature (what the device's
// own vault does before vouching).
func VerifyDeviceShare(deviceIK ed25519.PublicKey, m, deviceSig []byte) error {
	if suite.Verify(deviceIK, LabelShare, m, deviceSig) != nil {
		return ErrShare
	}
	return nil
}
