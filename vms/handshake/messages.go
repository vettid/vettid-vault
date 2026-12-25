package handshake

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Inner `type` values of the handshake messages (§10).
const (
	TypeInit = "hs.init"
	TypeResp = "hs.resp"
	TypeFin  = "hs.fin"
	// TypeConfirm (0.86.0, §6.3.1) is the responder's confirmation of a
	// rekey or reconnect: body {}, session mode under the new epoch,
	// durable, not a request.
	TypeConfirm = "hs.confirm"
)

// CapConfirm is the capability name a side that implements §6.3.1
// advertises (0.86.0, "Deployment").
const CapConfirm = "hs_confirm"

// Purpose is the hs.init purpose (§6.2).
type Purpose string

const (
	PurposeApp        Purpose = "app"
	PurposeDesktop    Purpose = "desktop"
	PurposeAgent      Purpose = "agent"
	PurposeConnection Purpose = "connection"
	PurposeRekey      Purpose = "rekey"
	PurposeReconnect  Purpose = "reconnect"
)

// Valid reports whether p is a defined purpose.
func (p Purpose) Valid() bool {
	switch p {
	case PurposeApp, PurposeDesktop, PurposeAgent, PurposeConnection, PurposeRekey, PurposeReconnect:
		return true
	}
	return false
}

// IsPairing reports whether p pairs an owner device or agent (§6.7).
func (p Purpose) IsPairing() bool {
	return p == PurposeApp || p == PurposeDesktop || p == PurposeAgent
}

// HasSAS reports whether a handshake of purpose p has a SAS, and so the
// commitment fields (§6.2, 0.10.3): app, desktop, agent and connection.
// Rekeys and reconnects carry none.
func (p Purpose) HasSAS() bool { return p.IsPairing() || p == PurposeConnection }

// SASNonceSize is the size of n_I and n_R (§6.2).
const SASNonceSize = 32

// Field limits. The spec leaves these open; they bound what a parser keeps.
const (
	MaxCtxLen     = 128
	// MaxTokenLen: a relay's deposit token is about 450 bytes, and at most
	// about 900 with a relay URL of MaxURLLen and every claim
	// (TestMaxTokenLenHoldsARelayToken); 1 KiB leaves room. It bounds what a
	// stranger's request keeps (VAULT-MESSAGING §7.5).
	MaxTokenLen = 1024
	MaxURLLen     = 256
	MaxRotations  = 32
	MaxOpaqueJSON = 16 * 1024 // profile
	MailboxLen    = 26
)

// RelayAddr is a principal's relay address (§6.2 `relay`).
type RelayAddr struct {
	URL     string
	Mailbox string
	PK      ed25519.PublicKey
}

// Principal is the `from` member of hs.init, and the `vault` member of a
// claim bundle.
type Principal struct {
	IK    ed25519.PublicKey
	KEM   *suite.PublicKey
	Relay RelayAddr
}

// Init is the hs.init body (§6.2).
type Init struct {
	Purpose        Purpose
	Ctx            string
	From           Principal
	Eph            *suite.PublicKey
	Token          string // "" when absent (rekey only)
	ReconnectToken string // "" when absent
	Suites         []int
	Profile        json.RawMessage // optional object
	Rotations      []*Rotation     // reconnect, and rekey (0.85.0 S8)
	// RelayLinks (0.90.0 §6.2, §3.4.2 RK8): a reconnect only, deposited
	// with a key earlier than from.relay.pk: the signed relay links from
	// the deposit key up to from.relay.pk. Parsed, not verified
	// (VerifyRelayChain).
	RelayLinks   []*RelayLink
	DeviceAttest *altchan.DeviceAttest // purpose app only (§6.7, §11.7)
	// APIKey is the new app's app key, SPKI DER (0.15.0, §6.2, §11.12):
	// purpose app only; the vault requires it in a transfer's hs.init.
	APIKey []byte
	// UnlockSecret is a transfer's new phone's unlock secret (0.33.0,
	// release R, §6.2, §11.14.10): 32 bytes, purpose app only; the vault
	// keeps it in memory only.
	UnlockSecret []byte
	// SASCommit is SHA-256("vettid/vms/2/sas-commit" || n_I), present
	// exactly for purposes with a SAS (§6.2, §6.3, 0.10.3).
	SASCommit []byte
}

// Resp is the hs.resp body (§6.2).
type Resp struct {
	Token          string
	ReconnectToken string
	Suite          int
	Rotations      []*Rotation
	// SASNonce is n_R, present exactly for purposes with a SAS (0.10.3).
	SASNonce []byte
	Sig      []byte
	// Relay and RelayLinks (0.90.0 §6.2, §3.4.2 RK8): a reconnect's answer
	// deposited with a key earlier than the one it announces: Relay is the
	// announced address, RelayLinks the signed relay links from the
	// deposit key up to Relay.PK. Both present or both absent. Parsed, not
	// verified (VerifyRelayChain).
	Relay      *RelayAddr
	RelayLinks []*RelayLink
}

// Fin is the hs.fin body (§6.2).
type Fin struct {
	Sig []byte
	// SASNonce is n_I, revealed here; present exactly for purposes with
	// a SAS (0.10.3).
	SASNonce []byte
}

// MailboxID derives a relay mailbox id from a relay public key
// (RELAY-PROTOCOL §3.2).
func MailboxID(pk ed25519.PublicKey) string {
	h := sha256.Sum256(pk)
	s := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:]))
	return s[:MailboxLen]
}

// ValidateRelayAddr checks a relay address: an absolute https base URL
// (http only for loopback hosts, for development), with no user info,
// query or fragment; a 32-byte relay key; and a mailbox id equal to the one
// derived from that key.
func ValidateRelayAddr(a RelayAddr) error {
	if len(a.PK) != ed25519.PublicKeySize {
		return ErrBody
	}
	if a.Mailbox != MailboxID(a.PK) {
		return ErrBody
	}
	return ValidateRelayURL(a.URL)
}

// ValidateRelayURL checks a relay base URL (see ValidateRelayAddr).
func ValidateRelayURL(s string) error {
	if len(s) == 0 || len(s) > MaxURLLen {
		return ErrBody
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.Host == "" {
		return ErrBody
	}
	if strings.ContainsAny(s, " \t\r\n") || u.ForceQuery {
		return ErrBody
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); !(h == "localhost" || (ip != nil && ip.IsLoopback())) {
			return ErrBody
		}
	default:
		return ErrBody
	}
	return nil
}

// ValidToken checks the shape of a PASETO v4.public deposit token. The
// signature is not verified here: a token is checked by the relay that
// accepts deposits under it.
func ValidToken(s string) bool {
	const prefix = "v4.public."
	if len(s) <= len(prefix) || len(s) > MaxTokenLen || !strings.HasPrefix(s, prefix) {
		return false
	}
	for i := len(prefix); i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func validCtx(s string) bool {
	if len(s) == 0 || len(s) > MaxCtxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// tokenRules gives, per purpose, whether token and reconnect_token are
// required (1), optional (0) or forbidden (-1), in hs.init and hs.resp.
//
//   - Pairing (app/desktop/agent): a token is required; reconnect tokens
//     are for connections only (§6.6), so forbidden.
//   - connection: a request token is required; the reconnect token
//     follows in connection.approved, so it is forbidden here (0.10.3).
//   - reconnect: both required (§6.6: "delivered in hs.init, hs.resp").
//   - rekey: both optional (existing tokens stay valid).
func tokenRules(p Purpose) (token, reconnect int) {
	switch p {
	case PurposeApp, PurposeDesktop, PurposeAgent, PurposeConnection:
		return 1, -1
	case PurposeReconnect:
		return 1, 1
	default:
		return 0, 0
	}
}

// checkSASField applies the commitment rule of §6.2: a 32-byte value
// exactly for purposes with a SAS, absent otherwise.
func checkSASField(p Purpose, v []byte) error {
	if p.HasSAS() != (v != nil) || v != nil && len(v) != SASNonceSize {
		return ErrBody
	}
	return nil
}

func optSASField(o strictjson.Object, name string) ([]byte, error) {
	if !o.Has(name) {
		return nil, nil
	}
	b, err := o.Base64(name, SASNonceSize)
	if err != nil {
		return nil, ErrBody
	}
	return b, nil
}

func checkTokenRule(rule int, v string) error {
	switch {
	case v == "" && rule == 1:
		return ErrBody
	case v != "" && rule == -1:
		return ErrBody
	case v != "" && !ValidToken(v):
		return ErrBody
	}
	return nil
}

func marshalRelay(a RelayAddr) []byte {
	return strictjson.NewBuilder().
		String("url", a.URL).
		String("mailbox", a.Mailbox).
		Base64("pk", a.PK).
		Bytes()
}

// MarshalPrincipal encodes {ik, kem, relay}.
func MarshalPrincipal(p Principal) []byte {
	return strictjson.NewBuilder().
		Base64("ik", p.IK).
		Base64("kem", p.KEM.Bytes()).
		Raw("relay", marshalRelay(p.Relay)).
		Bytes()
}

// ParsePrincipal parses and validates {ik, kem, relay}.
func ParsePrincipal(o strictjson.Object) (Principal, error) {
	var p Principal
	ik, err := o.Base64("ik", ed25519.PublicKeySize)
	if err != nil {
		return p, ErrBody
	}
	ek, err := o.Base64("kem", suite.EKSize)
	if err != nil {
		return p, ErrBody
	}
	kem, err := suite.ParsePublicKey(ek)
	if err != nil {
		return p, ErrBody
	}
	ro, err := o.Object("relay")
	if err != nil {
		return p, ErrBody
	}
	r, err := ParseRelayAddr(ro)
	if err != nil {
		return p, err
	}
	return Principal{IK: ik, KEM: kem, Relay: r}, nil
}

// ParseRelayAddr parses and validates a relay address {url, mailbox, pk}
// (ValidateRelayAddr).
func ParseRelayAddr(ro strictjson.Object) (RelayAddr, error) {
	var r RelayAddr
	var err error
	if r.URL, err = ro.String("url"); err != nil {
		return r, ErrBody
	}
	if r.Mailbox, err = ro.String("mailbox"); err != nil {
		return r, ErrBody
	}
	if r.PK, err = ro.Base64("pk", ed25519.PublicKeySize); err != nil {
		return r, ErrBody
	}
	if err := ValidateRelayAddr(r); err != nil {
		return r, err
	}
	return r, nil
}

// MarshalRelayAddr encodes {url, mailbox, pk}.
func MarshalRelayAddr(a RelayAddr) []byte { return marshalRelay(a) }

// parseRelayLinks parses an optional relay_links array (§6.2). A link's
// form failure comes back as errors.Join(ErrBody, ErrRelayLink); the
// callers hold it until the rest of the message is known to be well
// formed (malformed wins over relay_unlinked).
func parseRelayLinks(o strictjson.Object) ([]*RelayLink, bool, error) {
	arr, present, err := o.OptArray("relay_links")
	if err != nil {
		return nil, present, ErrBody
	}
	if !present {
		return nil, false, nil
	}
	ls, err := ParseRelayLinks(arr)
	if err != nil {
		// a link-level failure (v, suite, 0 or more than 32 links) stays
		// ErrRelayLink (relay_unlinked) inside the malformed body; both are
		// fixed sentinels (§13.6: no input data in errors)
		return nil, true, errors.Join(ErrBody, ErrRelayLink)
	}
	return ls, true, nil
}

// lastNew is the new key of a chain's last link.
func lastNew(ls []*RelayLink) ed25519.PublicKey { return ls[len(ls)-1].New }

func validatePrincipal(p Principal) error {
	if len(p.IK) != ed25519.PublicKeySize || p.KEM == nil {
		return ErrBody
	}
	return ValidateRelayAddr(p.Relay)
}

func marshalRotations(rs []*Rotation) []byte {
	out := []byte{'['}
	for i, r := range rs {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, r.Marshal()...)
	}
	return append(out, ']')
}

func parseRotations(o strictjson.Object) ([]*Rotation, bool, error) {
	arr, present, err := o.OptArray("rotations")
	if err != nil || len(arr) > MaxRotations {
		return nil, present, ErrBody
	}
	var rs []*Rotation
	for _, raw := range arr {
		r, err := ParseRotation(raw)
		if err != nil {
			return nil, present, ErrBody
		}
		rs = append(rs, r)
	}
	return rs, present, nil
}

func optOpaque(o strictjson.Object, name string) (json.RawMessage, bool, error) {
	raw, present, err := o.OptObjectRaw(name)
	if err != nil || len(raw) > MaxOpaqueJSON {
		return nil, present, ErrBody
	}
	if present {
		c, err := strictjson.CompactObject(raw)
		if err != nil {
			return nil, present, ErrBody
		}
		raw = c
	}
	return raw, present, nil
}

// validate applies the field rules of §6.2 that depend on the purpose.
func (in *Init) validate() error {
	if err := in.validateForm(len(in.RelayLinks) > 0); err != nil {
		return err
	}
	return in.checkRelayLinksEnd()
}

// validateForm applies every rule of validate but the relay chain's end;
// linksPresent says relay_links is in the message, parsed or not.
func (in *Init) validateForm(linksPresent bool) error {
	if !in.Purpose.Valid() || !validCtx(in.Ctx) || in.Eph == nil {
		return ErrBody
	}
	if err := validatePrincipal(in.From); err != nil {
		return err
	}
	// The ephemeral key must be fresh: never the initiator's static key.
	if in.Eph.Equal(in.From.KEM) {
		return ErrBody
	}
	tr, rr := tokenRules(in.Purpose)
	if checkTokenRule(tr, in.Token) != nil || checkTokenRule(rr, in.ReconnectToken) != nil {
		return ErrBody
	}
	if err := suite.ValidateOffer(in.Suites); err != nil {
		return err
	}
	if len(in.Profile) > 0 && !(in.Purpose.IsPairing() || in.Purpose == PurposeConnection) {
		return ErrBody
	}
	if len(in.Rotations) > 0 && in.Purpose != PurposeReconnect && in.Purpose != PurposeRekey {
		// 0.85.0 S8: a rekey's hs.init carries the links since the epoch's
		// signer too (release 28 and earlier refuse them).
		return ErrBody
	}
	if len(in.Rotations) > MaxRotations {
		return ErrBody
	}
	if linksPresent && in.Purpose != PurposeReconnect {
		return ErrBody // 0.90.0 §6.2: relay_links in a reconnect only
	}
	if in.DeviceAttest != nil && in.Purpose != PurposeApp {
		return ErrBody
	}
	if in.APIKey != nil {
		if in.Purpose != PurposeApp {
			return ErrBody
		}
		if _, err := altchan.ParseAppKeyDER(in.APIKey); err != nil {
			return ErrBody
		}
	}
	if in.UnlockSecret != nil && (in.Purpose != PurposeApp || len(in.UnlockSecret) != altchan.UnlockSecretSize) {
		return ErrBody
	}
	return checkSASField(in.Purpose, in.SASCommit)
}

// checkRelayLinksEnd: 1 to 32 links, the last link's new the announced
// key, from.relay.pk (0.90.0 §6.2). It runs after every other rule, so
// that relay_unlinked is only for an otherwise well-formed message.
func (in *Init) checkRelayLinksEnd() error {
	if len(in.RelayLinks) == 0 {
		return nil
	}
	if len(in.RelayLinks) > MaxRelayLinks || !suite.EqualPublic(lastNew(in.RelayLinks), in.From.Relay.PK) {
		return errors.Join(ErrBody, ErrRelayLink) // relay_unlinked inside the malformed body
	}
	return nil
}

// wipeBody wipes a handshake body once it is sealed (hs.init, hs.resp,
// hs.fin).
func wipeBody(typ string, b []byte) {
	suite.Wipe(b)
	if testBodyWipedHook != nil {
		testBodyWipedHook(typ, b)
	}
}

// testBodyWipedHook, set only by tests, sees each hs.init and hs.resp body
// once it is wiped.
var testBodyWipedHook func(typ string, body []byte)

// testMarshalHook, set only by tests, sees each hs.init, hs.resp and
// hs.fin body once built: the room reserved for each member (terms),
// the body, and whether its builder outgrew that room (it must not: an
// outgrown buffer leaves a copy of what was written).
var testMarshalHook func(typ string, terms []sizeTerm, body []byte, grew bool)

// sizeTerm is the room a body's builder reserves for one member: at
// least its encoded length, its comma included.
type sizeTerm struct {
	name  string
	bound int
}

func term(name string, valueLen int) sizeTerm {
	return sizeTerm{name, strictjson.MemberSize(name, valueLen)}
}

// sized starts a builder with room for every term, plus 2: the closing
// brace, and the opening one NewBuilder writes (slack).
func sized(terms []sizeTerm) (*strictjson.Builder, int) {
	n := 2
	for _, t := range terms {
		n += t.bound
	}
	b := strictjson.NewBuilder().Grow(n)
	return b, b.Cap()
}

func marshalled(typ string, terms []sizeTerm, b *strictjson.Builder, reserved int) []byte {
	out := b.Bytes()
	if testMarshalHook != nil {
		testMarshalHook(typ, terms, out, b.Cap() != reserved)
	}
	return out
}

// Marshal encodes the hs.init body. It may carry the app key, the unlock
// secret and tokens (§6.2), so it is built in a buffer sized up front: no
// outgrown buffer is left behind with a copy of them. The result is the
// caller's to wipe once it is sealed.
func (in *Init) Marshal() ([]byte, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	// The members that hold no secret, encoded first.
	from := MarshalPrincipal(in.From)
	suites := marshalInts(in.Suites)
	var profile, rotations, links, attest []byte
	if len(in.Profile) > 0 {
		c, err := strictjson.CompactObject(in.Profile)
		if err != nil || len(c) > MaxOpaqueJSON {
			return nil, ErrBody
		}
		profile = c
	}
	if len(in.Rotations) > 0 {
		rotations = marshalRotations(in.Rotations)
	}
	if len(in.RelayLinks) > 0 {
		links = MarshalRelayLinks(in.RelayLinks)
	}
	if in.DeviceAttest != nil {
		c, err := in.DeviceAttest.Marshal()
		if err != nil {
			return nil, ErrBody
		}
		attest = c
	}
	eph := in.Eph.Bytes()
	terms := []sizeTerm{
		term("purpose", strictjson.StringSize(string(in.Purpose))), term("ctx", strictjson.StringSize(in.Ctx)),
		term("from", len(from)), term("eph", strictjson.Base64Size(eph)), term("token", strictjson.StringSize(in.Token)),
		term("reconnect_token", strictjson.StringSize(in.ReconnectToken)), term("suites", len(suites)),
		term("profile", len(profile)), term("rotations", len(rotations)), term("relay_links", len(links)),
		term("device_attest", len(attest)), term("api_key", strictjson.Base64Size(in.APIKey)),
		term("unlock_secret", strictjson.Base64Size(in.UnlockSecret)), term("sas_commit", strictjson.Base64Size(in.SASCommit)),
	}
	b, reserved := sized(terms)
	b.String("purpose", string(in.Purpose)).
		String("ctx", in.Ctx).
		Raw("from", from).
		Base64("eph", eph)
	if in.Token != "" {
		b.String("token", in.Token)
	}
	if in.ReconnectToken != "" {
		b.String("reconnect_token", in.ReconnectToken)
	}
	b.Raw("suites", suites)
	if profile != nil {
		b.Raw("profile", profile)
	}
	if rotations != nil {
		b.Raw("rotations", rotations)
	}
	if links != nil {
		b.Raw("relay_links", links)
	}
	if attest != nil {
		b.Raw("device_attest", attest)
	}
	if in.APIKey != nil {
		b.Base64("api_key", in.APIKey)
	}
	if in.UnlockSecret != nil {
		b.Base64("unlock_secret", in.UnlockSecret)
	}
	if in.SASCommit != nil {
		b.Base64("sas_commit", in.SASCommit)
	}
	return marshalled(TypeInit, terms, b, reserved), nil
}

func marshalInts(v []int) []byte {
	out := []byte{'['}
	for i, s := range v {
		if i > 0 {
			out = append(out, ',')
		}
		out = strconv.AppendInt(out, int64(s), 10)
	}
	return append(out, ']')
}

// Wipe wipes the hs.init's secrets: the app key and the unlock secret (a
// transfer's). A caller that keeps either takes a copy first.
func (in *Init) Wipe() {
	if in == nil {
		return
	}
	suite.Wipe(in.APIKey)
	suite.Wipe(in.UnlockSecret)
	in.APIKey, in.UnlockSecret = nil, nil
}

// testParsedHook, set only by tests, sees each hs.init body ParseInit
// parsed, once it has wiped the secret members.
var testParsedHook func(o strictjson.Object)

// wipeMembers wipes the raw values of o's named members.
func wipeMembers(o strictjson.Object, names ...string) {
	for _, n := range names {
		suite.Wipe(o[n])
	}
}

// ParseInit parses and validates an hs.init body. On an error nothing it
// decoded is kept: the secrets are wiped.
func ParseInit(body []byte) (*Init, error) {
	in := &Init{}
	if err := parseInit(body, in); err != nil {
		dropInit(nil, in) // the body is the caller's
		return nil, err
	}
	return in, nil
}

func parseInit(body []byte, in *Init) error {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return ErrBody
	}
	// Whichever way it returns: the raw copies of the secrets' text and of
	// the tokens (Init's are Go strings, decoded from them). Not profile,
	// which Init.Profile keeps as it is.
	if testParsedHook != nil {
		defer testParsedHook(o) // after the wipe below
	}
	defer wipeMembers(o, "api_key", "unlock_secret", "token", "reconnect_token")
	p, err := o.String("purpose")
	if err != nil {
		return ErrBody
	}
	in.Purpose = Purpose(p)
	if in.Ctx, err = o.String("ctx"); err != nil {
		return ErrBody
	}
	fo, err := o.Object("from")
	if err != nil {
		return ErrBody
	}
	if in.From, err = ParsePrincipal(fo); err != nil {
		return ErrBody
	}
	eph, err := o.Base64("eph", suite.EKSize)
	if err != nil {
		return ErrBody
	}
	if in.Eph, err = suite.ParsePublicKey(eph); err != nil {
		return ErrBody
	}
	if t, ok, err := o.OptString("token"); err != nil || (ok && t == "") {
		return ErrBody
	} else {
		in.Token = t
	}
	if t, ok, err := o.OptString("reconnect_token"); err != nil || (ok && t == "") {
		return ErrBody
	} else {
		in.ReconnectToken = t
	}
	arr, err := o.Array("suites")
	if err != nil || len(arr) == 0 || len(arr) > suite.MaxOffer {
		return ErrBody
	}
	for _, raw := range arr {
		v, err := strictjson.AsUint(raw, 0, 255)
		if err != nil {
			return ErrBody
		}
		in.Suites = append(in.Suites, int(v))
	}
	if in.Profile, _, err = optOpaque(o, "profile"); err != nil {
		return ErrBody
	}
	if raw, ok := o["device_attest"]; ok {
		if in.DeviceAttest, err = altchan.ParseDeviceAttest(raw); err != nil {
			return ErrBody
		}
	}
	// api_key and unlock_secret are decoded straight to bytes, never
	// through a Go string (below), and their members wiped: Init.Wipe then
	// leaves no copy (the caller wipes the body it parsed).
	if raw, ok := o["api_key"]; ok && len(raw)-2 > 6*altchan.MaxAppKeyB64 {
		return ErrBody // longer than any spelling of a bounded key, escaped or not
	}
	if der, ok, err := o.OptBase64Bytes("api_key", -1); err != nil {
		return ErrBody
	} else if ok {
		// As altchan.ParseAppKey bounds it: 1 to MaxAppKeyB64 characters
		// of canonical base64, so at most MaxAppKeyB64/4*3 bytes.
		if len(der) == 0 || len(der) > altchan.MaxAppKeyB64/4*3 {
			suite.Wipe(der)
			return ErrBody
		}
		if _, err := altchan.ParseAppKeyDER(der); err != nil {
			suite.Wipe(der)
			return ErrBody
		}
		in.APIKey = der
	}
	if in.UnlockSecret, _, err = o.OptBase64Bytes("unlock_secret", altchan.UnlockSecretSize); err != nil {
		return ErrBody
	}
	var present bool
	if in.Rotations, present, err = parseRotations(o); err != nil {
		return ErrBody
	}
	if present && in.Purpose != PurposeReconnect && in.Purpose != PurposeRekey {
		return ErrBody
	}
	// A link's form failure is held: it is relay_unlinked only if every
	// other member and the purpose rules pass (malformed wins).
	in.RelayLinks, present, err = parseRelayLinks(o)
	linkErr := err
	if err != nil && !errors.Is(err, ErrRelayLink) {
		return ErrBody
	}
	if in.SASCommit, err = optSASField(o, "sas_commit"); err != nil {
		return ErrBody
	}
	if err := in.validateForm(present); err != nil {
		return err
	}
	if linkErr != nil {
		return linkErr
	}
	if err := in.checkRelayLinksEnd(); err != nil {
		return err
	}
	return nil
}

func (r *Resp) validate(p Purpose) error {
	if err := r.validateForm(p, len(r.RelayLinks) > 0); err != nil {
		return err
	}
	return r.checkRelayLinksEnd()
}

// validateForm applies every rule of validate but the relay chain's end;
// linksPresent says relay_links is in the message, parsed or not.
func (r *Resp) validateForm(p Purpose, linksPresent bool) error {
	tr, rr := tokenRules(p)
	if checkTokenRule(tr, r.Token) != nil || checkTokenRule(rr, r.ReconnectToken) != nil {
		return ErrBody
	}
	if r.Suite < 0 || r.Suite > 255 || len(r.Sig) != ed25519.SignatureSize {
		return ErrBody
	}
	if len(r.Rotations) > 0 && p != PurposeReconnect && p != PurposeRekey {
		return ErrBody
	}
	if len(r.Rotations) > MaxRotations {
		return ErrBody
	}
	if (r.Relay != nil) != linksPresent {
		return ErrBody // 0.90.0 §6.2: relay with relay_links, and only then
	}
	if r.Relay != nil && (p != PurposeReconnect || ValidateRelayAddr(*r.Relay) != nil) {
		return ErrBody
	}
	return checkSASField(p, r.SASNonce)
}

// checkRelayLinksEnd: 1 to 32 links, relay.pk the last link's new (0.90.0
// §6.2). It runs after every other rule, so that relay_unlinked is only
// for an otherwise well-formed message.
func (r *Resp) checkRelayLinksEnd() error {
	if r.Relay == nil || len(r.RelayLinks) == 0 {
		return nil
	}
	if len(r.RelayLinks) > MaxRelayLinks || !suite.EqualPublic(lastNew(r.RelayLinks), r.Relay.PK) {
		return errors.Join(ErrBody, ErrRelayLink) // relay_unlinked inside the malformed body
	}
	return nil
}

// Marshal encodes the hs.resp body for a handshake of purpose p. It
// carries the request and reconnect tokens (§6.3), so it is built in a
// buffer sized up front, as Init.Marshal; the result is the caller's to
// wipe once it is sealed.
func (r *Resp) Marshal(p Purpose) ([]byte, error) {
	if err := r.validate(p); err != nil {
		return nil, err
	}
	var rotations, relay, links []byte
	if len(r.Rotations) > 0 {
		rotations = marshalRotations(r.Rotations)
	}
	if r.Relay != nil {
		relay, links = marshalRelay(*r.Relay), MarshalRelayLinks(r.RelayLinks)
	}
	terms := []sizeTerm{
		term("token", strictjson.StringSize(r.Token)), term("reconnect_token", strictjson.StringSize(r.ReconnectToken)),
		term("suite", 20), term("rotations", len(rotations)), term("sas_nonce", strictjson.Base64Size(r.SASNonce)),
		term("sig", strictjson.Base64Size(r.Sig)), term("relay", len(relay)), term("relay_links", len(links)),
	}
	b, reserved := sized(terms)
	if r.Token != "" {
		b.String("token", r.Token)
	}
	if r.ReconnectToken != "" {
		b.String("reconnect_token", r.ReconnectToken)
	}
	b.Uint("suite", uint64(r.Suite))
	if rotations != nil {
		b.Raw("rotations", rotations)
	}
	if r.SASNonce != nil {
		b.Base64("sas_nonce", r.SASNonce)
	}
	b.Base64("sig", r.Sig)
	if r.Relay != nil {
		b.Raw("relay", relay)
		b.Raw("relay_links", links)
	}
	return marshalled(TypeResp, terms, b, reserved), nil
}

// testRespParsedHook, set only by tests, sees ParseResp's parsed members
// once they are wiped.
var testRespParsedHook func(strictjson.Object)

// ParseResp parses and validates an hs.resp body for a handshake of
// purpose p.
func ParseResp(body []byte, p Purpose) (*Resp, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, ErrBody
	}
	// The copies of token and reconnect_token; every Resp field is decoded
	// into its own string or bytes.
	defer func() {
		o.Wipe()
		if testRespParsedHook != nil {
			testRespParsedHook(o)
		}
	}()
	r := &Resp{}
	if t, ok, err := o.OptString("token"); err != nil || (ok && t == "") {
		return nil, ErrBody
	} else {
		r.Token = t
	}
	if t, ok, err := o.OptString("reconnect_token"); err != nil || (ok && t == "") {
		return nil, ErrBody
	} else {
		r.ReconnectToken = t
	}
	s, err := o.Uint("suite", 0, 255)
	if err != nil {
		return nil, ErrBody
	}
	r.Suite = int(s)
	var present bool
	if r.Rotations, present, err = parseRotations(o); err != nil {
		return nil, ErrBody
	}
	if present && p != PurposeReconnect && p != PurposeRekey {
		return nil, ErrBody
	}
	if r.Sig, err = o.Base64("sig", ed25519.SignatureSize); err != nil {
		return nil, ErrBody
	}
	if r.SASNonce, err = optSASField(o, "sas_nonce"); err != nil {
		return nil, ErrBody
	}
	if o.Has("relay") {
		ro, err := o.Object("relay")
		if err != nil {
			return nil, ErrBody
		}
		a, err := ParseRelayAddr(ro)
		if err != nil {
			return nil, ErrBody
		}
		r.Relay = &a
	}
	// A link's form failure is held: it is relay_unlinked only if every
	// other member and the purpose rules pass (malformed wins).
	r.RelayLinks, present, err = parseRelayLinks(o)
	linkErr := err
	if err != nil && !errors.Is(err, ErrRelayLink) {
		return nil, ErrBody
	}
	if err := r.validateForm(p, present); err != nil {
		return nil, err
	}
	if linkErr != nil {
		return nil, linkErr
	}
	if err := r.checkRelayLinksEnd(); err != nil {
		return nil, err
	}
	return r, nil
}

// Marshal encodes the hs.fin body {sig, sas_nonce?} for a handshake of
// purpose p. It carries n_I, so it is built in a buffer sized up front,
// as Init.Marshal; the result is the caller's to wipe once it is sealed.
func (f *Fin) Marshal(p Purpose) ([]byte, error) {
	if len(f.Sig) != ed25519.SignatureSize || checkSASField(p, f.SASNonce) != nil {
		return nil, ErrBody
	}
	terms := []sizeTerm{term("sig", strictjson.Base64Size(f.Sig)), term("sas_nonce", strictjson.Base64Size(f.SASNonce))}
	b, reserved := sized(terms)
	b.Base64("sig", f.Sig)
	if f.SASNonce != nil {
		b.Base64("sas_nonce", f.SASNonce)
	}
	return marshalled(TypeFin, terms, b, reserved), nil
}

// ParseFin parses an hs.fin body for a handshake of purpose p.
func ParseFin(body []byte, p Purpose) (*Fin, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, ErrBody
	}
	f := &Fin{}
	if f.Sig, err = o.Base64("sig", ed25519.SignatureSize); err != nil {
		return nil, ErrBody
	}
	if f.SASNonce, err = optSASField(o, "sas_nonce"); err != nil {
		return nil, ErrBody
	}
	if checkSASField(p, f.SASNonce) != nil {
		return nil, ErrBody
	}
	return f, nil
}
