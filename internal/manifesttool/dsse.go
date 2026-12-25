package manifesttool

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"

	"github.com/vettid/vettid-vault/vms/manifest"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// The release log envelope (VAULT-RELEASES §7.1, "What is logged"): a
// DSSE v1.0 envelope over the exact manifest bytes, with one signature
// by a manifest key. It is signed apart from the served document's sig.

// PayloadType is the envelope's DSSE payload type.
const PayloadType = "application/vnd.vettid.pcr-manifest+json"

// MaxLoggedManifest is the most manifest bytes an envelope may hold
// (VAULT-RELEASES §7.1 "tlog and size"), below the parsers' 65,536.
const MaxLoggedManifest = 49152

// pae is DSSE v1.0's pre-authentication encoding: "DSSEv1" SP LEN(type)
// SP type SP LEN(body) SP body, lengths in bytes as ASCII decimal.
func pae(payloadType string, payload []byte) []byte {
	b := []byte("DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(payload)) + " ")
	return append(b, payload...)
}

// EnvelopeDigest returns the digest an envelope's signature is made over,
// SHA-256(PAE(PayloadType, manifestBytes)). It refuses bytes that may not
// be logged: not a manifest (a served document, say), not canonical, or
// too large.
func EnvelopeDigest(manifestBytes []byte) ([32]byte, error) {
	if len(manifestBytes) > MaxLoggedManifest {
		return [32]byte{}, fmt.Errorf("the manifest is %d bytes; a logged one is at most %d", len(manifestBytes), MaxLoggedManifest)
	}
	m, err := manifest.Parse(manifestBytes)
	if err != nil {
		return [32]byte{}, err
	}
	if !Canonical(m) {
		return [32]byte{}, errors.New("the manifest bytes are not canonical (unknown members or another member order)")
	}
	return sha256.Sum256(pae(PayloadType, manifestBytes)), nil
}

// SignEnvelope signs manifest bytes with s and returns the envelope's JSON
// and the signing key's id. Nothing is signed unless the bytes may be
// logged and the key is pinned.
func SignEnvelope(ctx context.Context, s Signer, manifestBytes []byte, pinned []*ecdsa.PublicKey) ([]byte, string, error) {
	d, err := EnvelopeDigest(manifestBytes)
	if err != nil {
		return nil, "", err
	}
	pub, err := s.Public(ctx)
	if err != nil {
		return nil, "", err
	}
	if _, err := pinnedKeyID(pub, pinned); err != nil {
		return nil, "", err
	}
	sig, err := s.SignDigest(ctx, d)
	if err != nil {
		return nil, "", err
	}
	return AssembleEnvelope(manifestBytes, sig, pub, pinned)
}

// AssembleEnvelope builds the envelope's JSON from manifest bytes, a
// signature over EnvelopeDigest (r || s or ASN.1 DER) and the signing
// public key, which must be one of pinned. The finished JSON is verified
// before it is returned.
func AssembleEnvelope(manifestBytes, sig []byte, pub *ecdsa.PublicKey, pinned []*ecdsa.PublicKey) ([]byte, string, error) {
	id, err := pinnedKeyID(pub, pinned)
	if err != nil {
		return nil, "", err
	}
	raw, err := RawSignature(sig)
	if err != nil {
		return nil, "", err
	}
	raw = lowS(raw)
	der, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])})
	if err != nil {
		return nil, "", err
	}
	one := strictjson.NewBuilder().String("keyid", "").String("sig", base64.StdEncoding.EncodeToString(der)).Bytes()
	env := strictjson.NewBuilder().String("payload", base64.StdEncoding.EncodeToString(manifestBytes)).
		String("payloadType", PayloadType).Raw("signatures", append(append([]byte{'['}, one...), ']')).Bytes()
	if err := VerifyEnvelope(env, manifestBytes, pub); err != nil {
		return nil, "", err
	}
	return env, id, nil
}

// VerifyEnvelope checks an envelope's JSON as the sign step writes it: the
// payload is exactly manifestBytes, which may be logged; the payload type
// is PayloadType; and there is one signature, with an empty keyid, in
// strict DER and low s, that verifies under pub.
func VerifyEnvelope(env, manifestBytes []byte, pub *ecdsa.PublicKey) error {
	bad := func(what string) error { return errors.New("envelope: " + what) }
	d, err := EnvelopeDigest(manifestBytes)
	if err != nil {
		return err
	}
	o, err := strictjson.ParseObject(env)
	if err != nil {
		return bad("malformed")
	}
	if pt, err := o.String("payloadType"); err != nil || pt != PayloadType {
		return bad("the payload type is not " + PayloadType)
	}
	if p, err := o.Base64("payload", -1); err != nil || !bytes.Equal(p, manifestBytes) {
		return bad("the payload is not the manifest bytes")
	}
	sigs, err := o.Array("signatures")
	if err != nil || len(sigs) != 1 {
		return bad("not exactly one signature")
	}
	s, err := strictjson.AsObject(sigs[0])
	if err != nil {
		return bad("malformed signature")
	}
	if kid, err := s.String("keyid"); err != nil || kid != "" {
		return bad("the signature's keyid is not empty")
	}
	der, err := s.Base64("sig", -1)
	if err != nil {
		return bad("malformed signature")
	}
	raw, err := RawSignature(der)
	if err != nil {
		return bad("the signature is not ASN.1 DER")
	}
	if !bytes.Equal(lowS(raw), raw) {
		return bad("the signature is not low s")
	}
	// VerifyASN1 takes strict DER only: one encoding per signature.
	if !ecdsa.VerifyASN1(pub, d[:], der) {
		return bad("signature invalid")
	}
	return nil
}
