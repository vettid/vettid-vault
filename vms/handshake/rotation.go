package handshake

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"

	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Rotation is an `identity.rotate` statement (§3.4): a link in a rotation
// chain from an old identity key to a new one, signed by both.
//
// Format (§3.4):
//
//	{"v":1,"suite":2,"old_ik":b64,"new_ik":b64,"new_kem":b64,"sig_old":b64,"sig_new":b64}
//	m       = old_ik(32) || new_ik(32) || new_kem(1216)
//	sig_old = Ed25519(old_ik, "vettid/vms/2/rotate" || m)
//	sig_new = Ed25519(new_ik, "vettid/vms/2/rotate" || m)
type Rotation struct {
	OldIK  ed25519.PublicKey
	NewIK  ed25519.PublicKey
	NewKEM *suite.PublicKey
	SigOld []byte
	SigNew []byte
	// digest is set only for a compact known link (ParseKnown): a link the
	// receiver verified and followed earlier, kept as its old_ik, new_ik and
	// the SHA-256 of m. It has no new_kem and no signatures, never
	// verifies, and serves only to recognise the same link again
	// (KnownPrefix).
	digest []byte
}

// knownLinkSize is a compact known link: old_ik, new_ik, SHA-256(m).
const knownLinkSize = 2*ed25519.PublicKeySize + sha256.Size

// Digest is the SHA-256 of the statement's m (old_ik || new_ik || new_kem).
func (r *Rotation) Digest() []byte {
	if r.digest != nil {
		return r.digest
	}
	if r.NewKEM == nil {
		return nil
	}
	d := sha256.Sum256(rotationMessage(r.OldIK, r.NewIK, r.NewKEM))
	return d[:]
}

// Compact reports whether r is a compact known link (no new_kem).
func (r *Rotation) Compact() bool { return r.digest != nil }

// CompactKnown is r as a compact known link, encoded: a JSON string of
// base64(old_ik || new_ik || SHA-256(m)). For a link already followed and
// no longer the newest (the receiver's own record; never sent).
func (r *Rotation) CompactKnown() []byte {
	b := make([]byte, 0, knownLinkSize)
	b = append(append(append(b, r.OldIK...), r.NewIK...), r.Digest()...)
	out, _ := json.Marshal(base64.StdEncoding.EncodeToString(b))
	return out
}

// MarshalKnown encodes a known link in its own form: a full statement as
// Marshal, a compact one as CompactKnown.
func (r *Rotation) MarshalKnown() []byte {
	if r.Compact() {
		return r.CompactKnown()
	}
	return r.Marshal()
}

// ParseKnown parses a link the receiver keeps: a full statement
// (ParseRotation) or a compact known link (CompactKnown). It does not
// verify it; a compact one cannot be verified.
func ParseKnown(raw json.RawMessage) (*Rotation, error) {
	if len(raw) == 0 || raw[0] != '"' {
		return ParseRotation(raw)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, ErrRotation
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != knownLinkSize {
		return nil, ErrRotation
	}
	k := ed25519.PublicKeySize
	return &Rotation{OldIK: bytes.Clone(b[:k]), NewIK: bytes.Clone(b[k : 2*k]), digest: bytes.Clone(b[2*k:])}, nil
}

// sameLink reports whether known link k is statement c: the same old_ik,
// new_ik and new_kem (for a compact k, the same SHA-256 of m).
func sameLink(k, c *Rotation) bool {
	if !suite.EqualPublic(k.OldIK, c.OldIK) || !suite.EqualPublic(k.NewIK, c.NewIK) {
		return false
	}
	if k.Compact() {
		d := c.Digest()
		return d != nil && subtle.ConstantTimeCompare(k.digest, d) == 1
	}
	return c.NewKEM != nil && k.NewKEM.Equal(c.NewKEM)
}

func rotationMessage(oldIK, newIK ed25519.PublicKey, newKEM *suite.PublicKey) []byte {
	m := make([]byte, 0, 2*ed25519.PublicKeySize+suite.EKSize)
	m = append(m, oldIK...)
	m = append(m, newIK...)
	return append(m, newKEM.Bytes()...)
}

// NewRotation signs a rotation from oldKey to newKey, announcing newKEM.
func NewRotation(oldKey, newKey ed25519.PrivateKey, newKEM *suite.PublicKey) (*Rotation, error) {
	if len(oldKey) != ed25519.PrivateKeySize || len(newKey) != ed25519.PrivateKeySize || newKEM == nil {
		return nil, suite.ErrKeySize
	}
	r := &Rotation{
		OldIK:  oldKey.Public().(ed25519.PublicKey),
		NewIK:  newKey.Public().(ed25519.PublicKey),
		NewKEM: newKEM,
	}
	if suite.EqualPublic(r.OldIK, r.NewIK) {
		return nil, ErrRotation
	}
	m := rotationMessage(r.OldIK, r.NewIK, newKEM)
	var err error
	if r.SigOld, err = suite.Sign(oldKey, suite.LabelRotate, m); err != nil {
		return nil, err
	}
	if r.SigNew, err = suite.Sign(newKey, suite.LabelRotate, m); err != nil {
		return nil, err
	}
	return r, nil
}

// Verify checks both signatures.
func (r *Rotation) Verify() error {
	if r == nil || r.NewKEM == nil || len(r.OldIK) != ed25519.PublicKeySize || len(r.NewIK) != ed25519.PublicKeySize {
		return ErrRotation
	}
	if suite.EqualPublic(r.OldIK, r.NewIK) {
		return ErrRotation
	}
	m := rotationMessage(r.OldIK, r.NewIK, r.NewKEM)
	if suite.Verify(r.OldIK, suite.LabelRotate, m, r.SigOld) != nil ||
		suite.Verify(r.NewIK, suite.LabelRotate, m, r.SigNew) != nil {
		return ErrRotation
	}
	return nil
}

// Marshal encodes the statement.
func (r *Rotation) Marshal() []byte {
	return strictjson.NewBuilder().
		Uint("v", 1).
		Uint("suite", uint64(suite.Suite2)).
		Base64("old_ik", r.OldIK).
		Base64("new_ik", r.NewIK).
		Base64("new_kem", r.NewKEM.Bytes()).
		Base64("sig_old", r.SigOld).
		Base64("sig_new", r.SigNew).
		Bytes()
}

// ParseRotation parses a statement strictly. It does not verify it.
func ParseRotation(raw json.RawMessage) (*Rotation, error) {
	o, err := strictjson.ParseObject(raw)
	if err != nil {
		return nil, ErrRotation
	}
	if _, err := o.Uint("v", 1, 1); err != nil {
		return nil, ErrRotation
	}
	s, err := o.Uint("suite", 0, 255)
	if err != nil || suite.Check(int(s), 0) != nil {
		return nil, ErrRotation
	}
	r := &Rotation{}
	if r.OldIK, err = o.Base64("old_ik", ed25519.PublicKeySize); err != nil {
		return nil, ErrRotation
	}
	if r.NewIK, err = o.Base64("new_ik", ed25519.PublicKeySize); err != nil {
		return nil, ErrRotation
	}
	ek, err := o.Base64("new_kem", suite.EKSize)
	if err != nil {
		return nil, ErrRotation
	}
	if r.NewKEM, err = suite.ParsePublicKey(ek); err != nil {
		return nil, ErrRotation
	}
	if r.SigOld, err = o.Base64("sig_old", ed25519.SignatureSize); err != nil {
		return nil, ErrRotation
	}
	if r.SigNew, err = o.Base64("sig_new", ed25519.SignatureSize); err != nil {
		return nil, ErrRotation
	}
	return r, nil
}

// ResolveChain follows a rotation chain from a stored identity key (§6.6):
// each link's old_ik must equal the current key, and both signatures must
// verify. It returns the final identity key and, if the chain is
// non-empty, the KEM key announced by its last link. An empty chain
// resolves to start.
func ResolveChain(start ed25519.PublicKey, chain []*Rotation) (ed25519.PublicKey, *suite.PublicKey, error) {
	if len(start) != ed25519.PublicKeySize || len(chain) > MaxRotations {
		return nil, nil, ErrRotation
	}
	cur := start
	var kem *suite.PublicKey
	for _, r := range chain {
		if err := r.Verify(); err != nil {
			return nil, nil, ErrRotation
		}
		if !suite.EqualPublic(r.OldIK, cur) {
			return nil, nil, ErrRotation
		}
		cur, kem = r.NewIK, r.NewKEM
	}
	return cur, kem, nil
}

// KnownPrefix returns how many leading links of chain the receiver already
// followed: the same old_ik, new_ik and new_kem as a link in known (for a
// compact known link, the same SHA-256 of m).
func KnownPrefix(known, chain []*Rotation) int {
	n := 0
	for _, c := range chain {
		found := false
		for _, k := range known {
			if sameLink(k, c) {
				found = true
				break
			}
		}
		if !found {
			break
		}
		n++
	}
	return n
}

// ResolveChainKnown is ResolveChain for a peer's chain when the receiver
// may already have followed its first links, for example from
// identity.rotate before the rekey that would have carried them (§3.4,
// §6.6): a reconnect carries every rotation since the last epoch. The
// leading links in known are not followed again; they must be contiguous,
// valid, and the last of them must end at start, the stored key (else
// accepting would roll the identity back). The rest is resolved from start
// as ResolveChain does. With no known prefix it is exactly ResolveChain
// from start. It also returns the number of links in the known prefix.
func ResolveChainKnown(start ed25519.PublicKey, known, chain []*Rotation) (ed25519.PublicKey, *suite.PublicKey, int, error) {
	if len(start) != ed25519.PublicKeySize || len(chain) > MaxRotations {
		return nil, nil, 0, ErrRotation
	}
	n := KnownPrefix(known, chain)
	if n == 0 {
		final, kem, err := ResolveChain(start, chain)
		return final, kem, 0, err
	}
	for i, r := range chain[:n] {
		if r.Verify() != nil || i > 0 && !suite.EqualPublic(r.OldIK, chain[i-1].NewIK) {
			return nil, nil, 0, ErrRotation
		}
	}
	if !suite.EqualPublic(chain[n-1].NewIK, start) {
		return nil, nil, 0, ErrRotation
	}
	final, kem := ed25519.PublicKey(start), chain[n-1].NewKEM
	if n < len(chain) {
		var err error
		if final, kem, err = ResolveChain(start, chain[n:]); err != nil {
			return nil, nil, 0, err
		}
	}
	return final, kem, n, nil
}
