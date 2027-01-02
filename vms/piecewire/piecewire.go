// Package piecewire is the stored form of a conversation piece
// (VAULT-MESSAGING 0.102 §7.6.1): a connection's run of messages sealed as
// an object of its own, under a key kept only in the vault's state.
//
//	key    = vaults/<vault_id>/att/p<name>          name: 32 lower-case hex characters
//	object = 0x01 || nonce (24) || XChaCha20-Poly1305(obj_key, nonce, aad, framed)
//	framed = u32 BE length || piece JSON || zero padding to Padmé(4 + length)
//	aad    = "vettid/vms/2/piece" || 0x00 || vault_id || 0x00 || pid (16) || name (16) || object[0]
//
// The object is read only after its SHA-256 matches the one the state
// records (Open), so an older or foreign object fails before any
// decryption is tried.
package piecewire

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Label is the AAD's label.
const Label = "vettid/vms/2/piece"

// IDLen is the length of a piece id (pid) and of an object name, in bytes.
const IDLen = 16

// KeyLen is an object key's length.
const KeyLen = 32

// Errors. A reader learns only that a piece is unusable; the distinctions
// are for audit and tests.
var (
	ErrMalformed = errors.New("piecewire: malformed")
	ErrHash      = errors.New("piecewire: object hash mismatch")
)

// NewName draws an object name: 16 random bytes.
func NewName() ([]byte, error) { return suite.RandomBytes(IDLen) }

// NewPID draws a piece id: 16 random bytes.
func NewPID() ([]byte, error) { return suite.RandomBytes(IDLen) }

// NewKey draws an object key.
func NewKey() ([]byte, error) { return suite.RandomBytes(KeyLen) }

// ObjectKey is the store key of the object named name: 33 characters after
// att/, never an att_id's 26 nor a thumbnail's ".t".
func ObjectKey(vaultID string, name []byte) string {
	return "vaults/" + vaultID + "/att/p" + hex.EncodeToString(name)
}

// AAD is the object's associated data.
func AAD(vaultID string, pid, name []byte, ver byte) []byte {
	b := make([]byte, 0, len(Label)+len(vaultID)+2+2*IDLen+1)
	b = append(b, Label...)
	b = append(b, 0)
	b = append(b, vaultID...)
	b = append(b, 0)
	b = append(b, pid...)
	b = append(b, name...)
	return append(b, ver)
}

// Seal seals content (a piece's JSON) under key, bound to the vault, the
// piece and the object's name. It returns the object and its SHA-256.
func Seal(key []byte, vaultID string, pid, name, content []byte) (obj, sum []byte, err error) {
	if len(key) != KeyLen || len(pid) != IDLen || len(name) != IDLen || vaultID == "" {
		return nil, nil, ErrMalformed
	}
	obj, err = envelope.SealFramed(key, AAD(vaultID, pid, name, envelope.BlobVersion), content)
	if err != nil {
		return nil, nil, err
	}
	h := sha256.Sum256(obj)
	return obj, h[:], nil
}

// Sum is an object's SHA-256.
func Sum(obj []byte) []byte {
	h := sha256.Sum256(obj)
	return h[:]
}

// Open checks obj against sum, the hash the state records, and only then
// opens it with key, bound to the vault, the piece and the name.
func Open(key []byte, vaultID string, pid, name, sum, obj []byte) ([]byte, error) {
	if len(key) != KeyLen || len(pid) != IDLen || len(name) != IDLen || len(obj) == 0 {
		return nil, ErrMalformed
	}
	if subtle.ConstantTimeCompare(Sum(obj), sum) != 1 {
		return nil, ErrHash
	}
	return envelope.OpenFramed(key, AAD(vaultID, pid, name, obj[0]), obj)
}
