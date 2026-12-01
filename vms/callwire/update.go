package callwire

import (
	"bytes"
	"crypto/ed25519"
	"strconv"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// call.update (VAULT-MESSAGING 0.98.0 §10.10 "Changing a call", C4): a new
// SDP offer or answer inside an active form 2 call, signed by the call's
// own device keys and vouched by its vault under the labels of the shares
// (LabelShare, LabelVouch). Only the transcript is new:
//
//	mu = role || 0x00 || call_id || 0x00 || seq || 0x00 || media || 0x00 || caller_ik (32) || callee_ik (32)
//
// role "update-offer" or "update-answer", seq in decimal ASCII without
// leading zeros, media "audio" or "video", and the two vault identity keys
// each party puts in from its own records (as in form 2). No role of the
// shares starts with "update-", so a signature over mu never verifies as a
// share's, nor an offer's as an answer's.
const (
	RoleUpdateOffer  = "update-offer"
	RoleUpdateAnswer = "update-answer"
	// MaxUpdateSeq bounds an update's seq (1–65,535).
	MaxUpdateSeq = 65535
)

// UpdateMessage is mu, the signed bytes of a call.update. It is nil for an
// unknown role, a seq outside 1–MaxUpdateSeq, a media other than "audio" or
// "video", or parties that are not two Ed25519 keys: never a message that
// a vault would vouch for.
func UpdateMessage(role, callID string, seq int, media string, p Parties) []byte {
	if role != RoleUpdateOffer && role != RoleUpdateAnswer || seq < 1 || seq > MaxUpdateSeq ||
		media != "audio" && media != "video" || !p.Valid() {
		return nil
	}
	s := strconv.Itoa(seq)
	m := make([]byte, 0, len(role)+len(callID)+len(s)+len(media)+4+2*ed25519.PublicKeySize)
	m = append(append(m, role...), 0)
	m = append(append(m, callID...), 0)
	m = append(append(m, s...), 0)
	m = append(append(m, media...), 0)
	return append(append(m, p.Caller...), p.Callee...)
}

// updateParties reads the two vault identity keys of a well-formed mu:
// exactly a known role, a call_id, a canonical seq, a media and the two
// keys.
func updateParties(m []byte) (Parties, bool) {
	role, rest, ok := bytes.Cut(m, []byte{0})
	if !ok || string(role) != RoleUpdateOffer && string(role) != RoleUpdateAnswer {
		return Parties{}, false
	}
	f := make([]string, 3)
	for i := range f {
		var v []byte
		if v, rest, ok = bytes.Cut(rest, []byte{0}); !ok {
			return Parties{}, false
		}
		f[i] = string(v)
	}
	if !envelope.ValidULID(f[0]) || len(rest) != 2*ed25519.PublicKeySize {
		return Parties{}, false
	}
	if _, ok := canonicalSuite(f[1]); !ok { // the same rule: decimal, no sign or leading zero, 1–65,535
		return Parties{}, false
	}
	if f[2] != "audio" && f[2] != "video" {
		return Parties{}, false
	}
	return Parties{Caller: bytes.Clone(rest[:ed25519.PublicKeySize]), Callee: bytes.Clone(rest[ed25519.PublicKeySize:])}, true
}

// UpdateParties is the two vault identity keys a well-formed update mu
// names. Either side of a call may send an update, so a vault vouches for
// one only when its own key is one of the two (the caller's or the
// callee's). ok is false for anything that is not an update's mu.
func UpdateParties(m []byte) (p Parties, ok bool) { return updateParties(m) }
