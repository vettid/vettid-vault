//go:build vmsvectors

package vectors

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Seed bytes of the identity-rotation vectors: identity key i is the
// Ed25519 key of seed 31 x SeedIdentityRotIK || i, its KEM key the suite's
// key of seed 31 x SeedIdentityRotKEM || i.
const (
	SeedIdentityRotIK  byte = 0xe0
	SeedIdentityRotKEM byte = 0xe1
)

// identityRotKeys is the number of keys the vectors use (0 to 33).
const identityRotKeys = 34

func idRotSeed(base byte, i int) []byte { return append(rep(base, 31), byte(i)) }

func idRotIK(i int) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(idRotSeed(SeedIdentityRotIK, i))
}

func idRotPub(i int) ed25519.PublicKey { return idRotIK(i).Public().(ed25519.PublicKey) }

func idRotKEM(i int) (*suite.PublicKey, error) {
	sk, err := suite.NewPrivateKey(idRotSeed(SeedIdentityRotKEM, i))
	if err != nil {
		return nil, err
	}
	return sk.Public(), nil
}

// idRotMessage is a statement's m: old_ik || new_ik || new_kem.
func idRotMessage(r *handshake.Rotation) []byte {
	return bytes.Join([][]byte{r.OldIK, r.NewIK, r.NewKEM.Bytes()}, nil)
}

// idRotLink is the statement from key a to key b (announcing b's KEM key),
// signed by both under label.
func idRotLink(label string, a, b int) (*handshake.Rotation, error) {
	kem, err := idRotKEM(b)
	if err != nil {
		return nil, err
	}
	if label == suite.LabelRotate && a != b {
		return handshake.NewRotation(idRotIK(a), idRotIK(b), kem)
	}
	r := &handshake.Rotation{OldIK: idRotPub(a), NewIK: idRotPub(b), NewKEM: kem}
	m := idRotMessage(r)
	if r.SigOld, err = suite.Sign(idRotIK(a), label, m); err != nil {
		return nil, err
	}
	if r.SigNew, err = suite.Sign(idRotIK(b), label, m); err != nil {
		return nil, err
	}
	return r, nil
}

// irCase is one case. The chain links keys in order (or is built by
// links); mutate changes it; raw, for a form case, rewrites the first
// statement's text.
type irCase struct {
	name, reason string
	// valid: VAULT-MESSAGING §3.4 and §3.4.1 accept the chain.
	// libraryValid: vms/handshake alone accepts it (ParseRotation of each,
	// then ResolveChainKnown).
	valid, libraryValid bool
	start               int   // the receiver's stored ik
	known               []int // keys of the links the receiver followed already (a chain from known[0])
	keys                []int
	links               func() ([]*handshake.Rotation, error)
	mutate              func([]*handshake.Rotation) []*handshake.Rotation
	raw                 func(statement string) (string, error)
	// second, for the conflict case: another statement from the same
	// old_ik, to a different key.
	second *[2]int
	// refusal: "library" (vms/handshake's ErrRotation), or the refusal
	// §3.4.1 gives a chain the library alone does not judge; where says
	// which rule.
	refusal, where string
}

func chainOf(keys []int) ([]*handshake.Rotation, error) {
	var out []*handshake.Rotation
	for i := 1; i < len(keys); i++ {
		l, err := idRotLink(suite.LabelRotate, keys[i-1], keys[i])
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func statementsObj(rs []*handshake.Rotation) (stmts, msgs []any) {
	stmts, msgs = []any{}, []any{}
	for _, r := range rs {
		stmts = append(stmts, json.RawMessage(r.Marshal()))
		msgs = append(msgs, hx(idRotMessage(r)))
	}
	return stmts, msgs
}

func (c irCase) render() (obj, error) {
	var rs []*handshake.Rotation
	var err error
	if c.links != nil {
		rs, err = c.links()
	} else {
		rs, err = chainOf(c.keys)
	}
	if err != nil {
		return nil, err
	}
	if c.mutate != nil {
		rs = c.mutate(rs)
	}
	o := obj{{"name", c.name}}
	if c.valid {
		o = append(o, member{"description", c.reason})
	} else {
		o = append(o, member{"reason", c.reason})
	}
	o = append(o, member{"start_ik_index", c.start}, member{"start_ik_b64", b64(idRotPub(c.start))})
	if len(c.known) > 0 {
		known, err := chainOf(c.known)
		if err != nil {
			return nil, err
		}
		ks, _ := statementsObj(known)
		o = append(o, member{"known", ks})
	}
	stmts, msgs := statementsObj(rs)
	if c.raw != nil {
		text, err := c.raw(string(rs[0].Marshal()))
		if err != nil {
			return nil, err
		}
		o = append(o, member{"rotation_json", text})
	} else {
		o = append(o, member{"rotations", stmts})
	}
	o = append(o, member{"messages_hex", msgs})
	if c.second != nil {
		s, err := idRotLink(suite.LabelRotate, c.second[0], c.second[1])
		if err != nil {
			return nil, err
		}
		o = append(o, member{"second_statement", json.RawMessage(s.Marshal())})
	}
	if c.libraryValid && len(rs) > 0 {
		// The result only where the text accepts the chain; else what the
		// library alone would reach.
		ik, kem := "final_ik_b64", "final_kem_b64"
		if !c.valid {
			ik, kem = "library_final_ik_b64", "library_final_kem_b64"
		}
		o = append(o, member{ik, b64(rs[len(rs)-1].NewIK)}, member{kem, b64(rs[len(rs)-1].NewKEM.Bytes())})
	}
	if !c.valid {
		o = append(o, member{"refusal", c.refusal}, member{"where", c.where})
	}
	return append(o, member{"library_valid", c.libraryValid}, member{"valid", c.valid}), nil
}

// genIdentityRotate builds identity_rotate.json: identity.rotate statements
// and their chains (VAULT-MESSAGING §3.4, §3.4.1 Table B and rule C),
// through vms/handshake, the code a vault runs.
func genIdentityRotate() (obj, error) {
	var keys []any
	for i := 0; i < identityRotKeys; i++ {
		kem, err := idRotKEM(i)
		if err != nil {
			return nil, err
		}
		keys = append(keys, obj{{"index", i}, {"ik_seed_hex", hx(idRotSeed(SeedIdentityRotIK, i))}, {"ik_b64", b64(idRotPub(i))},
			{"kem_seed_hex", hx(idRotSeed(SeedIdentityRotKEM, i))}, {"kem_b64", b64(kem.Bytes())}})
	}
	long := make([]int, 34)
	for i := range long {
		long[i] = i
	}
	replace := func(old, new string) func(string) (string, error) {
		return func(s string) (string, error) {
			if !strings.Contains(s, old) {
				return "", errors.New("vectors: identity form case: " + old + " not found")
			}
			return strings.Replace(s, old, new, 1), nil
		}
	}
	dropMember := func(name string) func(string) (string, error) {
		return func(s string) (string, error) {
			i := strings.Index(s, `,"`+name+`":"`)
			if i < 0 {
				return "", errors.New("vectors: identity form case: " + name + " not found")
			}
			j := i + len(name) + 5
			j += strings.IndexByte(s[j:], '"') + 1
			return s[:i] + s[j:], nil
		}
	}
	flip := func(sig func(*handshake.Rotation) []byte) func([]*handshake.Rotation) []*handshake.Rotation {
		return func(rs []*handshake.Rotation) []*handshake.Rotation { sig(rs[0])[0] ^= 1; return rs }
	}
	const (
		lib     = "library"
		libRule = "vms/handshake (ParseRotation, Rotation.Verify, ResolveChainKnown): ErrRotation"
	)
	cases := []irCase{
		{name: "single", reason: "one statement, key 0 -> key 1", valid: true, libraryValid: true, keys: []int{0, 1}},
		{name: "chain", reason: "a chain of three, key 0 -> 1 -> 2 -> 3, in order", valid: true, libraryValid: true, keys: []int{0, 1, 2, 3}},
		{name: "missed_links", reason: "the receiver holds key 1 (it followed 0 -> 1, given in known); a later statement carries the whole chain 0 -> 1 -> 2 -> 3, so it follows 1 -> 2 -> 3",
			valid: true, libraryValid: true, start: 1, known: []int{0, 1}, keys: []int{0, 1, 2, 3}},
		{name: "chain_32", reason: "32 statements, key 0 -> 1 -> ... -> 32: the limit", valid: true, libraryValid: true, keys: long[:33]},
		{name: "wrong_sig_old", reason: "sig_old has its first byte XOR 0x01", keys: []int{0, 1},
			mutate: flip(func(r *handshake.Rotation) []byte { return r.SigOld }), refusal: lib, where: libRule},
		{name: "wrong_sig_new", reason: "sig_new has its first byte XOR 0x01 (sig_old is right)", keys: []int{0, 1},
			mutate: flip(func(r *handshake.Rotation) []byte { return r.SigNew }), refusal: lib, where: libRule},
		{name: "sig_old_missing", reason: "the statement has no sig_old", keys: []int{0, 1}, raw: dropMember("sig_old"), refusal: lib, where: libRule},
		{name: "sig_new_missing", reason: "the statement has no sig_new", keys: []int{0, 1}, raw: dropMember("sig_new"), refusal: lib, where: libRule},
		{name: "signatures_swapped", reason: "sig_old and sig_new change places", keys: []int{0, 1},
			mutate: func(rs []*handshake.Rotation) []*handshake.Rotation {
				rs[0].SigOld, rs[0].SigNew = rs[0].SigNew, rs[0].SigOld
				return rs
			}, refusal: lib, where: libRule},
		{name: "relay_label", reason: "both signatures are over \"vettid/vms/2/relay-rotate\" || m, the relay link's label",
			links: func() ([]*handshake.Rotation, error) {
				r, err := idRotLink(suite.LabelRelayRotate, 0, 1)
				return []*handshake.Rotation{r}, err
			}, refusal: lib, where: libRule},
		{name: "old_equals_new", reason: "old_ik and new_ik are the same key (key 0), both signatures valid",
			links: func() ([]*handshake.Rotation, error) {
				r, err := idRotLink(suite.LabelRotate, 0, 0)
				return []*handshake.Rotation{r}, err
			}, refusal: lib, where: libRule},
		{name: "v_2", reason: "the statement's v is 2", keys: []int{0, 1}, raw: replace(`"v":1,`, `"v":2,`), refusal: lib, where: libRule},
		{name: "suite_1", reason: "the statement's suite is 1", keys: []int{0, 1}, raw: replace(`"suite":2,`, `"suite":1,`), refusal: lib, where: libRule},
		{name: "wrong_start", reason: "the chain starts at key 1, but the receiver holds key 0", keys: []int{1, 2}, refusal: lib, where: libRule},
		{name: "broken_chain", reason: "key 0 -> 1, then key 2 -> 3: the second statement's old_ik is not the first's new_ik", keys: []int{0, 1},
			mutate: func(rs []*handshake.Rotation) []*handshake.Rotation {
				l, _ := idRotLink(suite.LabelRotate, 2, 3)
				return append(rs, l)
			}, refusal: lib, where: libRule},
		{name: "too_many", reason: "33 statements, key 0 -> 1 -> ... -> 33: one more than the limit of 32", keys: long, refusal: lib, where: libRule},
		{name: "back_to_earlier_key", reason: "key 0 -> 1 -> 0: the chain comes back to a key it has left. Every statement verifies and the library resolves it to key 0; §3.4.1 refuses it",
			libraryValid: true, keys: []int{0, 1, 0}, refusal: "ik_rollback",
			where: "§3.4.1 Table B, row Current: refuse (ik_rollback) if a new_ik is an ancestor; key 0 is one once 0 -> 1 is followed"},
		{name: "unfollowed_leading_links", reason: "the receiver holds key 1 and has followed nothing (no known); the statements are 0 -> 1 -> 2, so their first link was never followed: the chain does not start at the receiver's key",
			start: 1, keys: []int{0, 1, 2}, refusal: lib, where: libRule + "; §3.4 (a chain starts at the receiver's key, or continues links it followed, given in known)"},
		{name: "conflict_after_known", reason: "the receiver followed 0 -> 1 earlier (known) and holds key 1; now a valid statement 0 -> 2 arrives, a second successor of key 0. The library refuses it as a chain that does not start at key 1; §3.4.1 makes it a conflict",
			start: 1, known: []int{0, 1}, keys: []int{0, 2}, refusal: "conflict",
			where: "§3.4.1 rule C: a second successor of one old_ik suspends the connection for the member to resolve (§3.4, connection.rotation.resolve)"},
		{name: "conflict", reason: "two valid statements from key 0, one to key 1 (rotations) and one to key 2 (second_statement): each verifies on its own; the second successor is a conflict",
			libraryValid: true, keys: []int{0, 1}, second: &[2]int{0, 2}, refusal: "conflict",
			where: "§3.4.1 rule C: a second successor of one old_ik suspends the connection for the member to resolve (§3.4, connection.rotation.resolve)"},
	}
	var out []any
	for _, c := range cases {
		o, err := c.render()
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return obj{
		{"description", "VAULT-MESSAGING §3.4 identity.rotate statements and §3.4.1 (Table B, rule C) chains. Generated by vettid-vault (vms/handshake) for the apps and desktops to reproduce. All keys are TEST ONLY: identity key i is the Ed25519 key of seed 31 x 0xe0 || i (ik_seed_hex), its KEM key the MLKEM768X25519 key of seed 31 x 0xe1 || i (kem_seed_hex, RFC 9180 DeriveKeyPair as vms/suite does). A statement is {v: 1, suite: 2, old_ik, new_ik, new_kem, sig_old, sig_new}, keys and signatures in standard base64 with padding; m = old_ik (32) || new_ik (32) || new_kem (1216) (messages_hex, one per statement), sig_old = Ed25519(old_ik, \"vettid/vms/2/rotate\" || m), sig_new = Ed25519(new_ik, \"vettid/vms/2/rotate\" || m) (deterministic, RFC 8032). A receiver holding start_ik follows rotations: each statement's v is 1 and suite 2, old_ik differs from new_ik, both signatures verify, the first old_ik is start_ik (or the chain begins with links the receiver already followed, given in known, and continues from start_ik), each old_ik is the previous new_ik, and there are at most 32. library_valid says whether vms/handshake alone accepts the case; valid is the verdict of VAULT-MESSAGING §3.4 and §3.4.1. final_ik_b64 and final_kem_b64 are the result of a valid case; a case the library accepts but the text refuses gives library_final_ik_b64 and library_final_kem_b64 instead, never a result. A refused case gives refusal (\"library\" for vms/handshake's ErrRotation, else the refusal of §3.4.1) and where (the rule). A form case carries its statement as rotation_json, the exact text as a string, in place of rotations. The conflict case adds second_statement, from the same old_ik."},
		{"keys", keys},
		{"cases", out},
	}, nil
}
