package vectors

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// checkIdentityRotateVectors checks identity_rotate.json from the
// receiving side: the keys re-derived from their seeds, each statement's m
// recomputed, and the library's verdict (ParseRotation of every statement,
// then ResolveChainKnown from start_ik over known) against library_valid,
// with its final ik and KEM key. A case the library accepts but the vault
// refuses names the vault's refusal; a case the library refuses says so.
func checkIdentityRotateVectors(t *testing.T, dir string) {
	d := load(t, dir, "identity_rotate.json")
	var keys []map[string]any
	if err := json.Unmarshal(d.m["keys"], &keys); err != nil {
		t.Fatal(err)
	}
	pubs := map[int]string{}
	for _, k := range keys {
		s, err := hex.DecodeString(k["ik_seed_hex"].(string))
		if err != nil || len(s) != ed25519.SeedSize {
			t.Fatal("ik seed")
		}
		if rr64(ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey)) != k["ik_b64"] {
			t.Fatalf("key %v: ik", k["index"])
		}
		ks, err := hex.DecodeString(k["kem_seed_hex"].(string))
		if err != nil {
			t.Fatal("kem seed")
		}
		sk, err := suite.NewPrivateKey(ks)
		if err != nil || rr64(sk.Public().Bytes()) != k["kem_b64"] {
			t.Fatalf("key %v: kem", k["index"])
		}
		pubs[int(k["index"].(float64))] = k["ik_b64"].(string)
	}
	var cases []map[string]json.RawMessage
	if err := json.Unmarshal(d.m["cases"], &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no cases")
	}
	parse := func(raws []json.RawMessage) ([]*handshake.Rotation, bool) {
		var out []*handshake.Rotation
		for _, raw := range raws {
			r, err := handshake.ParseRotation(raw)
			if err != nil {
				return nil, false
			}
			out = append(out, r)
		}
		return out, true
	}
	for _, cm := range cases {
		c := doc{t, cm}
		t.Run(c.str("name"), func(t *testing.T) {
			var raws, known, msgs []json.RawMessage
			if txt, ok := c.m["rotation_json"]; ok {
				var s string
				if json.Unmarshal(txt, &s) != nil {
					t.Fatal("rotation_json")
				}
				raws = []json.RawMessage{json.RawMessage(s)}
			} else if json.Unmarshal(c.m["rotations"], &raws) != nil {
				t.Fatal("rotations")
			}
			if k, ok := c.m["known"]; ok && json.Unmarshal(k, &known) != nil {
				t.Fatal("known")
			}
			if json.Unmarshal(c.m["messages_hex"], &msgs) != nil || len(msgs) != len(raws) {
				t.Fatal("messages_hex")
			}
			var startIdx int
			if json.Unmarshal(c.m["start_ik_index"], &startIdx) != nil || pubs[startIdx] != c.str("start_ik_b64") {
				t.Fatal("start_ik")
			}
			start := c.b64("start_ik_b64")
			chain, ok := parse(raws)
			for i, r := range chain {
				var m string
				_ = json.Unmarshal(msgs[i], &m)
				got := hex.EncodeToString(bytes.Join([][]byte{r.OldIK, r.NewIK, r.NewKEM.Bytes()}, nil))
				if got != m {
					t.Fatalf("statement %d: m", i)
				}
			}
			kn, kok := parse(known)
			if !kok {
				t.Fatal("known does not parse")
			}
			libOK := false
			var final []byte
			var kem *suite.PublicKey
			if ok {
				var err error
				if final, kem, _, err = handshake.ResolveChainKnown(start, kn, chain); err == nil {
					libOK = true
				}
			}
			if s2, has := c.m["second_statement"]; has {
				r2, err := handshake.ParseRotation(s2)
				if err != nil || r2.Verify() != nil || !bytes.Equal(r2.OldIK, chain[0].OldIK) || bytes.Equal(r2.NewIK, chain[0].NewIK) {
					t.Fatal("second_statement: not a second valid successor")
				}
			}
			if libOK != docBool(c, "library_valid") {
				t.Fatalf("library verdict %v, the file says %v", libOK, docBool(c, "library_valid"))
			}
			valid := docBool(c, "valid")
			if libOK {
				ik, km := "final_ik_b64", "final_kem_b64"
				if !valid {
					ik, km = "library_final_ik_b64", "library_final_kem_b64"
				}
				if _, has := c.m["final_ik_b64"]; has && !valid {
					t.Fatal("a refused case gives final_ik_b64")
				}
				if rr64(final) != c.str(ik) || rr64(kem.Bytes()) != c.str(km) {
					t.Fatal("final ik or kem")
				}
			}
			if !valid {
				r := c.str("refusal")
				if r == "library" && libOK {
					t.Fatal("refusal \"library\" for a case the library accepts")
				}
				if r != "library" && r != "ik_rollback" && r != "conflict" {
					t.Fatalf("refusal %q", r)
				}
			} else if !libOK {
				t.Fatal("valid, but the library refuses it")
			}
		})
	}
}

// docBool reads a boolean member of a case.
func docBool(d doc, k string) bool {
	var b bool
	if err := json.Unmarshal(d.m[k], &b); err != nil {
		d.t.Fatalf("%s: %v", k, err)
	}
	return b
}
