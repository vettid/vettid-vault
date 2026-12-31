package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/hpkederand"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// checkRekeyRotationsVectors checks rekey_rotations.json from the
// receiving side. For each case: hs.init as the responder opens it under
// handshake.json's epoch, its links judged from the responder's stored ik
// past the links it followed (the verdict, the links followed and the key
// reached); then, for a case that completes, hs.resp as the vault opens
// it (sig_R under the key the responder's links reach, not under its old
// ik), the new epoch by hand from K_s = the old rk, and hs.fin, which a
// responder pinned to from.ik accepts and one pinned to its stored ik
// refuses.
func checkRekeyRotationsVectors(t *testing.T, dir string) {
	keys := load(t, dir, "keys.json")
	vault := checkPrincipal(t, keys.sub("vault"))
	peer := checkPrincipal(t, keys.sub("initiator"))
	hs := load(t, dir, "handshake.json")
	d := load(t, dir, "rekey_rotations.json")
	var cases []map[string]json.RawMessage
	if err := json.Unmarshal(d.m["cases"], &cases); err != nil || len(cases) == 0 {
		t.Fatal("cases")
	}
	stmts := func(c doc, k string) []*handshake.Rotation {
		var raws []json.RawMessage
		if err := json.Unmarshal(c.m[k], &raws); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		var out []*handshake.Rotation
		for _, raw := range raws {
			r, err := handshake.ParseRotation(raw)
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
			out = append(out, r)
		}
		return out
	}
	same := func(a, b []*handshake.Rotation) bool {
		if len(a) != len(b) {
			return false
		}
		for i := range a {
			if !bytes.Equal(a[i].Marshal(), b[i].Marshal()) {
				return false
			}
		}
		return true
	}
	vaultIK := vault.ik.Public().(ed25519.PublicKey)
	peerIK := peer.ik.Public().(ed25519.PublicKey)
	vaultRelay := vault.relay.Public().(ed25519.PublicKey)
	names := map[string]bool{}
	for _, cm := range cases {
		c := doc{t, cm}
		names[c.str("name")] = true
		t.Run(c.str("name"), func(t *testing.T) {
			c.t = t
			in := c.sub("inputs")
			t1, err := time.Parse(time.RFC3339, in.str("ts"))
			if err != nil {
				t.Fatal(err)
			}
			peerOld := epochFrom(t, hs, true, handshake.PolicyVaultToVault, time.Time{})
			envInit := c.b64("hs_init_envelope_b64")
			eq(t, "hs.init nonce", envInit[20:44], in.hex("init_nonce_hex"))
			pend, err := handshake.OpenRekeyInit(envInit, peerOld, t1)
			if err != nil {
				t.Fatal(err)
			}
			ij, _ := pend.Inner().Marshal(envelope.ModeSession)
			if string(ij) != c.str("hs_init_inner") || pend.Inner().ID != in.str("init_id") {
				t.Errorf("hs.init inner %s", ij)
			}
			body := pend.Init()
			if bj, _ := body.Marshal(); string(bj) != c.str("hs_init_body") || body.Purpose != handshake.PurposeRekey {
				t.Error("hs.init body")
			}
			eph, err := suite.NewPrivateKey(in.hex("initiator_eph_seed_hex"))
			if err != nil || !body.Eph.Equal(eph.Public()) {
				t.Fatal("eph")
			}
			rots := stmts(c, "init_rotations")
			if !same(body.Rotations, rots) {
				t.Fatal("hs.init rotations")
			}
			stored := c.b64("responder_stored_vault_ik_b64")
			known := stmts(c, "responder_known")
			if len(known) == 0 && !bytes.Equal(stored, vaultIK) || len(known) > 0 && !bytes.Equal(stored, known[len(known)-1].NewIK) {
				t.Fatal("the stored ik is not where known ends")
			}
			final, kem, n, rerr := handshake.ResolveChainKnown(stored, known, rots)
			var valid bool
			if json.Unmarshal(c.m["valid"], &valid) != nil {
				t.Fatal("valid")
			}
			if !valid {
				if _, ok := c.m["hs_resp_envelope_b64"]; ok {
					t.Error("a refused case carries an hs.resp")
				}
				respond := func() error {
					_, _, err := pend.Respond(handshake.ResponderConfig{Identity: peer.ik, Policy: handshake.PolicyVaultToVault,
						CollectSender: vaultRelay, RecordRelayKey: vaultRelay, KnownInitiatorIK: stored, KnownInitiatorChain: known, Now: t1})
					return err
				}
				var libValid bool
				if json.Unmarshal(c.m["library_valid"], &libValid) != nil {
					t.Fatal("library_valid")
				}
				switch r := c.str("refusal"); r {
				case "ErrRotation":
					if err := respond(); !errors.Is(rerr, handshake.ErrRotation) || !errors.Is(err, handshake.ErrRotation) || libValid {
						t.Fatalf("refused case: %v, %v", rerr, err)
					}
				case "ErrIdentity":
					if err := respond(); !errors.Is(err, handshake.ErrIdentity) || libValid {
						t.Fatalf("refused case: %v", err)
					}
				case "ik_rollback":
					// The library accepts it; the text refuses it: past the links
					// followed, the chain returns to a key it left.
					if rerr != nil || !returnsToLeftKey(stored, known, rots[n:]) || !libValid {
						t.Fatalf("ik_rollback case: %v", rerr)
					}
					if err := respond(); err != nil {
						t.Fatalf("the library refuses the ik_rollback case: %v", err)
					}
				default:
					t.Fatalf("refusal %q", r)
				}
				return
			}
			if rerr != nil {
				t.Fatal(rerr)
			}
			// The ik the hs.fin is verified under: from.ik.
			initIK := vaultIK
			if len(rots) > 0 {
				if !bytes.Equal(final, body.From.IK) || kem != nil && !kem.Equal(body.From.KEM) {
					t.Fatal("the links do not reach from.ik and from.kem")
				}
				if kem == nil { // every link followed already: the key held
					if n != len(rots) || !bytes.Equal(final, stored) {
						t.Fatal("no new KEM key, yet a link to follow")
					}
					kem = body.From.KEM
				}
				initIK = final
				if !same(rots[n:], stmts(c, "followed")) {
					t.Error("followed")
				}
				eq(t, "final ik", final, c.b64("final_ik_b64"))
				eq(t, "final kem", kem.Bytes(), c.b64("final_kem_b64"))
			} else if !bytes.Equal(body.From.IK, vaultIK) {
				t.Fatal("from.ik")
			}

			// hs.resp, as the vault opens it with its ephemeral key.
			envResp := c.b64("hs_resp_envelope_b64")
			re, err := envelope.Parse(envResp)
			if err != nil {
				t.Fatal(err)
			}
			rpad, rexp, err := envelope.OpenSealed(re, eph)
			if err != nil {
				t.Fatal(err)
			}
			rin, err := envelope.DecodeInner(rpad, envelope.ModeSealed)
			if err != nil || rin.Type != "hs.resp" || rin.ID != in.str("resp_id") {
				t.Fatalf("hs.resp inner: %v", err)
			}
			if rj, _ := rin.Marshal(envelope.ModeSealed); string(rj) != c.str("hs_resp_inner") {
				t.Error("hs.resp inner")
			}
			s, _ := hpkederand.NewSender(eph.Public().Bytes(), []byte(suite.InfoSealed), in.hex("resp_encapsulation_randomness_hex"))
			eq(t, "hs.resp enc", envResp[20:1140], s.Enc())
			sct, _ := s.Seal(envResp[:1140], rpad)
			eq(t, "hs.resp", append(bytes.Clone(envResp[:1140]), sct...), envResp)
			resp, err := handshake.ParseResp(rin.Body, handshake.PurposeRekey)
			if err != nil {
				t.Fatal(err)
			}
			th1 := sha256.Sum256(append([]byte("vettid/vms/2/th1"), envInit...))
			th := sha256.Sum256(append(append([]byte("vettid/vms/2/th"), envInit...), envResp[:1140]...))
			respIK := peerIK
			if len(resp.Rotations) > 0 {
				rf, rk, rn, err := handshake.ResolveChainKnown(peerIK, nil, resp.Rotations)
				if err != nil || rn != 0 {
					t.Fatalf("hs.resp rotations: %v", err)
				}
				if !same(resp.Rotations, stmts(c, "followed")) {
					t.Error("followed")
				}
				eq(t, "final ik", rf, c.b64("final_ik_b64"))
				eq(t, "final kem", rk.Bytes(), c.b64("final_kem_b64"))
				respIK = rf
				if handshake.VerifyResp(peerIK, th, resp.Sig) == nil {
					t.Error("sig_R verifies under the responder's old ik")
				}
			}
			if handshake.VerifyResp(respIK, th, resp.Sig) != nil {
				t.Error("sig_R")
			}

			// The new epoch, by hand (§6.3).
			ks := hs.hex("rk_hex")
			ke, _ := rexp.Export("vettid/vms/2/hs-ke", 32)
			prk, err := hkdf.Extract(sha256.New, append(bytes.Clone(ke), ks...), []byte("vettid/vms/2/session"))
			if err != nil {
				t.Fatal(err)
			}
			ne := c.sub("new_epoch")
			for _, x := range []struct {
				label, key string
				n          int
			}{{"i2r", "k_i2r_hex", 32}, {"r2i", "k_r2i_hex", 32}, {"kid-i2r", "kid_i2r_hex", 8}, {"kid-r2i", "kid_r2i_hex", 8}, {"rk", "rk_hex", 32}, {"epoch", "epoch_id_hex", 16}} {
				eq(t, x.key, hkdfExpand(t, prk, "vettid/vms/2/"+x.label, th[:], x.n), ne.hex(x.key))
			}

			// hs.fin: a responder pinned to from.ik accepts it; one pinned to
			// the ik it held before following the links refuses it.
			eq(t, "hs.fin nonce", c.b64("hs_fin_envelope_b64")[20:44], in.hex("fin_nonce_hex"))
			pinned := func(ik ed25519.PublicKey) *handshake.Responder {
				r, err := handshake.RestoreResponder(handshake.ResponderState{
					Ks: ks, Ke: ke, PRK: prk, KI2R: ne.hex("k_i2r_hex"), KR2I: ne.hex("k_r2i_hex"), RK: ne.hex("rk_hex"),
					Th1: th1[:], Th: th[:], KidI2R: ne.hex("kid_i2r_hex"), KidR2I: ne.hex("kid_r2i_hex"), EpochID: ne.hex("epoch_id_hex"),
					VerifyIK: ik, Sender: vaultRelay, Suite: 2, Policy: handshake.PolicyVaultToVault, Purpose: handshake.PurposeRekey,
				})
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			fr, err := pinned(initIK).HandleFin(c.b64("hs_fin_envelope_b64"), vaultRelay, t1)
			if err != nil {
				t.Fatalf("hs.fin: %v", err)
			}
			if !bytes.Equal(fr.Epoch.Export().ID, ne.hex("epoch_id_hex")) || fr.Inner.ID != in.str("fin_id") {
				t.Error("hs.fin epoch or id")
			}
			if !bytes.Equal(stored, initIK) {
				if _, err := pinned(stored).HandleFin(c.b64("hs_fin_envelope_b64"), vaultRelay, t1); err == nil {
					t.Error("an answer pinned to the stored ik accepts hs.fin")
				}
			}
		})
	}
	for _, n := range []string{"init_one_link", "init_two_links", "init_followed_then_new", "init_broken_chain", "resp_one_link",
		"init_all_followed", "init_back_to_left_key", "init_from_ik_not_last", "init_from_kem_not_last", "init_old_ik_without_links"} {
		if !names[n] {
			t.Errorf("case %s missing", n)
		}
	}
}

// returnsToLeftKey reports whether links, followed from stored past the
// links known, reach a key the chain has left: stored, an old_ik of known,
// or a new_ik of an earlier one of links (§3.4.1 Table B, ik_rollback).
func returnsToLeftKey(stored []byte, known, links []*handshake.Rotation) bool {
	left := [][]byte{stored}
	for _, r := range known {
		left = append(left, r.OldIK)
	}
	for _, r := range links {
		for _, k := range left {
			if bytes.Equal(k, r.NewIK) {
				return true
			}
		}
		left = append(left, r.NewIK)
	}
	return false
}
