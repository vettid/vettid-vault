//go:build vmsvectors

package vectors

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// SeedRekeyRot is the first of the bytes the rekey-with-links cases draw
// from: case i uses tag byte SeedRekeyRot + i, and its ephemeral seed,
// hs.init nonce, hs.resp randomness and hs.fin nonce are 31, 23, 63 and
// 23 times the tag followed by 0x01, 0x02, 0x03 and 0x04.
const SeedRekeyRot byte = 0x90

// rrCase is one rekey of handshake.json's session whose hs.init or hs.resp
// carries rotations (VAULT-MESSAGING 0.85.0 S8).
type rrCase struct {
	name, text string
	// The vault's links in hs.init, from its ik in handshake.json (index
	// -1 here) to identity_rotate.json's keys; from.ik is the last one's.
	initKeys []int
	// broken: the second link starts at key 2 instead of key 1.
	broken bool
	// known: how many of initKeys' links the responder followed already;
	// its stored ik for the vault is then that link's new_ik.
	known int
	// respKey, if not 0: the responder answers under identity_rotate.json's
	// key respKey and carries the link to it from its ik in
	// handshake.json.
	respKey int
	// knownChain, if set, is the keys the responder followed already, from
	// the vault's ik in handshake.json, in place of known.
	knownChain []int
	// fromKey, fromKEM, if not 0: the hs.init's from.ik, from.kem are
	// identity_rotate.json's key fromKey, fromKEM's KEM key, not the last
	// link's.
	fromKey, fromKEM int
	// refusal: the error the responder's Respond gives; nil for a case
	// that completes.
	refusal error
	// textRefusal: the library accepts the hs.init, the text refuses it
	// with this reason (§3.4.1).
	textRefusal string
}

func rrTag(i int, b byte, n int) []byte { return append(rep(SeedRekeyRot+byte(i), n), b) }

// genRekeyRotations builds rekey_rotations.json. Each case starts from
// handshake.json's session as it was before rekey.json (the epochs are
// given as exported then).
func genRekeyRotations(t0 time.Time, vault, peer *principal, peerState, vaultState handshake.EpochState) (obj, error) {
	t1 := t0.Add(24 * time.Hour)
	link := func(from ed25519.PrivateKey, to int) (*handshake.Rotation, error) {
		kem, err := idRotKEM(to)
		if err != nil {
			return nil, err
		}
		return handshake.NewRotation(from, idRotIK(to), kem)
	}
	chain := func(keys []int, broken bool) ([]*handshake.Rotation, error) {
		var out []*handshake.Rotation
		from := vault.ik
		for i, k := range keys {
			if broken && i == 1 {
				from = idRotIK(keys[i-1] + 1)
			}
			l, err := link(from, k)
			if err != nil {
				return nil, err
			}
			out = append(out, l)
			from = idRotIK(k)
		}
		return out, nil
	}
	cases := []rrCase{
		{name: "init_one_link", initKeys: []int{1},
			text: "the vault rotated once since the epoch's signer (keys.json vault -> key 1); its rekey hs.init carries that link and from.ik is key 1. The responder holds keys.json vault and follows the link when it answers"},
		{name: "init_two_links", initKeys: []int{1, 2},
			text: "the vault rotated twice (keys.json vault -> key 1 -> key 2); hs.init carries both links and from.ik is key 2. The responder follows both"},
		{name: "init_followed_then_new", initKeys: []int{1, 2}, known: 1,
			text: "the responder followed keys.json vault -> key 1 already (by identity.rotate; known) and holds key 1. The vault rotated again; hs.init carries the whole chain since the epoch's signer, keys.json vault -> key 1 -> key 2, and from.ik is key 2. The responder skips the link it followed and follows key 1 -> key 2"},
		{name: "init_broken_chain", initKeys: []int{1, 3}, broken: true, refusal: handshake.ErrRotation,
			text: "hs.init carries keys.json vault -> key 1, then key 2 -> key 3: the second link's old_ik is not the first's new_ik. from.ik is key 3. The responder refuses the hs.init, follows no link and sends no hs.resp"},
		{name: "resp_one_link", respKey: 4,
			text: "the responder (keys.json initiator) rotated once since the epoch's signer (keys.json initiator -> key 4). The vault's hs.init carries no links; the responder's hs.resp carries that link and sig_R is made by key 4. The vault verifies sig_R under the key the links reach, and follows them"},
		{name: "init_all_followed", initKeys: []int{1}, known: 1,
			text: "the ordinary case on a device: the responder followed keys.json vault -> key 1 already (by identity.rotate; known) and holds key 1; the vault's rekey hs.init carries the chain since the epoch's signer, keys.json vault -> key 1, and from.ik is key 1. Every link is followed already: followed is empty, and the key reached is the one held"},
		{name: "init_back_to_left_key", initKeys: []int{1, 2, 1}, textRefusal: "ik_rollback",
			text: "hs.init carries keys.json vault -> key 1 -> key 2 -> key 1: the chain returns to key 1, which it left; from.ik is key 1. Every link verifies and vms/handshake accepts it; §3.4.1 Table B refuses it (ik_rollback) before it is answered: no hs.resp, no link followed"},
		{name: "init_from_ik_not_last", initKeys: []int{1}, fromKey: 2, refusal: handshake.ErrIdentity,
			text: "hs.init carries keys.json vault -> key 1, but from.ik is key 2, not the key the links reach: refused, no hs.resp"},
		{name: "init_from_kem_not_last", initKeys: []int{1}, fromKEM: 2, refusal: handshake.ErrIdentity,
			text: "hs.init carries keys.json vault -> key 1 and from.ik is key 1, but from.kem is key 2's KEM key, not the last link's new_kem: refused, no hs.resp"},
		{name: "init_old_ik_without_links", knownChain: []int{1}, refusal: handshake.ErrIdentity,
			text: "the responder followed keys.json vault -> key 1 already (known) and holds key 1; an hs.init with no links comes from the vault's earlier ik, keys.json vault: refused, no hs.resp"},
	}
	var out []any
	for i, c := range cases {
		o, err := c.render(i, t1, vault, peer, peerState, vaultState, chain, link)
		if err != nil {
			return nil, fmt.Errorf("vectors: %s: %w", c.name, err)
		}
		out = append(out, o)
	}
	return obj{
		{"description", "VAULT-MESSAGING §6.5 rekeys whose hs.init or hs.resp carries rotations (0.85.0 S8: a rekey carries the links since the epoch's signer, §3.4.1 Table B rows Current and Reached), and §3.4.1 \"A device or agent and its vault's links\" (0.101.11). Each case rekeys the session of handshake.json, 24 h after it, from that session's state before rekey.json: the vault (keys.json vault) initiates, the responder (keys.json initiator) answers, exactly as rekey.json does except for the links and the keys they reach. A device or agent answers its vault's rekey on the same wire (only the epoch's lifetime differs). The links' keys are identity_rotate.json's: key i has ik seed 31 x 0xe0 || i and KEM seed 31 x 0xe1 || i; the hs.init's from.kem is the last link's new_kem. Per case, the inputs are fixed: tag = 0x90 + case index, the initiator's ephemeral seed 31 x tag || 0x01, the hs.init nonce 23 x tag || 0x02, the hs.resp encapsulation randomness 63 x tag || 0x03, the hs.fin nonce 23 x tag || 0x04. The responder holds responder_stored_vault_ik_b64 for the vault, and responder_known, the links it followed already. A case that completes gives hs.resp and hs.fin, the new epoch (as the vault holds it: k_i2r is the vault's send key), followed (the links the receiver of the rotations follows, past those it followed already) and final_ik_b64 and final_kem_b64 (the key they reach: sig_I of hs.fin, or sig_R of hs.resp, verifies under it). A device follows its vault's links when it answers the hs.init, and in the same write drops every answer awaiting hs.fin pinned to another ik. A refused case gives refusal (ErrRotation, ErrIdentity: vms/handshake's own refusal; ik_rollback: one the text makes and vms/handshake alone does not, library_valid true), where (the rule) and no hs.resp. Fixed test-only inputs."},
		{"cases", out},
	}, nil
}

func (c rrCase) render(i int, t1 time.Time, vault, peer *principal, peerState, vaultState handshake.EpochState,
	chain func([]int, bool) ([]*handshake.Rotation, error), link func(ed25519.PrivateKey, int) (*handshake.Rotation, error)) (obj, error) {
	vaultEpoch, err := handshake.ImportEpoch(vaultState)
	if err != nil {
		return nil, err
	}
	peerEpoch, err := handshake.ImportEpoch(peerState)
	if err != nil {
		return nil, err
	}
	initRot, err := chain(c.initKeys, c.broken)
	if err != nil {
		return nil, err
	}
	initIK, initKEM := vault.ik, vault.kem.Public()
	if n := len(c.initKeys); n > 0 {
		initIK = idRotIK(c.initKeys[n-1])
		if initKEM, err = idRotKEM(c.initKeys[n-1]); err != nil {
			return nil, err
		}
	}
	stored := vault.ikPub()
	known := initRot[:c.known]
	if c.knownChain != nil {
		if known, err = chain(c.knownChain, false); err != nil {
			return nil, err
		}
	}
	if len(known) > 0 {
		stored = known[len(known)-1].NewIK
	}
	if c.fromKey != 0 {
		initIK = idRotIK(c.fromKey)
	}
	if c.fromKEM != 0 {
		if initKEM, err = idRotKEM(c.fromKEM); err != nil {
			return nil, err
		}
	}
	respIK := peer.ik
	var respRot []*handshake.Rotation
	if c.respKey != 0 {
		l, err := link(peer.ik, c.respKey)
		if err != nil {
			return nil, err
		}
		respIK, respRot = idRotIK(c.respKey), []*handshake.Rotation{l}
	}
	ids := func(k string) string { return fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S9T%s%d", k, i) }
	var in *handshake.Initiator
	if err := with(newScript(rrTag(i, 1, 31), rrTag(i, 2, 23)), func() error {
		var err error
		in, err = handshake.NewInitiator(handshake.InitiatorConfig{
			Purpose: handshake.PurposeRekey, Current: vaultEpoch,
			Identity: initIK, StaticKEM: initKEM, Relay: vault.addr, Suites: []int{2},
			ResponderIK: peer.ikPub(), ResponderRelayKey: peer.relayPub(), Rotations: initRot,
			Policy: handshake.PolicyVaultToVault, ID: ids("B"), FinID: ids("D"), Now: t1,
		})
		return err
	}); err != nil {
		return nil, err
	}
	envInit := in.Envelope()
	pend, err := handshake.OpenRekeyInit(envInit, peerEpoch, t1)
	if err != nil {
		return nil, err
	}
	initInner, err := pend.Inner().Marshal(envelope.ModeSession)
	if err != nil {
		return nil, err
	}
	initBody, err := pend.Init().Marshal()
	if err != nil {
		return nil, err
	}
	stmts, _ := statementsObj(initRot)
	knownStmts, _ := statementsObj(known)
	o := obj{
		{"name", c.name},
		{"description", c.text},
		{"inputs", obj{
			{"ts", envelope.FormatTS(t1)},
			{"initiator_eph_seed_hex", hx(rrTag(i, 1, 31))},
			{"init_nonce_hex", hx(rrTag(i, 2, 23))},
			{"resp_encapsulation_randomness_hex", hx(rrTag(i, 3, 63))},
			{"fin_nonce_hex", hx(rrTag(i, 4, 23))},
			{"init_id", ids("B")}, {"resp_id", ids("C")}, {"fin_id", ids("D")},
		}},
		{"responder_stored_vault_ik_b64", b64(stored)},
		{"responder_known", knownStmts},
		{"init_rotations", stmts},
		{"hs_init_inner", string(initInner)},
		{"hs_init_body", string(initBody)},
		{"hs_init_envelope_b64", b64(envInit)},
	}
	var (
		resp *handshake.Responder
		renv []byte
	)
	err = with(newScript(rrTag(i, 3, 63)), func() error {
		var err error
		resp, renv, err = pend.Respond(handshake.ResponderConfig{
			Identity: respIK, Policy: handshake.PolicyVaultToVault, Rotations: respRot,
			CollectSender: vault.relayPub(), RecordRelayKey: vault.relayPub(),
			KnownInitiatorIK: stored, KnownInitiatorChain: known,
			ID: ids("C"), Now: t1,
		})
		return err
	})
	if c.textRefusal != "" {
		if err != nil {
			return nil, fmt.Errorf("the library refuses: %v", err)
		}
		resp.Abort()
		return append(o, member{"refusal", c.textRefusal},
			member{"where", "§3.4.1 Table B, row Reached (ik_rollback): links that return to a key the chain has left (the stored ik, an old_ik of the links followed, or an earlier link's new_ik) refuse the hs.init before it is answered; vms/handshake alone accepts it"},
			member{"library_valid", true}, member{"valid", false}), nil
	}
	if c.refusal != nil {
		if !errors.Is(err, c.refusal) {
			return nil, fmt.Errorf("refusal %v, want %v", err, c.refusal)
		}
		name, where := "ErrRotation", "§3.4.1 Table B and S8: the links must form a chain from the responder's stored ik (past the links it followed) to from.ik; vms/handshake ResolveChainKnown: ErrRotation"
		if errors.Is(err, handshake.ErrIdentity) {
			name, where = "ErrIdentity", "§3.4.1 Table B and S8: from.ik is the responder's stored ik, or the key the links reach, and from.kem the last link's new_kem; vms/handshake Respond: ErrIdentity"
		}
		return append(o, member{"refusal", name}, member{"where", where},
			member{"library_valid", false}, member{"valid", false}), nil
	}
	if err != nil {
		return nil, err
	}
	var res *handshake.Result
	if err := with(newScript(rrTag(i, 4, 23)), func() error {
		var err error
		res, err = in.HandleResp(renv, peer.relayPub(), t1)
		return err
	}); err != nil {
		return nil, err
	}
	fr, err := resp.HandleFin(res.Fin, vault.relayPub(), t1)
	if err != nil {
		return nil, err
	}
	if fr.Epoch.ID() != res.Epoch.ID() {
		return nil, errors.New("rekey epoch mismatch")
	}
	re, _ := envelope.Parse(renv)
	eph, err := suite.NewPrivateKey(rrTag(i, 1, 31))
	if err != nil {
		return nil, err
	}
	rpad, _, err := envelope.OpenSealed(re, eph)
	if err != nil {
		return nil, err
	}
	rin, err := envelope.DecodeInner(rpad, envelope.ModeSealed)
	if err != nil {
		return nil, err
	}
	// What the receiver of the rotations follows, and the key it reaches.
	links, from, kn := initRot, stored, known
	if c.respKey != 0 {
		links, from, kn = respRot, peer.ikPub(), nil
	}
	final, kem, n, err := handshake.ResolveChainKnown(from, kn, links)
	if err != nil {
		return nil, err
	}
	followed, _ := statementsObj(links[n:])
	if kem == nil {
		kem = initKEM // every link followed already: the key held, announced as from.kem
	}
	return append(o,
		member{"hs_resp_inner", mustInner(rin)},
		member{"hs_resp_envelope_b64", b64(renv)},
		member{"hs_fin_envelope_b64", b64(res.Fin)},
		member{"new_epoch", epochObj(res.Epoch)},
		member{"followed", followed},
		member{"final_ik_b64", b64(final)},
		member{"final_kem_b64", b64(kem.Bytes())},
		member{"valid", true},
	), nil
}
