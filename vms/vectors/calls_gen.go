//go:build vmsvectors

package vectors

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/vettid/vettid-vault/internal/hpkederand"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// genCalls builds calls.json (VAULT-MESSAGING §10.10; not in §16: generated
// here for the apps to reproduce). Everything goes through vms/callwire,
// the code a vault and the reference client run: the caller device's
// ephemeral KEM key, the answering device's encapsulation and k_call, the
// device-signed and vault-vouched shares of both roles, and the vault-signed
// ICE configuration (with servers, and the empty list a vault without a
// calling service signs).
func genCalls() (obj, error) {
	ed := func(seed byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(rep(seed, 32)) }
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	callerDev, callerVault := ed(SeedCallCallerDeviceIK), ed(SeedCallCallerVaultIK)
	calleeDev, calleeVault := ed(SeedCallCalleeDeviceIK), ed(SeedCallCalleeVaultIK)

	// The caller's device: a fresh ephemeral KEM key (call.start `ek`).
	var sk *suite.PrivateKey
	if err := with(newScript(rep(SeedCallOfferKEM, suite.SeedSize)), func() (err error) {
		sk, err = callwire.NewOfferKey()
		return err
	}); err != nil {
		return nil, err
	}
	ek := sk.Public().Bytes()

	// The answering device: enc and k_call (call.answer `enc`).
	var enc, kCall []byte
	if err := with(newScript(rep(RandCallAnswer, hpkederand.RandomnessSize)), func() (err error) {
		enc, kCall, err = callwire.Answer(ek, CallID)
		return err
	}); err != nil {
		return nil, err
	}
	// The exporter secret K, read on the recipient's side (callwire wipes
	// its own copy), and the caller's k_call.
	r, err := suite.SetupRecipient(enc, sk, callwire.LabelCall+CallID)
	if err != nil {
		return nil, err
	}
	k, err := r.Export(callwire.LabelCallKey, callwire.KeySize)
	if err != nil {
		return nil, err
	}
	accepted, err := callwire.Accept(sk, enc, CallID)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(accepted, kCall) {
		return nil, errors.New("vectors: the two devices derive different call keys")
	}

	// share signs a share as its device and vouches for it as its vault.
	var shareM func(role, media string, m []byte, dev, vault ed25519.PrivateKey) (obj, error)
	share := func(role, media string, value []byte, dev, vault ed25519.PrivateKey) (obj, error) {
		return shareM(role, media, callwire.ShareMessage(role, CallID, media, value), dev, vault)
	}
	shareM = func(role, media string, m []byte, dev, vault ed25519.PrivateKey) (obj, error) {
		ds, err := callwire.SignShare(dev, m)
		if err != nil {
			return nil, err
		}
		vm := callwire.VouchMessage(pub(dev), m)
		vs, err := suite.Sign(vault, callwire.LabelVouch, vm)
		if err != nil {
			return nil, err
		}
		if !callwire.ValidShareMessage(m) || callwire.VerifyDeviceShare(pub(dev), m, ds) != nil ||
			callwire.VerifyShare(pub(vault), pub(dev), m, ds, vs) != nil {
			return nil, errors.New("vectors: a call share does not verify")
		}
		return obj{{"role", role}, {"media", media}, {"message_b64", b64(m)}, {"device_sig_b64", b64(ds)},
			{"vouch_message_b64", b64(vm)}, {"vault_sig_b64", b64(vs)}}, nil
	}
	offer, err := share(callwire.RoleOffer, CallMedia, ek, callerDev, callerVault)
	if err != nil {
		return nil, err
	}
	// (C2) Form 2: the suites signed with the share, and key confirmation.
	offered, chosen := []int{2, 1}, 1
	// (0.88.16) Form 2 names both members' vaults.
	parties := callwire.Parties{Caller: pub(callerVault), Callee: pub(calleeVault)}
	offer2, err := shareM(callwire.RoleOffer2, CallMedia, callwire.OfferMessage2(CallID, CallMedia, offered, parties, ek), callerDev, callerVault)
	if err != nil {
		return nil, err
	}
	offer2 = append(offer2, member{"suites", offered})
	answer2, err := shareM(callwire.RoleAnswer2, "", callwire.AnswerMessage2(CallID, chosen, offered, parties, enc), calleeDev, calleeVault)
	if err != nil {
		return nil, err
	}
	answer2 = append(answer2, member{"suite", chosen}, member{"offered", offered})
	// (0.88.16) The form 2 k_call names both members, on the same enc.
	kCall2, err := callwire.Accept2(sk, enc, CallID, parties)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(kCall2, kCall) {
		return nil, errors.New("vectors: the form 2 call key is the form 1 one")
	}
	kConfirm, err := callwire.ConfirmKey(kCall2, CallID)
	if err != nil {
		return nil, err
	}
	confirm := callwire.Confirm(kConfirm, chosen, offered, CallID, parties)
	if !callwire.VerifyConfirm(kConfirm, chosen, offered, CallID, parties, confirm) {
		return nil, errors.New("vectors: confirm does not verify")
	}
	// A call passed on by a relay vault C: B (the callee) answers "C calls
	// B", A checks "A calls C". B's confirm never verifies at A.
	relayVault := ed(SeedCallRelayVaultIK)
	atB := callwire.Parties{Caller: pub(relayVault), Callee: pub(calleeVault)}
	atA := callwire.Parties{Caller: pub(callerVault), Callee: pub(relayVault)}
	kCallB, err := callwire.Accept2(sk, enc, CallID, atB)
	if err != nil {
		return nil, err
	}
	kConfirmB, err := callwire.ConfirmKey(kCallB, CallID)
	if err != nil {
		return nil, err
	}
	kCallA, err := callwire.Accept2(sk, enc, CallID, atA)
	if err != nil {
		return nil, err
	}
	kConfirmA, err := callwire.ConfirmKey(kCallA, CallID)
	if err != nil {
		return nil, err
	}
	confirmRelayed := callwire.Confirm(kConfirmB, chosen, offered, CallID, atB)
	if callwire.VerifyConfirm(kConfirmA, chosen, offered, CallID, atA, confirmRelayed) || bytes.Equal(kCallA, kCallB) {
		return nil, errors.New("vectors: a relayed call confirms")
	}
	answer, err := share(callwire.RoleAnswer, "", enc, calleeDev, calleeVault)
	if err != nil {
		return nil, err
	}
	updates, err := genCallUpdates(parties, shareM, callerDev, callerVault, calleeDev, calleeVault)
	if err != nil {
		return nil, err
	}

	// ICE configurations, signed by the caller's vault for its own device.
	ice := func(servers []callwire.ICEServer) (obj, error) {
		c := &callwire.ICEConfig{CallID: CallID, Exp: time.Unix(CallICEExp, 0).UTC(), Servers: servers}
		cfg, err := c.Marshal()
		if err != nil {
			return nil, err
		}
		sig, err := callwire.SignICE(callerVault, cfg)
		if err != nil {
			return nil, err
		}
		if _, err := callwire.VerifyICE(pub(callerVault), cfg, sig, CallID, time.Unix(CallICEExp-1, 0)); err != nil {
			return nil, err
		}
		return obj{{"config", string(cfg)}, {"ice_config_b64", b64(cfg)}, {"ice_sig_b64", b64(sig)}}, nil
	}
	iceServers, err := ice([]callwire.ICEServer{
		{URLs: []string{"stun:turn.example.org:3478"}},
		{URLs: []string{"turn:turn.example.org:3478?transport=udp", "turns:turn.example.org:443?transport=tcp"},
			Username: "1800000000:" + CallID, Credential: "c2VjcmV0"},
	})
	if err != nil {
		return nil, err
	}
	iceEmpty, err := ice(nil)
	if err != nil {
		return nil, err
	}

	party := func(devSeed, vaultSeed byte, dev, vault ed25519.PrivateKey) obj {
		return obj{{"device_ik_seed_hex", hx(rep(devSeed, 32))}, {"device_ik_b64", b64(pub(dev))},
			{"vault_ik_seed_hex", hx(rep(vaultSeed, 32))}, {"vault_ik_b64", b64(pub(vault))}}
	}
	return obj{
		{"description", "VAULT-MESSAGING §10.10 calls (vms/callwire), generated by vettid-vault for the apps to reproduce; §16 prints k_call, form 2's k_call, k_confirm and confirm, and a relayed call's, from these values. All keys are TEST ONLY. Key agreement: (enc, ctx) = SetupBaseS(ek, info = label_call || call_id) with MLKEM768X25519 (suite 2, as hpke.json), K = ctx.Export(label_call_key, 32), k_call = HKDF-SHA-256(ikm = K, salt = media_salt, info = call_id, L = 32); in form 2 (VAULT-MESSAGING 0.88.16) k_call2 = HKDF-SHA-256(ikm = K, salt = media_salt, info = call_id || caller vault ik || callee vault ik, L = 32), and k_confirm and confirm (with both vault iks after call_id) follow from it; m2 has both vault iks (32 bytes each) before the share. relay_vault_ik_b64 is a third vault C (seed 0x56) that passes the call on: k_call2_relayed_callee_hex and confirm_relayed_b64 are the callee's view \"C calls B\", which never verifies at the caller (\"A calls C\"). Shares: message = role || 0x00 || call_id || 0x00 || media || 0x00 || share (offer: share = ek, media audio or video; answer: share = enc, media empty); device_sig = Ed25519(device ik, label_share || message); vault_sig = Ed25519(vault ik, label_vouch || device_ik || message), the vault being the signing device's own. ICE: ice_sig = Ed25519(vault ik, label_ice || config), config the exact canonical bytes; valid while now < exp and for call_id only. Ed25519 is deterministic (RFC 8032), so every signature here is reproducible. (0.98.0) update: call.update signatures (§10.10 \"Changing a call\"): message = role || 0x00 || call_id || 0x00 || seq || 0x00 || media || 0x00 || caller vault ik || callee vault ik (mu), role update-offer or update-answer, seq in decimal without leading zeros; device_sig and vault_sig as for the shares, by the sending side's device and vault; must_not_verify are signatures over another role's or another seq's mu, none of which verifies."},
		{"label_call", callwire.LabelCall},
		{"label_call_key", callwire.LabelCallKey},
		{"media_salt", callwire.MediaSalt},
		{"label_share", callwire.LabelShare},
		{"label_vouch", callwire.LabelVouch},
		{"label_ice", callwire.LabelICE},
		{"call_id", CallID},
		{"caller", party(SeedCallCallerDeviceIK, SeedCallCallerVaultIK, callerDev, callerVault)},
		{"callee", party(SeedCallCalleeDeviceIK, SeedCallCalleeVaultIK, calleeDev, calleeVault)},
		{"offer_kem_seed_hex", hx(rep(SeedCallOfferKEM, suite.SeedSize))},
		{"ek_b64", b64(ek)},
		{"answer_randomness_hex", hx(rep(RandCallAnswer, hpkederand.RandomnessSize))},
		{"info", callwire.LabelCall + CallID},
		{"enc_b64", b64(enc)},
		{"exporter_hex", hx(k)},
		{"k_call_hex", hx(kCall)},
		{"offer_share", offer},
		{"answer_share", answer},
		{"ice_exp", CallICEExp},
		{"ice", iceServers},
		{"ice_no_servers", iceEmpty},
		{"glare", glareCases()},
		{"offer_share2", offer2},
		{"answer_share2", answer2},
		{"label_confirm", callwire.LabelConfirm},
		{"k_call2_hex", hx(kCall2)},
		{"k_confirm_hex", hx(kConfirm)},
		{"confirm_b64", b64(confirm)},
		{"relay_vault_ik_b64", b64(pub(relayVault))},
		{"k_call2_relayed_callee_hex", hx(kCallB)},
		{"confirm_relayed_b64", b64(confirmRelayed)},
		{"update", updates},
	}, nil
}

// genCallUpdates builds the call.update signatures (VAULT-MESSAGING 0.98.0
// §10.10 "Changing a call", §16): mu through callwire.UpdateMessage with
// both vault keys, signed by the sending side's device under label_share
// and vouched by its vault under label_vouch, as the shares are. The
// caller's offers (seq 1 and 2 with video, seq 12 with audio) and the
// callee's answer (seq 1, video); must_not_verify are signatures checked
// over another role's or another seq's mu, none of which verifies.
func genCallUpdates(p callwire.Parties, shareM func(role, media string, m []byte, dev, vault ed25519.PrivateKey) (obj, error),
	callerDev, callerVault, calleeDev, calleeVault ed25519.PrivateKey) (obj, error) {
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	type signed struct {
		m, ds, vs  []byte
		dev, vault ed25519.PublicKey
	}
	one := func(role string, seq int, media string, dev, vault ed25519.PrivateKey) (obj, signed, error) {
		m := callwire.UpdateMessage(role, CallID, seq, media, p)
		if m == nil {
			return nil, signed{}, errors.New("vectors: no update message")
		}
		o, err := shareM(role, media, m, dev, vault)
		if err != nil {
			return nil, signed{}, err
		}
		ds, _ := callwire.SignShare(dev, m)
		vs, _ := suite.Sign(vault, callwire.LabelVouch, callwire.VouchMessage(pub(dev), m))
		return append(o, member{"seq", seq}), signed{m, ds, vs, pub(dev), pub(vault)}, nil
	}
	offer, so, err := one(callwire.RoleUpdateOffer, 1, "video", callerDev, callerVault)
	if err != nil {
		return nil, err
	}
	answer, sa, err := one(callwire.RoleUpdateAnswer, 1, "video", calleeDev, calleeVault)
	if err != nil {
		return nil, err
	}
	offer2, s2, err := one(callwire.RoleUpdateOffer, 2, "video", callerDev, callerVault)
	if err != nil {
		return nil, err
	}
	offer12, _, err := one(callwire.RoleUpdateOffer, 12, "audio", callerDev, callerVault)
	if err != nil {
		return nil, err
	}
	// The negatives of §16: an offer's signatures over the answer's mu
	// (both signed by the caller's keys, so that only the role differs) and
	// the reverse, and seq 2's over seq 1's and the reverse.
	asAnswer := callwire.UpdateMessage(callwire.RoleUpdateAnswer, CallID, 1, "video", p)
	var negatives []obj
	for _, c := range []struct {
		name string
		s    signed
		over []byte
	}{
		{"update-offer signatures over the update-answer mu", so, asAnswer},
		{"update-answer signatures over the update-offer mu", sa, so.m},
		{"seq 2 signatures over the seq 1 mu", s2, so.m},
		{"seq 1 signatures over the seq 2 mu", so, s2.m},
	} {
		if callwire.VerifyDeviceShare(c.s.dev, c.over, c.s.ds) == nil || callwire.VerifyShare(c.s.vault, c.s.dev, c.over, c.s.ds, c.s.vs) == nil {
			return nil, errors.New("vectors: an update signature verifies over another mu: " + c.name)
		}
		negatives = append(negatives, obj{{"case", c.name}, {"message_b64", b64(c.over)}, {"device_ik_b64", b64(c.s.dev)},
			{"device_sig_b64", b64(c.s.ds)}, {"vault_ik_b64", b64(c.s.vault)}, {"vault_sig_b64", b64(c.s.vs)}})
	}
	return obj{
		{"offer", offer},
		{"answer", answer},
		{"offer_seq2", offer2},
		{"offer_seq12_audio", offer12},
		{"must_not_verify", negatives},
	}, nil
}

// glareCases are §10.10 "Glare" pairs: own is the vault's own ringing
// call, offer the other's; own_wins says whether own goes on (the lower
// call_id, compared as its 26 ASCII bytes).
func glareCases() []obj {
	cases := [][2]string{
		{"01JB2Z6V9K3M4N5P6Q7R8S9T0A", "01JB2Z6V9K3M4N5P6Q7R8S9T0B"}, // the last byte decides
		{"01JB2Z6V9K3M4N5P6Q7R8S9T0B", "01JB2Z6V9K3M4N5P6Q7R8S9T0A"},
		{"01JB2Z6V9K3M4N5P6Q7R8S9T0Z", "01JB2Z6V9K3M4N5P6Q7R8S9T10"}, // an earlier byte decides ('0' < '1'), not the last ('Z' > '0')
		{"01JC000000000000000000000A", "01JB2Z6V9K3M4N5P6Q7R8S9T0Z"}, // the time prefix decides
	}
	out := make([]obj, len(cases))
	for i, c := range cases {
		out[i] = obj{{"own", c[0]}, {"offer", c[1]}, {"own_wins", callwire.LowerWins(c[0], c[1])}}
	}
	return out
}
