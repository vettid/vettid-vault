package callwire

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/vettid/vettid-vault/vms/suite"
)

// §10.10 "Changing a call" (0.98.0): mu is role, call_id, seq (decimal, no
// leading zeros), media, each followed by 0x00, then caller_ik || callee_ik;
// §16's printed mu for seq 1 and 12 with calls.json's vault keys.
func TestUpdateMessage(t *testing.T) {
	const id = "01JB2Z6V9K3M4N5P6Q7R8S9T50"
	key := func(seed byte) ed25519.PublicKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)).Public().(ed25519.PublicKey)
	}
	p := Parties{Caller: key(0x51), Callee: key(0x53)}
	for _, c := range []struct {
		role  string
		seq   int
		media string
		want  string
	}{
		{RoleUpdateOffer, 1, "video", "7570646174652d6f666665720030314a42325a3656394b334d344e355036513752385339543530003100766964656f00c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445af80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0"},
		{RoleUpdateAnswer, 1, "video", "7570646174652d616e737765720030314a42325a3656394b334d344e355036513752385339543530003100766964656f00c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445af80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0"},
		{RoleUpdateOffer, 12, "audio", "7570646174652d6f666665720030314a42325a3656394b334d344e35503651375238533954353000313200617564696f00c050c5637a44fa8629fff3cccce2300cb362a63d99d95fc54145266f4332445af80cccdce4ae1c07ae208a2adf99a310ae4207e0306fa0236110b06827bbb8d0"},
	} {
		m := UpdateMessage(c.role, id, c.seq, c.media, p)
		if hex.EncodeToString(m) != c.want {
			t.Errorf("%s seq %d: %x", c.role, c.seq, m)
		}
		if !ValidShareMessage(m) || VouchingParty(m) != nil {
			t.Errorf("%s seq %d: not an update a vault vouches for by its own rule", c.role, c.seq)
		}
		got, ok := UpdateParties(m)
		if !ok || !got.Caller.Equal(p.Caller) || !got.Callee.Equal(p.Callee) {
			t.Errorf("%s seq %d: parties", c.role, c.seq)
		}
	}
	for name, m := range map[string][]byte{
		"seq 0":        UpdateMessage(RoleUpdateOffer, id, 0, "audio", p),
		"seq too big":  UpdateMessage(RoleUpdateOffer, id, MaxUpdateSeq+1, "audio", p),
		"no media":     UpdateMessage(RoleUpdateOffer, id, 1, "", p),
		"bad media":    UpdateMessage(RoleUpdateOffer, id, 1, "text", p),
		"share role":   UpdateMessage(RoleOffer, id, 1, "audio", p),
		"one party":    UpdateMessage(RoleUpdateOffer, id, 1, "audio", Parties{Caller: p.Caller}),
		"short callee": UpdateMessage(RoleUpdateOffer, id, 1, "audio", Parties{Caller: p.Caller, Callee: p.Callee[:31]}),
	} {
		if m != nil {
			t.Errorf("%s: %x", name, m)
		}
	}
	if m := UpdateMessage(RoleUpdateAnswer, id, MaxUpdateSeq, "audio", p); !ValidShareMessage(m) {
		t.Error("seq 65535 refused")
	}
}

// A vault vouches only for an update's mu exactly as UpdateMessage writes
// it.
func TestValidUpdateMessage(t *testing.T) {
	const id = "01JABCDEFGHJKMNPQRSTVWXYZ0"
	pp := Parties{Caller: bytes.Repeat([]byte{0}, 32), Callee: bytes.Repeat([]byte{9}, 32)} // keys may hold 0x00
	raw := func(role, cid, seq, media string, tail []byte) []byte {
		m := []byte(role + "\x00" + cid + "\x00" + seq + "\x00" + media + "\x00")
		return append(m, tail...)
	}
	keys := append(append([]byte(nil), pp.Caller...), pp.Callee...)
	if !ValidShareMessage(raw(RoleUpdateOffer, id, "7", "audio", keys)) {
		t.Fatal("a well-formed mu refused")
	}
	for name, m := range map[string][]byte{
		"leading zero":   raw(RoleUpdateOffer, id, "07", "audio", keys),
		"zero":           raw(RoleUpdateOffer, id, "0", "audio", keys),
		"too big":        raw(RoleUpdateOffer, id, "65536", "audio", keys),
		"sign":           raw(RoleUpdateOffer, id, "+7", "audio", keys),
		"empty seq":      raw(RoleUpdateOffer, id, "", "audio", keys),
		"bad media":      raw(RoleUpdateOffer, id, "7", "text", keys),
		"empty media":    raw(RoleUpdateAnswer, id, "7", "", keys),
		"bad call_id":    raw(RoleUpdateOffer, id[:25], "7", "audio", keys),
		"short keys":     raw(RoleUpdateOffer, id, "7", "audio", keys[1:]),
		"long keys":      raw(RoleUpdateOffer, id, "7", "audio", append(keys, 0)),
		"unknown role":   raw("update-other", id, "7", "audio", keys),
		"no separator":   []byte(RoleUpdateOffer),
		"missing fields": []byte(RoleUpdateOffer + "\x00" + id + "\x007"),
	} {
		if ValidShareMessage(m) {
			t.Errorf("%s accepted", name)
		}
		if _, ok := UpdateParties(m); ok {
			t.Errorf("%s: parties read", name)
		}
	}
}

// An update's signature never verifies as another role's, another seq's or
// a share's (the role and seq are bound into mu).
func TestUpdateSignaturesBound(t *testing.T) {
	const id = "01JABCDEFGHJKMNPQRSTVWXYZ0"
	dev := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x50}, 32))
	vlt := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, 32))
	devPub, vltPub := dev.Public().(ed25519.PublicKey), vlt.Public().(ed25519.PublicKey)
	p := Parties{Caller: vltPub, Callee: bytes.Repeat([]byte{3}, 32)}
	m := UpdateMessage(RoleUpdateOffer, id, 2, "video", p)
	ds, _ := SignShare(dev, m)
	vs, _ := suite.Sign(vlt, LabelVouch, VouchMessage(devPub, m))
	if err := VerifyShare(vltPub, devPub, m, ds, vs); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string][]byte{
		"answer":  UpdateMessage(RoleUpdateAnswer, id, 2, "video", p),
		"seq 1":   UpdateMessage(RoleUpdateOffer, id, 1, "video", p),
		"seq 20":  UpdateMessage(RoleUpdateOffer, id, 20, "video", p),
		"audio":   UpdateMessage(RoleUpdateOffer, id, 2, "audio", p),
		"swapped": UpdateMessage(RoleUpdateOffer, id, 2, "video", Parties{Caller: p.Callee, Callee: p.Caller}),
	} {
		if VerifyShare(vltPub, devPub, other, ds, vs) == nil {
			t.Errorf("verifies as %s", name)
		}
	}
}
