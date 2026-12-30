package client

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §3.4.1 Table B (ik_rollback): the device follows no chain from the
// vault that comes back to a key it has left, the current one included;
// a chain that moves on is followed.
func TestFollowLinksRefusesAChainBackToALeftKey(t *testing.T) {
	_, v, d := pair(t)
	key := func() ed25519.PrivateKey {
		s, _ := suite.RandomBytes(32)
		return ed25519.NewKeyFromSeed(s)
	}
	rot := func(a, b ed25519.PrivateKey) *handshake.Rotation {
		r, err := handshake.NewRotation(a, b, v.kem.Public())
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ik1, ik2, ik3 := v.ik, key(), key()
	for _, c := range [][]*handshake.Rotation{
		{rot(ik1, ik2), rot(ik2, ik1)},
		{rot(ik1, ik2), rot(ik2, ik3), rot(ik3, ik2)},
	} {
		d.followLinks(c)
		if !bytes.Equal(d.st.Vault.IK, ik1.Public().(ed25519.PublicKey)) || len(d.st.Vault.Chain) != 0 {
			t.Fatalf("%d links: followed a chain back to a left key", len(c))
		}
	}
	// Moving on, then back to the key left before.
	d.followLinks([]*handshake.Rotation{rot(ik1, ik2)})
	if !bytes.Equal(d.st.Vault.IK, ik2.Public().(ed25519.PublicKey)) || len(d.st.Vault.Chain) != 1 {
		t.Fatal("a valid link not followed")
	}
	d.followLinks([]*handshake.Rotation{rot(ik1, ik2), rot(ik2, ik1)})
	if !bytes.Equal(d.st.Vault.IK, ik2.Public().(ed25519.PublicKey)) || len(d.st.Vault.Chain) != 1 {
		t.Fatal("followed a link back to the key left before")
	}
}
