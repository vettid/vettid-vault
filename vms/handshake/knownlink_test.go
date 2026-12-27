package handshake

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/vettid/vettid-vault/vms/suite"
)

// A compact known link keeps old_ik, new_ik and SHA-256(m): it reads back
// as itself, is recognised as the same link, never verifies, and the
// wire's parse refuses it.
func TestCompactKnownRoundTrip(t *testing.T) {
	p := newParty(t, 0x10)
	r := rotateParty(t, p, 0x30)
	raw := r.CompactKnown()
	c, err := ParseKnown(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Compact() || !suite.EqualPublic(c.OldIK, r.OldIK) || !suite.EqualPublic(c.NewIK, r.NewIK) || !bytes.Equal(c.Digest(), r.Digest()) {
		t.Fatal("not read back as itself")
	}
	if len(raw) != 130 {
		t.Fatalf("%d bytes", len(raw))
	}
	if !bytes.Equal(c.MarshalKnown(), raw) || !bytes.Equal(r.MarshalKnown(), r.Marshal()) {
		t.Fatal("MarshalKnown is not each form's own")
	}
	if c.Verify() == nil {
		t.Fatal("a compact link verified")
	}
	if _, err := ParseRotation(raw); err == nil {
		t.Fatal("the wire's parse took a compact link")
	}
	if f, err := ParseKnown(r.Marshal()); err != nil || f.Compact() || f.Verify() != nil {
		t.Fatal("a full statement not read as one")
	}
	for _, bad := range []string{`"` + base64.StdEncoding.EncodeToString(make([]byte, 95)) + `"`, `"not base64!"`, `"` + base64.RawStdEncoding.EncodeToString(make([]byte, 96)) + `x"`, `12`} {
		if _, err := ParseKnown(json.RawMessage(bad)); err == nil {
			t.Fatalf("read %s", bad)
		}
	}
}

// KnownPrefix recognises a compact known link by its digest: the same
// statement is known; one with the same keys and another new_kem is not.
func TestKnownPrefixCompact(t *testing.T) {
	p := newParty(t, 0x10)
	old := p.ik
	r1 := rotateParty(t, p, 0x30)
	r2 := rotateParty(t, p, 0x40)
	c1, _ := ParseKnown(r1.CompactKnown())
	if n := KnownPrefix([]*Rotation{c1, r2}, []*Rotation{r1, r2}); n != 2 {
		t.Fatalf("prefix %d", n)
	}
	otherKEM, err := suite.NewPrivateKey(seed(0x77))
	if err != nil {
		t.Fatal(err)
	}
	newIK := ed25519.NewKeyFromSeed(seed(0x30)) // r1's new key, as rotateParty made it
	twin, err := NewRotation(old, newIK, otherKEM.Public())
	if err != nil {
		t.Fatal(err)
	}
	if n := KnownPrefix([]*Rotation{c1}, []*Rotation{twin}); n != 0 {
		t.Fatal("another new_kem taken as the known link")
	}
	final, _, n, err := ResolveChainKnown(r1.NewIK, []*Rotation{c1}, []*Rotation{r1, r2})
	if err != nil || n != 1 || !suite.EqualPublic(final, r2.NewIK) {
		t.Fatalf("resolve: %v, %d", err, n)
	}
}

// A reconnect whose initiator knows the responder's first rotation only
// compact, through its snapshot: the answer carries both rotations, and
// the known one is not followed again. Without it the answer fails.
func TestReconnectCompactKnownThroughSnapshot(t *testing.T) {
	for _, known := range []bool{true, false} {
		i, r := newParty(t, 0x10), newParty(t, 0x20)
		ei, _ := runHandshake(t, i, r, PurposeConnection)
		rot1 := rotateParty(t, r, 0x60)
		mid := r.kem
		rot2 := rotateParty(t, r, 0x70)
		cfg := initCfg(i, r, PurposeReconnect)
		cfg.Ctx = EpochCtx(ei.ID())
		cfg.ResponderIK, cfg.ResponderEK = rot1.NewIK, mid.Public()
		if known {
			c1, _ := ParseKnown(rot1.CompactKnown())
			cfg.KnownResponderChain = []*Rotation{c1}
		}
		ini, err := NewInitiator(cfg)
		if err != nil {
			t.Fatal(err)
		}
		is, err := ini.Export()
		if err != nil {
			t.Fatal(err)
		}
		ini2, err := RestoreInitiator(roundTrip(t, is), i.ik)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		lookup := func(kid suite.Kid) *suite.PrivateKey {
			if k := r.lookup(kid); k != nil {
				return k
			}
			if kid.Equal(mid.Public().Kid()) {
				return mid
			}
			return nil
		}
		p, err := OpenInit(ini.Envelope(), lookup, t0)
		if err != nil {
			t.Fatal(err)
		}
		rcfg := respCfg(i, r, PurposeReconnect)
		rcfg.RecordRelayKey, rcfg.KnownInitiatorIK = i.relayPK(), i.pub()
		rcfg.ExpectedCtx = EpochCtx(ei.ID())
		rcfg.Rotations = []*Rotation{rot1, rot2}
		_, respEnv, err := p.Respond(rcfg)
		if err != nil {
			t.Fatal(err)
		}
		res, err := ini2.HandleResp(respEnv, r.relayPK(), t0)
		if known && (err != nil || !suite.EqualPublic(res.ResponderIK, r.pub())) {
			t.Fatalf("known compact: %v", err)
		}
		if !known && err == nil {
			t.Fatal("followed a chain from a key it does not start at")
		}
	}
}
