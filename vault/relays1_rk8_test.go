package vault

import (
	"bytes"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §3.4.2 RK8 on the sending side: a reconnect's messages deposited with an
// earlier key of the vault's announce the current key with the relay links
// from the deposit key.

// At the second write the vault's open reconnect that announced the old key
// is started again: its hs.init, deposited on the connection's reconnect
// token for the old key, announces the current key with the link from it.
func TestRK8SecondWriteRestartsWithLinks(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c) // its reconnect token names the key current now, the old key after the rotation
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	og := fx.ownReconnect(c)
	var cur, old []byte
	fx.do(func(m *Manager) { cur, old = pubOf(m.keys.relay), pubOf(m.keys.oldRelay[0]) })
	if og == nil || og.RelaySub != encodeRelayKey(cur) {
		t.Fatal("the open reconnect was not started again at the second write on the current key")
	}
	var raw []byte
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == og.InitOutbox {
				raw = append([]byte(nil), e.Payload...)
			}
		}
	})
	if raw == nil {
		t.Skip("the hs.init was already deposited and flushed")
	}
	kem, _ := suite.NewPrivateKey(bytes.Repeat([]byte{0x72}, 32)) // c1's (asConnection's seed + 2)
	pi, err := handshake.OpenInit(raw, func(kid suite.Kid) *suite.PrivateKey {
		if kid.Equal(kem.Public().Kid()) {
			return kem
		}
		return nil
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := pi.Init()
	if !suite.EqualPublic(b.From.Relay.PK, cur) {
		t.Fatal("the hs.init does not announce the current key")
	}
	if len(b.RelayLinks) != 1 || !suite.EqualPublic(b.RelayLinks[0].Old, old) || !suite.EqualPublic(b.RelayLinks[0].New, cur) {
		t.Fatalf("the hs.init's relay links do not lead from the deposit key to the current one: %d", len(b.RelayLinks))
	}
}

// A reconnect deposited with the current key carries no links.
func TestRK8NoLinksFromTheCurrentKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if a, l := m.rk8Announce(m.ownRelaySub()); a != nil || l != nil {
			t.Fatal("links from the current key")
		}
		a, l := m.rk8Announce(encodeRelayKey(pubOf(m.keys.oldRelay[0])))
		if a == nil || !suite.EqualPublic(a.PK, pubOf(m.keys.relay)) || len(l) != 1 {
			t.Fatal("no announcement from the old key")
		}
		if a, l := m.rk8Announce(encodeRelayKey(rkPub(rkKey(0x6b)))); a != nil || l != nil {
			t.Fatal("an announcement without links (a key no link starts at)")
		}
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		if a, l := m.rk8Announce(encodeRelayKey(pubOf(m.keys.oldRelay[0]))); a != nil || l != nil {
			t.Fatal("RK8 with rotation off")
		}
	})
}

// carriedTokenFrom: a token naming the current key or an old key the vault
// holds is taken; one naming any other key is not, nor an old key's with
// rotation off.
func TestRK8CarriedTokenFrom(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		for name, c := range map[string]struct {
			own []byte
			ok  bool
		}{
			"current": {pubOf(m.keys.relay), true},
			"old":     {pubOf(m.keys.oldRelay[0]), true},
			"foreign": {rkPub(rkKey(0x6c)), false},
		} {
			ht := fx.peerTok(m, p.ID, c.own, 10*24*time.Hour, "ct-"+name)
			if _, err := m.carriedTokenFrom(ht.Token, p, p.Relay, TokStanding); (err == nil) != c.ok {
				t.Errorf("%s: taken %v, want %v", name, err == nil, c.ok)
			}
			if _, err := m.heldTokenFrom(ht.Token, p, p.Relay, TokStanding); (err == nil) != (name == "current") {
				t.Errorf("%s: held %v", name, err == nil)
			}
		}
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		ht := fx.peerTok(m, p.ID, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "ct-off")
		if _, err := m.carriedTokenFrom(ht.Token, p, p.Relay, TokStanding); err == nil {
			t.Error("an old key's token taken with rotation off")
		}
	})
}

// A carried token naming an old key is not waited for (it is never
// adopted); one naming the current key, or one that does not read, is.
func TestRK8CarriedAdoptable(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		old := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "ad-old")
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "ad-cur")
		if m.carriedAdoptable(&CarriedTokens{Standing: old}) {
			t.Error("an old key's carried token counts as adoptable")
		}
		if !m.carriedAdoptable(&CarriedTokens{Standing: old, Reconnect: cur}) {
			t.Error("a carried reconnect token for the current key does not count")
		}
		if !m.carriedAdoptable(&CarriedTokens{Standing: HeldToken{Token: "v4.public.VEVTVA"}}) {
			t.Error("a token that does not read is judged unadoptable here")
		}
	})
}
