package vault

import (
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// VAULT-MESSAGING 0.100.2 §3.4.2 RK17 at an RK8 follow: the follow's
// standing token must name side 0's current key or a held key no older
// than its key for side 1; one naming an older held key is refused by rule
// U's check (token_unusable), at a linked hs.resp and at a linked hs.init's
// hs.fin alike (§7.1: "except a linked hs.resp, refused by RK8 and RK17").

// rk17Held gives side 0 two earlier relay keys, oK0 older than oK1, with its
// key for side 1 at oK1, as after two rotations of which side 1 followed
// the first.
func rk17Held(f *r29Fx) (oK0, oK1 ed25519.PrivateKey) {
	oK0, oK1 = rkKey(0xc0), rkKey(0xc1)
	f.do(0, func(m *Manager, p *Peer) {
		addOldKeys(m, oK0, oK1)
		if m.st.Relay.Recipients == nil {
			m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		m.st.Relay.Recipients[p.ID] = &RelayRecipient{KeyFor: relayauth.EncodeKey(rkPub(oK1)), S1Since: f.clk, LastAuth: f.clk}
	})
	return oK0, oK1
}

// rk17Tok is a standing token of k1's mailbox for side 0's key own.
func (f *r29Fx) rk17Tok(k1 ed25519.PrivateKey, own ed25519.PrivateKey, jti string) string {
	f.t.Helper()
	tok, err := relayauth.MintToken(k1, relayauth.Claims{Iss: relayauth.MailboxID(rkPub(k1)), Sub: relayauth.EncodeKey(rkPub(own)),
		Aud: "https://relay.example.org", Iat: f.clk.Add(-time.Minute), Exp: f.clk.Add(20 * 24 * time.Hour), Jti: jti})
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

func TestRK17RK8RespStandingOlderThanKeyForRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		older  bool
		follow bool
	}{{"older", true, false}, {"key-for", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := rkPair(t)
			oK0, oK1 := rk17Held(f)
			own := oK1
			if tc.older {
				own = oK0
			}
			f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
			k, k1 := f.m(1).keys.relay, rkKey(rkK1)
			resp := f.rk8RespWith(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k1, "rk-2000", func(c *handshake.ResponderConfig) {
				c.Token = f.rk17Tok(k1, own, "rk17-st")
			})
			f.process(0, resp)
			if f.relayIs(k1) != tc.follow {
				t.Fatalf("followed %v, want %v", f.relayIs(k1), tc.follow)
			}
			if got := f.refusedFor("token_unusable"); (got == 1) == tc.follow {
				t.Fatalf("token_unusable %d", got)
			}
		})
	}
}

func TestRK17RK8InitStandingOlderThanKeyForRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		older  bool
		follow bool
	}{{"older", true, false}, {"key-for", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := rkPair(t)
			oK0, oK1 := rk17Held(f)
			own := oK1
			if tc.older {
				own = oK0
			}
			k, k1 := f.m(1).keys.relay, rkKey(rkK1)
			ini, init := f.rk8InitWith(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k1, "rk-1000", func(c *handshake.InitiatorConfig) {
				c.Token = f.rk17Tok(k1, own, "rk17-st")
			})
			f.process(0, init)
			if len(f.m(0).st.Awaiting) != 1 {
				t.Fatal("setup: the hs.init was not answered (its own checks take any held key)")
			}
			f.process(0, f.rk8Fin(ini, relayauth.MailboxID(rkPub(k1)), "rk-1100"))
			if f.relayIs(k1) != tc.follow {
				t.Fatalf("followed %v, want %v", f.relayIs(k1), tc.follow)
			}
			if got := f.refusedFor("token_unusable"); (got == 1) == tc.follow {
				t.Fatalf("token_unusable %d", got)
			}
		})
	}
}

// (§3.4.2 RK8, RK17) A linked hs.resp or hs.init whose links are all
// already followed follows nothing: RK17's check is rule U's, for links
// still to follow, so a standing token naming a held key older than the
// key for the peer does not refuse it (token_unusable); the handshake goes
// on, and rule T judges its tokens.
func TestRK17RK8AllLinksFollowedNotRefused(t *testing.T) {
	follow := func(f *r29Fx) (ed25519.PrivateKey, ed25519.PrivateKey) {
		k, k1 := f.m(1).keys.relay, rkKey(rkK1)
		f.do(0, func(m *Manager, p *Peer) {
			m.relayAt, m.msgID = f.clk, "rk-0500"
			if err := m.followRelayLinks(p, []*handshake.RelayLink{rkLink(f.t, k, k1)}, rkAddr(k1), nil); err != nil {
				f.t.Fatal(err)
			}
		})
		return k, k1
	}
	t.Run("hs.resp", func(t *testing.T) {
		f := rkPair(t)
		oK0, _ := rk17Held(f)
		f.do(0, func(m *Manager, p *Peer) { m.startReconnect(p, f.clk) })
		k, k1 := follow(f)
		resp := f.rk8RespWith(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k1, "rk-2000", func(c *handshake.ResponderConfig) {
			c.Token = f.rk17Tok(k1, oK0, "rk17-st")
		})
		f.process(0, resp)
		if got := f.refusedFor("token_unusable"); got != 0 {
			t.Fatalf("token_unusable %d: refused with every link already followed", got)
		}
		if f.p(0).Pending == nil {
			t.Fatal("the answer was not taken")
		}
	})
	t.Run("hs.init", func(t *testing.T) {
		f := rkPair(t)
		oK0, _ := rk17Held(f)
		k, k1 := follow(f)
		ini, init := f.rk8InitWith(k1, []*handshake.RelayLink{rkLink(t, k, k1)}, k1, "rk-1000", func(c *handshake.InitiatorConfig) {
			c.Token = f.rk17Tok(k1, oK0, "rk17-st")
		})
		f.process(0, init)
		if len(f.m(0).st.Awaiting) != 1 {
			t.Fatal("setup: the hs.init was not answered")
		}
		cur := append([]byte(nil), f.cur(0)...)
		f.process(0, f.rk8Fin(ini, relayauth.MailboxID(rkPub(k1)), "rk-1100"))
		if got := f.refusedFor("token_unusable"); got != 0 {
			t.Fatalf("token_unusable %d: refused with every link already followed", got)
		}
		if string(f.cur(0)) == string(cur) {
			t.Fatal("the reconnect was not established")
		}
	})
}

// Hooks.Revoke reports each reconnect token the vault revokes at a follow
// past the key it names ("follow"), once: in the registry, those for a
// passed key not yet denied; in flight (a pending epoch's tokens), those it
// newly denies, not one denied already nor one the registry's pass just
// denied; and no other.
func TestRevokeHookAtFollow(t *testing.T) {
	f := rkPair(t)
	passed, other := rkPub(rkKey(0xd1)), rkPub(rkKey(0xd2))
	got := map[string][]string{}
	f.m(0).opt.Hooks.Revoke = func(_, jti, why string) { got[jti] = append(got[jti], why) }
	f.do(0, func(m *Manager, p *Peer) {
		ps, os := relayauth.EncodeKey(passed), relayauth.EncodeKey(other)
		m.st.Issued = append(m.st.Issued,
			IssuedToken{PeerID: p.ID, Kind: TokReconnect, Sub: ps, JTI: "rc-passed"},
			IssuedToken{PeerID: p.ID, Kind: TokStanding, Sub: ps, JTI: "st-passed"},
			IssuedToken{PeerID: p.ID, Kind: TokReconnect, Sub: os, JTI: "rc-other"},
			IssuedToken{PeerID: p.ID, Kind: TokReconnect, Sub: ps, JTI: "rc-denied", Denied: true})
		p.Pending = &PendingEpoch{Issued: []IssuedToken{
			{Kind: TokReconnect, Sub: ps, JTI: "rc-inflight"},
			{Kind: TokReconnect, Sub: ps, JTI: "rc-denied"},
			{Kind: TokReconnect, Sub: ps, JTI: "rc-passed"},
			{Kind: TokReconnect, Sub: os, JTI: "rc-inflight-other"},
		}}
		m.revokePassedReconnect(p, []ed25519.PublicKey{passed}, f.clk)
		p.Pending = nil
	})
	want := map[string][]string{"rc-passed": {"follow"}, "rc-inflight": {"follow"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("reported %v, want %v", got, want)
	}
}
