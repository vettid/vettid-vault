package vault

import (
	"crypto/ed25519"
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
		m.keys.oldRelay = append(m.keys.oldRelay, oK0, oK1)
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
