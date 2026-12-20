package vault

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// VAULT-MESSAGING 0.100.2 §3.4.2 RK17, "Which key a kept token may name":
// between two vaults, a token in relay.token.issued, of either kind, is kept
// when it names a relay key the vault holds that is no older than its key
// for the peer, and moves that key (S2) to the key it names; an update's, a
// follow's or a carried token moves nothing.

// rk17Fx is s1Fx after a second rotation: the vault holds K0 and K1 as old
// keys and K2 as current, and the connection's key for it is still K0 (it
// followed neither rotation).
func rk17Fx(t *testing.T) (*rotFx, string) {
	t.Helper()
	fx, c := s1Fx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.do(func(m *Manager) {
		if len(m.keys.oldRelay) != 2 {
			t.Fatalf("setup: %d old relay keys, want 2", len(m.keys.oldRelay))
		}
		if got := m.st.Relay.Recipients[c].KeyFor; got != relayauth.EncodeKey(pubOf(m.keys.oldRelay[0])) {
			t.Fatal("setup: the connection's key for the vault is not K0")
		}
		// The held standing token names K0, as the peer's before it follows.
		m.peer(c).Standing = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "held-k0")
	})
	return fx, c
}

// rk17Key is the vault's relay key of age i (0 = K0, 1 = K1, 2 = K2, the
// current one).
func rk17Key(m *Manager, i int) []byte {
	if i < len(m.keys.oldRelay) {
		return pubOf(m.keys.oldRelay[i])
	}
	return pubOf(m.keys.relay)
}

// issue is the connection's relay.token.issued of kind for the vault's key
// of age i, valid for life.
func (fx *rotFx) issue(m *Manager, c, kind string, i int, life time.Duration, jti string) HeldToken {
	fx.t.Helper()
	ht := fx.peerTok(m, c, rk17Key(m, i), life, jti)
	m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(kind, ht.Token), m.now())
	return ht
}

// keyFor is the age of the vault's key for the connection, as rk17Key
// counts it (0 = K0): its rotation number less one, as the fixture's
// vault numbers K0 1.
func keyFor(m *Manager, c string) int { return m.keyForRank(m.st.Relay.Recipients[c]) - 1 }

// audits counts the audit entries of event for the peer c.
func audits(m *Manager, c, event string) int {
	n := 0
	for _, a := range m.st.Audit {
		if a.Event == event && a.PeerID == c {
			n++
		}
	}
	return n
}

// The peer followed only the first of two quick rotations: its token for K1
// is kept and moves the key for it from K0 to K1, S1 going on toward K2;
// its later token for K2 ends S1. Either kind moves it.
func TestRK17IssuedForAKeyBetweenAdvances(t *testing.T) {
	for _, kind := range []string{TokStanding, TokReconnect} {
		t.Run(kind, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				ht := fx.issue(m, c, kind, 1, 20*24*time.Hour, "k1-"+kind)
				if audits(m, c, "bad_issued_token") != 0 {
					t.Fatal("a token for K1, newer than the key for the peer, was refused")
				}
				held := m.peer(c).Standing
				if kind == TokReconnect {
					held = m.peer(c).Reconnect
				}
				if held.Token != ht.Token {
					t.Fatal("the token for K1 was not held")
				}
				if keyFor(m, c) != 1 {
					t.Fatalf("the key for the peer is K%d, want K1", keyFor(m, c))
				}
				if !m.inS1(c) {
					t.Fatal("S1 ended at a key that is not the current one")
				}
				fx.issue(m, c, kind, 2, 20*24*time.Hour, "k2-"+kind)
				if keyFor(m, c) != 2 || m.inS1(c) {
					t.Fatal("the token for the current key did not end S1")
				}
			})
		})
	}
}

// Both kinds for the same key, in either order: the first moves the key,
// the second is kept and moves nothing more.
func TestRK17EitherOrderOfTheTwoKinds(t *testing.T) {
	for _, first := range []string{TokStanding, TokReconnect} {
		t.Run(first+"-first", func(t *testing.T) {
			fx, c := rk17Fx(t)
			second := TokReconnect
			if first == TokReconnect {
				second = TokStanding
			}
			fx.do(func(m *Manager) {
				fx.issue(m, c, first, 1, 20*24*time.Hour, "a")
				s1 := m.st.Relay.Recipients[c].S1Since
				b := fx.issue(m, c, second, 1, 20*24*time.Hour, "b")
				if keyFor(m, c) != 1 {
					t.Fatalf("the key for the peer is K%d, want K1", keyFor(m, c))
				}
				held := m.peer(c).Standing
				if second == TokReconnect {
					held = m.peer(c).Reconnect
				}
				if held.Token != b.Token {
					t.Fatal("the second kind for the same key was not held")
				}
				if !m.st.Relay.Recipients[c].S1Since.Equal(s1) {
					t.Fatal("an advance restarted S1's clock (#20657 D)")
				}
				if audits(m, c, "bad_issued_token") != 0 {
					t.Fatal("a token was refused")
				}
			})
		})
	}
}

// A token naming a key older than the key for the peer is refused
// (bad_issued_token), as is one naming a key the vault does not hold; the
// held token stays and nothing moves.
func TestRK17IssuedForAnOlderOrUnheldKeyRefused(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "k1")
		held := m.peer(c).Standing
		for _, tc := range []struct {
			name string
			own  []byte
		}{
			{"older", rk17Key(m, 0)},
			{"unheld", rkPub(rkKey(0x5a))},
		} {
			before := audits(m, c, "bad_issued_token")
			for _, kind := range []string{TokStanding, TokReconnect} {
				ht := fx.peerTok(m, c, tc.own, 20*24*time.Hour, tc.name+kind)
				m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(kind, ht.Token), m.now())
				if m.peer(c).Standing.Token == ht.Token || m.peer(c).Reconnect.Token == ht.Token {
					t.Fatalf("%s %s: held", tc.name, kind)
				}
			}
			if got := audits(m, c, "bad_issued_token") - before; got != 2 {
				t.Fatalf("%s: %d bad_issued_token, want 2", tc.name, got)
			}
			if keyFor(m, c) != 1 || m.peer(c).Standing.Token != held.Token {
				t.Fatalf("%s: the key for the peer or the held token moved", tc.name)
			}
		}
	})
}

// A reconnect token with the held one's jti is ignored before RK17's other
// rules, without an audit entry, even when it now names a key older than
// the key for the peer.
func TestRK17SameJTIIgnoredFirst(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		rc := fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
		fx.issue(m, c, TokStanding, 2, 20*24*time.Hour, "st-k2") // the key for the peer moves to K2
		if keyFor(m, c) != 2 || m.peer(c).Reconnect.Token != rc.Token {
			t.Fatal("setup")
		}
		n := len(m.st.Audit)
		m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(TokReconnect, rc.Token), m.now())
		if len(m.st.Audit) != n {
			t.Fatalf("the same-jti duplicate was audited %q", m.st.Audit[len(m.st.Audit)-1].Event)
		}
		if m.peer(c).Reconnect.Token != rc.Token || keyFor(m, c) != 2 {
			t.Fatal("the duplicate changed what is held or the key for the peer")
		}
	})
}

// Between reconnect tokens, the newer key wins whatever their exp: one for
// K2 with a short exp replaces one for K1 with a long exp; one for K1 with a
// later exp does not replace it, is audited issued_token_not_newer, and
// still counts for S2.
func TestRK17ReconnectOrderByKeyBeforeExp(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokReconnect, 1, 90*24*time.Hour, "rc-k1-long")
		k2 := fx.issue(m, c, TokReconnect, 2, 2*24*time.Hour, "rc-k2-short")
		if m.peer(c).Reconnect.Token != k2.Token {
			t.Fatal("a reconnect token for the newer key did not replace one with a later exp")
		}
	})
	fx2, c2 := rk17Fx(t)
	fx2.do(func(m *Manager) {
		// The held reconnect token names K2 (an update's, which moves
		// nothing): the key for the peer is still K0.
		k2 := fx2.peerTok(m, c2, rk17Key(m, 2), 2*24*time.Hour, "rc-k2-update")
		m.peer(c2).Reconnect = k2
		fx2.issue(m, c2, TokReconnect, 1, 90*24*time.Hour, "rc-k1-later")
		if m.peer(c2).Reconnect.Token != k2.Token {
			t.Fatal("a reconnect token for an older key replaced one for a newer key")
		}
		if audits(m, c2, "issued_token_not_newer") != 1 {
			t.Fatal("the loser was not audited issued_token_not_newer")
		}
		if keyFor(m, c2) != 1 {
			t.Fatalf("the loser did not count for S2: the key for the peer is K%d, want K1", keyFor(m, c2))
		}
	})
}

// From a carried adoption: a reconnect token naming the key for the peer,
// and a standing token naming a held key newer than it, are kept; neither
// moves the key for the peer. A carried reconnect token naming a key newer
// than the key for the peer that is not the current one is not kept.
func TestRK17CarriedTokensKeptMoveNothing(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		rc := fx.peerTok(m, c, rk17Key(m, 0), 20*24*time.Hour, "c-rc-k0")
		st := fx.peerTok(m, c, rk17Key(m, 1), 20*24*time.Hour, "c-st-k1")
		p.Reconnect, p.Standing = HeldToken{}, HeldToken{}
		m.adoptCarried(p, &CarriedTokens{Standing: st, Reconnect: rc})
		if p.Reconnect.Token != rc.Token {
			t.Fatal("a carried reconnect token naming the key for the peer was not kept")
		}
		if p.Standing.Token != st.Token {
			t.Fatal("a carried standing token naming a held key newer than the key for the peer was not kept")
		}
		if keyFor(m, c) != 0 {
			t.Fatal("a carried adoption moved the key for the peer")
		}
		rc1 := fx.peerTok(m, c, rk17Key(m, 1), 20*24*time.Hour, "c-rc-k1")
		m.adoptCarried(p, &CarriedTokens{Reconnect: rc1})
		if p.Reconnect.Token == rc1.Token {
			t.Fatal("a carried reconnect token naming a key between was kept")
		}
	})
}

// Toward a device relay.token.issued is as built: only a token for the
// current key is kept (it runs S2); one for an earlier key is refused.
func TestRK17DeviceIssuedUnchanged(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.oldKeyStanding("dev1")
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") {
			t.Fatal("setup: the app is not in S1")
		}
		before := audits(m, "dev1", "bad_issued_token")
		old := fx.peerTok(m, "dev1", pubOf(m.keys.oldRelay[0]), 20*24*time.Hour, "dev-old")
		m.storeIssuedTo(m.peer("dev1"), peerwire.TokenIssuedBody(TokStanding, old.Token), m.now())
		if audits(m, "dev1", "bad_issued_token") != before+1 {
			t.Fatal("a device's token for an earlier key was not refused")
		}
		cur := fx.peerTok(m, "dev1", pubOf(m.keys.relay), 10*24*time.Hour, "dev-cur")
		m.storeIssuedTo(m.peer("dev1"), peerwire.TokenIssuedBody(TokStanding, cur.Token), m.now())
		if m.peer("dev1").Standing.Token != cur.Token || m.inS1("dev1") {
			t.Fatal("a device's token for the current key did not run S2")
		}
	})
}

// rk17OldReconnect opens the vault's own reconnect to c announcing K0, with
// the held reconnect token naming the key of age rc.
func (fx *rotFx) rk17OldReconnect(c string, rc int) string {
	fx.t.Helper()
	fx.openReconnect(c)
	fx.markOldReconnect(c)
	fx.do(func(m *Manager) {
		m.peer(c).Reconnect = fx.peerTok(m, c, rk17Key(m, rc), 20*24*time.Hour, "held-rc")
	})
	og := fx.ownReconnect(c)
	if og == nil {
		fx.t.Fatal("setup: no open reconnect")
	}
	return og.ID
}

// S2 to a key between restarts the vault's own reconnect that announced an
// older key when the held reconnect token names the new key for the peer:
// it is not left owed for want of a token for the current key.
func TestRK17AdvanceBetweenRestartsOnATokenForThatKey(t *testing.T) {
	fx, c := rk17Fx(t)
	before := fx.rk17OldReconnect(c, 1)
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the restart was left owed although the held reconnect token names the new key for the peer")
		}
	})
	if og := fx.ownReconnect(c); og == nil || og.ID == before {
		t.Fatal("the reconnect announcing K0 was not started again at S2 to K1")
	}
}

// A restart owed at S2 to a key between is made when a reconnect token for
// that key arrives, not only one for the current key.
func TestRK17OwedRestartMadeAtATokenForTheKeyBetween(t *testing.T) {
	fx, c := rk17Fx(t)
	before := fx.rk17OldReconnect(c, 0)
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if !m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("setup: the restart is not owed (the held reconnect token names K0)")
		}
		fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the owed restart was not made at a reconnect token for the key for the peer")
		}
	})
	if og := fx.ownReconnect(c); og == nil || og.ID == before {
		t.Fatal("the reconnect announcing K0 was not started again")
	}
}

// RK9's and S9's record of S1 stays through an advance to a key between
// (S1 goes on) and ends at the advance to the current key.
func TestRK17AdvanceBetweenKeepsS1sRecord(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.RCRevoked, rec.S9Short = true, m.now()
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if !rec.RCRevoked || rec.S9Short.IsZero() {
			t.Fatal("an advance to a key between ended S1's RK9/S9 record")
		}
		fx.issue(m, c, TokStanding, 2, 20*24*time.Hour, "st-k2")
		if rec.RCRevoked || !rec.S9Short.IsZero() {
			t.Fatal("the advance to the current key kept S1's RK9/S9 record")
		}
	})
}

// A carried standing token naming a held key newer than the key for the
// peer may be adopted (so it is waited for); a carried reconnect token
// naming such a key, not the current one, may not.
func TestRK17CarriedAdoptableNewerStanding(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		k1 := func(jti string) HeldToken { return fx.peerTok(m, c, rk17Key(m, 1), 10*24*time.Hour, jti) }
		if !m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: k1("s")}) {
			t.Fatal("a carried standing token for K1 is not adoptable")
		}
		if m.carriedAdoptable(m.peer(c), &CarriedTokens{Reconnect: k1("r")}) {
			t.Fatal("a carried reconnect token for K1 is adoptable")
		}
	})
}

// S2 moved by a reconnect token first, the standing token for that key
// still outstanding: deposits on the held standing token (naming K0) wait,
// S2's re-deposit of a kept hs.resp included, and none is signed with K0;
// when the standing token for the key arrives they go, with that key.
func TestRK17ReconnectFirstDepositsWaitForTheStandingToken(t *testing.T) {
	fx, c := rk17Fx(t)
	var resp, msg, k0MB, curMB string
	fx.do(func(m *Manager) {
		k0MB, curMB = relayauth.MailboxID(pubOf(m.keys.oldRelay[0])), m.st.Relay.Mailbox
		resp = queueIn(m, c, &OutboxEntry{Handshake: true})
		m.st.Awaiting["aw-1"] = &AwaitingHS{ID: "aw-1", PeerID: c, Purpose: handshake.PurposeRekey, RespOutbox: resp, Created: m.now()}
		for _, e := range m.st.Outbox {
			if e.ID == resp { // accepted with K0 before
				e.Done, e.KeptSub = true, relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
			}
		}
		msg = queueIn(m, c, &OutboxEntry{Type: "test.note"})
	})
	fx.drain()
	n := fx.depositCount()
	fx.do(func(m *Manager) {
		fx.issue(m, c, TokReconnect, 2, 20*24*time.Hour, "rc-k2")
		if m.inS1(c) {
			t.Fatal("setup: the reconnect token for the current key did not end S1")
		}
	})
	fx.drain()
	for _, s := range fx.signersTo(c, n) {
		if s == k0MB {
			t.Fatal("a deposit was signed with K0 after S2 moved the key for the peer to K2")
		}
	}
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if (e.ID == resp || e.ID == msg) && e.Done {
				t.Fatalf("%s was deposited before the standing token for the key arrived", e.ID)
			}
		}
	})
	n = fx.depositCount()
	fx.do(func(m *Manager) { fx.issue(m, c, TokStanding, 2, 20*24*time.Hour, "st-k2") })
	fx.drain()
	got := fx.signersTo(c, n)
	if len(got) < 2 {
		t.Fatalf("%d deposits after the standing token, want the re-deposit and the message", len(got))
	}
	for _, s := range got {
		if s != curMB {
			t.Fatal("a deposit after the standing token was not signed with the current key")
		}
	}
}

// When the key for the peer is no longer held (a stale S1's, K0 deleted),
// a token for any held key is kept (every held key is newer); an advance to
// a key between leaves the record stale, and one to the current key ends it.
func TestRK17KeyForGoneFloorAndStale(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		rec.Stale = true
		m.deleteOldKey(0, m.now()) // K0, the key for the peer
		if m.ownKeyRank(rec.KeyFor) >= 0 {
			t.Fatal("setup: K0 is still held")
		}
		fx.issue(m, c, TokStanding, 0, 20*24*time.Hour, "st-k1") // K1, now the first old key
		if audits(m, c, "bad_issued_token") != 0 || keyFor(m, c) != 1 {
			t.Fatal("a token for a held key was refused when the key for the peer is gone")
		}
		if !rec.Stale {
			t.Fatal("an advance to a key between ended a stale S1")
		}
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k2")
		if rec.Stale {
			t.Fatal("the advance to the current key did not end the stale S1")
		}
	})
}

// Old keys are deleted each on its own, not oldest first: with the key for
// the peer at K1 and K1 deleted while K0 stays, a token naming K0 is older
// than the key for the peer, and is refused in relay.token.issued (S2 does
// not move back) and from an update, a follow or a carried adoption
// (keyForTokenFrom), while one for K2 is kept.
func TestRK17KeyOrderSurvivesDeletion(t *testing.T) {
	for _, kind := range []string{TokStanding, TokReconnect} {
		t.Run(kind, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				fx.issue(m, c, kind, 1, 20*24*time.Hour, "k1-"+kind)
				if keyFor(m, c) != 1 {
					t.Fatal("setup: the key for the peer is not K1")
				}
				k0 := rk17Key(m, 0)
				m.deleteOldKey(1, m.now()) // K1; K0 stays
				if m.ownKeyRank(relayauth.EncodeKey(k0)) < 0 {
					t.Fatal("setup: K0 is gone")
				}
				p := m.peer(c)
				held := p.Standing
				if kind == TokReconnect {
					held = p.Reconnect
				}
				bad := audits(m, c, "bad_issued_token")
				ht := fx.peerTok(m, c, k0, 25*24*time.Hour, "late-k0-"+kind)
				m.storeIssuedTo(p, peerwire.TokenIssuedBody(kind, ht.Token), m.now())
				if audits(m, c, "bad_issued_token") != bad+1 {
					t.Error("a token naming K0, older than the deleted key for the peer, was not refused")
				}
				if keyFor(m, c) != 1 {
					t.Errorf("S2 moved the key for the peer back to K%d", keyFor(m, c))
				}
				now := p.Standing
				if kind == TokReconnect {
					now = p.Reconnect
				}
				if now.Token != held.Token {
					t.Error("the token naming K0 replaced the held one")
				}
				if _, err := m.keyForTokenFrom(ht.Token, p, p.Relay, kind); err == nil {
					t.Error("keyForTokenFrom kept a token naming K0")
				}
				if m.carriedAdoptable(p, carriedOf(kind, ht)) {
					t.Error("a carried token naming K0 is waited for")
				}
			})
		})
	}
}

// carriedOf is carried tokens holding only ht, as kind.
func carriedOf(kind string, ht HeldToken) *CarriedTokens {
	if kind == TokReconnect {
		return &CarriedTokens{Reconnect: ht}
	}
	return &CarriedTokens{Standing: ht}
}

// Waiting for carried tokens and adopting them judge by one rule (RK17,
// rk17Keeps): for each kind and each key, with the key for the peer held,
// moved to a key between, and deleted, carriedAdoptable waits exactly for
// the tokens keyForTokenFrom would keep.
func TestRK17CarriedWaitMatchesAdoption(t *testing.T) {
	for _, step := range []string{"held", "between", "deleted"} {
		t.Run(step, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				keys := [][]byte{rk17Key(m, 0), rk17Key(m, 1), rk17Key(m, 2), rkPub(rkKey(0x5e))}
				switch step {
				case "between":
					fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
				case "deleted":
					fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
					m.deleteOldKey(1, m.now())
				}
				for _, kind := range []string{TokStanding, TokReconnect} {
					for i, k := range keys {
						ht := fx.peerTok(m, c, k, 20*24*time.Hour, fmt.Sprintf("w-%s-%d", kind, i))
						_, err := m.keyForTokenFrom(ht.Token, p, p.Relay, kind)
						if got := m.carriedAdoptable(p, carriedOf(kind, ht)); got != (err == nil) {
							t.Errorf("%s token for key %d: waited for %v, adopted %v", kind, i, got, err == nil)
						}
					}
				}
			})
		})
	}
}

// At an advance to a key between, an update in the outbox (its links from
// the key the peer has passed) ends, and the resend queued in its place
// (0.100.21 RK17) also sends an update still owed. While the resend is not
// queued (here: locked) the owed update stays owed.
func TestRK17AdvanceBetweenUpdates(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c]
		if !m.depositAddressUpdate(m.peer(c), rec, m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd := m.st.Outbox[len(m.st.Outbox)-1]
		rec.UpdateDue = true
		fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "st-k1")
		if !upd.Done {
			t.Fatal("the update with links from K0 was not ended at the advance to K1")
		}
		if rec.UpdateDue {
			t.Fatal("an owed update was still owed after the resend at the advance to K1")
		}
	})
	fx2, c2 := rk17Fx(t)
	fx2.do(func(m *Manager) {
		rec := m.st.Relay.Recipients[c2]
		rec.UpdateDue, m.locked = true, true
		fx2.issue(m, c2, TokStanding, 1, 20*24*time.Hour, "st-k1")
		m.locked = false
		if !rec.UpdateDue {
			t.Fatal("an owed update was no longer owed after an advance with no resend")
		}
	})
}

// setKeyFor sets rec's key for the recipient to sub, as a test's shortcut
// for S2 or a rotation: its rotation number is then judged from sub (the
// key's own while held, else older than every key held), as for a record
// from before KeyForSeq.
func setKeyFor(rec *RelayRecipient, sub string) {
	rec.KeyFor, rec.KeyForSeq = sub, 0
}

// addOldKeys gives m the earlier relay keys ks, after those it holds, as a
// test's shortcut for rotations: each with its state entry, the keys
// numbered by position, the current key last.
func addOldKeys(m *Manager, ks ...ed25519.PrivateKey) {
	for _, k := range ks {
		m.keys.oldRelay = append(m.keys.oldRelay, k)
		m.st.Relay.Old = append(m.st.Relay.Old, OldRelayKey{Mailbox: mailboxOf(k)})
	}
	for i := range m.st.Relay.Old {
		m.st.Relay.Old[i].Seq = i + 1
	}
	m.st.Relay.Seq = len(m.st.Relay.Old) + 1
}

// replacesHeld orders tokens naming two held keys by key before exp
// (§3.4.2 RK17, the lead's a): a token for a newer key replaces one for an
// older key whatever its exp, and never the reverse; for the same key, exp
// decides.
func TestRK17ReplacesHeldKeyBeforeExp(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		k0short := fx.peerTok(m, c, rk17Key(m, 0), 2*24*time.Hour, "k0-short")
		k0long := fx.peerTok(m, c, rk17Key(m, 0), 25*24*time.Hour, "k0-long")
		k1short := fx.peerTok(m, c, rk17Key(m, 1), 2*24*time.Hour, "k1-short")
		k1long := fx.peerTok(m, c, rk17Key(m, 1), 25*24*time.Hour, "k1-long")
		if !m.replacesHeld(k0long, k1short) {
			t.Error("a token for K1 with an earlier exp did not replace one for K0")
		}
		if m.replacesHeld(k1short, k0long) {
			t.Error("a token for K0 with a later exp replaced one for K1")
		}
		if !m.replacesHeld(k1short, k1long) || m.replacesHeld(k1long, k1short) {
			t.Error("for the same key, exp did not decide")
		}
		if !m.replacesHeld(k0short, k0long) {
			t.Error("for K0, the later exp did not replace")
		}
	})
}

// A record from before KeyForSeq whose key for the peer is no longer held
// (keyForRank's fallback): every held key counts as newer, so a standing
// token for any held key is kept from an update or a carried adoption,
// while a reconnect token is kept only for the current key.
func TestRK17LegacyRecordKeyGone(t *testing.T) {
	fx, c := rk17Fx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		setKeyFor(m.st.Relay.Recipients[c], relayauth.EncodeKey(rkPub(rkKey(0x5c))))
		st := fx.peerTok(m, c, rk17Key(m, 1), 20*24*time.Hour, "lg-st")
		if _, err := m.keyForTokenFrom(st.Token, p, p.Relay, TokStanding); err != nil {
			t.Errorf("a standing token for K1 was refused: %v", err)
		}
		rc := fx.peerTok(m, c, rk17Key(m, 1), 20*24*time.Hour, "lg-rc")
		if _, err := m.keyForTokenFrom(rc.Token, p, p.Relay, TokReconnect); err == nil {
			t.Error("a reconnect token for K1, not the key for the peer, was kept")
		}
		cur := fx.peerTok(m, c, rk17Key(m, 2), 20*24*time.Hour, "lg-cur")
		if _, err := m.keyForTokenFrom(cur.Token, p, p.Relay, TokReconnect); err != nil {
			t.Errorf("a reconnect token for the current key was refused: %v", err)
		}
	})
}

// With no record for the peer (no S1 toward it), relay.token.issued's floor
// is the current key (rk17Floor): a token for an earlier key is refused.
func TestRK17NoRecordFloorIsCurrent(t *testing.T) {
	for _, kind := range []string{TokStanding, TokReconnect} {
		t.Run(kind, func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				delete(m.st.Relay.Recipients, c)
				fx.issue(m, c, kind, 1, 20*24*time.Hour, "nr-k1-"+kind)
				if audits(m, c, "bad_issued_token") != 1 {
					t.Error("a token for K1 was kept with no record for the peer")
				}
				fx.issue(m, c, kind, 2, 20*24*time.Hour, "nr-k2-"+kind)
				if audits(m, c, "bad_issued_token") != 1 {
					t.Error("a token for the current key was refused")
				}
			})
		})
	}
}

// A reconnect token in relay.token.issued that moves S2, adopted or not
// (a loser by key order still counts for S2), retries what waits for the
// peer at once.
func TestRK17ReconnectS2MoveRetries(t *testing.T) {
	for _, adopt := range []bool{true, false} {
		t.Run(fmt.Sprintf("adopted-%v", adopt), func(t *testing.T) {
			fx, c := rk17Fx(t)
			fx.do(func(m *Manager) {
				if !adopt {
					// A held reconnect token for the current key: the token for K1 loses by key.
					m.peer(c).Reconnect = fx.peerTok(m, c, rk17Key(m, 2), 20*24*time.Hour, "held-k2")
				}
				later := m.now().Add(time.Hour)
				m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "waits", Op: OpDeposit, PeerID: c, NotBefore: later, AwaitToken: true})
				fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "mv-k1")
				if keyFor(m, c) != 1 {
					t.Fatal("setup: S2 did not move to K1")
				}
				for _, e := range m.st.Outbox {
					if e.ID == "waits" && (e.AwaitToken || !e.NotBefore.IsZero()) {
						t.Fatal("the S2 move did not retry what waits for the peer")
					}
				}
			})
		})
	}
}

// The record a rotation makes or resets pins the number of the key for the
// peer (KeyForSeq), so a later out-of-order deletion does not lose it: from
// s1Fx, the peer acknowledges K1 (its record is reset at the next rotation)
// or has no record (one is made); credRotate makes K1 old and K2 current;
// K1 is deleted while K0 stays. A K0 token of either kind is refused, and
// the key for the peer does not move.
func TestRK17RotationPinsKeyForSeq(t *testing.T) {
	for _, start := range []string{"acknowledged", "no-record"} {
		for _, kind := range []string{TokStanding, TokReconnect} {
			t.Run(start+"/"+kind, func(t *testing.T) {
				fx, c := s1Fx(t)
				fx.do(func(m *Manager) {
					if start == "acknowledged" {
						fx.issue(m, c, TokStanding, 1, 20*24*time.Hour, "ack-k1")
						if m.inS1(c) {
							t.Fatal("setup: K1 not acknowledged")
						}
					} else {
						delete(m.st.Relay.Recipients, c)
					}
				})
				if err := fx.credRotate(); err != nil {
					t.Fatal(err)
				}
				fx.drain()
				fx.do(func(m *Manager) {
					rec := m.st.Relay.Recipients[c]
					if rec == nil || rec.KeyFor != relayauth.EncodeKey(rk17Key(m, 1)) {
						t.Fatal("setup: the key for the peer is not K1 after the rotation")
					}
					if rec.KeyForSeq != m.st.Relay.Old[1].Seq {
						t.Fatalf("the record's KeyForSeq is %d, want K1's %d", rec.KeyForSeq, m.st.Relay.Old[1].Seq)
					}
					k0 := rk17Key(m, 0)
					m.deleteOldKey(1, m.now()) // K1; K0 stays
					before := m.keyForRank(rec)
					p := m.peer(c)
					ht := fx.peerTok(m, c, k0, 25*24*time.Hour, "late-k0-"+kind)
					bad := audits(m, c, "bad_issued_token")
					m.storeIssuedTo(p, peerwire.TokenIssuedBody(kind, ht.Token), m.now())
					if audits(m, c, "bad_issued_token") != bad+1 {
						t.Error("a K0 token was not refused after K1's deletion")
					}
					if m.keyForRank(rec) != before {
						t.Error("the key for the peer moved")
					}
					if _, err := m.keyForTokenFrom(ht.Token, p, p.Relay, kind); err == nil {
						t.Error("keyForTokenFrom kept a K0 token")
					}
				})
			})
		}
	}
}

// After an out-of-order deletion (K1, the key for the peer, deleted while
// K0 stays), what judges by the key for the peer still sees K1's age:
// standingBehindKeyFor (a standing token for K0 is behind), rk11Wait (a
// token for K0 does not hold the wait, one for K2 does), and rekeyAddr
// toward a device (its key K1 found by key, not by position, after K0's
// deletion).
func TestRK17DeletedKeyCases(t *testing.T) {
	t.Run("standingBehindKeyFor", func(t *testing.T) {
		fx, c := rk17Fx(t) // held standing token names K0
		fx.do(func(m *Manager) {
			fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
			m.deleteOldKey(1, m.now())
			if !m.standingBehindKeyFor(m.peer(c)) {
				t.Error("a standing token for K0 is not behind the deleted key for the peer (K1)")
			}
		})
	})
	t.Run("rk11Wait", func(t *testing.T) {
		fx, c := rk17Fx(t)
		fx.do(func(m *Manager) {
			fx.issue(m, c, TokReconnect, 1, 20*24*time.Hour, "rc-k1")
			p := m.peer(c)
			k0, k2 := rk17Key(m, 0), rk17Key(m, 2)
			m.deleteOldKey(1, m.now())
			p.EarlierRelays = append(p.EarlierRelays, EarlierRelay{}) // the peer rotated (RK11)
			p.Standing = fx.peerTok(m, c, k0, 20*24*time.Hour, "w-st-k0")
			p.Reconnect = fx.peerTok(m, c, k0, 20*24*time.Hour, "w-rc-k0")
			if m.rk11Wait(p, m.now()) {
				t.Error("tokens for K0, older than the deleted key for the peer, hold RK11's wait")
			}
			p.Standing = fx.peerTok(m, c, k2, 20*24*time.Hour, "w-st-k2")
			if !m.rk11Wait(p, m.now()) {
				t.Error("a token for K2, newer than the key for the peer, does not hold RK11's wait")
			}
		})
	})
	t.Run("rekeyAddr", func(t *testing.T) {
		fx, _ := rk17Fx(t)
		fx.do(func(m *Manager) {
			rec := m.st.Relay.Recipients["dev1"]
			if rec == nil {
				t.Fatal("setup: the app has no record in this fixture")
			}
			k1 := rk17Key(m, 1)
			setKeyFor(rec, relayauth.EncodeKey(k1))
			rec.KeyForSeq = m.ownKeyRank(rec.KeyFor)
			m.deleteOldKey(0, m.now()) // K0; K1 is now the first old key
			if !m.inS1("dev1") {
				t.Fatal("setup: the app is not in S1")
			}
			if a := m.rekeyAddr(m.peer("dev1")); !bytes.Equal(a.PK, k1) {
				t.Error("rekeyAddr does not announce K1, the app's key for the vault, after K0's deletion")
			}
		})
	})
}
