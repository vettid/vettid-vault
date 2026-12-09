package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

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

// A carried token naming an old key that is not the vault's key for the
// peer is not waited for (it is never adopted); one naming the current key,
// the key for the peer while it is in S1 (keyForTokenFrom), or one that
// does not read, is.
func TestRK8CarriedAdoptable(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		old := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "ad-old")
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "ad-cur")
		if !m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: old}) {
			t.Error("a carried token for the key for the peer in S1 does not count")
		}
		gone := rkPub(rkKey(0x5d)) // a key for the peer the vault no longer holds
		setKeyFor(m.st.Relay.Recipients[c], encodeRelayKey(gone))
		if m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: fx.peerTok(m, c, gone, 10*24*time.Hour, "ad-gone")}) {
			t.Error("a carried token for a key no longer held counts as adoptable")
		}
		setKeyFor(m.st.Relay.Recipients[c], m.ownRelaySub()) // it acknowledged: the old key is no longer its key
		if m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: old}) {
			t.Error("an old key's carried token counts as adoptable")
		}
		if !m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: old, Reconnect: cur}) {
			t.Error("a carried reconnect token for the current key does not count")
		}
		if !m.carriedAdoptable(m.peer(c), &CarriedTokens{Standing: HeldToken{Token: "v4.public.VEVTVA"}}) {
			t.Error("a token that does not read is judged unadoptable here")
		}
	})
}

// A carried token naming an old key does not make carriedWait wait.
func TestRK8CarriedWaitSkipsAnOldKeysToken(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		if len(p.LastEpochID) == 0 {
			e := m.sessions[c].Current().ID()
			p.LastEpochID = e[:]
		}
		p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), p.LastEpochID...)})
		p.Confirmed = nil
		now := m.now()
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "cw-cur")
		old := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "cw-old")
		p.Carried = []CarriedTokens{{Epoch: append([]byte(nil), p.LastEpochID...), Standing: cur, Since: now}}
		if !m.carriedWait(p, now) {
			t.Skip("setup: carried tokens do not wait in this fixture")
		}
		p.Carried[0].Standing = old
		setKeyFor(m.st.Relay.Recipients[c], m.ownRelaySub()) // the old key is not its key for the vault any more
		if m.carriedWait(p, now) {
			t.Fatal("a carried token naming an old key is waited for")
		}
		p.Carried = nil
	})
}

// The second write's restart: none for a reconnect it cannot link, none at
// a recovery's open; one made clears an owed S2 restart; with nothing old
// left the owed mark goes.
func TestRK8SecondWriteRestartGuards(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 100*24*time.Hour, "rc-old")
		n := m.ownKeyRank(m.ownRelaySub())
		links := m.st.Relay.OwnLinks
		m.st.Relay.OwnLinks = nil // no link from the old key
		m.restartReconnects(p, n, false, m.now())
		m.st.Relay.OwnLinks = links
		if m.st.Outgoing[before.ID] == nil {
			t.Fatal("a reconnect that cannot be linked was abandoned at the second write")
		}
		m.rk.openRecovery = "r1"
		m.rk8AtSecondWrite(m.now())
		m.rk.openRecovery = ""
		if m.st.Outgoing[before.ID] == nil {
			t.Fatal("the second write's restart ran at a recovery's open")
		}
		m.st.Relay.Recipients[c].RestartOwed = true
		m.restartReconnects(p, n, false, m.now())
		if m.st.Outgoing[before.ID] != nil {
			t.Fatal("setup: the second write did not restart the old reconnect")
		}
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the restart made left the owed mark")
		}
		m.st.Relay.Recipients[c].RestartOwed = true
		m.restartOwedTick(p, m.now())
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the owed mark stays with nothing old to start again")
		}
	})
}

// The second write abandons nothing for a reconnect that cannot start (no
// valid reconnect token): the open one stays.
func TestRK8SecondWriteKeepsWhatCannotRestart(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	fx.do(func(m *Manager) {
		m.peer(c).Reconnect = HeldToken{}
		m.restartReconnects(m.peer(c), m.ownKeyRank(m.ownRelaySub()), false, m.now())
		if m.st.Outgoing[before.ID] == nil {
			t.Fatal("a reconnect that could not start again was abandoned")
		}
	})
}

// initLinks is the relay links of the vault's open reconnect hs.init to c.
func (fx *rotFx) initLinks(t *testing.T, c string) (links []*handshake.RelayLink, announced []byte) {
	t.Helper()
	og := fx.ownReconnect(c)
	if og == nil {
		t.Fatal("no open reconnect")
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
	kem, _ := suite.NewPrivateKey(bytes.Repeat([]byte{0x72}, 32))
	pi, err := handshake.OpenInit(raw, func(kid suite.Kid) *suite.PrivateKey {
		if kid.Equal(kem.Public().Kid()) {
			return kem
		}
		return nil
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return pi.Init().RelayLinks, pi.Init().From.Relay.PK
}

// Two rotations, the connection following neither: the reconnect started
// again at the second one's second write is deposited with the oldest key
// and carries both links, to the current key.
func TestRK8TwoOldKeys(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c) // its token names the first key
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
	}
	var keys [3][]byte
	fx.do(func(m *Manager) {
		if len(m.keys.oldRelay) != 2 {
			t.Fatalf("setup: %d old keys", len(m.keys.oldRelay))
		}
		keys = [3][]byte{pubOf(m.keys.oldRelay[0]), pubOf(m.keys.oldRelay[1]), pubOf(m.keys.relay)}
		if a, l := m.rk8Announce(encodeRelayKey(keys[1])); a == nil || len(l) != 1 {
			t.Fatal("from the second key: one link")
		}
	})
	links, announced := fx.initLinks(t, c)
	if !suite.EqualPublic(announced, keys[2]) {
		t.Fatal("the hs.init does not announce the current key")
	}
	if len(links) != 2 || !suite.EqualPublic(links[0].Old, keys[0]) || !suite.EqualPublic(links[1].New, keys[2]) {
		t.Fatalf("the hs.init's links do not lead from the oldest key to the current one: %d", len(links))
	}
}

// The second write's restart is not deposited while the write that holds it
// failed: its hs.init goes once a write stores it.
func TestRK8RestartWaitsForAStoredWrite(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	fx.fs.mu.Lock()
	fx.fs.failState = 1 << 20 // every state write fails from now on
	fx.fs.mu.Unlock()
	_ = fx.credRotate()
	og := fx.ownReconnect(c)
	var deposited bool
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if og != nil && e.ID == og.InitOutbox {
				deposited = true
			}
			return false
		}
		m.drainOutbox(context.Background())
	})
	if og == nil {
		t.Skip("setup: no restart (the rotation did not reach its second write)")
	}
	if deposited {
		t.Fatal("the restart's hs.init went while no write stored it")
	}
	fx.fs.mu.Lock()
	fx.fs.failState = 0
	fx.fs.mu.Unlock()
	fx.drain()
	if !deposited {
		t.Fatal("the restart's hs.init did not go once a write stored it")
	}
}

// keyForTokenFrom takes a token naming the vault's key for the peer while
// it is in S1, never one naming an older key the vault still holds.
func TestRK8KeyForTokenOnlyThatKey(t *testing.T) {
	fx := newRotFx(t)
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		setKeyFor(m.st.Relay.Recipients[c], encodeRelayKey(pubOf(m.keys.oldRelay[1])))
		forKey := fx.peerTok(m, c, pubOf(m.keys.oldRelay[1]), 10*24*time.Hour, "kf-1")
		older := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 10*24*time.Hour, "kf-0")
		if _, err := m.keyForTokenFrom(forKey.Token, p, p.Relay, TokStanding); err != nil {
			t.Fatal("a token for the vault's key for the peer was refused")
		}
		if _, err := m.keyForTokenFrom(older.Token, p, p.Relay, TokStanding); err == nil {
			t.Fatal("a token for an older key was taken")
		}
	})
}

// No reconnect is started deposited with an earlier key whose links to the
// current key do not chain: nothing is minted or queued.
func TestRK8NoReconnectWithoutLinks(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 100*24*time.Hour, "rc-nolinks")
		if len(p.LastEpochID) == 0 {
			e := m.sessions[c].Current().ID()
			p.LastEpochID = e[:]
		}
		for _, k := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[k]; og.PeerID == c {
				m.abandonOutgoing(k, m.now())
			}
		}
		issued := len(m.st.Issued)
		m.st.Relay.OwnLinks = nil
		m.startReconnect(p, m.now())
		for _, og := range m.st.Outgoing {
			if og.PeerID == c && og.Purpose == handshake.PurposeReconnect {
				t.Fatal("a reconnect without links was started")
			}
		}
		if len(m.st.Issued) != issued {
			t.Fatal("tokens were minted for it")
		}
	})
}

// keyForTokenFrom refuses a token naming the key for the peer that is
// forged (another key signed it), expired, or issued by another mailbox.
func TestRK8KeyForTokenChecksItFully(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		keyFor := pubOf(m.keys.oldRelay[0])
		now := m.now()
		mint := func(signer ed25519.PrivateKey, iss string, exp time.Time, jti string) string {
			tok, err := relayauth.MintToken(signer, relayauth.Claims{Iss: iss, Sub: relayauth.EncodeKey(keyFor), Aud: p.Relay.URL,
				Iat: now.Add(-time.Minute), Exp: exp, Jti: jti})
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}
		good := mint(rkKey(0x71), p.Relay.Mailbox, now.Add(time.Hour), "kf-good")
		if _, err := m.keyForTokenFrom(good, p, p.Relay, TokStanding); err != nil {
			t.Fatalf("setup: the good token was refused: %v", err)
		}
		for name, tok := range map[string]string{
			"forged":       mint(rkKey(0x7a), p.Relay.Mailbox, now.Add(time.Hour), "kf-forged"),
			"expired":      mint(rkKey(0x71), p.Relay.Mailbox, now.Add(-time.Second), "kf-expired"),
			"wrong issuer": mint(rkKey(0x71), relayauth.MailboxID(rkPub(rkKey(0x7b))), now.Add(time.Hour), "kf-iss"),
		} {
			if _, err := m.keyForTokenFrom(tok, p, p.Relay, TokStanding); err == nil {
				t.Errorf("a %s token naming the key for the peer was taken", name)
			}
		}
	})
}

// A token for an earlier key never replaces one held for the current key,
// even with a later exp; the key for the peer in S1 (the middle of three)
// is replaced by one for the current key, even with an earlier exp.
func TestRK8ReplacesHeldByKey(t *testing.T) {
	fx := newRotFx(t)
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
	}
	c := fx.connID()
	fx.do(func(m *Manager) {
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "rh-cur")
		mid := fx.peerTok(m, c, pubOf(m.keys.oldRelay[1]), 25*24*time.Hour, "rh-mid")
		if m.replacesHeldTok(cur, mid) {
			t.Error("a token for the middle key replaced one for the current key")
		}
		if !m.replacesHeldTok(mid, cur) {
			t.Error("a token for the current key did not replace one for the middle key")
		}
		setKeyFor(m.st.Relay.Recipients[c], encodeRelayKey(pubOf(m.keys.oldRelay[1])))
		if _, err := m.keyForTokenFrom(mid.Token, m.peer(c), m.peer(c).Relay, TokStanding); err != nil {
			t.Errorf("a token for the middle key, the key for the peer, was refused: %v", err)
		}
	})
}

// The second write abandons nothing while the current epoch is demoted
// (RK1's rules start that reconnect).
func TestRK8SecondWriteKeepsWhileDemoted(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 100*24*time.Hour, "rc-demoted")
		p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), p.LastEpochID...), Demoted: true})
		if !m.currentDemoted(p) {
			t.Fatal("setup: not demoted")
		}
		m.restartReconnects(p, m.ownKeyRank(m.ownRelaySub()), false, m.now())
		if m.st.Outgoing[before.ID] == nil {
			t.Fatal("a reconnect was abandoned at the second write while the current epoch is demoted")
		}
	})
}
