package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// #337's first review round: S2 at a standing token's arrival by every
// path, whatever its exp.

// peerTok is a standing token the peer id issues to the vault's key own
// (its relay key signs it, as the peer's relay mints it), valid for life.
func (fx *rotFx) peerTok(m *Manager, id string, own []byte, life time.Duration, jti string) HeldToken {
	fx.t.Helper()
	p := m.peer(id)
	issuer := rkKey(0x71) // c1's relay key (asConnection's seed + 1)
	if id == "dev1" {
		issuer = rkKey(0x32) // the fixture app's relay key
	}
	now := m.now()
	tok, err := relayauth.MintToken(issuer, relayauth.Claims{Iss: p.Relay.Mailbox, Sub: relayauth.EncodeKey(own),
		Aud: p.Relay.URL, Iat: now.Add(-time.Minute), Exp: now.Add(life), Jti: jti})
	if err != nil {
		fx.t.Fatal(err)
	}
	return HeldToken{Token: tok, Exp: now.Add(life)}
}

// The held standing token names the old key with a long exp (as Q's token
// before the follow); the token for the current key that then arrives has
// an earlier exp. It is adopted over the old-key token and S2 runs.
func (fx *rotFx) oldKeyStanding(id string) {
	fx.t.Helper()
	fx.do(func(m *Manager) {
		m.peer(id).Standing = fx.peerTok(m, id, pubOf(m.keys.oldRelay[0]), 60*24*time.Hour, "old-"+id)
	})
}

func TestRelayS2AtAnIssuedTokenWithAnEarlierExp(t *testing.T) {
	fx, c := s1Fx(t)
	fx.oldKeyStanding(c)
	fx.do(func(m *Manager) {
		ht := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "issued-early")
		m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(TokStanding, ht.Token), m.now())
		if m.peer(c).Standing.Token != ht.Token {
			t.Fatal("the token for the current key was not adopted over the old key's")
		}
		if m.inS1(c) {
			t.Fatal("S2 did not run at a token with an earlier exp")
		}
	})
}

// (0.100.2, §3.4.2 RK3, RK17) Between two vaults a carried standing token
// for the current key is adopted but moves nothing: the key for the peer
// moves only at its relay.token.issued, which then runs S2.
func TestRelayRK17CarriedTokenMovesNothing(t *testing.T) {
	fx, c := s1Fx(t)
	fx.oldKeyStanding(c)
	fx.do(func(m *Manager) {
		ht := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "carried-cur")
		m.adoptCarried(m.peer(c), &CarriedTokens{Standing: ht})
		if m.peer(c).Standing.Token != ht.Token {
			t.Fatal("the carried token for the current key was not adopted")
		}
		if !m.inS1(c) {
			t.Fatal("a carried token moved the key for the peer (S2)")
		}
		is := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "issued-cur")
		m.storeIssuedTo(m.peer(c), peerwire.TokenIssuedBody(TokStanding, is.Token), m.now())
		if m.inS1(c) {
			t.Fatal("the later relay.token.issued did not run S2")
		}
	})
}

func TestRelayS2AtTheUnlockToken(t *testing.T) {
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
		p := m.peer("dev1")
		ht := fx.peerTok(m, "dev1", pubOf(m.keys.relay), 10*24*time.Hour, "unlock-cur")
		if m.unlockTokens(&UnlockKey{IK: p.IK}, ht.Token, m.now()) == "" {
			t.Fatal("setup: no token minted at the unlock")
		}
		if p.Standing.Token != ht.Token || m.inS1("dev1") {
			t.Fatal("the app's unlock token for the current key did not run S2")
		}
	})
}

// An update is never deposited on a token whose sub is not the recipient's
// key for the vault: one naming the current key is S2's arrival, which ends
// the update.
func TestRelayS1UpdateOnlyOnTheKeyForToken(t *testing.T) {
	fx, c := s1Fx(t)
	fx.oldKeyStanding(c)
	var upd string
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd = m.st.Outbox[len(m.st.Outbox)-1].ID
		// The held token moved to the current key by a path that ran no S2
		// (an update's or a carried token, §3.4.2 RK17).
		m.peer(c).Standing = fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "cur-no-s2")
	})
	got := fx.depositedIDs(fx.drain)
	if got[upd] {
		t.Fatal("the update was deposited on a token for another key")
	}
	fx.do(func(m *Manager) {
		if !m.inS1(c) {
			t.Fatal("between two vaults the update's deposit ran S2 (only relay.token.issued moves it)")
		}
	})
}

// Toward a device the guard is as built: a held token naming the current
// key is S2's arrival at the update's deposit.
func TestRelayS1DeviceUpdateOnTheCurrentKeyRunsS2(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.quiet() // only the test's own drains: the runner's would deposit before depositedIDs hooks them
	fx.oldKeyStanding("dev1")
	var upd string
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") {
			t.Fatal("setup: the app is not in S1")
		}
		if !m.depositAddressUpdate(m.peer("dev1"), m.st.Relay.Recipients["dev1"], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd = m.st.Outbox[len(m.st.Outbox)-1].ID
		m.peer("dev1").Standing = fx.peerTok(m, "dev1", pubOf(m.keys.relay), 10*24*time.Hour, "dev-cur-no-s2")
	})
	got := fx.depositedIDs(fx.drain)
	if got[upd] {
		t.Fatal("the update was deposited on a token for another key")
	}
	fx.do(func(m *Manager) {
		if m.inS1("dev1") {
			t.Fatal("toward a device the token for the current key no longer runs S2 at the update's deposit")
		}
	})
}

// A device's rekey started during S1 (pending the erratum, GC #20438): its
// hs.init announces the vault's key for the device, which signs its deposit,
// so the device (which has not followed) answers it; the vault takes the
// answer and its new epoch is pending.
func TestRelayS1DeviceRekeyCompletes(t *testing.T) {
	fx := newRotFx(t)
	var oldIK ed25519.PublicKey
	fx.do(func(m *Manager) { oldIK = pubOf(m.keys.ik) })
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.oldKeyStanding("dev1") // the device's token names the vault's old key (it has not followed)
	devIK := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, 32))
	var initPayload []byte
	var oldPK ed25519.PublicKey
	fx.do(func(m *Manager) {
		if !m.inS1("dev1") {
			t.Fatal("setup: the app is not in S1")
		}
		oldPK = pubOf(m.keys.oldRelay[0])
		for _, id := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[id]; og.PeerID == "dev1" {
				m.abandonOutgoing(id, m.now()) // the rotation's own: a fresh one is started here
			}
		}
		m.startRekey(m.peer("dev1"), m.now())
		var initID string
		for _, og := range m.st.Outgoing {
			if og.PeerID == "dev1" && og.Purpose == handshake.PurposeRekey {
				initID = og.InitOutbox
			}
		}
		if initID == "" {
			t.Fatal("setup: no rekey started")
		}
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if e.ID == initID {
				initPayload = append([]byte(nil), e.Payload...)
			}
			return false
		}
	})
	n := fx.depositCount()
	fx.drain()
	fx.do(func(m *Manager) { m.opt.Hooks.DropDeposit = nil })
	if initPayload == nil {
		t.Fatal("the rekey's hs.init did not go to the device in S1")
	}
	for _, s := range fx.signersTo("dev1", n) {
		if s != relayauth.MailboxID(oldPK) {
			t.Fatalf("the hs.init was signed by %s, not the old key", s)
		}
	}
	env0, err := envelope.Parse(initPayload)
	if err != nil {
		t.Fatal(err)
	}
	var kr handshake.Keyring
	kr.Activate(fx.ep, time.Now())
	in, _, err := kr.Open(env0, time.Now())
	if err != nil || in.Type != handshake.TypeInit {
		t.Fatalf("the hs.init does not open under the device's epoch: %v", err)
	}
	pi, err := handshake.AcceptRekey(initPayload, in, fx.ep, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, env, err := pi.Respond(handshake.ResponderConfig{Identity: devIK, Token: "v4.public.VEVTVA", Policy: handshake.PolicyVaultToDevice,
		CollectSender: oldPK, RecordRelayKey: oldPK, KnownInitiatorIK: oldIK, Now: time.Now()})
	if err != nil {
		t.Fatalf("the device refused the rekey started in S1: %v", err)
	}
	if err := fx.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: "rk1", Sender: relayauth.EncodeKey(rkPub(rkKey(0x32))), Payload: env}}); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if pe := m.peer("dev1").Pending; pe == nil || pe.Purpose != handshake.PurposeRekey {
			t.Fatal("the vault did not take the device's answer to its rekey")
		}
	})
}

// A non-handshake message to a device in S1 waits.
func TestRelayS1DeviceMessageWaits(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	got := fx.typesTo("dev1", func() {
		fx.do(func(m *Manager) { m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now()) })
		fx.drain()
	})
	if containsStr(got, "test.note") || fx.waitingTo("dev1", "test.note") != 1 {
		t.Fatal("a message to a device in S1 did not wait")
	}
}

// Fable's surviving mutants on #337's first round.

// S2 for one recipient ends only its own updates (M36b).
func TestRelayS2EndsOnlyItsUpdates(t *testing.T) {
	fx, c := s1Fx(t)
	var devUpd *OutboxEntry
	fx.do(func(m *Manager) {
		if !m.depositAddressUpdate(m.peer("dev1"), m.st.Relay.Recipients["dev1"], m.now()) {
			t.Fatal("setup: no update to the app")
		}
		devUpd = m.st.Outbox[len(m.st.Outbox)-1]
		devUpd.NotBefore = m.now().Add(time.Hour) // not drained before the check
	})
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		if devUpd.Done {
			t.Fatal("S2 for the connection ended the app's update")
		}
	})
}

// S2 (a) restarts only the recipient's own reconnects, and no rekey
// (M23b, M23); it names the epoch the old one named (M24b).
func TestRelayS2RestartScope(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no open reconnect after the rotation")
	}
	named := []byte("named-other-epoch") // an epoch other than the current one
	fx.do(func(m *Manager) {
		oldSub := relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
		m.st.Outgoing[before.ID].Named = named
		// Another peer's reconnect, and a rekey of the connection's already
		// deposited, both announcing the old key.
		m.st.Outgoing["og-other"] = &OutgoingHS{ID: "og-other", PeerID: "someone-else", Purpose: before.Purpose, RelaySub: oldSub, Created: m.now()}
		m.st.Outgoing["og-rekey"] = &OutgoingHS{ID: "og-rekey", PeerID: c, Purpose: "rekey", RelaySub: oldSub, Created: m.now()}
		m.peer(c).Reconnect = fx.peerTok(m, c, pubOf(m.keys.relay), 100*24*time.Hour, "rc-cur")
	})
	fx.ackKey(c)
	after := fx.ownReconnect(c)
	if after == nil || after.ID == before.ID {
		t.Fatal("setup: the reconnect was not restarted")
	}
	if !bytes.Equal(after.Named, named) {
		t.Fatal("the restart did not name the epoch the old reconnect named")
	}
	fx.do(func(m *Manager) {
		if m.st.Outgoing["og-other"] == nil {
			t.Fatal("another peer's reconnect was abandoned")
		}
		if m.st.Outgoing["og-rekey"] == nil {
			t.Fatal("a deposited rekey was abandoned by the reconnect restart")
		}
	})
}

// RK4's kept copy records the key a real held token names (M28): the
// device's token for the old key signs an accepted rekey hs.resp, kept
// with that key.
func TestRelayS2KeptWithTheTokensOldKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.oldKeyStanding("dev1")
	var resp, oldSub string
	fx.do(func(m *Manager) {
		oldSub = relayauth.EncodeKey(pubOf(m.keys.oldRelay[0]))
		resp = queueIn(m, "dev1", &OutboxEntry{Handshake: true})
		m.st.Awaiting["aw-dev"] = &AwaitingHS{ID: "aw-dev", PeerID: "dev1", Purpose: handshake.PurposeRekey, RespOutbox: resp, Created: m.now()}
	})
	fx.drain()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			if e.ID == resp {
				if !e.Done || e.KeptSub != oldSub {
					t.Fatalf("kept with %q, want the old key", e.KeptSub)
				}
				return
			}
		}
		t.Fatal("the accepted hs.resp is not kept")
	})
}

// A kept hs.fin is open only while its own epoch is the pending one (M55).
func TestRelayS2KeptFinNeedsItsEpoch(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		fin := &OutboxEntry{ID: "fin-a", PeerID: c, Done: true, KeptSub: m.ownRelaySub(), Handshake: true, FinEpoch: []byte("epoch-a")}
		m.peer(c).Pending = &PendingEpoch{ID: []byte("epoch-b"), Purpose: "rekey"}
		if m.keptForS2(fin) {
			t.Fatal("an hs.fin for another epoch is kept")
		}
		m.peer(c).Pending.ID = []byte("epoch-a")
		if !m.keptForS2(fin) {
			t.Fatal("an hs.fin for the pending epoch is not kept")
		}
		m.peer(c).Pending = nil
	})
}

// With rotation off nothing is kept and no carried entry dropped (M27b,
// M33b).
func TestRelayS2NothingWithRotationOff(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		m.st.Awaiting["aw-off"] = &AwaitingHS{ID: "aw-off", PeerID: c, Purpose: "rekey", RespOutbox: "resp-off"}
		defer delete(m.st.Awaiting, "aw-off")
		e := &OutboxEntry{ID: "resp-off", PeerID: c, Handshake: true}
		m.keepForS2(e, "")
		if e.KeptSub != "" {
			t.Fatal("kept for S2 with rotation off")
		}
		gone := rkTok(t, rkKey(0x76), rkPub(rkKey(0x77)), m.now().Add(time.Hour), "gone-off")
		ce := &OutboxEntry{ID: "c-off", PeerID: c, Handshake: true, CarriedTok: true, Token: gone}
		if m.carriedKeyGone(m.peer(c), ce, gone, m.now()) || ce.Done {
			t.Fatal("RK3's drop with rotation off")
		}
	})
}

// An earlier deposit never tried does not hold the update (M39b): only
// one that may have reached the relay without a definite answer does.
func TestRelayS1UntriedEarlierDoesNotHoldTheUpdate(t *testing.T) {
	fx, c := s1Fx(t)
	var earlier, upd string
	fx.do(func(m *Manager) {
		earlier = queueIn(m, c, &OutboxEntry{Type: peerwire.TypeTokenIssued})
		for _, e := range m.st.Outbox {
			if e.ID == earlier {
				e.NotBefore, e.Mailbox = m.now().Add(time.Hour), "earlier-mailbox" // waiting, never tried
			}
		}
		if !m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now()) {
			t.Fatal("setup: no update queued")
		}
		upd = m.st.Outbox[len(m.st.Outbox)-1].ID
	})
	if got := fx.depositedIDs(fx.drain); !got[upd] {
		t.Fatal("an untried earlier deposit held the update")
	}
}

// replacesHeld: a later exp always replaces; with rotation on a token for
// the current key replaces one naming an older key whatever its exp, and
// nothing else does; with rotation off only the exp counts.
func TestRelayS2ReplacesHeld(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		old := fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 60*24*time.Hour, "r-old")
		cur := fx.peerTok(m, c, pubOf(m.keys.relay), 10*24*time.Hour, "r-cur")
		curLong := fx.peerTok(m, c, pubOf(m.keys.relay), 60*24*time.Hour, "r-cur-long")
		foreign := fx.peerTok(m, c, rkPub(rkKey(0x6a)), 10*24*time.Hour, "r-foreign")
		if !m.replacesHeld(old, cur) {
			t.Error("a current-key token with an earlier exp does not replace an old-key one")
		}
		if m.replacesHeld(curLong, cur) {
			t.Error("a token with an earlier exp replaces one for the same, current key")
		}
		if m.replacesHeld(old, foreign) {
			t.Error("a token for a key that is not the current one replaces an old-key one")
		}
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		if m.replacesHeld(old, cur) {
			t.Error("with rotation off an earlier exp replaces")
		}
		e := &OutboxEntry{PeerID: c, Type: peerwire.TypeRelayAddressUpdate}
		if m.updateKeyWrong(m.peer(c), e, cur.Token, m.now()) {
			t.Error("the update's key guard acts with rotation off")
		}
	})
}

// A connection's rekey announces the current address even in S1 (it waits
// there and goes after S2); a device's announces the key for it.
func TestRelayS1RekeyAddr(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		if got := m.rekeyAddr(m.peer(c)); !suite.EqualPublic(got.PK, pubOf(m.keys.relay)) {
			t.Error("a connection's rekey in S1 does not announce the current key")
		}
		if got := m.rekeyAddr(m.peer("dev1")); !suite.EqualPublic(got.PK, pubOf(m.keys.oldRelay[0])) || got.Mailbox != m.st.Relay.Old[0].Mailbox {
			t.Error("a device's rekey in S1 does not announce the key for it")
		}
	})
}

// An own rekey whose hs.init may have reached the relay (Tried) is not
// started again at S2: it went with the key it announced.
func TestRelayS2KeepsATriedRekey(t *testing.T) {
	fx, c := s1Fx(t)
	fx.do(func(m *Manager) {
		ini := queueIn(m, c, &OutboxEntry{Handshake: true})
		for _, e := range m.st.Outbox {
			if e.ID == ini {
				e.Tried, e.NotBefore = true, m.now().Add(time.Hour)
			}
		}
		m.st.Outgoing["og-rk"] = &OutgoingHS{ID: "og-rk", PeerID: c, Purpose: handshake.PurposeRekey, InitOutbox: ini,
			RelaySub: relayauth.EncodeKey(pubOf(m.keys.oldRelay[0])), Created: m.now()}
	})
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		if m.st.Outgoing["og-rk"] == nil {
			t.Fatal("a rekey whose hs.init may have reached the relay was started again")
		}
	})
}

// The app's token at an unlock is not reported to the Adopt hook (as
// before S2's change).
func TestRelayS2UnlockTokenNotReported(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.drain()
	fx.oldKeyStanding("dev1")
	fx.do(func(m *Manager) {
		var reported []string
		m.opt.Hooks.Adopt = func(_, _, _, from string) { reported = append(reported, from) }
		defer func() { m.opt.Hooks.Adopt = nil }()
		ht := fx.peerTok(m, "dev1", pubOf(m.keys.relay), 10*24*time.Hour, "unlock-hook")
		m.unlockTokens(&UnlockKey{IK: m.peer("dev1").IK}, ht.Token, m.now())
		if m.peer("dev1").Standing.Token != ht.Token {
			t.Fatal("setup: not adopted")
		}
		if len(reported) != 0 {
			t.Fatalf("the unlock token was reported: %v", reported)
		}
	})
}

// A carried reconnect token for the current key (earlier exp) is adopted
// over one naming the old key, and makes an owed S2 (a) restart.
func TestRelayS2CarriedReconnectTokenMakesTheRestart(t *testing.T) {
	fx := newRotFx(t)
	c := fx.connID()
	fx.openReconnect(c)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.markOldReconnect(c)
	before := fx.ownReconnect(c)
	if before == nil {
		t.Fatal("setup: no open reconnect after the rotation")
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Reconnect = fx.peerTok(m, c, pubOf(m.keys.oldRelay[0]), 200*24*time.Hour, "rc-old")
	})
	fx.ackKey(c)
	fx.do(func(m *Manager) {
		if !m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("setup: the restart is not owed")
		}
		ht := fx.peerTok(m, c, pubOf(m.keys.relay), 100*24*time.Hour, "rc-carried")
		m.adoptCarried(m.peer(c), &CarriedTokens{Reconnect: ht})
		if m.peer(c).Reconnect.Token != ht.Token {
			t.Fatal("a carried reconnect token for the current key was not adopted over the old key's")
		}
		if m.st.Relay.Recipients[c].RestartOwed {
			t.Fatal("the owed restart was not made at the carried reconnect token")
		}
	})
	if after := fx.ownReconnect(c); after == nil || after.ID == before.ID {
		t.Fatal("the reconnect was not started again")
	}
}
