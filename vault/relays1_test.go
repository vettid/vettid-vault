package vault

import (
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// S1 and S2 on the rotating side (VAULT-MESSAGING §3.4.1 S1, S2).

// ackKey is the recipient id's relay.token.issued for the vault's current
// relay key arriving (S2): its new standing token, issued by its own relay
// key, names the vault's current key.
func (fx *rotFx) ackKey(id string) {
	fx.t.Helper()
	fx.do(func(m *Manager) { fx.ackKeyLocked(m, id) })
}

// ackKeyLocked is ackKey under the vault's lock (fx.do).
func (fx *rotFx) ackKeyLocked(m *Manager, id string) {
	fx.t.Helper()
	p := m.peer(id)
	if p == nil {
		fx.t.Fatalf("no peer %s", id)
	}
	exp := fx.clk.Add(30 * 24 * time.Hour)
	tok := rkTok(fx.t, rkKey(0x61), pubOf(m.keys.relay), exp, "ack-"+id)
	p.Standing = HeldToken{Token: tok, Exp: exp}
	m.s2Advance(p, tok, m.now())
	m.retryPeer(id)
}

// ackAll is ackKey for every recipient still in S1.
func (fx *rotFx) ackAll() {
	fx.t.Helper()
	var ids []string
	fx.do(func(m *Manager) {
		for _, id := range sortedKeys(m.st.Relay.Recipients) {
			if m.inS1(id) {
				ids = append(ids, id)
			}
		}
	})
	for _, id := range ids {
		fx.ackKey(id)
	}
}

// typesTo are the inner types of the deposits to the recipient id made by
// f (the outbox's, as recorded at queue time).
func (fx *rotFx) typesTo(id string, f func()) []string {
	fx.t.Helper()
	var got []string
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if e.PeerID == id {
				got = append(got, e.Type)
			}
			return false
		}
	})
	f()
	fx.do(func(m *Manager) { m.opt.Hooks.DropDeposit = nil })
	return got
}

// waitingTo counts the outbox entries to id not done, of type typ ("" any).
func (fx *rotFx) waitingTo(id, typ string) int {
	n := 0
	fx.do(func(m *Manager) { n = waitingToLocked(m, id, typ) })
	return n
}

// waitingToLocked is waitingTo under the vault's lock (fx.do).
func waitingToLocked(m *Manager, id, typ string) int {
	n := 0
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == id && (typ == "" || e.Type == typ) {
			n++
		}
	}
	return n
}

// S1: after the second write, while the connection's key for the vault is
// the old key, only the update (and relay.token.issued) is deposited to
// it; a message for it waits in the outbox, in order. Its token for the
// current key (S2) lets the message go.
func TestRelayS1HoldsAllButItsList(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	got := fx.typesTo(c, func() {
		fx.do(func(m *Manager) {
			m.sendTo(m.peer(c), "test.note", []byte(`{}`), m.now())
			m.sendTo(m.peer(c), peerwire.TypeTokenIssued, []byte(`{}`), m.now())
		})
		fx.drain()
	})
	for _, typ := range got {
		if typ != peerwire.TypeRelayAddressUpdate && typ != peerwire.TypeTokenIssued {
			t.Fatalf("deposited %q to a recipient in S1", typ)
		}
	}
	if !containsStr(got, peerwire.TypeTokenIssued) {
		t.Fatalf("relay.token.issued waited behind S1: %v", got)
	}
	if fx.waitingTo(c, "test.note") != 1 {
		t.Fatal("the message for the recipient in S1 is not waiting in the outbox")
	}
	got = fx.typesTo(c, func() {
		fx.ackKey(c)
		fx.drain()
	})
	if !containsStr(got, "test.note") || fx.waitingTo(c, "test.note") != 0 {
		t.Fatalf("after S2 the waiting message was not deposited: %v", got)
	}
}

// S2: the recipient's standing token for a newer key of the vault advances
// its key for the vault, in the adopting write; a token for its current key
// for the vault, or for a key the vault does not hold, does not.
func TestRelayS2AdvancesOnlyToANewerKey(t *testing.T) {
	fx := newRotFx(t)
	var oldPK []byte
	fx.do(func(m *Manager) { oldPK = pubOf(m.keys.relay) })
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	keyFor := func() string {
		var s string
		fx.do(func(m *Manager) { s = m.st.Relay.Recipients[c].KeyFor })
		return s
	}
	old := keyFor()
	if old != relayauth.EncodeKey(oldPK) {
		t.Fatal("setup: the key for the connection is not the old key")
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.s2Advance(p, rkTok(t, rkKey(0x62), oldPK, fx.clk.Add(time.Hour), "same"), m.now())
		m.s2Advance(p, rkTok(t, rkKey(0x62), rkPub(rkKey(0x63)), fx.clk.Add(time.Hour), "other"), m.now())
		m.s2Advance(p, "not a token", m.now())
	})
	if keyFor() != old {
		t.Fatal("advanced on a token for the same key, a key not held, or no token")
	}
	fx.ackKey(c)
	var cur string
	fx.do(func(m *Manager) { cur = m.ownRelaySub() })
	if keyFor() != cur {
		t.Fatal("the token for the current key did not advance the key for the connection")
	}
	fx.do(func(m *Manager) {
		m.s2Advance(m.peer(c), rkTok(t, rkKey(0x62), oldPK, fx.clk.Add(time.Hour), "back"), m.now())
	})
	if keyFor() != cur {
		t.Fatal("a token for an older key moved the key for the connection back")
	}
}

// S2 through storeIssuedTo: relay.token.issued's standing token for the
// current key, issued by the connection's relay key, advances its key for
// the vault in the write that adopts it, and the deposits S1 held go.
func TestRelayS2AtTheIssuedToken(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.do(func(m *Manager) { m.sendTo(m.peer(c), "test.note", []byte(`{}`), m.now()) })
	fx.drain()
	if fx.waitingTo(c, "test.note") != 1 {
		t.Fatal("setup: the message is not held by S1")
	}
	got := fx.typesTo(c, func() {
		fx.do(func(m *Manager) {
			p := m.peer(c)
			now := m.now()
			tok, err := relayauth.MintToken(rkKey(0x71), relayauth.Claims{Iss: p.Relay.Mailbox, Sub: m.ownRelaySub(),
				Aud: p.Relay.URL, Iat: now.Add(-time.Minute), Exp: now.Add(25 * 24 * time.Hour), Jti: "issued-cur"})
			if err != nil {
				t.Fatal(err)
			}
			m.storeIssuedTo(p, peerwire.TokenIssuedBody(TokStanding, tok), now)
			if p.Standing.Token != tok {
				t.Fatal("setup: the issued token was not adopted")
			}
			if m.inS1(c) {
				t.Fatal("the adopted token did not end S1")
			}
		})
		fx.drain()
	})
	if !containsStr(got, "test.note") {
		t.Fatalf("the held message did not go after S2: %v", got)
	}
}

// Once the key for a recipient is the current key, the updates to it not
// yet tried end and none is resent (F4: a resend's links would start at a
// key it no longer holds).
func TestRelayS2EndsTheUpdates(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	c := fx.connID()
	fx.drain()
	queued, waiting, after := false, 0, 0
	fx.do(func(m *Manager) {
		// An update queued and not yet tried, then the key acknowledged:
		// all under one hold of the lock, so the collect loop's drain
		// cannot try the update in between.
		queued = m.depositAddressUpdate(m.peer(c), m.st.Relay.Recipients[c], m.now())
		waiting = waitingToLocked(m, c, peerwire.TypeRelayAddressUpdate)
		fx.ackKeyLocked(m, c)
		after = waitingToLocked(m, c, peerwire.TypeRelayAddressUpdate)
	})
	if !queued || waiting == 0 {
		t.Fatal("setup: no update queued")
	}
	if after != 0 {
		t.Fatalf("%d untried updates still queued once the connection holds the current key", after)
	}
	fx.setClk(fx.clk.Add(2 * time.Hour))
	got := fx.typesTo(c, func() {
		fx.do(func(m *Manager) { m.resendAddressUpdates(m.now()) })
		fx.drain()
	})
	if containsStr(got, peerwire.TypeRelayAddressUpdate) {
		t.Fatal("an update was resent after S2")
	}
}
