package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The vault's own relay.address.update after its relay-key rotation
// (VAULT-MESSAGING §3.4 step 3 and (b), §3.4.1 S1, rule U's body, §3.4.2
// RK5), on the relay that can rotate.

func (fx *rotFx) relayPK() ed25519.PublicKey {
	var pk ed25519.PublicKey
	fx.do(func(m *Manager) { pk = pubOf(m.keys.relay) })
	return pk
}

// captureUpdates records every relay.address.update deposit (a copy of its
// entry), whatever deposits it (the vault's own loop drains too).
func (fx *rotFx) captureUpdates() func() []OutboxEntry {
	var mu sync.Mutex
	var got []OutboxEntry
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool {
			if e.Type == peerwire.TypeRelayAddressUpdate {
				mu.Lock()
				c := *e
				c.Payload = append([]byte(nil), e.Payload...)
				got = append(got, c)
				mu.Unlock()
			}
			return false
		}
	})
	return func() []OutboxEntry {
		mu.Lock()
		defer mu.Unlock()
		return append([]OutboxEntry(nil), got...)
	}
}

// After the second write, each recipient is sent the new address: its new
// tokens (minted on the new key, for its relay key), the link from the old
// key, and it goes on the recipient's standing token, which names the old
// key: the old key signs it (§3.4 (a)).
func TestRelayRotSendsTheAddressUpdate(t *testing.T) {
	fx := newRotFx(t)
	oldPK := fx.relayPK()
	// The connection's standing token as a peer's relay mints it: its sub
	// is the vault's relay key (the old one, once the rotation is made).
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		p.Standing.Token = rkTok(t, rkKey(0x55), oldPK, fx.clk.Add(20*24*time.Hour), "st-c1")
		p.Standing.Exp = fx.clk.Add(20 * 24 * time.Hour)
	})
	got := fx.captureUpdates()
	fx.w.mu.Lock()
	signers := len(fx.w.signers)
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	newPK := fx.relayPK()
	if fx.pending() != nil || suite.EqualPublic(oldPK, newPK) {
		t.Fatal("setup: the rotation did not complete")
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec == nil || rec.UpdateDue || rec.Sent.IsZero() {
			t.Fatal("the update is still owed after it was queued")
		}
	})
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	var toConn, toApp []OutboxEntry
	for _, e := range got() {
		switch e.PeerID {
		case "c1":
			toConn = append(toConn, e)
		case "dev1":
			toApp = append(toApp, e)
		}
	}
	if len(toConn) != 1 || len(toApp) != 1 {
		t.Fatalf("%d updates deposited to the connection and %d to the app, want 1 each", len(toConn), len(toApp))
	}
	in, err := fx.conn.ep.Open(mustParse(t, toConn[0].Payload))
	if err != nil {
		t.Fatal(err)
	}
	u, err := peerwire.ParseAddressUpdate(in.Body)
	if err != nil {
		t.Fatalf("the update's body does not parse: %v", err)
	}
	if !suite.EqualPublic(u.Relay.PK, newPK) || u.Relay.Mailbox != fx.mailbox() {
		t.Fatal("the update does not carry the new address")
	}
	if err := u.Verify(oldPK); err != nil || len(u.Links) != 1 {
		t.Fatalf("the update's links do not lead from the old key to the new one: %v", err)
	}
	var sub string
	fx.do(func(m *Manager) { sub = relayauth.EncodeKey(m.st.Connections["c1"].Relay.PK) })
	for name, tok := range map[string]string{"standing": u.Token, "reconnect": u.ReconnectToken} {
		c, err := relayauth.ParseToken(tok, newPK)
		if err != nil || c.Sub != sub {
			t.Fatalf("the %s token is not the new mailbox's, for the connection's key: %v", name, err)
		}
	}
	// Deposited signed by the old key's mailbox (the standing token names it).
	oldMailbox := relayauth.MailboxID(oldPK)
	signed := false
	fx.w.mu.Lock()
	for _, s := range fx.w.signers[signers:] {
		signed = signed || s == oldMailbox
	}
	fx.w.mu.Unlock()
	if !signed {
		t.Fatal("the update was not deposited signed by the old key")
	}
}

// §3.4 (b): at an unlock, a recipient that has not acknowledged is sent the
// update again, at most once per unlock and once per hour, sealed afresh;
// a definite refusal of it ends the resends.
func TestRelayRotResendsTheAddressUpdate(t *testing.T) {
	fx := newRotFx(t)
	got := fx.captureUpdates()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	drain := func() { fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) }) }
	count := func() int {
		drain()
		n := 0
		for _, e := range got() {
			if e.PeerID == "c1" {
				n++
			}
		}
		return n
	}
	resend := func() { fx.do(func(m *Manager) { m.resendAddressUpdates(m.now()) }) }
	if count() != 1 {
		t.Fatal("setup: the first update was not deposited")
	}
	resend() // within the hour: nothing
	if count() != 1 {
		t.Fatal("resent within the hour")
	}
	fx.setClk(fx.clk.Add(2 * time.Hour))
	resend()
	if count() != 2 {
		t.Fatalf("not resent after the hour: %d deposits", count())
	}
	all := got()
	var first, second []byte
	for _, e := range all {
		if e.PeerID == "c1" {
			if first == nil {
				first = e.Payload
			} else {
				second = e.Payload
			}
		}
	}
	if bytes.Equal(first, second) {
		t.Fatal("the resend is the same bytes: not sealed afresh")
	}
	fx.setClk(fx.clk.Add(2 * time.Hour))
	resend() // the same unlock: once only
	if count() != 2 {
		t.Fatal("resent twice in one unlock")
	}
	// A definite refusal ends the resends, at the next unlock too.
	fx.do(func(m *Manager) {
		m.addressUpdateRefused(&OutboxEntry{PeerID: "c1", Type: peerwire.TypeRelayAddressUpdate})
		m.rk.resent = nil // a new unlock
	})
	fx.setClk(fx.clk.Add(2 * time.Hour))
	resend()
	if count() != 2 {
		t.Fatal("resent after a definite refusal")
	}
}

// Nothing is announced while a key is pending: its updates wait for its
// own second write (§3.4 "Nothing is announced before the relay has the
// new mailbox").
func TestRelayRotNoUpdateWhilePending(t *testing.T) {
	fx := newRotFx(t)
	fx.w.mu.Lock()
	fx.w.rotate = []error{relayErr(503, "")} // the rotate gets no definite answer: the key stays pending
	fx.w.mu.Unlock()
	got := fx.captureUpdates()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	if fx.pending() == nil {
		t.Fatal("setup: no key pending")
	}
	fx.do(func(m *Manager) {
		m.sendAddressUpdates(m.now())
		m.resendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
		for _, e := range m.st.Outbox {
			if e.Type == peerwire.TypeRelayAddressUpdate {
				t.Fatal("an update was queued while the key is pending")
			}
		}
	})
	if len(got()) != 0 {
		t.Fatal("an update was deposited while the key is pending")
	}
}

// A second rotation before the recipient acknowledged the first: its update
// carries the chain from the key it holds for the vault (the first one)
// through both links to the current key (rule U's 1 to 32 links).
func TestRelayRotUpdateCarriesTheChainFromTheRecipientsKey(t *testing.T) {
	fx := newRotFx(t)
	first := fx.relayPK()
	got := fx.captureUpdates()
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
		fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	}
	if fx.pending() != nil {
		t.Fatal("setup: a rotation did not complete")
	}
	var last []byte
	for _, e := range got() {
		if e.PeerID == "c1" {
			last = e.Payload
		}
	}
	if last == nil {
		t.Fatal("no update to the connection")
	}
	in, err := fx.conn.ep.Open(mustParse(t, last))
	if err != nil {
		t.Fatal(err)
	}
	u, err := peerwire.ParseAddressUpdate(in.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Links) != 2 || u.Verify(first) != nil || !suite.EqualPublic(u.Relay.PK, fx.relayPK()) {
		t.Fatalf("the second update's links do not lead from the recipient's key: %d links", len(u.Links))
	}
	// A recipient whose key for the vault is the middle one is given the
	// last link only.
	fx.do(func(m *Manager) {
		mid := relayauth.EncodeKey(u.Links[1].Old)
		m.st.Relay.Recipients["c1"].KeyFor = mid
		b := m.addressUpdateBody(m.st.Connections["c1"])
		v, err := peerwire.ParseAddressUpdate(b)
		if err != nil || len(v.Links) != 1 || v.Verify(u.Links[1].Old) != nil {
			t.Fatal("a recipient at the middle key is not given the chain from it")
		}
	})
}

// §3.4 (b) at an unlock: after an hour, the next unlock resends the update.
func TestRelayRotUnlockResendsTheAddressUpdate(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	fx.setClk(fx.clk.Add(2 * time.Hour))
	_ = fx.m.Lock(context.Background())
	m, _, err := fx.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fx.m = m
	got := fx.captureUpdates()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	n := 0
	for _, e := range got() {
		if e.PeerID == "c1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d updates resent to the connection at the unlock, want 1", n)
	}
}

// RK5 "Sealed afresh": an update held to be sealed again (a key change)
// is made again when it is sealed: it carries the record as it is then.
func TestRelayRotHeldUpdateIsMadeAgain(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) { m.opt.Hooks.DropDeposit = func(*OutboxEntry) bool { return true } }) // nothing leaves: the entry stays
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	var newTok string
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		var e *OutboxEntry
		for _, o := range m.st.Outbox {
			if o.PeerID == "c1" && o.Type == peerwire.TypeRelayAddressUpdate && !o.Done {
				e = o
			}
		}
		if e == nil {
			t.Fatal("setup: no queued update")
		}
		// Held as at a key change, the record changes, then it is sealed again.
		m.reholdAt(p, m.sessions[p.ID].Current(), true, m.now())
		if e.Held == nil {
			t.Fatal("setup: the update was not held")
		}
		rec := m.st.Relay.Recipients["c1"]
		tok, _, err := m.mintOnKey(m.keys.relay, p, TokStanding, m.now())
		if err != nil {
			t.Fatal(err)
		}
		rec.Standing, newTok = tok, tok
		m.sealHeld(p)
		if e.Held != nil || len(e.Payload) == 0 {
			t.Fatal("the held update was not sealed again")
		}
		in, err := fx.conn.ep.Open(mustParse(t, e.Payload))
		if err != nil {
			t.Fatal(err)
		}
		u, err := peerwire.ParseAddressUpdate(in.Body)
		if err != nil || u.Token != newTok {
			t.Fatal("the update sealed again was not made again from the record")
		}
	})
}

// A deposit of the update refused for good (the token revoked) ends the
// resends to that recipient (§3.4 (b)).
func TestRelayRotRefusedUpdateEndsTheResends(t *testing.T) {
	fx := newRotFx(t)
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(403, CodeTokenRevoked)}
	fx.w.mu.Unlock()
	// Only the update reaches the relay (the others ahead of it in the
	// mailbox's order are dropped), so the refusal is the update's.
	fx.do(func(m *Manager) {
		m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool { return e.Type != peerwire.TypeRelayAddressUpdate }
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec == nil || !rec.Ended {
			t.Fatal("the refused update did not end the resends")
		}
	})
}

// A device's update carries no reconnect token (a device is rekeyed, never
// reconnected); its standing token is minted for the device's relay key.
func TestRelayRotDeviceUpdateHasNoReconnectToken(t *testing.T) {
	fx := newRotFx(t)
	got := fx.captureUpdates()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	var raw []byte
	for _, e := range got() {
		if e.PeerID == "dev1" {
			raw = e.Payload
		}
	}
	if raw == nil {
		t.Fatal("no update to the app")
	}
	in, err := fx.ep.Open(mustParse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	u, err := peerwire.ParseAddressUpdate(in.Body)
	if err != nil {
		t.Fatal(err)
	}
	if u.ReconnectToken != "" || u.Token == "" {
		t.Fatalf("the app's update: reconnect %q, standing %v", u.ReconnectToken, u.Token != "")
	}
	// Even a record that holds one (none is minted for a device) gives a
	// device no reconnect token.
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients["dev1"].Reconnect = m.st.Relay.Recipients["dev1"].Standing
		v, err := peerwire.ParseAddressUpdate(m.addressUpdateBody(m.st.Devices["dev1"]))
		if err != nil || v.ReconnectToken != "" {
			t.Fatal("a device's update carries a reconnect token")
		}
	})
}

// With a second key pending, an update still owed from the first rotation,
// or a resend due, waits for the pending key's own second write.
func TestRelayRotOwedUpdateWaitsForAPendingKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	fx.w.mu.Lock()
	fx.w.rotate = []error{relayErr(503, "")}
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	if fx.pending() == nil {
		t.Fatal("setup: no key pending")
	}
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(2 * time.Hour))
	fx.do(func(m *Manager) {
		m.resendAddressUpdates(m.now()) // a resend due
		m.flushThenDrain(context.Background())
	})
	if len(got()) != 0 {
		t.Fatal("resent while a key is pending")
	}
	fx.do(func(m *Manager) {
		m.st.Relay.Recipients["c1"].UpdateDue = true // an update owed
		m.sendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
		if !m.st.Relay.Recipients["c1"].UpdateDue {
			t.Fatal("an owed update was sent while a key is pending")
		}
	})
	if len(got()) != 0 {
		t.Fatal("sent while a key is pending")
	}
}

// A recipient no longer active (removed, or stale) is sent no update, at
// the second write or at a resend.
func TestRelayRotNoUpdateToARemovedRecipient(t *testing.T) {
	fx := newRotFx(t)
	got := fx.captureUpdates()
	fx.do(func(m *Manager) { m.st.Connections["c1"].State = PeerStale })
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Add(2 * time.Hour))
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec != nil {
			rec.UpdateDue = true
		}
		m.sendAddressUpdates(m.now())
		m.resendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
	})
	for _, e := range got() {
		if e.PeerID == "c1" {
			t.Fatal("an update was sent to a stale connection")
		}
	}
	n := 0
	for _, e := range got() {
		if e.PeerID == "dev1" {
			n++
		}
	}
	if n != 2 { // the first, and the resend due after the hour
		t.Fatalf("%d updates to the app, want 2", n)
	}
}
