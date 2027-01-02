package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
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
	deps := len(fx.w.deposits)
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
	// The vault's identity links since the signer of the epoch it travels
	// under: the rotation rotated ik after that epoch was made (RK5).
	if len(u.Rotations) != 1 {
		t.Fatalf("the update carries %d identity links, want 1", len(u.Rotations))
	}
	// Every deposit to the connection's mailbox since the rotation is signed
	// by the old key's mailbox (its standing token names the old key).
	oldMailbox := relayauth.MailboxID(oldPK)
	var connMB string
	fx.do(func(m *Manager) { connMB = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	n := 0
	for _, d := range fx.w.deposits[deps:] {
		signer, to, _ := strings.Cut(d, ">")
		if to != connMB {
			continue
		}
		n++
		if signer != oldMailbox {
			t.Errorf("a deposit to the connection was signed by %s, not the old key", signer)
		}
	}
	fx.w.mu.Unlock()
	if n == 0 {
		t.Fatal("nothing was deposited to the connection")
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
		m.addressUpdateRefused(&OutboxEntry{PeerID: "c1", Type: peerwire.TypeRelayAddressUpdate}, m.st.Connections["c1"].Standing.Token)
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
		setKeyFor(m.st.Relay.Recipients["c1"], mid)
		b := m.addressUpdateBody(m.st.Connections["c1"], m.now())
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
	if err := m.Start(t.Context()); err != nil {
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
	// Every deposit to the connection gets no answer: the entry stays
	// queued (a drop would mark it done, and the vault's own loop may
	// drain it first).
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(503, "")}
	fx.w.mu.Unlock()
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

// A deposit of the update refused for good (token revoked or expired, the
// mailbox gone) on the recipient's standing token ends the resends to it
// (§3.4 (b)); a mailbox_unknown toward a peer that advertises relay_follow
// holds it instead (§3.4.2 RK14).
func TestRelayRotRefusedUpdateEndsTheResends(t *testing.T) {
	for _, code := range []string{CodeTokenRevoked, CodeTokenExpired, CodeMailboxUnknown} {
		t.Run(code, func(t *testing.T) {
			fx := newRotFx(t)
			var mb string
			fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
			fx.w.mu.Lock()
			fx.w.depositErr = map[string]error{mb: relayErr(403, code)}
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
				rec := m.st.Relay.Recipients["c1"]
				if code == CodeMailboxUnknown {
					// §3.4.2 RK14: toward a peer that advertises relay_follow
					// the update is held, replacing (b)'s end of the resends.
					held := false
					for _, e := range m.st.Outbox {
						held = held || !e.Done && e.RelayHeld && e.Type == peerwire.TypeRelayAddressUpdate
					}
					if rec == nil || rec.Ended || !held {
						t.Fatal("the update refused mailbox_unknown is not held (RK14), or its resends ended")
					}
					return
				}
				if rec == nil || !rec.Ended {
					t.Fatal("the refused update did not end the resends")
				}
			})
		})
	}
}

// What ends the resends is a refusal of the update on the recipient's
// current standing token: not another message's refusal, and not a
// refusal on a token since replaced.
func TestRelayRotOnlyTheUpdatesRefusalEndsTheResends(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		cur := m.st.Connections["c1"].Standing.Token
		m.addressUpdateRefused(&OutboxEntry{PeerID: "c1", Type: "message.send"}, cur)
		m.addressUpdateRefused(&OutboxEntry{PeerID: "c1", Type: peerwire.TypeRelayAddressUpdate}, "v4.public.another")
		if m.st.Relay.Recipients["c1"].Ended {
			t.Fatal("the resends ended on a refusal that was not the update's on the current token")
		}
	})
}

// A rotation after the resends ended owes a new update, whose resends run
// again (§3.4 (b) ends the resends of the update refused).
func TestRelayRotNextRotationResendsAgain(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		m.st.Relay.Recipients["c1"].Ended = true
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec == nil || rec.Ended {
			t.Fatal("the next rotation's update inherited the ended resends")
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
		v, err := peerwire.ParseAddressUpdate(m.addressUpdateBody(m.st.Devices["dev1"], m.now()))
		if err != nil || v.ReconnectToken != "" {
			t.Fatal("a device's update carries a reconnect token")
		}
	})
}

// With a second key pending, a resend of the first rotation's update waits
// ("nothing is resent while the new key is still pending"); an update owed
// from the first rotation's second write goes out (§3.4 step 3: "the held
// updates are sent" at the second write; they announce the current key).
func TestRelayRotPendingKeyHoldsResendsOnly(t *testing.T) {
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
		m.st.Relay.Recipients["c1"].UpdateDue = true // owed from the first rotation's second write
		m.sendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
		if m.st.Relay.Recipients["c1"].UpdateDue {
			t.Fatal("an owed update was held by a later key pending")
		}
	})
	n := 0
	for _, e := range got() {
		if e.PeerID == "c1" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d updates to the connection, want 1", n)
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
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) }) // the first updates deposited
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

// c1Updates counts the captured updates to the connection.
func c1Updates(got func() []OutboxEntry) int {
	n := 0
	for _, e := range got() {
		if e.PeerID == "c1" {
			n++
		}
	}
	return n
}

// A resend after the recipient's relay key changed carries tokens minted
// again for its current key (§3.4 (b), S3), entered in the registry.
func TestRelayRotResendRemintsForTheRecipientsNewKey(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	qNew := rkPub(rkKey(0x66))
	fx.do(func(m *Manager) { m.st.Connections["c1"].Relay.PK = qNew }) // the peer's own relay-key rotation, followed
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(2 * time.Hour))
	fx.do(func(m *Manager) {
		m.resendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
	})
	var raw []byte
	for _, e := range got() {
		if e.PeerID == "c1" {
			raw = e.Payload
		}
	}
	if raw == nil {
		t.Fatal("not resent")
	}
	in, err := fx.conn.ep.Open(mustParse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	u, err := peerwire.ParseAddressUpdate(in.Body)
	if err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		for name, tok := range map[string]string{"standing": u.Token, "reconnect": u.ReconnectToken} {
			c, err := relayauth.ParseToken(tok, pubOf(m.keys.relay))
			if err != nil || c.Sub != relayauth.EncodeKey(qNew) {
				t.Fatalf("the resent %s token is not for the peer's new key: %v", name, err)
			}
			found := false
			for _, it := range m.st.Issued {
				found = found || it.JTI == c.Jti
			}
			if !found {
				t.Fatalf("the re-minted %s token is not in the registry", name)
			}
		}
	})
}

// No resend while an earlier update to the recipient is still in the
// outbox (§3.4.1 S1); none once the standing token has expired.
func TestRelayRotResendBounds(t *testing.T) {
	t.Run("an earlier update waits", func(t *testing.T) {
		fx := newRotFx(t)
		var mb string
		fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
		fx.w.mu.Lock()
		fx.w.depositErr = map[string]error{mb: relayErr(503, "")}
		fx.w.mu.Unlock()
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
		fx.setClk(fx.clk.Add(2 * time.Hour))
		fx.do(func(m *Manager) {
			m.resendAddressUpdates(m.now())
			n := 0
			for _, e := range m.st.Outbox {
				if !e.Done && e.PeerID == "c1" && e.Type == peerwire.TypeRelayAddressUpdate {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%d updates to the connection in the outbox, want 1", n)
			}
		})
	})
	t.Run("the standing token expired", func(t *testing.T) {
		fx := newRotFx(t)
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
		fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
		got := fx.captureUpdates()
		fx.setClk(fx.clk.Add(2 * time.Hour))
		fx.do(func(m *Manager) {
			m.st.Connections["c1"].Standing.Exp = m.now().Add(-time.Second)
			m.resendAddressUpdates(m.now())
			m.flushThenDrain(context.Background())
		})
		if c1Updates(got) != 0 {
			t.Fatal("resent on an expired standing token")
		}
	})
}

// A held update no longer owed when it is sealed again is not sent: done,
// its plaintext gone, its inner id kept.
func TestRelayRotHeldUpdateNoLongerOwedIsDropped(t *testing.T) {
	fx := newRotFx(t)
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(503, "")}
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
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
		m.reholdAt(p, m.sessions[p.ID].Current(), true, m.now())
		if e.Held == nil {
			t.Fatal("setup: the update was not held")
		}
		delete(m.st.Relay.Recipients, "c1")
		m.sealHeld(p)
		if !e.Done || e.Held != nil || e.InnerID == "" {
			t.Fatal("an update no longer owed was sealed again, or dropped without its inner id")
		}
	})
}

// An update restamped (older than RestampAfter, never tried) is made again
// from the record, as at a key change (RK5 "Sealed afresh").
func TestRelayRotRestampedUpdateIsMadeAgain(t *testing.T) {
	fx := newRotFx(t)
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(429, "rate_limited")} // not stored: never tried
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	var newTok string
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		p := m.st.Connections["c1"]
		tok, it, err := m.mintOnKey(m.keys.relay, p, TokStanding, m.now())
		if err != nil {
			t.Fatal(err)
		}
		m.st.Issued = append(m.st.Issued, it)
		m.st.Relay.Recipients["c1"].Standing, newTok = tok, tok
		p.Standing.Exp = m.now().Add(30 * 24 * time.Hour)
	})
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(RestampAfter + time.Hour))
	fx.w.mu.Lock()
	fx.w.depositErr = nil
	fx.w.mu.Unlock()
	for range 3 {
		fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) }) // the restamp's write, then the deposit
	}
	var raw []byte
	for _, e := range got() {
		if e.PeerID == "c1" {
			raw = e.Payload
		}
	}
	if raw == nil {
		t.Fatal("the update was not deposited")
	}
	in, err := fx.conn.ep.Open(mustParse(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	if u, err := peerwire.ParseAddressUpdate(in.Body); err != nil || u.Token != newTok {
		t.Fatal("the restamped update was not made again from the record")
	}
}

// An update owed when the vault unlocks (a recovery's open made its key
// current, stored by the open's write) is sent at the unlock.
func TestRelayRotOwedUpdateSentAtUnlock(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		m.st.Relay.Recipients["c1"].UpdateDue = true
		m.dirty = true
	})
	_ = fx.m.Lock(context.Background())
	m, _, err := fx.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fx.m = m
	got := fx.captureUpdates()
	if err := m.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	if c1Updates(got) != 1 {
		t.Fatalf("%d updates to the connection at the unlock, want 1", c1Updates(got))
	}
}

// The links a recipient is sent: 1 to 32 (rule U), chained without a gap,
// ending at the current key; and no update without a standing token.
func TestRelayRotUpdateLinksBounds(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		keys := make([]ed25519.PrivateKey, 34)
		for i := range 33 {
			keys[i] = rkKey(byte(0x10 + i))
		}
		keys[33] = m.keys.relay
		var links []json.RawMessage
		for i := range 33 {
			l, err := handshake.NewRelayLink(keys[i], keys[i+1])
			if err != nil {
				t.Fatal(err)
			}
			links = append(links, l.Marshal())
		}
		sub := func(i int) string { return relayauth.EncodeKey(pubOf(keys[i])) }
		m.st.Relay.OwnLinks = links
		if m.ownLinksFrom(sub(0)) != nil {
			t.Fatal("33 links were given")
		}
		if l := m.ownLinksFrom(sub(1)); len(l) != handshake.MaxRelayLinks {
			t.Fatalf("%d links from the second key, want %d", len(l), handshake.MaxRelayLinks)
		}
		gap := append(append([]json.RawMessage(nil), links[:20]...), links[21:]...)
		m.st.Relay.OwnLinks = gap
		if m.ownLinksFrom(sub(10)) != nil {
			t.Fatal("links with a gap were given")
		}
		m.st.Relay.OwnLinks = links[:32]
		if m.ownLinksFrom(sub(10)) != nil {
			t.Fatal("links not ending at the current key were given")
		}
		m.st.Relay.OwnLinks = links
		m.st.Relay.Recipients = map[string]*RelayRecipient{"c1": {KeyFor: sub(30)}}
		if m.addressUpdateBody(m.st.Connections["c1"], m.now()) != nil {
			t.Fatal("an update was made without a standing token")
		}
	})
}

// The update's identity links start at the signer of the epoch it travels
// under (RK5): with the epoch made after the first of two ik rotations,
// only the second is carried.
func TestRelayRotUpdateRotationsSinceTheEpochsSigner(t *testing.T) {
	fx := newRotFx(t)
	for range 2 {
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
		fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	}
	fx.do(func(m *Manager) {
		if len(m.st.Rotations) != 2 {
			t.Fatalf("setup: %d own rotations", len(m.st.Rotations))
		}
		p := m.st.Connections["c1"]
		p.OwnChainAtEpoch = 1 // the epoch was made between the two
		u, err := peerwire.ParseAddressUpdate(m.addressUpdateBody(p, m.now()))
		if err != nil || len(u.Rotations) != 1 {
			t.Fatal("the update does not carry the identity links since the epoch's signer only")
		}
	})
}

// A second write that fails still queues the owed updates: unstored, they
// go once a later write stores them with the second write (§3.4 "Nothing
// is announced before…"; memory is ahead until then).
func TestRelayRotUpdatesQueuedWhenTheSecondWriteFails(t *testing.T) {
	fx := newRotFx(t)
	fx.w.mu.Lock()
	// The second write and every write after it fail until the check below
	// (the vault's own loop writes too): nothing can be stored or deposited.
	fx.w.onRotate = func() { fx.fs.setFail(1 << 20) }
	fx.w.mu.Unlock()
	got := fx.captureUpdates()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec == nil || rec.UpdateDue || !m.updateWaits("c1") {
			t.Fatal("the update was not queued after the failed second write")
		}
	})
	if c1Updates(got) != 0 {
		t.Fatal("an update was deposited before a write stored it")
	}
	fx.fs.setFail(0)
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) }) // a write that stores both, then the deposit
	if c1Updates(got) != 1 {
		t.Fatalf("%d updates deposited, want 1", c1Updates(got))
	}
	fx.crash()
	if fx.pending() != nil {
		t.Fatal("the second write was not stored by the later write")
	}
}

// A second rotation while the first's update is still in the outbox: an
// untried one is ended and replaced (one update at a time); a tried one
// (it may have reached the relay) goes as it is.
func TestRelayRotSecondRotationSupersedesAnUntriedUpdate(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		count int
	}{{"untried", relayErr(429, "rate_limited"), 1}, {"tried", relayErr(503, ""), 2}} {
		t.Run(c.name, func(t *testing.T) {
			fx := newRotFx(t)
			var mb string
			fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
			fx.w.mu.Lock()
			fx.w.depositErr = map[string]error{mb: c.err}
			fx.w.mu.Unlock()
			// Only the updates reach the relay, so the error is theirs.
			fx.do(func(m *Manager) {
				m.opt.Hooks.DropDeposit = func(e *OutboxEntry) bool { return e.Type != peerwire.TypeRelayAddressUpdate }
			})
			for range 2 {
				if err := fx.credRotate(); err != nil {
					t.Fatal(err)
				}
				fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
			}
			fx.do(func(m *Manager) {
				n := 0
				for _, e := range m.st.Outbox {
					if !e.Done && e.PeerID == "c1" && e.Type == peerwire.TypeRelayAddressUpdate {
						n++
					}
				}
				if n != c.count {
					t.Fatalf("%d updates to the connection in the outbox, want %d", n, c.count)
				}
			})
		})
	}
}

// A recipient made stale after the second write is sent nothing: neither an
// owed update nor a resend.
func TestRelayRotStaleAfterTheSecondWrite(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(2 * time.Hour))
	fx.do(func(m *Manager) {
		m.st.Connections["c1"].State = PeerStale
		m.resendAddressUpdates(m.now())
		m.st.Relay.Recipients["c1"].UpdateDue = true
		m.sendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
	})
	if c1Updates(got) != 0 {
		t.Fatal("an update was sent to a connection made stale")
	}
}

// A recipient whose key for the vault is the current one (it acknowledged)
// is resent nothing.
func TestRelayRotNoResendOnceAcknowledged(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(2 * time.Hour))
	fx.do(func(m *Manager) {
		setKeyFor(m.st.Relay.Recipients["c1"], relayauth.EncodeKey(pubOf(m.keys.relay)))
		m.resendAddressUpdates(m.now())
		m.flushThenDrain(context.Background())
	})
	if c1Updates(got) != 0 {
		t.Fatal("resent to a recipient that holds the current key")
	}
}

// An update that cannot be queued (the connection is sent nothing, rule C)
// stays owed.
func TestRelayRotUpdateNotQueuedStaysOwed(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) { m.st.Connections["c1"].RelayConflict = &RelayConflict{At: m.now()} })
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["c1"]; rec == nil || !rec.UpdateDue || m.updateWaits("c1") {
			t.Fatal("an update that was not queued is no longer owed")
		}
	})
}

// A restamp finds the update no longer owed: it is ended, not deposited.
func TestRelayRotRestampDropsAnUpdateNoLongerOwed(t *testing.T) {
	fx := newRotFx(t)
	var mb string
	fx.do(func(m *Manager) { mb = m.st.Connections["c1"].Relay.Mailbox })
	fx.w.mu.Lock()
	fx.w.depositErr = map[string]error{mb: relayErr(429, "rate_limited")}
	fx.w.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		delete(m.st.Relay.Recipients, "c1")
		m.st.Connections["c1"].Standing.Exp = m.now().Add(30 * 24 * time.Hour)
	})
	got := fx.captureUpdates()
	fx.setClk(fx.clk.Add(RestampAfter + time.Hour))
	fx.w.mu.Lock()
	fx.w.depositErr = nil
	fx.w.mu.Unlock()
	for range 3 {
		fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	}
	if c1Updates(got) != 0 {
		t.Fatal("an update no longer owed was deposited at its restamp")
	}
	fx.do(func(m *Manager) {
		if m.updateWaits("c1") {
			t.Fatal("the update no longer owed was not ended")
		}
	})
}

// A service connection is a recipient like any other (§6.4 lets it be sent
// relay.address.update).
func TestRelayRotServiceConnectionGetsTheUpdate(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) { m.st.Connections["c1"].PeerKind = "service" })
	got := fx.captureUpdates()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	if c1Updates(got) != 1 {
		t.Fatalf("%d updates to the service connection, want 1", c1Updates(got))
	}
}

// remakeUpdate wipes the body it replaces.
func TestRelayRotRemakeWipesTheOldBody(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		old := []byte(`{"token":"v4.public.old"}`)
		in := &envelope.Inner{Type: peerwire.TypeRelayAddressUpdate, Body: old}
		if !func() bool { _, ok := m.remakeUpdate(m.st.Connections["c1"], in, m.now()); return ok }() {
			t.Fatal("setup: no update owed")
		}
		if !bytes.Equal(old, make([]byte, len(old))) {
			t.Fatal("the replaced body was not wiped")
		}
		if _, err := peerwire.ParseAddressUpdate(in.Body); err != nil {
			t.Fatal("the remade body does not parse")
		}
	})
}

// A resend re-mints a standing token nearly spent as the second write does
// (§7.2 "On unlock").
func TestRelayRotResendRemintsANearlySpentToken(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		p := m.st.Connections["c1"]
		short := rkTok(t, m.keys.relay, p.Relay.PK, m.now().Add(24*time.Hour), "short")
		m.st.Relay.Recipients["c1"].Standing = short
		u, err := peerwire.ParseAddressUpdate(m.addressUpdateBody(p, m.now()))
		if err != nil || u.Token == short {
			t.Fatal("a standing token with a day left was sent as it is")
		}
		c, err := relayauth.ParseToken(u.Token, pubOf(m.keys.relay))
		if err != nil || c.Exp.Sub(m.now()) < StandingRemintBelow {
			t.Fatal("the re-minted standing token is not fresh")
		}
	})
}

// An update to a device under a demoted epoch is not held (a device's
// messages never are): it stays owed rather than counted as sent. Not a
// path today (no device epoch is demoted); sendTo then returns an id with
// nothing queued, which is what this guards.
func TestRelayRotUpdateToADemotedDeviceStaysOwed(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		p := m.st.Devices["dev1"]
		id := m.sessions["dev1"].Current().ID()
		// A device keeps no epoch records today, so none is ever demoted;
		// one is made here to reach holdDemoted's device branch.
		p.Epochs = append(p.Epochs, EpochMeta{ID: append([]byte(nil), id[:]...), Demoted: true})
		// An earlier update that may have reached the relay still waits: the
		// new one is not counted sent because of it.
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "tried", PeerID: "dev1", Op: OpDeposit, Type: peerwire.TypeRelayAddressUpdate,
			Payload: []byte("sealed"), Tried: true, NotBefore: m.now().Add(time.Hour)})
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if rec := m.st.Relay.Recipients["dev1"]; rec == nil || !rec.UpdateDue {
			t.Fatal("the update to a device under a demoted epoch is counted as sent")
		}
	})
}

// A split brain at the second write zeroizes the vault: nothing is queued
// to the wiped state and nothing panics (it ended cleanly before the
// updates were sent at the second write).
func TestRelayRotSplitBrainAtTheSecondWrite(t *testing.T) {
	fx := newRotFx(t)
	fx.w.mu.Lock()
	fx.w.onRotate = func() {
		fx.fs.mu.Lock()
		fx.fs.conflictState = 1 // the second write: another writer
		fx.fs.mu.Unlock()
	}
	fx.w.mu.Unlock()
	got := fx.captureUpdates()
	fx.do(func(m *Manager) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if m.relayKeyAttempt(context.Background(), false) {
			t.Fatal("the attempt reported success after a split brain")
		}
		if m.st != nil && !m.locked {
			t.Fatal("the split brain did not end the vault")
		}
	})
	if c1Updates(got) != 0 {
		t.Fatal("an update was sent after a split brain")
	}
}

// A second write that fails reports the attempt not done (memory is ahead).
func TestRelayRotFailedSecondWriteReportsNotDone(t *testing.T) {
	fx := newRotFx(t)
	fx.w.mu.Lock()
	fx.w.onRotate = func() { fx.fs.setFail(1 << 20) }
	fx.w.mu.Unlock()
	fx.do(func(m *Manager) {
		if err := (managerHost{m}).RotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if m.relayKeyAttempt(context.Background(), false) {
			t.Fatal("the attempt reported done although its second write failed")
		}
	})
	fx.fs.setFail(0)
}

// Superseding ends only earlier relay.address.update entries: another
// message to the recipient stays. A held one's plaintext is wiped, and one
// queued without an inner id (an older state) keeps the held message's.
func TestRelayRotSupersedeEndsOnlyEarlierUpdates(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		iid, _ := envelope.NewULID(m.now())
		in := &envelope.Inner{ID: iid, Type: peerwire.TypeRelayAddressUpdate, TS: m.now(), Body: []byte(`{"x":1}`)}
		held, err := marshalHeld(in)
		if err != nil {
			t.Fatal(err)
		}
		update := &OutboxEntry{ID: "upd", PeerID: "c1", Op: OpDeposit, Type: peerwire.TypeRelayAddressUpdate, Held: held}
		other := &OutboxEntry{ID: "other", PeerID: "c1", Op: OpDeposit, Type: "profile.update", Payload: []byte("sealed")}
		m.st.Outbox = append(m.st.Outbox, update, other)
		m.endUntriedUpdates("c1", m.now())
		if !update.Done || update.Held != nil || !bytes.Equal(held, make([]byte, len(held))) {
			t.Fatal("the earlier update was not ended with its plaintext wiped")
		}
		if update.InnerID != in.ID {
			t.Fatalf("the ended update's inner id is %q, want the held message's", update.InnerID)
		}
		if other.Done {
			t.Fatal("another message to the recipient was ended")
		}
	})
}

// The reconnect token is minted again when nearly spent (§7.2), and a
// standing token is not when the standing lifetime is itself short (it
// would be minted again at every resend).
func TestRelayRotResendRemintRules(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		m.flushThenDrain(context.Background())
		p := m.st.Connections["c1"]
		rec := m.st.Relay.Recipients["c1"]
		shortRC := rkTok(t, m.keys.relay, p.Relay.PK, m.now().Add(24*time.Hour), "short-rc")
		rec.Reconnect = shortRC
		u, err := peerwire.ParseAddressUpdate(m.addressUpdateBody(p, m.now()))
		if err != nil || u.ReconnectToken == shortRC {
			t.Fatal("a reconnect token with a day left was sent as it is")
		}
		// A standing lifetime under the re-mint threshold: the token is kept.
		m.limits.MaxTokenLifetimeSeconds = int64((5 * 24 * time.Hour).Seconds())
		short := rkTok(t, m.keys.relay, p.Relay.PK, m.now().Add(24*time.Hour), "short-st")
		rec.Standing = short
		u, err = peerwire.ParseAddressUpdate(m.addressUpdateBody(p, m.now()))
		if err != nil || u.Token != short {
			t.Fatal("a standing token was minted again although the lifetime is shorter than the threshold")
		}
	})
}
