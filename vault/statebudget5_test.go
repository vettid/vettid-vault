package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"github.com/vettid/vettid-vault/vms/handshake"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// connAnswer seals an answer from the connection td with a re that names
// no request of the vault's.
func (d *devFixture) connAnswer(t *testing.T, td *tdev, typ, re string) Message {
	t.Helper()
	d.seq++
	id, _ := envelope.NewULID(time.Now())
	raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: time.Now(), Re: re, Status: envelope.StatusOK, Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	return Message{MsgID: fmt.Sprintf("ans%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), JTI: "standing-" + td.peer.ID, Payload: raw}
}

// §7.5: a message with a re that names none of the vault's requests is
// normal whatever its type: past the limit a contact's connection.removed
// with made-up re values leaves no marks, and the connection stays.
func TestStateUnmatchedAnswerIsNormal(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7b)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	before := countsOf(d.m)
	d.m.mu.Unlock()
	for i := 0; i < 100; i++ {
		d.m.mu.Lock()
		d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
		delete(d.m.buckets, "c1")
		d.m.mu.Unlock()
		if err := d.batch([]Message{d.connAnswer(t, td, "connection.removed", fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", i))}); err != nil {
			t.Fatal(err)
		}
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if after := countsOf(d.m); after.inner != before.inner || after.keep != before.keep {
		t.Fatalf("100 made-up answers past the limit: %+v -> %+v", before, after)
	}
	if _, ok := d.m.st.Connections["c1"]; !ok {
		t.Fatal("the connection went")
	}
	if c := gateClassIn(KindConnection, &envelope.Inner{Type: "connection.removed", Re: "x"}, false, false); c != gateNormal {
		t.Fatalf("an unmatched answer classed %d", c)
	}
}

// §7.5: a withdrawal that matches nothing waits behind a message of its
// sender held back in the batch (what it withdraws may be that one).
func TestStateWithdrawalWaitsBehindHeldBack(t *testing.T) {
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7c)
	rs := &revokeSink{held: map[string]bool{}}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.addFeature(rs)
	p := d.m.st.Connections[td.peer.ID]
	in := &envelope.Inner{ID: "w1", Type: "data.revoked", Body: []byte(`{"grant_id":"g-new"}`)}
	d.m.heldBack = map[string]heldBackEntry{p.ID: {id: "held", until: d.m.now().Add(time.Minute)}}
	if disp, done := d.m.gateIn(p, in, d.m.registry["data.revoked"], make([]byte, 200), false, d.m.now()); !done || disp != openBehindHeld {
		t.Fatalf("behind a held-back message: %v %v, want openBehindHeld", disp, done)
	}
	d.m.heldBack = nil
	if disp, done := d.m.gateIn(p, in, d.m.registry["data.revoked"], make([]byte, 200), false, d.m.now()); !done || disp.leftOpen() {
		t.Fatalf("with nothing held back: %v %v, want a drop", disp, done)
	}
}

// §7.5: a refused request leaves no relay msg_id mark.
func TestStateRefusedRequestNoMsgIDMark(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{}}
	d.m.msgID = "relay-1"
	d.m.st.SeenMsgIDs["relay-1"] = d.m.now()
	_, done := d.m.gateIn(d.devPeer, &envelope.Inner{ID: "r1", Type: "item.create"}, d.m.registry["item.create"], make([]byte, 600), false, d.m.now())
	_, marked := d.m.st.SeenMsgIDs["relay-1"]
	d.m.msgID = ""
	d.m.mu.Unlock()
	if !done || marked {
		t.Fatalf("a refused request: done %v, mark kept %v", done, marked)
	}
}

// §7.5: a removed peer's keep marks go with it; a used invitation does not
// count in the 16; copies queued to a device are not in its part, an
// agent's answers are.
func TestStateSmallBookkeeping(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x7d)
	ag := d.addDevice(t, "agent1", KindAgent, 0x7e)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.st.KeepMarks = map[string][]string{desk.peer.ID: {"k"}}
	d.m.removePeer(desk.peer, "", d.m.now())
	if _, ok := d.m.st.KeepMarks[desk.peer.ID]; ok {
		t.Fatal("a removed device's keep marks stayed")
	}
	base := d.m.copyDevices()
	d.m.st.Invites["inv-used"] = &Invite{ID: "inv-used", Kind: KindApp, Used: true, Exp: d.m.now().Add(time.Hour)}
	d.m.st.Invites["inv-open"] = &Invite{ID: "inv-open", Kind: KindDesktop, Exp: d.m.now().Add(time.Hour)}
	if got := d.m.copyDevices(); got != base+1 {
		t.Fatalf("copy devices %d, want %d (the used invitation not counted)", got, base+1)
	}
	big := make([]byte, 50000)
	d.m.st.Outbox = append(d.m.st.Outbox, &OutboxEntry{PeerID: d.devPeer.ID, Payload: big}, &OutboxEntry{PeerID: ag.peer.ID, Payload: big})
	d.m.measureState([]byte("{}"))
	parts := d.m.size.conn
	if parts[d.devPeer.ID] >= 50000 {
		t.Fatalf("a device's part counts its copies: %d", parts[d.devPeer.ID])
	}
	if parts[ag.peer.ID] < 50000 {
		t.Fatalf("an agent's part misses its answers: %d", parts[ag.peer.ID])
	}
}

// A stranger's pending connection request, as stored, fits in
// stateRequestCost at its worst (the headroom counts MaxRequests of them):
// names of 64 characters that escape to six bytes each, a token of
// MaxTokenLen, the most features of the longest names, at both stages (waiting for hs.fin, with its queued hs.resp;
// then a request).
func TestStateRequestCost(t *testing.T) {
	a, b := newVaultPair(t)
	_, link := a.linkFor(t, time.Hour)
	b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	a.m.mu.Lock()
	obBefore, issBefore := len(a.m.st.Outbox), len(a.m.st.Issued)
	a.m.mu.Unlock()
	pump(t, b, a) // hs.init: a waits for hs.fin
	// What the hs.init added besides the record: its queued hs.resp (it
	// names no peer), counted as if not yet deposited, and the tokens'
	// issued records.
	extra := func() int {
		n := 0
		for _, e := range a.m.st.Outbox[obBefore:] {
			n += a.m.outboxCost(len(e.Payload) + len(e.Held))
		}
		for _, it := range a.m.st.Issued[issBefore:] {
			raw, _ := json.Marshal(it)
			n += len(raw)
		}
		return n + stateFeedItemCost
	}
	worst := func(p *Peer) {
		name := strings.Repeat("<", strangerNameChars)
		raw := json.RawMessage(`{"first_name":"` + strings.Repeat("<", 100) + `","last_name":"` + strings.Repeat("<", 100) + `","name":"` + strings.Repeat("<", 200) + `"}`)
		p.Profile = strangerNames(raw)
		if !strings.Contains(string(p.Profile), `"`+name+`"`) {
			// the builder escapes: compare by decoding
			var v map[string]string
			_ = json.Unmarshal(p.Profile, &v)
			if v["first_name"] != name {
				t.Fatalf("names not cut to %d characters: %s", strangerNameChars, p.Profile)
			}
		}
		p.Name = strangerShown(raw)
		p.Standing.Token = "v4.public." + strings.Repeat("A", handshake.MaxTokenLen-len("v4.public."))
		p.PeerFeatures = nil
		for i := 0; i < envelope.MaxFeatures; i++ {
			p.PeerFeatures = append(p.PeerFeatures, fmt.Sprintf("f%02d", i)+strings.Repeat("x", maxFeatureNameTest-3))
		}
	}
	a.m.mu.Lock()
	n := 0
	for id, aw := range a.m.st.Awaiting {
		if aw.New == nil || aw.New.Kind != KindConnection {
			continue
		}
		worst(aw.New)
		raw, _ := json.Marshal(aw)
		size := len(raw) + len(id) + extra()
		n++
		t.Logf("waiting for hs.fin, at worst: %d bytes", size)
		if size > stateRequestCost {
			t.Errorf("a waiting stranger is %d bytes, more than %d", size, stateRequestCost)
		}
	}
	a.m.mu.Unlock()
	pump(t, a, b)
	pump(t, b, a) // hs.fin: now a request
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	for id, r := range a.m.st.Requests {
		if r.Dir != ReqIn {
			continue
		}
		worst(r.Peer)
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		n++
		size := len(raw) + len(id) + extra()
		t.Logf("a pending request, at worst: %d bytes", size)
		if size > stateRequestCost {
			t.Errorf("a pending request is %d bytes, more than %d", size, stateRequestCost)
		}
	}
	if n < 2 {
		t.Fatal("not both stages measured")
	}
}

// MaxTokenLen holds a relay's deposit token with a relay URL of MaxURLLen
// and every claim.
func TestMaxTokenLenHoldsARelayToken(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	pub, _, _ := ed25519.GenerateKey(nil)
	big := int64(1) << 53
	tok, err := relayauth.MintToken(priv, relayauth.Claims{
		Iss: strings.Repeat("m", 43), Sub: relayauth.EncodeKey(pub), Aud: "https://" + strings.Repeat("r", handshake.MaxURLLen-len("https://")),
		Iat: time.Now(), Exp: time.Now().Add(14 * 24 * time.Hour), Jti: strings.Repeat("j", 26), Scope: relayauth.ScopeDepositOpen,
		Quota: &relayauth.Quota{Msgs: &big, Bytes: &big}, OwnerDevice: true, SubKey: pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a worst relay token: %d bytes", len(tok))
	if len(tok) > handshake.MaxTokenLen {
		t.Fatalf("a relay token of %d bytes, past MaxTokenLen %d", len(tok), handshake.MaxTokenLen)
	}
}

// 2a: past the limit, housekeeping's notices to devices go from memory: a
// run with the strangers' requests all expiring at once, 16 devices
// paired, leaves the state smaller, not larger.
func TestStateHousekeepingExpiriesPastTheLimit(t *testing.T) {
	a, b := newVaultPair(t)
	_, link := a.linkFor(t, time.Hour)
	b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	pump(t, b, a)
	pump(t, a, b)
	pump(t, b, a)
	for i := 0; i < MaxCopyDevices-1; i++ {
		d := a.addDevice(t, fmt.Sprintf("desk%02d", i), KindDesktop, byte(0xb0+i))
		a.m.mu.Lock()
		d.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(time.Hour)}
		a.m.mu.Unlock()
	}
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	var proto *Request
	for _, r := range a.m.st.Requests {
		if r.Dir == ReqIn {
			proto = r
		}
	}
	if proto == nil {
		t.Fatal("setup: no request")
	}
	raw, _ := json.Marshal(proto)
	past := a.m.now().Add(-time.Minute)
	for i := 0; i < 192; i++ {
		var r Request
		_ = json.Unmarshal(raw, &r)
		r.ID = fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", i)
		r.Expires = past
		a.m.st.Requests[r.ID] = &r
	}
	a.m.opt.StateLimit = 1  // past the limit
	a.m.opt.StateCopies = 1 // and the copies' term full: the devices' notices go from memory
	size := func() int {
		b, _ := json.Marshal(a.m.st)
		return len(b)
	}
	if err := a.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	before := size()
	a.m.housekeeping(a.m.now())
	after := size()
	t.Logf("192 expiries past the limit: %d -> %d bytes", before, after)
	if after > before {
		t.Fatalf("housekeeping past the limit grew the state by %d bytes", after-before)
	}
}

// maxFeatureNameTest: the longest feature name an inner may carry.
const maxFeatureNameTest = 32
