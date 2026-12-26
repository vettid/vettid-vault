package vault

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// crashOpen ends side s without its last unwritten changes and opens it
// again from its store, on the scenario's clock and relay stub.
func (f *r29Fx) crashOpen(s int) {
	f.t.Helper()
	d := f.d[s]
	d.m.Crash()
	old := d.relay
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		f.t.Fatalf("side %d: unlock: %v", s, err)
	}
	d.m = m
	if old != d.relay {
		old.mu.Lock()
		d.relay.mu.Lock()
		d.relay.deposits, d.relay.revoked, d.relay.claims, d.relay.blobs = old.deposits, old.revoked, old.claims, old.blobs
		d.relay.now, d.relay.failWith = old.now, old.failWith
		d.relay.mu.Unlock()
		old.mu.Unlock()
	}
	m.now = func() time.Time { return f.clk }
	m.register(TypeSpec{Type: "test.note", From: []string{KindConnection}, Connections: PeersBoth},
		HandlerFunc(func(_ context.Context, _ *Session, in *envelope.Inner) (json.RawMessage, error) {
			f.got[s] = append(f.got[s], string(in.Body))
			return nil, nil
		}))
	m.features = append(m.features, f.sink[s])
	startWrite(m)
}

// §7.5: an accepted withdrawal reaches its end through everything at once.
// P removes Q with content full and the relay down; P crashes and opens
// again; the relay comes back. Every token P issued Q is revoked at the
// relay, and Q is told of the removal. Checked after every write.
func TestStateWithdrawalsArrive(t *testing.T) {
	for _, tc := range []struct {
		name                string
		full, outage, crash bool
	}{
		{"plain", false, false, false},
		{"full", true, false, false},
		{"outage", true, true, false},
		{"crash", true, false, true},
		{"all", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) { withdrawalsArrive(t, tc.full, tc.outage, tc.crash) })
	}
}

func withdrawalsArrive(t *testing.T, full, outage, crash bool) {
	checkEveryWrite(t)
	f := newR29Fx(t)
	f.longTokens()
	f.settle()
	var jtis []string
	f.do(0, func(m *Manager, p *Peer) {
		for _, it := range m.st.Issued {
			if it.PeerID == p.ID {
				jtis = append(jtis, it.JTI)
			}
		}
		m.dirty = true
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if full {
			m.opt.StateLimit = m.stateUsed() // content full
			f.d[0].opts.StateLimit = m.opt.StateLimit
		}
	})
	if len(jtis) == 0 {
		t.Fatal("setup: P issued Q no tokens")
	}
	down := &relayclient.Error{Status: 503}
	if outage {
		f.d[0].relay.mu.Lock()
		f.d[0].relay.failWith = down
		f.d[0].relay.mu.Unlock()
	}
	f.do(0, func(m *Manager, p *Peer) { m.removeConnection(p, "out", f.clk) })
	f.advance(time.Minute)
	f.tick(0)
	if crash {
		f.crashOpen(0)
	}
	f.advance(time.Minute)
	f.tick(0)
	f.d[0].relay.mu.Lock()
	f.d[0].relay.failWith = nil
	f.d[0].relay.mu.Unlock()
	for range 12 { // the deposits' backoff after the outage
		f.advance(time.Hour)
		f.tick(0)
		f.deliver(0, 1, kAny)
		f.d[1].appInbox()
	}
	// The notice is tried as any outbox entry (§7.4): it reaches Q after
	// the outage, also across the crash.
	f.do(1, func(m *Manager, p *Peer) {
		if p != nil && p.State != PeerStale {
			t.Fatalf("Q was not told of the removal: its connection is %s", p.State)
		}
	})
	f.d[0].relay.mu.Lock()
	revoked := slices.Clone(f.d[0].relay.revoked)
	f.d[0].relay.mu.Unlock()
	for _, j := range jtis {
		if !slices.Contains(revoked, "jti:"+j) {
			t.Fatalf("token %s P issued Q is not revoked at the relay (revoked %v)", j, revoked)
		}
	}
}

// §7.5: a new connection without room for its reservation is refused
// where it is committed to, before anything is kept: an invitation, the
// vault's own accept, a request's approval (limit storage), and a
// first-contact hs.init on an invitation made while there was room (not
// answered; the member is told).
func TestStateNewContactNeedsRoom(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	now := d.m.now()
	s := d.m.session(now)
	s.peer = d.devPeer
	limitCode := func(err error) bool {
		he, ok := err.(*HandlerError)
		return ok && he.Code == "limit" && strings.Contains(string(he.Body), `"storage"`)
	}
	// With room: an invitation is made.
	d.m.opt.StateLimit = d.m.stateUsed() + contactReservation
	if _, err := d.m.hInviteCreate(context.Background(), s, &envelope.Inner{Type: "connection.invite.create", Body: []byte(`{"ttl_seconds":3600}`)}); err != nil {
		d.m.mu.Unlock()
		t.Fatalf("with room, an invitation is refused: %v", err)
	}
	// One byte short of a reservation: each place refuses.
	d.m.dirty = true
	_ = d.m.persist(context.Background(), false)
	d.m.opt.StateLimit = d.m.stateUsed() + contactReservation - 1
	if _, err := d.m.hInviteCreate(context.Background(), s, &envelope.Inner{Type: "connection.invite.create", Body: []byte(`{"ttl_seconds":3600}`)}); !limitCode(err) {
		d.m.mu.Unlock()
		t.Fatalf("an invitation without room: %v, want limit storage", err)
	}
	if _, err := d.m.hInviteAccept(context.Background(), s, &envelope.Inner{Type: "connection.invite.accept", Body: []byte(`{"link":"https://example.invalid/x"}`)}); !limitCode(err) {
		d.m.mu.Unlock()
		t.Fatalf("an accept without room: %v, want limit storage", err)
	}
	if _, err := (managerHost{d.m}).AcceptInviteLink(context.Background(), "https://example.invalid/x", "intro", now); !limitCode(err) {
		d.m.mu.Unlock()
		t.Fatalf("an introduction's accept without room: %v, want limit storage", err)
	}
	r := &Request{ID: "r1", Peer: &Peer{ID: "new", Kind: KindConnection}}
	if err := d.m.approveRequest(r, now); !limitCode(err) {
		d.m.mu.Unlock()
		t.Fatalf("an approval without room: %v, want limit storage", err)
	}
	d.m.mu.Unlock()
}

// §7.5: a removal always works in a full vault, and frees the contact's
// reservation (the member's way out with many contacts).
func TestStateRemovalFreesReservation(t *testing.T) {
	d := newDevFixture(t)
	var ps []*Peer
	for i := range 5 {
		ps = append(ps, d.addSessionConn(t, i))
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.m.opt.StateLimit = d.m.stateUsed() // content full
	before := d.m.stateUsed()
	if d.m.roomForContact() {
		t.Fatal("setup: room for a contact in a full vault")
	}
	// An open answer of its own, with its responder state, is there.
	d.m.st.Awaiting["aw-open"] = &AwaitingHS{ID: "aw-open", PeerID: ps[0].ID, Purpose: handshake.PurposeRekey, Created: d.m.now(), Acct: AcctContent, For: ps[0].ID}
	d.m.removeConnection(ps[0], "out", d.m.now())
	if d.m.st.Awaiting["aw-open"] != nil {
		t.Fatal("the removed contact's open answer stayed")
	}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.m.st.Connections[ps[0].ID]; ok {
		t.Fatal("the removal did not go through in a full vault")
	}
	freed := before - d.m.stateUsed()
	t.Logf("a removal in a full vault freed %d bytes of content (a reservation is %d)", freed, contactReservation)
	if freed < contactReservation-4096 {
		t.Fatalf("a removal freed %d bytes, want about a reservation (%d) less its queued notice", freed, contactReservation)
	}
}

// §7.4: a removal notice that never reaches the relay ends at the
// outbox's usual end, audited; one waiting when the member adds the same
// person again goes, so that it does not end the new connection.
func TestStateRemovalNoticeEnds(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	q := d.addSessionConn(t, 1)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.relay.mu.Lock()
	d.relay.failWith = &relayclient.Error{Status: 503}
	d.relay.mu.Unlock()
	now := d.m.now()
	ik, rpk := append([]byte(nil), p.IK...), append([]byte(nil), p.Relay.PK...)
	d.m.removeConnection(p, "out", now)
	waiting := func() (n int) {
		for _, e := range d.m.st.Outbox {
			if !e.Done && e.RemovedIK != nil {
				n++
			}
		}
		return
	}
	if waiting() != 1 {
		t.Fatalf("%d removal notices waiting, want 1", waiting())
	}
	d.m.endRemovalNotices(now.Add(removalNoticeLife - time.Minute))
	if waiting() != 1 {
		t.Fatal("the notice ended before its time")
	}
	d.m.endRemovalNotices(now.Add(removalNoticeLife + time.Minute))
	if waiting() != 0 || !slices.Contains(auditEvents(d.m), "undelivered_removed") {
		t.Fatal("the notice did not end at its time, audited")
	}
	// Removed again, then the same person added again: the notice goes.
	q.IK, q.Relay.PK = ik, rpk
	d.m.removeConnection(q, "out", now)
	if waiting() != 1 {
		t.Fatalf("%d removal notices waiting, want 1", waiting())
	}
	// Added again: a new connection with the same identity activates.
	again := &Peer{ID: "c9999", Kind: KindConnection, Name: "again", State: PeerActive, IK: ik, CreatedAt: now,
		Relay: PeerRelay{URL: q.Relay.URL, Mailbox: q.Relay.Mailbox, PK: rpk}}
	d.m.sessions[again.ID] = &handshake.Keyring{}
	d.m.activate(again, freshEpoch(t, d.m, 7, now), handshake.PurposeConnection, nil, "", 0, actOpts{}, now)
	if waiting() != 0 || !slices.Contains(auditEvents(d.m), "removal_notice_superseded") {
		t.Fatal("the old notice did not go when the same person was added again")
	}
}
