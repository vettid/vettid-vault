package vault

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// Hooks for the external tests of package vault_test (outcome_ext_test.go):
// two real vaults on a shared clock, with features of their own (the real
// messaging feature, which package vault cannot import).

// OutcomePair is the r29 two-vault fixture: side 0 invited side 1.
type OutcomePair struct {
	f    *r29Fx
	desk *tdev // HeldDesktopSend's desktop
}

// NewOutcomePair connects two vaults; feat(s) is side s's extra feature,
// kept across a restart.
func NewOutcomePair(t *testing.T, feat func(s int) Feature) *OutcomePair {
	t.Helper()
	f := newR29Fx(t)
	f.longTokens()
	for s := range 2 {
		ft := feat(s)
		d := f.d[s]
		d.opts.Now = func() time.Time { return f.clk } // one clock: an unlock's time is the scenario's too
		d.opts.Features = append(d.opts.Features, ft)
		d.m.mu.Lock()
		d.m.addFeature(ft)
		d.m.mu.Unlock()
	}
	return &OutcomePair{f: f}
}

// Manager is side s's vault.
func (o *OutcomePair) Manager(s int) *Manager { return o.f.m(s) }

// Conn is side s's connection id for the other side.
func (o *OutcomePair) Conn(s int) string { return o.f.id[s] }

// Now is the scenario's clock.
func (o *OutcomePair) Now() time.Time { return o.f.clk }

// Advance moves the scenario's clock.
func (o *OutcomePair) Advance(d time.Duration) { o.f.advance(d) }

// Settle delivers both ways until nothing is left.
func (o *OutcomePair) Settle() { o.f.settle() }

// Tick runs a batch with nothing in it on side s (housekeeping, timers),
// as a short collect.
func (o *OutcomePair) Tick(s int) { o.f.tick(s) }

// Release makes side s's waiting entries due again, then drains.
func (o *OutcomePair) Release(s int) { o.f.release(s) }

// Do runs fn on side s's vault under its lock, then flushes and drains.
func (o *OutcomePair) Do(s int, fn func(m *Manager)) {
	o.f.do(s, func(m *Manager, _ *Peer) { fn(m) })
}

// Send is a member's message.send from side s's app: its response body.
func (o *OutcomePair) Send(t *testing.T, s int, text string) []byte {
	t.Helper()
	r, _ := o.f.d[s].request(t, "message.send", `{"connection_id":"`+o.f.id[s]+`","text":"`+text+`"}`)
	return r.Body
}

// Request is any request from side s's app, stamped with the scenario's
// clock: its response body.
func (o *OutcomePair) Request(t *testing.T, s int, typ, body string) []byte {
	t.Helper()
	d := o.f.d[s]
	td := d.self()
	d.seq++
	id, _ := envelope.NewULID(o.f.clk)
	raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: o.f.clk, Body: []byte(body), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	msg := Message{MsgID: fmt.Sprintf("x%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), Payload: raw}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
	for _, x := range d.appInbox() {
		if x.Re == id {
			return x.Body
		}
	}
	t.Fatalf("%s: no response", typ)
	return nil
}

// FailDeposits makes side s's deposits to the other side fail with err
// (nil: they succeed again).
func (o *OutcomePair) FailDeposits(s int, err error) {
	r := o.f.d[s].relay
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failMailbox = nil
	if err != nil {
		r.failMailbox = map[string]error{o.f.m(1 - s).st.Relay.Mailbox: err}
	}
}

// Hold keeps side s's waiting deposits from going (a long wait).
func (o *OutcomePair) Hold(s int) {
	o.f.do(s, func(m *Manager, _ *Peer) {
		for _, e := range m.st.Outbox {
			if !e.Done {
				e.NotBefore = o.f.clk.Add(365 * 24 * time.Hour)
			}
		}
	})
}

// Restart locks side s and unlocks it from its store.
func (o *OutcomePair) Restart(s int) { o.f.restart(s) }

// Crash ends side s without its lock's last write, then unlocks it.
func (o *OutcomePair) Crash(s int) {
	o.f.d[s].m.Crash()
	o.f.reopen(s)
}

// Notices counts side s's feed items of kind, from its sink.
func (o *OutcomePair) Notices(s int, kind string) int {
	n := 0
	for _, a := range o.f.sink[s].got {
		if a.Kind == kind && a.Feed {
			n++
		}
	}
	return n
}

// Remove removes side s's connection as the member.
func (o *OutcomePair) Remove(s int) {
	o.f.do(s, func(m *Manager, p *Peer) { m.removeConnection(p, "out", o.f.clk) })
}

// LockFor locks side s, advances the clock, and unlocks it.
func (o *OutcomePair) LockFor(s int, d time.Duration) {
	if err := o.f.d[s].m.Lock(context.Background()); err != nil {
		o.f.t.Fatal(err)
	}
	o.f.advance(d)
	o.f.reopen(s)
}

// Times is side s's unlock time, its mailboxes' latest short collects and
// the scenario's clock (for a test's message).
func (o *OutcomePair) Times(s int) string {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("opened %v, short %v, clock %v", m.openedAt, m.shortAt, o.f.clk)
}
