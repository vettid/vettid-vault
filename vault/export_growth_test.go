package vault

import (
	"context"
	"fmt"
	"testing"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// OwnContactUsed is side s's connection's share of content, as measured
// (its quarter's measure, outside the audit's own account).
func (o *OutcomePair) OwnContactUsed(s int) int {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.acctContact(o.f.id[s])
}

// OwnQuarterFull puts side s's connection at its quarter.
func (o *OutcomePair) OwnQuarterFull(s int) {
	o.f.do(s, func(m *Manager, p *Peer) {
		m.dirty = true
	})
	m := o.f.m(s)
	m.mu.Lock()
	m.opt.StateLimit = 4 * m.size.conn[o.f.id[s]]
	if !m.connPastQuarter(o.f.id[s]) {
		o.f.t.Fatal("own setup: not past the quarter")
	}
	m.mu.Unlock()
}

// OwnLimit sets side s's state limit (0: default).
func (o *OutcomePair) OwnLimit(s, n int) {
	m := o.f.m(s)
	m.mu.Lock()
	m.opt.StateLimit = n
	m.mu.Unlock()
}

// OwnCopies counts side s's open outbox and kept copies of msg.
func (o *OutcomePair) OwnCopies(s int, msg string) (queued, kept int) {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.st.Outbox {
		if !e.Done && e.MessageID == msg {
			queued++
		}
	}
	if p := m.peer(o.f.id[s]); p != nil && p.Keep != nil {
		for _, k := range p.Keep.Entries {
			if k.MessageID == msg {
				kept++
			}
		}
	}
	return
}

// OwnResend sends another copy (a new inner id) of message id from side s.
func (o *OutcomePair) OwnResend(s int, id, text string) {
	o.f.do(s, func(m *Manager, p *Peer) {
		body := strictjson.NewBuilder().String("message_id", id).String("text", text).String("sent_at", envelope.FormatTS(o.f.clk)).Bytes()
		if m.sendTo(p, "message.deliver", body, o.f.clk) == "" {
			o.f.t.Fatal("own: resend not queued")
		}
	})
}

// OwnReceipt sends a message.receipt of kind for id from side s, from memory.
func (o *OutcomePair) OwnReceipt(s int, id, kind string) {
	o.f.do(s, func(m *Manager, p *Peer) {
		body := strictjson.NewBuilder().String("message_id", id).String("receipt", kind).String("at", envelope.FormatTS(o.f.clk)).Bytes()
		if m.sendWith(p, "message.receipt", body, SendOptions{MemoryOnly: true}, o.f.clk) == "" {
			o.f.t.Fatal("own: receipt not sent")
		}
	})
}

// OwnAudits counts side s's audit rows of event.
func (o *OutcomePair) OwnAudits(s int, event string) int {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, a := range m.st.Audit {
		if a.Event == event {
			n++
		}
	}
	return n
}

// OwnRefuse gives side s a refused receipt for id, on its early path.
func (o *OutcomePair) OwnRefuse(s int, id string) {
	o.f.do(s, func(m *Manager, p *Peer) {
		m.outcomeReceipt(p, "message.receipt", strictjson.NewBuilder().String("message_id", id).String("receipt", "refused").String("at", envelope.FormatTS(o.f.clk)).Bytes(), o.f.clk)
	})
}

// OwnUsed is side s's measured content and its limit.
func (o *OutcomePair) OwnUsed(s int) (used, limit, conn int) {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stateUsed(), m.stateLimit(), m.size.conn[o.f.id[s]]
}

// OwnDropKeep is what a contact with no keep holds (keepApplies false, or
// past the keep's cap): no kept copies.
func (o *OutcomePair) OwnDropKeep(s int) (n int) {
	o.f.do(s, func(m *Manager, p *Peer) {
		if p.Keep != nil {
			n = len(p.Keep.Entries)
			p.Keep = nil
		}
		m.dirty = true
	})
	return n
}

// OwnRoom asks the real gate whether one more message.send fits side s.
func (o *OutcomePair) OwnRoom(s int) bool {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	ok, _, _ := m.stateRoomLater("", m.stateInCostN(400)+OutcomeMessageBytes)
	return ok
}

// OwnPartRoom sets side s's limit so that its connection's part (what
// ConnectionRoom asks) is room bytes below its quarter. The whole limit
// must keep room: fill the part first.
func (o *OutcomePair) OwnPartRoom(s, room int) {
	o.f.do(s, func(m *Manager, p *Peer) { m.dirty = true })
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	c := o.f.id[s]
	m.opt.StateLimit = 4 * (m.size.conn[c] + m.size.connGrown[c] + room)
	if m.connPastQuarter(c) || m.stateUsed()+64<<10 > m.stateLimit() {
		o.f.t.Fatalf("own setup: part %d, used %d, limit %d", m.size.conn[c], m.stateUsed(), m.stateLimit())
	}
}

// OwnPartOver is how far side s's connection's part is past its quarter
// (negative: below it).
func (o *OutcomePair) OwnPartOver(s int) int {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	c := o.f.id[s]
	return m.size.conn[c] + m.size.connGrown[c] - m.stateLimit()/4
}

// AppBatch sends requests of type typ from side s's app, all in one
// batch: their error codes, in order ("" for one that succeeded).
func (o *OutcomePair) AppBatch(t *testing.T, s int, typ string, bodies ...string) []string {
	t.Helper()
	d := o.f.d[s]
	td := d.self()
	var msgs []Message
	var ids []string
	for _, body := range bodies {
		d.seq++
		id, _ := envelope.NewULID(o.f.clk)
		raw, err := td.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: o.f.clk, Body: []byte(body), Features: []string{handshake.CapConfirm}})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		msgs = append(msgs, Message{MsgID: fmt.Sprintf("x%d", d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), Payload: raw})
	}
	if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, msgs); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range d.appInbox() {
		if x.Status == envelope.StatusError {
			got[x.Re] = errCode(x)
		} else {
			got[x.Re] = ""
		}
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		c, ok := got[id]
		if !ok {
			c = "none"
		}
		out[i] = c
	}
	return out
}

// OwnState is side s's open outbox entries and audit rows, to see that a
// refused send left nothing.
func (o *OutcomePair) OwnState(s int) (queued, audits int) {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.st.Outbox {
		if !e.Done {
			queued++
		}
	}
	return queued, len(m.st.Audit)
}
