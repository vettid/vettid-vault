package vault

import (
	"context"
	"fmt"
	"testing"
	"time"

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

// OwnDoorRoom leaves side s's connection room bytes below its quarter in
// its share of content (the door's measure), with its part one byte below
// the quarter (so that ConnectionRoom lets a send through to the door).
func (o *OutcomePair) OwnDoorRoom(s, room int) {
	o.f.do(s, func(m *Manager, p *Peer) { m.dirty = true })
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	c := o.f.id[s]
	q := m.acctContact(c) + room
	m.opt.StateLimit = 4 * q
	m.size.conn[c] = q - 1 - m.size.connGrown[c]
	if m.connPastQuarter(c) || m.acctContact(c)+room > m.stateLimit()/4 {
		o.f.t.Fatal("own setup: the door's room")
	}
	if m.stateUsed()+64<<10 > m.stateLimit() {
		o.f.t.Fatalf("own setup: the whole limit has no room (used %d, limit %d): fill the contact's share first", m.stateUsed(), m.stateLimit())
	}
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

// RequestCode is a request from side s's app: its error code ("" when it
// succeeded) and body.
func (o *OutcomePair) RequestCode(t *testing.T, s int, typ, body string) (string, []byte) {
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
			if x.Status == envelope.StatusError {
				return errCode(x), x.Body
			}
			return "", x.Body
		}
	}
	t.Fatalf("%s: no response", typ)
	return "", nil
}

// DesktopAnswer is the code of side s's desktop's answer to request id
// ("" when it succeeded; "none" when there is none yet).
func (o *OutcomePair) DesktopAnswer(s int, id string) string {
	d := o.f.d[s]
	for _, x := range d.inbox(o.desk)["desk1"] {
		if x.Re == id {
			if x.Status == envelope.StatusError {
				return errCode(x)
			}
			return ""
		}
	}
	return "none"
}

// HeldDesktopSend holds a message.send from a desktop of side s for the
// app's approval (as a desktop's step-up is held): its approval id and
// the request's id.
func (o *OutcomePair) HeldDesktopSend(t *testing.T, s int, text string) (string, string) {
	t.Helper()
	d := o.f.d[s]
	desk := d.addDevice(t, "desk1", KindDesktop, 0x71)
	o.desk = desk
	id, _ := envelope.NewULID(o.f.clk)
	in := &envelope.Inner{ID: id, Type: "message.send", TS: o.f.clk, Body: []byte(`{"connection_id":"` + o.f.id[s] + `","text":"` + text + `"}`)}
	var aid, code string
	o.f.do(s, func(m *Manager, _ *Peer) {
		p := m.peer(desk.peer.ID)
		p.Access = &AccessSession{Expires: o.f.clk.Add(time.Hour)} // a desktop session (§6.5)
		aid, code = m.hold(p, in, p.ID+"|"+in.ID, false, Approval{}, o.f.clk)
	})
	if aid == "" {
		t.Fatalf("not held: %s", code)
	}
	return aid, id
}
