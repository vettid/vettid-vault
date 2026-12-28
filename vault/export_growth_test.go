package vault

import (
	"github.com/vettid/vettid-vault/vms/envelope"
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

// OwnQuarterCountsGrowth reports, for side s's connection, whether the
// quarter check counts what its part can still gain: with the limit set
// so that the quarter sits one byte below the measured part, it is past
// the quarter; and the growth it reports.
func (o *OutcomePair) OwnQuarterCountsGrowth(s int) (past bool, growth int) {
	m := o.f.m(s)
	m.mu.Lock()
	defer m.mu.Unlock()
	id := o.f.id[s]
	for _, f := range m.features {
		if cg, ok := f.(ConnGrower); ok {
			growth += cg.ConnGrowth()[id]
		}
	}
	m.opt.StateLimit = 4 * (m.size.conn[id] - growth/2)
	past = m.connPastQuarter(id)
	m.opt.StateLimit = 0
	return past, growth
}
