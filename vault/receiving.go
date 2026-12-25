package vault

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (0.101.2) "The sender is told": a vault that drops a connection's
// messages for want of room tells that connection's vault with the request
// connection.receiving {n, full, since, until?}: a numbered state, the
// highest n winning. "Full" goes at the first drop; the all-clear as soon
// as one of that connection's messages is taken in again. The answer
// ({n}) confirms n; until it comes, the latest state is sent again at most
// once a day, one entry per connection, replaced by a newer one. Service
// connections are not told. The sender's vault marks the connection
// not_receiving from since, and keeps the ended periods, so that its app
// shows every message without a delivered receipt in one of them as not
// confirmed; a delivery receipt for a message sent after since ends the
// period too.
const (
	TypeConnReceiving = "connection.receiving"

	// receivingEvery: an unconfirmed state is sent again after a day (one
	// lost: expired at the relay, or the peer's vault away).
	receivingEvery = 24 * time.Hour

	// notReceivedKeep: the ended periods a connection keeps.
	notReceivedKeep = 8

	// receivingMerge: ended periods this close are kept as one.
	receivingMerge = time.Hour
)

// NotReceivedSpan is a period in which the peer's vault could not receive
// new messages (§7.5): from the first dropped message's ts to the end.
type NotReceivedSpan struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// ReceivingState is what this vault last told one connection (§7.5): one
// per connection, gone once its all-clear is confirmed.
type ReceivingState struct {
	N         uint64    `json:"n"`
	Full      bool      `json:"full"`
	Since     time.Time `json:"since"`
	Until     time.Time `json:"until,omitzero"`
	Confirmed uint64    `json:"confirmed,omitempty"`
	SentAt    time.Time `json:"sent_at"`
	ReqID     string    `json:"req_id,omitempty"` // the request whose answer confirms N
}

// receivingSend sends rs to p, replacing an earlier one still queued.
func (m *Manager) receivingSend(p *Peer, rs *ReceivingState, now time.Time) {
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == p.ID && e.Type == TypeConnReceiving {
			e.Done = true // replaced by the newer state
			suite.Wipe(e.Held)
		}
	}
	if rs.N > p.ReceivingSent {
		p.ReceivingSent = rs.N // never lower: a later period numbers above it
	}
	b := strictjson.NewBuilder().Uint("n", rs.N).Bool("full", rs.Full).String("since", envelope.FormatTS(rs.Since))
	if !rs.Full {
		b.String("until", envelope.FormatTS(rs.Until))
	}
	rs.ReqID = m.sendTo(p, TypeConnReceiving, b.Bytes(), now)
	rs.SentAt = now
	m.dirty = true
}

// receivingFull tells p, at a message of its dropped past the limit, that
// this vault can't receive its messages now. It reports whether a new
// notice was made (the drop is then acked after the write that holds it).
func (m *Manager) receivingFull(p *Peer, dropped time.Time, now time.Time) bool {
	if p.isService() {
		return false
	}
	rs := m.st.Receiving[p.ID]
	if rs != nil && rs.Full {
		return false // told; sent again by receivingTick until confirmed
	}
	if m.st.Receiving == nil {
		m.st.Receiving = map[string]*ReceivingState{}
	}
	next := &ReceivingState{N: p.ReceivingSent + 1, Full: true, Since: dropped.UTC()}
	if rs != nil {
		next.Confirmed = rs.Confirmed
		if rs.N >= next.N {
			next.N = rs.N + 1
		}
	}
	m.st.Receiving[p.ID] = next
	m.receivingSend(p, next, now)
	return true
}

// receivingTaken: a message of p's was taken in: if p was told "full",
// the all-clear goes at once.
func (m *Manager) receivingTaken(p *Peer, now time.Time) {
	rs := m.st.Receiving[p.ID]
	if rs == nil || !rs.Full {
		return
	}
	rs.N = max(rs.N, p.ReceivingSent) + 1
	rs.Full, rs.Until = false, now.UTC()
	m.receivingSend(p, rs, now)
}

// receivingRoom reports whether p's messages fit again: below 80% of the
// limit and of its quarter.
func (m *Manager) receivingRoom(id string) bool {
	lim := m.stateLimit()
	return (m.size.used+m.size.grown)*100 < lim*stateWarnPercent &&
		(m.size.conn[id]+m.size.connGrown[id])*100 < (lim/4)*stateWarnPercent
}

// receivingTick (housekeeping) sends an unconfirmed state again after a
// day, and forgets a confirmed all-clear.
func (m *Manager) receivingTick(now time.Time) {
	for _, id := range sortedKeys(m.st.Receiving) {
		rs := m.st.Receiving[id]
		p := m.st.Connections[id]
		switch {
		case p == nil:
			delete(m.st.Receiving, id)
			m.dirty = true
		case rs.Confirmed >= rs.N && !rs.Full:
			delete(m.st.Receiving, id)
			m.dirty = true
		case rs.Full && m.receivingRoom(id):
			// Room again, though the contact has sent nothing since: the
			// all-clear goes, so that its flag does not stay.
			m.receivingTaken(p, now)
		case rs.Confirmed < rs.N && now.Sub(rs.SentAt) >= receivingEvery:
			m.receivingSend(p, rs, now)
		}
	}
}

// receivingAwaits reports whether re names the request whose answer p
// owes for this vault's notice (§7.5): such an answer is one of the
// vault's own, bounded by it.
func (m *Manager) receivingAwaits(p *Peer, re string) bool {
	rs := m.st.Receiving[p.ID]
	return rs != nil && re != "" && rs.ReqID == re
}

// receivingAnswered takes p's answer to the notice: it confirms its n. An
// error answer (a vault without the notice) confirms it too: nothing more
// can be told.
func (m *Manager) receivingAnswered(p *Peer, in *envelope.Inner) {
	rs := m.st.Receiving[p.ID]
	if rs == nil || rs.ReqID != in.Re {
		return
	}
	n := rs.N
	if in.Error == nil {
		if o, err := strictjson.ParseObject(in.Body); err == nil {
			if v, err := o.Uint("n", 0, 1<<53-1); err == nil { // room to number above it
				n = v
			}
		}
	}
	if n > rs.N {
		// The peer has taken a higher n than this vault's (its state
		// restored from an older copy): number above it, and send again.
		p.ReceivingSent = n
		rs.N = n + 1
		m.receivingSend(p, rs, m.now())
		return
	}
	if n > rs.Confirmed {
		rs.Confirmed = n
		m.dirty = true
	}
	if rs.Confirmed >= rs.N && !rs.Full {
		delete(m.st.Receiving, p.ID)
	}
}

// hConnReceiving: the peer's vault says whether it can receive new
// messages now. The highest n wins; the answer confirms the n taken.
func (m *Manager) hConnReceiving(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	p := s.peer
	o, err := strictjson.ParseObject(in.Body)
	if err != nil || p == nil {
		return nil, NewError("bad_request", "")
	}
	n, err1 := o.Uint("n", 1, 1<<53)
	full, err2 := o.Bool("full")
	if err1 != nil || err2 != nil {
		return nil, NewError("bad_request", "")
	}
	// The answer goes once from memory, never kept nor queued: a lost one
	// (or a copy's, which its dedupe mark stops) is asked for again a day
	// on (§7.5: what the notice leaves at the sender is its mark, within
	// the reserve, and the connection's flag). It carries the highest n
	// taken: a requester behind it numbers above it.
	m.stateNoCache = true
	until := time.Time{}
	if !full {
		if v, ok, err := o.OptString("until"); err == nil && ok {
			if t, err := envelope.ParseTS(v); err == nil {
				until = t.UTC()
			}
		}
	}
	if n <= p.ReceivingN {
		// Older than what it said last: only a period it ended that is not
		// yet known is kept.
		if !full {
			m.receivingPeriod(p, o, until, s.now)
		}
		return strictjson.NewBuilder().Uint("n", p.ReceivingN).Bytes(), nil
	}
	p.ReceivingN = n
	answer := strictjson.NewBuilder().Uint("n", n).Bytes()
	m.dirty = true
	switch {
	case full && p.NotReceiving == nil:
		// From the first dropped message's ts (its own sender's clock),
		// never later than now, never before the connection was made.
		since := s.now.UTC()
		if v, ok, err := o.OptString("since"); err == nil && ok {
			if t, err := envelope.ParseTS(v); err == nil && t.Before(since) {
				since = t.UTC()
			}
		}
		if !p.CreatedAt.IsZero() && since.Before(p.CreatedAt) {
			since = p.CreatedAt.UTC()
		}
		p.NotReceiving = &since
		if p.NotReceivingFed.IsZero() || s.now.Sub(p.NotReceivingFed) >= receivingEvery {
			p.NotReceivingFed = s.now.UTC() // at most once a day, whatever the peer sends
			m.record(Activity{Kind: "connection.not_receiving", ConnectionID: p.ID, Ref: p.ID, Feed: true}, s.now)
		}
		m.connChanged(p, s.now)
	case !full && p.NotReceiving != nil:
		m.receivingEnded(p, s.now)
	case !full:
		// Its "full" was lost or replaced: the period is kept all the same.
		m.receivingPeriod(p, o, until, s.now)
	}
	return answer, nil
}

// receivingPeriod keeps an ended period an all-clear names ([since,
// until]) that the connection does not hold yet.
func (m *Manager) receivingPeriod(p *Peer, o strictjson.Object, until, now time.Time) {
	v, ok, err := o.OptString("since")
	if err != nil || !ok {
		return
	}
	since, err := envelope.ParseTS(v)
	if err != nil {
		return
	}
	since = since.UTC()
	if until.IsZero() || until.After(now) {
		until = now.UTC()
	}
	if !p.CreatedAt.IsZero() && since.Before(p.CreatedAt) {
		since = p.CreatedAt.UTC()
	}
	if !since.Before(until) {
		return
	}
	if p.NotReceiving != nil && !since.Before(*p.NotReceiving) {
		return // within the open period
	}
	for _, sp := range p.NotReceived {
		if !since.Before(sp.From) && !until.After(sp.To) {
			return // known
		}
	}
	m.receivingAddSpan(p, NotReceivedSpan{From: since, To: until})
	m.connChanged(p, now)
}

// receivingAddSpan keeps sp among p's ended periods: in order, merged with
// one it overlaps or that ends within receivingMerge of it (so that a
// flapping state does not push a long period out), the newest eight.
func (m *Manager) receivingAddSpan(p *Peer, sp NotReceivedSpan) {
	spans := append(append([]NotReceivedSpan(nil), p.NotReceived...), sp)
	sort.Slice(spans, func(i, j int) bool { return spans[i].From.Before(spans[j].From) })
	merged := spans[:0]
	for _, s := range spans {
		if k := len(merged) - 1; k >= 0 && !s.From.After(merged[k].To.Add(receivingMerge)) {
			if s.To.After(merged[k].To) {
				merged[k].To = s.To
			}
			continue
		}
		merged = append(merged, s)
	}
	if n := len(merged); n > notReceivedKeep {
		merged = merged[n-notReceivedKeep:]
	}
	p.NotReceived = append([]NotReceivedSpan(nil), merged...)
	m.dirty = true
}

// receivingEnded closes p's not-receiving period now.
func (m *Manager) receivingEnded(p *Peer, now time.Time) {
	m.receivingAddSpan(p, NotReceivedSpan{From: *p.NotReceiving, To: now.UTC()})
	p.NotReceiving = nil
	m.dirty = true
	m.connChanged(p, now)
}

// PeerReceived tells the vault that conn's vault confirmed delivery of a
// message sent at sent (messaging's delivery receipt): one sent after the
// period's start shows that it receives again (§7.5).
func (s *Session) PeerReceived(conn string, sent time.Time) {
	if s == nil || s.m == nil {
		return
	}
	p := s.m.st.Connections[conn]
	if p == nil || p.NotReceiving == nil || !sent.After(*p.NotReceiving) {
		return
	}
	s.m.receivingEnded(p, s.now)
}
