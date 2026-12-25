package vault

import (
	"context"
	"encoding/json"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// §7.5 (0.101.2) "The sender is told": a vault that drops a connection's
// messages for want of room tells that connection's vault once, with
// connection.receiving {receiving: false}, and {receiving: true} once it
// has room again. The sender's vault marks the connection not_receiving,
// so that its app shows every message without a delivered receipt as
// not confirmed.
const (
	TypeConnReceiving = "connection.receiving"

	// receivingEvery: a "not receiving" is sent again after a day while
	// messages are still dropped (one that was lost: expired at the
	// relay, or a restart before the write); an "all clear" goes at most
	// once a day.
	receivingEvery = 24 * time.Hour

	// notReceivedKeep: the ended periods a connection keeps.
	notReceivedKeep = 8
)

// NotReceivedSpan is a period in which the peer's vault could not receive
// new messages (§7.5): from the first dropped message's ts to the "all
// clear".
type NotReceivedSpan struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// receivingTell tells p, at a message dropped past the limit, that this
// vault can't receive its messages now: at once if p was last told "all
// clear" (or nothing), again after a day while drops go on.
func (m *Manager) receivingTell(p *Peer, dropped time.Time, now time.Time) (sent bool) {
	if at, ok := m.st.ReceivingTold[p.ID]; ok && now.Sub(at) < receivingEvery {
		return false
	}
	if m.st.ReceivingTold == nil {
		m.st.ReceivingTold = map[string]time.Time{}
		m.st.ReceivingSince = map[string]time.Time{}
	}
	if _, ok := m.st.ReceivingSince[p.ID]; !ok {
		m.st.ReceivingSince[p.ID] = dropped.UTC() // the episode's first drop, kept until the all clear
	}
	m.st.ReceivingTold[p.ID] = now
	m.sendTo(p, TypeConnReceiving, strictjson.NewBuilder().Bool("receiving", false).
		String("since", envelope.FormatTS(m.st.ReceivingSince[p.ID])).Bytes(), now)
	return true
}

// receivingClear sends the "all clear" (housekeeping) to each connection
// told "not receiving" that has real room again (below 80% of the limit
// and of its quarter), at most once a day for each.
func (m *Manager) receivingClear(now time.Time) {
	lim := m.stateLimit()
	if (m.size.used+m.size.grown)*100 >= lim*stateWarnPercent {
		return
	}
	for _, id := range sortedKeys(m.st.ReceivingTold) {
		p := m.st.Connections[id]
		if p == nil {
			delete(m.st.ReceivingTold, id)
			continue
		}
		if (m.size.conn[id]+m.size.connGrown[id])*100 >= (lim/4)*stateWarnPercent {
			continue
		}
		if at, ok := m.st.ReceivingCleared[id]; ok && now.Sub(at) < receivingEvery {
			continue
		}
		delete(m.st.ReceivingTold, id)
		delete(m.st.ReceivingSince, id)
		if m.st.ReceivingCleared == nil {
			m.st.ReceivingCleared = map[string]time.Time{}
		}
		m.st.ReceivingCleared[id] = now
		m.sendTo(p, TypeConnReceiving, strictjson.NewBuilder().Bool("receiving", true).Bytes(), now)
	}
}

// hConnReceiving: the peer's vault says whether it can receive new
// messages now. It passes this vault's own limit (it only sets a flag).
func (m *Manager) hConnReceiving(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	p := s.peer
	o, err := strictjson.ParseObject(in.Body)
	if err != nil || p == nil {
		return nil, NewError("bad_request", "")
	}
	receiving, err := o.Bool("receiving")
	if err != nil {
		return nil, NewError("bad_request", "")
	}
	switch {
	case !receiving && p.NotReceiving == nil:
		// From the first dropped message's ts (its own sender's clock),
		// never later than now; without it, from now.
		since := s.now.UTC()
		if v, ok, err := o.OptString("since"); err == nil && ok {
			if t, err := envelope.ParseTS(v); err == nil && t.Before(since) {
				since = t.UTC()
			}
		}
		if !p.CreatedAt.IsZero() && since.Before(p.CreatedAt) {
			since = p.CreatedAt.UTC() // never before the connection was made
		}
		p.NotReceiving = &since
		if p.NotReceivingFed.IsZero() || s.now.Sub(p.NotReceivingFed) >= receivingEvery {
			p.NotReceivingFed = s.now.UTC() // at most once a day, whatever the peer sends
			m.record(Activity{Kind: "connection.not_receiving", ConnectionID: p.ID, Ref: p.ID, Feed: true}, s.now)
		}
	case receiving && p.NotReceiving != nil:
		p.NotReceived = append(p.NotReceived, NotReceivedSpan{From: *p.NotReceiving, To: s.now.UTC()})
		if n := len(p.NotReceived); n > notReceivedKeep {
			p.NotReceived = append([]NotReceivedSpan(nil), p.NotReceived[n-notReceivedKeep:]...)
		}
		p.NotReceiving = nil
	default:
		return nil, nil
	}
	m.dirty = true
	m.connChanged(p, s.now)
	return nil, nil
}

// receivingRepeats reports whether a connection.receiving from p says what
// p already says (§7.5): it is then dropped without a mark.
func (m *Manager) receivingRepeats(p *Peer, body []byte) bool {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return false
	}
	receiving, err := o.Bool("receiving")
	if err != nil {
		return false
	}
	return receiving == (p.NotReceiving == nil)
}
