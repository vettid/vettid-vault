package vault

import (
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// A take-back before what it takes back (VAULT-MESSAGING §8.4, 0.101.10):
// a contact's withdrawal (data.revoked, location.stopped,
// connection.authenticate.withdraw, intro.closed) or call.end that names an
// id the vault does not know for that contact leaves a mark, and what the
// mark names arrives already taken back.
const (
	// TakenBackMax is the most marks a contact keeps of each take-back
	// type; a further one drops that type's oldest.
	TakenBackMax = 32
	// takenBackCost bounds one mark as stored, for the gate: its type, its
	// id (a ULID), its time and the JSON around them.
	takenBackCost = 160
	// TakenBackMargin is what a mark lives past what it names can (and an
	// ended challenge stays known past its exp, §8.4): the 5 minutes a
	// sender's clock may be ahead and 10 minutes for the hold for order
	// (§3.4.1): its limit is 8 minutes (HoldForOrderMax), but a release by
	// the limit can come a step and a batch later, and EphemeralDedupe is
	// the bound the hold is built to stay below. 15 in all.
	TakenBackMargin = envelope.MaxClockSkewFuture + EphemeralDedupe
	// takenBackOfferTTL is the longest an offer can live past its arrival
	// (twice the calls feature's 45 s, §10.10).
	takenBackOfferTTL = 90 * time.Second
)

// TakenBackFor is how long a mark of type typ lives (§8.4): 16 days (the
// ts window for durable types), and for a challenge or an offer only as
// long as it can still come alive; each with TakenBackMargin, the sender's
// clock ahead and the hold for order.
func TakenBackFor(typ string) time.Duration {
	switch typ {
	case peerwire.TypeConnAuthWithdraw:
		return peerwire.ApprovalChallengeMaxTTL + TakenBackMargin
	case "call.end":
		return takenBackOfferTTL + TakenBackMargin
	}
	return envelope.MaxDurableAge + TakenBackMargin
}

// TakenBackMark is one take-back that named an id the vault did not know:
// its type, the one id it named, when, and whether what it names has come
// since (audited once).
type TakenBackMark struct {
	Type string    `json:"type"`
	Ref  string    `json:"ref"`
	At   time.Time `json:"at"`
	Used bool      `json:"used,omitempty"`
}

func (k TakenBackMark) live(now time.Time) bool { return now.Sub(k.At) < TakenBackFor(k.Type) }

// pruneTakenBackAll drops every connection's marks past their life, in
// the vault's regular cleanup (a mark also goes when its contact leaves
// another).
func (m *Manager) pruneTakenBackAll(now time.Time) {
	for _, p := range m.st.Connections {
		if n := len(p.TakenBack); n > 0 {
			if pruneTakenBack(p, now); len(p.TakenBack) != n {
				m.dirty = true
			}
		}
	}
}

// pruneTakenBack drops p's marks past their life.
func pruneTakenBack(p *Peer, now time.Time) {
	keep := p.TakenBack[:0]
	for _, k := range p.TakenBack {
		if k.live(now) {
			keep = append(keep, k)
		}
	}
	if len(keep) == 0 {
		keep = nil
	}
	p.TakenBack = keep
}

// takenBackRoom admits one mark of p's as a keep request's mark is (§7.5
// "keep"): within p's quarter and the limit; past them in the reserves
// while they have room; past the reserves none.
func (m *Manager) takenBackRoom(p *Peer) bool {
	if ok, _, _ := m.stateRoomLater(p.ID, takenBackCost); ok {
		return true
	}
	ok, _, _ := m.stateRoomReserve(p.ID, takenBackCost)
	return ok
}

// markTakenBack records that p took back ref, an id the vault does not
// know, with a message of type typ. The same mark is not added twice; past
// TakenBackMax of that type the oldest goes, audited (thinned), and the new
// one takes its place; otherwise, with no room, none is left.
func (m *Manager) markTakenBack(p *Peer, typ, ref string, now time.Time) {
	if p == nil || !envelope.ValidULID(ref) {
		return // every id a take-back names is a ULID; anything else leaves no mark
	}
	pruneTakenBack(p, now)
	n := 0
	for _, k := range p.TakenBack {
		if k.Type == typ && k.Ref == ref {
			return
		}
		if k.Type == typ {
			n++
		}
	}
	if n >= TakenBackMax {
		// The oldest of that type goes first; the new mark takes its place
		// and grows nothing, so it needs no room. The drop's audit row is
		// thinned (made-up ids would otherwise fill the audit).
		for i, k := range p.TakenBack {
			if k.Type == typ {
				if m.auditThinned(p.ID + "|taken_back_mark") {
					m.auditPeer(now, "taken_back_mark", p.ID, k.Ref, true)
				}
				p.TakenBack = append(p.TakenBack[:i:i], p.TakenBack[i+1:]...)
				break
			}
		}
	} else if !m.takenBackRoom(p) {
		return
	}
	p.TakenBack = append(p.TakenBack, TakenBackMark{Type: typ, Ref: ref, At: now.UTC()})
	m.dirty = true
}

// TakeBacks is the host's side of the take-back marks (§8.4): the
// manager's for a vault, a test host's in feature tests.
type TakeBacks interface {
	// TakenBack reports whether conn took back ref with a message of type
	// typ before ref arrived; the first time for a mark, it audits
	// drop.taken_back.
	TakenBack(conn, typ, ref string, now time.Time) bool
	// MarkTakenBack records that conn took back ref, an id the vault does
	// not know, with a message of type typ.
	MarkTakenBack(conn, typ, ref string, now time.Time)
}

// TakenBack reports whether the sender, a connection, took back ref with a
// message of type typ before ref arrived (§8.4). The caller then stores
// nothing of ref. The mark stays, for later copies; the first is audited
// drop.taken_back.
func (s *Session) TakenBack(typ, ref string) bool {
	if t, ok := s.host.(TakeBacks); ok && s.from.Kind == KindConnection {
		return t.TakenBack(s.from.ID, typ, ref, s.now)
	}
	return false
}

// MarkTakenBack records that the sender, a connection, took back ref, an id
// the vault does not know, with a message of type typ (§8.4): calls, whose
// call.end is not one of §7.5's withdrawals.
func (s *Session) MarkTakenBack(typ, ref string) {
	if t, ok := s.host.(TakeBacks); ok && s.from.Kind == KindConnection {
		t.MarkTakenBack(s.from.ID, typ, ref, s.now)
	}
}

// TakenBack implements TakeBacks.
func (h managerHost) TakenBack(conn, typ, ref string, now time.Time) bool {
	p := h.m.st.Connections[conn]
	if p == nil {
		return false
	}
	for i := range p.TakenBack {
		k := &p.TakenBack[i]
		if k.Type != typ || k.Ref != ref || !k.live(now) {
			continue
		}
		if !k.Used {
			k.Used = true
			h.m.auditPeer(now, "taken_back", conn, ref, true)
			h.m.dirty = true
		}
		return true
	}
	return false
}

// MarkTakenBack implements TakeBacks.
func (h managerHost) MarkTakenBack(conn, typ, ref string, now time.Time) {
	h.m.markTakenBack(h.m.st.Connections[conn], typ, ref, now)
}
