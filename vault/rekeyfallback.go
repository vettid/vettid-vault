package vault

import (
	"bytes"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// RekeyFallbackAfter is how long a vault's own rekey to a peer vault waits
// for its hs.resp, from the relay's 201 for the hs.init, before it falls
// back to a reconnect (0.100.4 §6.3.1 "The rekey fallback"). Not divided by
// time_scale (STAGING-TIME-SCALE N18).
const RekeyFallbackAfter = 48 * time.Hour

// The fallback's triggers, the rekey_fallback audit's ref.
const (
	fallbackUnanswered = "unanswered"      // 48 hours after the rekey's 201
	fallbackSplit      = "abandoned_epoch" // a message under an epoch abandoned while pending
)

// initAccepted records the relay's 201 for e on the vault's own rekey whose
// hs.init it is (the first one: a redeposit does not move it).
func (m *Manager) initAccepted(e *OutboxEntry, now time.Time) {
	if !e.Handshake {
		return
	}
	for _, og := range m.st.Outgoing {
		if og != nil && og.InitOutbox == e.ID && og.New == nil && og.Purpose == handshake.PurposeRekey && og.Accepted.IsZero() {
			og.Accepted, m.dirty = now.UTC(), true
		}
	}
}

// rekeyUnanswered reports whether og is the vault's own rekey to a peer
// vault with no hs.resp processed 48 hours after the relay's 201 for its
// hs.init, judged only once the unlock's drain is complete (0.100.6 §12.2),
// so that an hs.resp waiting in the vault's own mailboxes comes first.
// An hs.init the relay has not accepted is not judged.
func (m *Manager) rekeyUnanswered(og *OutgoingHS, now time.Time) bool {
	// A replaced line's rekey (kept, verify-only, as fork evidence during
	// the watch, §6.6) is no rekey waiting for an answer (§6.5).
	return m.unlockDrain && m.fallbackOwns(og) && now.Sub(og.Accepted) >= RekeyFallbackAfter
}

// fallbackOwns reports whether the rekey fallback, not the handshake
// lifetime, ends og: the vault's own live rekey to a peer vault whose
// hs.init the relay accepted. After a lock of 16 days or more the lifetime
// would end it at the batch's start, before the fallback is judged at its
// end, and a new rekey under the same epoch would follow (0.100.4 §6.3.1).
func (m *Manager) fallbackOwns(og *OutgoingHS) bool {
	if og.New != nil || og.Purpose != handshake.PurposeRekey || og.Replaced || og.Accepted.IsZero() {
		return false
	}
	p := m.peer(og.PeerID)
	return p != nil && p.Kind == KindConnection
}

// judgeRekeyFallbacks judges the vault's own rekeys at the end of a batch,
// once its messages are processed: one unanswered 48 hours after its 201 is
// abandoned as an expired handshake is, and the fallback reconnect starts.
func (m *Manager) judgeRekeyFallbacks(now time.Time) {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, ok := m.st.Outgoing[id]
		if !ok || !m.rekeyUnanswered(og, now) {
			continue
		}
		m.abandonOutgoing(id, now)
		if p := m.peer(og.PeerID); p != nil {
			m.rekeyFallback(p, fallbackUnanswered, now)
		}
	}
}

// fallbackCtx is the epoch a fallback reconnect to p names: the current
// one, or after a demotion the one §3.4.1 names (the newest usable); nil
// with none.
func (m *Manager) fallbackCtx(p *Peer) []byte {
	if !m.currentDemoted(p) {
		return p.LastEpochID
	}
	for i := len(p.Epochs) - 1; i >= 0; i-- {
		e := p.Epochs[i]
		// (0.100.3) Nor one rejected at a resolve; one unseated may be
		// named (as restartAfterDemotion).
		if !e.Demoted && !e.Rejected && !e.Pending && !e.Abandoned && !e.Destroyed {
			return e.ID
		}
	}
	return nil
}

// rekeyFallback starts the fallback reconnect to p (0.100.4 §6.3.1),
// once per epoch it names: an open or pending reconnect of the vault's own
// counts as it; one a hold keeps back is deferred with its ctx.
func (m *Manager) rekeyFallback(p *Peer, why string, now time.Time) {
	if p.Kind != KindConnection || p.suspended() || p.State != PeerActive {
		return
	}
	ctx := m.fallbackCtx(p)
	if len(ctx) == 0 {
		return
	}
	if f := p.Fallback; f != nil && bytes.Equal(f.Epoch, ctx) && !f.Deferred {
		return // at most one per current epoch
	}
	f := &RekeyFallback{Epoch: append([]byte(nil), ctx...), Why: why}
	if old := p.Fallback; old != nil && bytes.Equal(old.Epoch, ctx) {
		// A retry for the same epoch, or a second trigger on a deferred one:
		// the first cause stands, audited once.
		f.Why, f.Audited = old.Why, old.Audited
	}
	p.Fallback, m.dirty = f, true
	audit := func() {
		if !f.Audited {
			m.auditRef(now, "rekey_fallback", p.ID, f.Why)
			f.Audited = true
		}
	}
	if m.hasOutgoing(p.ID, handshake.PurposeReconnect) || p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect {
		audit() // the open or pending reconnect is the way on
		return
	}
	if m.startReconnectCtx(p, ctx, now) != nil {
		audit()
		return
	}
	if p.State == PeerActive && !p.suspended() {
		f.Deferred = true // a hold keeps it back (a missing reconnect token in the carried-tokens wait included)
	}
}

// tickFallback ends p's fallback record when the epoch it names is no
// longer the one a reconnect would name (the current epoch changed); a
// suspension cancels a deferred one only. While the record stands and no
// reconnect of the vault's is open or pending (a deferred one, or the
// fallback's try ended without a new epoch: expired, refused), the next try
// is judged, under "The reconnect bound" like any reconnect's (its third
// failed try makes the connection stale).
func (m *Manager) tickFallback(p *Peer, now time.Time) {
	f := p.Fallback
	if f == nil {
		return
	}
	if !bytes.Equal(m.fallbackCtx(p), f.Epoch) {
		p.Fallback, m.dirty = nil, true
		return
	}
	if p.suspended() {
		if f.Deferred {
			p.Fallback, m.dirty = nil, true
		}
		return
	}
	open := m.hasOutgoing(p.ID, handshake.PurposeReconnect) || p.Pending != nil && p.Pending.Purpose == handshake.PurposeReconnect
	if f.Deferred || !open {
		f.Deferred = true
		m.rekeyFallback(p, f.Why, now)
	}
}

// fallbackBlocksRekey: no rekey under the epoch a fallback was started,
// counted or deferred for, nor under a demoted current epoch while one is
// recorded.
func (m *Manager) fallbackBlocksRekey(p *Peer, cur *handshake.Epoch) bool {
	f := p.Fallback
	if f == nil || cur == nil {
		return false
	}
	id := cur.ID()
	return bytes.Equal(f.Epoch, id[:]) || m.currentDemoted(p)
}

// splitProof is the fallback's second trigger (0.100.4 §6.3.1, "At once,
// on proof of a split"): a message from peer vault p, other than hs.fin,
// that acceptFrom let through, opens under an epoch the vault began as
// initiator and abandoned while pending, later than the epoch a reconnect
// would name, with no pending epoch: p made it current and the vault will
// never confirm it. The vault abandons its own open rekeys with p and
// starts the fallback reconnect. An epoch demoted from the start, ended by
// R29-K9 or destroyed does not count.
func (m *Manager) splitProof(p *Peer, ep *handshake.Epoch, in *envelope.Inner, now time.Time) {
	if ep == nil || p.Kind != KindConnection || p.suspended() || in.Type == handshake.TypeFin || p.Pending != nil {
		return
	}
	id := ep.ID()
	e := p.epochMeta(id[:])
	if e == nil || !e.Mine || !e.Abandoned || e.Demoted || e.Ended || e.Destroyed {
		return
	}
	base := m.fallbackCtx(p)
	if len(base) == 0 || p.epochIndex(id[:]) <= p.epochIndex(base) {
		return
	}
	if f := p.Fallback; f != nil && bytes.Equal(f.Epoch, base) && !f.Deferred {
		return
	}
	for _, oid := range sortedKeys(m.st.Outgoing) {
		if og := m.st.Outgoing[oid]; og != nil && og.PeerID == p.ID && og.New == nil && og.Purpose == handshake.PurposeRekey && !og.Replaced {
			// A replaced line's rekey is kept as fork evidence (§6.6).
			m.abandonOutgoing(oid, now)
		}
	}
	m.rekeyFallback(p, fallbackSplit, now)
}
