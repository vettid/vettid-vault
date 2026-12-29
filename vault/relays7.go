package vault

import (
	"bytes"
	"errors"
	"slices"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// RK14's hold (VAULT-MESSAGING §3.4.2 RK14 "The hold", "What the member
// sees while deposits are held", "Deposits sent again"), only with
// Options.RelayKeyRotation and only toward a peer that advertises
// relay_follow (the lead's reading: applied to every peer it would replace
// today's immediate stale on mailbox_unknown with a 60-day hold, which
// nobody chose; an erratum is owed).

// errNoSession: no session to read a re-addressed entry back with.
var errNoSession = errors.New("vault: no session")

// HoldLimit is the hold's limit: 60 days after the first refusal (divided
// by time_scale, STAGING-TIME-SCALE S22).
const HoldLimit = 60 * 24 * time.Hour

// RelayHold is Peer.RelayHold: an episode of RK14's hold. Since is the
// first mailbox_unknown (relay_held's since). Over: the episode reached
// its limit; until a follow ends the episode, a mailbox_unknown ends an
// entry at once.
type RelayHold struct {
	Since time.Time `json:"since"`
	Over  bool      `json:"over,omitempty"`
}

// holdApplies reports whether RK14's hold covers deposits to p: rotation
// on, p a connection that advertises relay_follow.
func (m *Manager) holdApplies(p *Peer) bool {
	return m.relayRotation() && p != nil && p.Kind == KindConnection && slices.Contains(p.PeerFeatures, capRelayFollow)
}

// keepApplies reports whether RK14 step 3's keep covers deposits to p: a
// connection, whatever the relay-key rotation switch says. The keep also
// serves §8.3 "Told when it cannot be opened" (0.100.4), which needs no
// rotation: a kept deposit the peer could not open is sealed again from
// it. What a follow does with the keep (pins, the telling, re-deposits)
// stays with holdApplies.
func keepApplies(p *Peer) bool { return p != nil && p.Kind == KindConnection }

// relayHeldShown reports whether connection p shows relay_held: an
// episode under way, not past its limit.
func relayHeldShown(p *Peer) bool { return p.RelayHold != nil && !p.RelayHold.Over }

// relayHeldJSON is connection.list's relay_held: {since}.
func relayHeldJSON(h *RelayHold) []byte {
	return strictjson.NewBuilder().String("since", envelope.FormatTS(h.Since)).Bytes()
}

// muRefused is RK14 for a deposit e to connection p refused
// mailbox_unknown (tok: the token it went on). It reports whether it
// handled the answer; one it does not cover keeps the rules without
// rotation (the connection stale).
//   - A handshake message is not held: it ends as a refusal of its carried
//     token does (§6.3.1), with its handshake (muHandshake).
//   - An ephemeral message, or a call message held in memory, is not held
//     either: it ends silently (§8.5, §10.10).
//   - Refused at a mailbox the vault has since followed the peer away
//     from: re-addressed by the drain's next pass to the current one, as
//     at a follow; one on a token of its own (minted by the passed
//     mailbox) ends.
//   - Past the episode's limit: the entry ends at once.
//   - Otherwise it is held: not ended, not a failed try, not a reason for
//     stale. The episode's first refusal sets relay_held (since), with
//     connection.changed (the version unchanged).
//
// (0.100.32, RK14 "Deposits sent again") A held entry keeps Tried: one
// never tried is sealed again with a fresh ts when it is re-addressed;
// one already tried keeps its ts (heldTried).
func (m *Manager) muRefused(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if !m.holdApplies(p) || e.Op != OpDeposit {
		return false
	}
	m.dirty = true
	switch {
	case e.Handshake || e.Confirm:
		if m.ownRekeyInit(p, e) {
			// A refused rekey hs.init starts the episode as a durable
			// deposit does, so that the limit (stale, the member told)
			// bounds it with nothing held; no rekey starts while it runs
			// (rekeyHeld). The lead's ruling, GC #21062; erratum owed.
			m.startEpisode(p, now)
		}
		m.muHandshake(p, e, tok, now)
	case e.Ephemeral || e.CallHeld:
		e.Done = true
	case e.Mailbox != p.Relay.Mailbox && e.Token != "":
		m.endHeld(e, now) // its own token was minted by the passed mailbox: it cannot go elsewhere
	case e.Mailbox != p.Relay.Mailbox:
		// Moved by the drain's next pass (releaseHeld), which also keeps
		// the later deposits to the new mailbox behind it, in order; no
		// episode starts for it. One already tried stays tried (heldTried).
		e.RelayHeld = true
	case p.RelayHold != nil && p.RelayHold.Over:
		m.addressUpdateRefused(e, tok) // past the limit, a refused update ends its resends (§3.4 (b))
		m.endHeld(e, now)
	default:
		m.startEpisode(p, now)
		// mailbox_unknown shows only that the relay did not store this
		// attempt: one already tried stays tried (0.100.32, heldTried).
		e.RelayHeld = true
		m.note(now, "deposit_held_mailbox_unknown", p.ID)
	}
	return true
}

// startEpisode starts p's hold episode at its first refusal (relay_held's
// since), with connection.changed; one under way keeps its since.
func (m *Manager) startEpisode(p *Peer, now time.Time) {
	if p.RelayHold == nil {
		p.RelayHold = &RelayHold{Since: now.UTC()}
		m.connChanged(p, now)
		m.dirty = true
	}
}

// ownRekeyInit reports whether e is the hs.init of the vault's own rekey
// to p.
func (m *Manager) ownRekeyInit(p *Peer, e *OutboxEntry) bool {
	for _, og := range m.st.Outgoing {
		if og != nil && og.New == nil && og.PeerID == p.ID && og.InitOutbox == e.ID && og.Purpose == handshake.PurposeRekey {
			return true
		}
	}
	return false
}

// rekeyHeld reports whether a rekey toward p waits for its hold episode
// to end (a follow), as RK10 holds a reconnect: one started now would be
// refused at the same gone mailbox (the lead's ruling, GC #21062).
func (m *Manager) rekeyHeld(p *Peer) bool {
	return m.relayRotation() && p.Kind == KindConnection && p.RelayHold != nil
}

// muHandshake ends a handshake message refused mailbox_unknown, with its
// handshake, as a refusal of its carried token does (§6.3.1 "A carried
// token refused"): an hs.resp's answer ends, an hs.fin's pending epoch
// ends, an own hs.init's handshake is abandoned. None is a failed try.
func (m *Manager) muHandshake(p *Peer, e *OutboxEntry, tok string, now time.Time) {
	e.Done = true
	m.note(now, "handshake_mailbox_unknown", p.ID)
	if e.CarriedTok && tok != "" {
		m.discardCarried(p, e, tok, "mailbox_unknown", now)
		return
	}
	for _, id := range sortedKeys(m.st.Outgoing) {
		if og := m.st.Outgoing[id]; og != nil && og.New == nil && og.PeerID == p.ID && og.InitOutbox == e.ID {
			m.abandonOutgoing(id, now)
		}
	}
	for _, id := range sortedKeys(m.st.Awaiting) {
		if aw := m.st.Awaiting[id]; aw != nil && aw.New == nil && aw.PeerID == p.ID && aw.RespOutbox == e.ID {
			m.abandonAwaiting(id, now)
		}
	}
	if pe := p.Pending; pe != nil && len(e.FinEpoch) > 0 && bytes.Equal(e.FinEpoch, pe.ID) {
		m.abandonPending(p, "mailbox_unknown", true, now)
	}
}

// endHeld ends a held (or refused) entry: a member's message is not
// delivered (§8.3 case 5, drop.undelivered_mailbox_unknown, with
// message.not_delivered; (0.100.32) message.delivery_unconfirmed for one
// already tried, notDelivered); anything else ends.
func (m *Manager) endHeld(e *OutboxEntry, now time.Time) {
	if memberDeposit(e) {
		e.RelayHeld = true // judged held by notDelivered
		m.notDelivered(e, "undelivered_mailbox_unknown", now)
		e.RelayHeld = false
		return
	}
	e.RelayHeld = false
	e.Done, m.dirty = true, true
}

// readdress moves deposit e to p's current mailbox. One refused
// mailbox_unknown (held) is sealed again with the same inner id and a new
// seq (RK14 "Deposits sent again"; sealHeld seals it): a fresh ts if it was
// never tried, (0.100.32) its kept ts if it was, since an earlier attempt
// may have reached the relay and mailbox_unknown shows only that the
// relay did not store that one.
func (m *Manager) readdress(p *Peer, e *OutboxEntry, held bool, now time.Time) {
	e.Mailbox, e.RelayURL = p.Relay.Mailbox, p.Relay.URL
	e.RelayHeld = false
	e.NotBefore = time.Time{}
	m.dirty = true
	if !held {
		return
	}
	if e.Held != nil || len(e.Payload) == 0 {
		return // already held for sealing
	}
	kr := m.sessions[p.ID]
	var in *envelope.Inner
	env, err := envelope.Parse(e.Payload)
	if err == nil && kr != nil && kr.Current() != nil {
		in, err = kr.Current().OpenSent(env)
	} else if err == nil {
		err = errNoSession
	}
	if err != nil {
		// Unreadable, or sealed under an epoch whose send key is gone: it
		// cannot be sealed again fresh, and its old ts and seq must not go
		// (fail closed, as reholdAt at a key change).
		if memberDeposit(e) {
			e.RelayHeld = true // judged as the held entry it was (notDelivered)
			m.notDelivered(e, "undelivered_unreadable", now)
			e.RelayHeld = false
		} else {
			e.Done = true
		}
		return
	}
	m.reholdOpened(e, in, false, false, now) // a follow's re-address: a resend is sealed again
}

// releaseHeld is the drain's check of a held entry e: with rotation off
// (a release that turned it off after the hold began) it is released and
// goes as before; if the vault has since followed its peer to another
// mailbox by a path that did not move it (an RK8 follow skipped for a
// suspended peer), it is re-addressed and sealed again now (readdress).
// It reports whether e is no longer held.
func (m *Manager) releaseHeld(e *OutboxEntry, now time.Time) bool {
	p := m.peer(e.PeerID)
	if !m.relayRotation() || p == nil {
		e.RelayHeld, e.NotBefore, m.dirty = false, time.Time{}, true
		return false // goes now, under the rules without rotation
	}
	if e.Token != "" || e.Mailbox == p.Relay.Mailbox {
		return false
	}
	m.readdress(p, e, true, now)
	m.sealHeld(p) // not while the current epoch is demoted (sealFor: errDemoted)
	return true
}

// rk14EndEpisode ends p's hold episode at a follow (rule U or RK8):
// relay_held goes, with connection.changed if it was shown, and a later
// refusal starts a new episode. readdressQueued has moved the held
// deposits to the new mailbox.
func (m *Manager) rk14EndEpisode(p *Peer, now time.Time) {
	h := p.RelayHold
	if h == nil {
		return
	}
	p.RelayHold, m.dirty = nil, true
	if !h.Over {
		m.connChanged(p, now)
	}
}

// rk14Tick (housekeeping): at the episode's limit (Since + HoldLimit)
// every entry held for p ends, even one first held on day 59, and p
// becomes stale if it is not already; relay_held ends (connection.changed).
func (m *Manager) rk14Tick(p *Peer, now time.Time) {
	h := p.RelayHold
	if h == nil || h.Over || now.Before(h.Since.Add(m.opt.scale(HoldLimit))) {
		return
	}
	for _, e := range m.st.Outbox {
		if !e.Done && e.PeerID == p.ID && e.RelayHeld {
			m.endHeld(e, now)
		}
	}
	h.Over, m.dirty = true, true
	m.connChanged(p, now)
	if p.State != PeerStale {
		m.markStale(p, now)
	}
}

// heldTried (housekeeping) ends each held entry already tried whose ts is
// past §8.4's 16 days, held or not (0.100.32, RK14 "Deposits sent again";
// §8.3 case 2, drop.undelivered_window): the peer would refuse it, and a
// fresh ts could run it twice. An entry not held is judged by the drain
// (ageCheck); one whose ts cannot be read now waits.
func (m *Manager) heldTried(now time.Time) {
	for _, e := range m.st.Outbox {
		if e.Done || !e.RelayHeld || !e.Tried || e.Op != OpDeposit || !memberDeposit(e) {
			continue
		}
		ts, ok := m.entryTS(e)
		if ok && now.Sub(ts) > envelope.MaxDurableAge {
			m.notDelivered(e, "undelivered_window", now)
			e.RelayHeld = false
		}
	}
}

// entryTS is the ts outbox entry e goes with: its held plaintext's, or
// its payload's, opened with its peer's current epoch.
func (m *Manager) entryTS(e *OutboxEntry) (time.Time, bool) {
	if e.Held != nil {
		in, err := envelope.ParseInner(e.Held, envelope.ModeSealed)
		if err != nil {
			return time.Time{}, false
		}
		defer wipeInner(in)
		return in.TS, true
	}
	kr := m.sessions[e.PeerID]
	if kr == nil || kr.Current() == nil || len(e.Payload) == 0 {
		return time.Time{}, false
	}
	env, err := envelope.Parse(e.Payload)
	if err != nil {
		return time.Time{}, false
	}
	in, err := kr.Current().OpenSent(env)
	if err != nil {
		return time.Time{}, false
	}
	defer wipeInner(in)
	return in.TS, true
}

// rk14Ticks runs rk14Tick for every connection with a hold.
// With rotation off (turned off after a hold began) an episode ends: the
// drain releases its entries (releaseHeld).
func (m *Manager) rk14Ticks(now time.Time) {
	m.heldTried(now)
	for _, id := range sortedPeerIDs(m.st.Connections) {
		p := m.st.Connections[id]
		if p.RelayHold == nil {
			continue
		}
		if !m.relayRotation() {
			m.rk14EndEpisode(p, now)
			continue
		}
		m.rk14Tick(p, now)
	}
}
