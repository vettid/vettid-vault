package vault

import (
	"bytes"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// The waits of relay-key rotation between two vaults (VAULT-MESSAGING
// §3.4.2 RK9, RK10, RK11, and §3.4.1 S9 with RK9's S9 at S1's end), only
// with Options.RelayKeyRotation.

// S9Wait is S9's 24 hours: from the vault's first collect returning fewer
// than MaxBatch messages after a revoked standing token for its key for
// the peer, real time (a timer between vaults: not scaled).
const S9Wait = 24 * time.Hour

// RelayRefusal is §3.4.2 RK10's wait after a definite refusal of the
// vault's reconnect hs.init tied to rotation (Peer.RelayRefused).
//   - Mailbox is the peer's mailbox the refused hs.init went to: a newer
//     one followed since (rule U or RK8) ends the wait.
//   - Tok is the tag of the reconnect token it was deposited on; a
//     different valid one held ends the wait (empty after a
//     mailbox_unknown with no newer mailbox known: only a newer mailbox
//     ends it).
//   - Until is the refused try's expiry, which ends the wait (zero after
//     such a mailbox_unknown).
//   - Since is the first such refusal: with no newer mailbox known, the
//     wait for the links lasts until RK13's cap (in the vault's own S1) or
//     RelayRestartWait after it, then the connection becomes stale.
type RelayRefusal struct {
	Mailbox string    `json:"mailbox"`
	Tok     string    `json:"tok,omitempty"`
	Until   time.Time `json:"until,omitzero"`
	Since   time.Time `json:"since"`
	// Named is the epoch the refused try named: the next try names it
	// again while it is still one to reconnect from.
	Named []byte `json:"named,omitempty"`
}

// rk13Cap bounds a wait "until RK13's cap" in the vault's own S1 toward p
// (RK6, RK9, RK10, RK11, the reconnect bound); ok is false when the vault
// is not in S1 toward p. Since 0.100.7 such a wait ends when S1's end is
// judged by RK13's rule (§12.2 "Waits that end with S1's end"), not at the
// cap's clock time: while S1 runs the bound is never reached (s1Tick ends
// S1 once the unlock's drain is complete, after S9), and the record's end
// ends the wait.
func (m *Manager) rk13Cap(p *Peer) (time.Time, bool) {
	if p == nil || !m.inS1(p.ID) || m.st.Relay.Recipients[p.ID].Stale {
		return time.Time{}, false // a stale record's S1 is over: its cap no longer bounds a wait
	}
	return rk13Open, true
}

// rk13Open is the bound of a wait that ends with S1's end: never reached
// by the clock.
var rk13Open = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// relayWaitCap is the end of RK6's and RK10's waits begun at from: RK13's
// cap while the vault is in its own S1 toward p, else RelayRestartWait
// after from.
func (m *Manager) relayWaitCap(p *Peer, from time.Time) time.Time {
	if c, ok := m.rk13Cap(p); ok {
		return c
	}
	return from.Add(m.opt.scale(RelayRestartWait))
}

// earlierOwnTok reports whether tok is bound to a relay key of the
// vault's other than the current one (one it still holds or one since
// deleted): not an open token, not one whose sub does not read.
func (m *Manager) earlierOwnTok(tok string) bool {
	sub, ok := tokenSub(tok)
	if !ok || sub == m.ownRelaySub() {
		return false
	}
	_, bound := relayauth.DecodeKey(sub)
	return bound
}

// rk9Wait is RK9's "No reconnect token": while the vault is in S1 toward
// connection p and holds no reconnect token for it only because one
// issued for an earlier key of the vault's was revoked (by p's honest
// follow), it does not judge "no reconnect token", until RK13's cap. It
// waits for p's reconnect or p's relay.token.issued for its current key.
func (m *Manager) rk9Wait(p *Peer, now time.Time) bool {
	if p == nil || p.Kind != KindConnection || !m.inS1(p.ID) {
		return false
	}
	if !noReconnectToken(p, now) {
		m.rk9Held(p) // whatever adopted it
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	if !rec.RCWait {
		return false
	}
	c, _ := m.rk13Cap(p) // none for a stale record: no wait
	return now.Before(c)
}

// rk9Held ends RK9's wait toward p once the vault holds a reconnect token
// for it: a later lack of one is not "only because of" the revocation.
// RCRevoked stays, for S9 at S1's end.
func (m *Manager) rk9Held(p *Peer) {
	if m.st.Relay.Recipients == nil {
		return
	}
	if rec := m.st.Relay.Recipients[p.ID]; rec != nil && rec.RCWait {
		rec.RCWait, m.dirty = false, true
	}
}

// rk11Wait is RK11: the vault has followed p's relay link and holds
// tokens from p's current mailbox, kept under rule T, that name a relay
// key of the vault's newer than its key for p. While that holds it judges
// neither "no valid standing token" (§8.6) nor "no reconnect token",
// until those tokens' exp or RK13's cap for its own rotation. p's
// relay.token.issued for the newer key ends it sooner (S2 advances the
// key for p).
func (m *Manager) rk11Wait(p *Peer, now time.Time) bool {
	if p == nil || p.Kind != KindConnection || len(p.EarlierRelays) == 0 {
		return false
	}
	c, ok := m.rk13Cap(p)
	if !ok || !now.Before(c) {
		return false
	}
	floor := m.keyForRank(m.st.Relay.Recipients[p.ID])
	for _, ht := range []HeldToken{p.Standing, p.Reconnect} {
		if ht.Token == "" || !now.Before(ht.Exp) {
			continue
		}
		cl, err := relayauth.ParseToken(ht.Token, p.Relay.PK)
		if err != nil {
			continue // not from p's current mailbox
		}
		if r := m.ownKeyRank(cl.Sub); r >= 0 && r > floor {
			return true
		}
	}
	return false
}

// noStandingReconnect is the reconnect for want of a valid standing token
// (§6.6, §8.6), not while carried tokens wait (0.88.2 §6.3.1) nor during
// RK11's wait: every such site goes through it.
func (m *Manager) noStandingReconnect(p *Peer, now time.Time) {
	if !m.carriedWait(p, now) && !m.rk11Wait(p, now) {
		m.startReconnect(p, now)
	}
}

// noRCWait reports whether "no reconnect token" is not judged toward p
// now for rotation's sake (RK9 or RK11).
func (m *Manager) noRCWait(p *Peer, now time.Time) bool {
	return m.rk9Wait(p, now) || m.rk11Wait(p, now)
}

// reconnectOG finds the vault's own reconnect whose hs.init is the outbox
// entry e (not one answered by a new connection).
func (m *Manager) reconnectOG(e *OutboxEntry) (string, *OutgoingHS) {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og := m.st.Outgoing[id]
		if og != nil && og.InitOutbox == e.ID && og.New == nil && og.Purpose == handshake.PurposeReconnect {
			return id, og
		}
	}
	return "", nil
}

// rotationRefused is RK9 and RK10 for a definite refusal (any 4xx but 429)
// of the vault's reconnect hs.init e to a connection, with rotation on.
// It reports whether it handled the answer; one it does not cover is left
// to the rules without rotation (a silent refusal; token_revoked and
// token_invalid on the held reconnect token, reconnectRefused).
//   - RK9: during S1 toward the peer, token_revoked on a reconnect token
//     issued for an earlier key of the vault's: the try ends and is no
//     failed try, the token is dropped (its jti recorded), and "no
//     reconnect token" waits (rk9Wait). S9 is judged at S1's end.
//   - RK10: any other definite refusal while in S1 toward the peer, or a
//     mailbox_unknown: the try ends at once and is a failed try. After a
//     mailbox_unknown for the peer's mailbox as the vault knows it, it is
//     not counted: the vault waits for the peer's links (rk10Tick). The
//     next try starts once the vault follows the peer to a newer mailbox,
//     or, after another refusal, at the refused try's expiry or when a new
//     reconnect token arrives.
func (m *Manager) rotationRefused(e *OutboxEntry, err error, now time.Time) bool {
	if !m.relayRotation() {
		return false
	}
	st, ok := statusOf(err)
	if !ok || !clientStatus(st) || st == 429 {
		return false
	}
	id, og := m.reconnectOG(e)
	if og == nil {
		return false
	}
	p := m.peer(og.PeerID)
	if p == nil || p.Kind != KindConnection {
		return false
	}
	code := RelayCode(err)
	if code == CodeTimestampStale || code == CodeReplayDetected {
		return false // about the attempt, not the message: retried, never ended (§8.3 0.88.7; lead, #20889)
	}
	inS1 := m.inS1(p.ID)
	if !inS1 && code != CodeMailboxUnknown {
		return false
	}
	if code == CodeTokenRevoked || code == CodeTokenInvalid {
		if p.Reconnect.Token == e.Token {
			p.Reconnect = HeldToken{}
		}
		if code == CodeTokenRevoked {
			m.recordRevokedHeld(p, e.Token, now)
		}
		m.audit(now, "reconnect_"+code, p.ID)
	}
	named := og.Named
	m.abandonOutgoing(id, now)
	e.Done = true
	m.dirty = true
	if code == CodeTokenRevoked && m.earlierOwnTok(e.Token) { // in S1 (else returned above)
		rec := m.st.Relay.Recipients[p.ID]
		rec.RCRevoked, rec.RCWait = true, true // RK9
		return true
	}
	w := p.RelayRefused
	if w == nil {
		w = &RelayRefusal{Since: now.UTC()}
		p.RelayRefused = w
	}
	w.Mailbox, w.Tok, w.Until, w.Named = e.Mailbox, "", time.Time{}, append([]byte(nil), named...)
	if code == CodeMailboxUnknown && e.Mailbox == p.Relay.Mailbox {
		return true // no newer mailbox known: not counted, waits for the links
	}
	m.reconnectFailed(p, named, now)
	if p.State != PeerActive {
		p.RelayRefused = nil
		return true
	}
	if e.Mailbox != p.Relay.Mailbox {
		p.RelayRefused = nil // a newer mailbox is known: the next try now
		m.rk10Restart(p, named, now)
		return true
	}
	w.Tok, w.Until = tokenTag(e.Token), og.Created.Add(HandshakeTTL)
	return true
}

// rk10Waits reports whether RK10's wait still holds the vault's next
// reconnect to p. It ends (and is cleared) when the vault has followed p
// to a mailbox newer than the refused one, when it holds a valid
// reconnect token other than the refused one, or at the refused try's
// expiry.
func (m *Manager) rk10Waits(p *Peer, now time.Time) bool {
	w := p.RelayRefused
	if w == nil {
		return false
	}
	newer := p.Relay.Mailbox != w.Mailbox
	newTok := w.Tok != "" && !noReconnectToken(p, now) && tokenTag(p.Reconnect.Token) != w.Tok
	expired := !w.Until.IsZero() && !now.Before(w.Until)
	if newer || newTok || expired || p.State != PeerActive || !m.relayRotation() {
		p.RelayRefused = nil
		m.dirty = true
		return false
	}
	return true
}

// rk10Tick (housekeeping): a reconnect RK10 held back starts once its
// wait ends; after a mailbox_unknown with no newer mailbox known, the
// wait for the peer's links reaching its limit (relayWaitCap from the
// first refusal) makes the connection stale, as S1 does.
func (m *Manager) rk10Tick(p *Peer, now time.Time) {
	w := p.RelayRefused
	if w == nil {
		return
	}
	if p.suspended() {
		return // the member resolves it first (as S1's end, GC #20719)
	}
	named := w.Named
	if !m.rk10Waits(p, now) {
		if p.State == PeerActive {
			m.rk10Restart(p, named, now)
		}
		return
	}
	if w.Tok == "" && !now.Before(m.relayWaitCap(p, w.Since)) { // only the wait for the links has no token
		p.RelayRefused = nil
		m.dirty = true
		m.markStale(p, now)
	}
}

// rk10Restart starts RK10's next try. As RK6's restart: if another
// epoch was established since the refused try, and the current one is not
// demoted, nothing is owed; otherwise the try is started as any reconnect
// (after a demotion, naming the newest epoch not demoted).
func (m *Manager) rk10Restart(p *Peer, named []byte, now time.Time) {
	if !bytes.Equal(named, p.LastEpochID) && !m.currentDemoted(p) {
		return
	}
	m.startReconnect(p, now)
}

// rk10Ticks runs rk10Tick for every connection RK10 holds back.
func (m *Manager) rk10Ticks(now time.Time) {
	if !m.relayRotation() {
		return
	}
	for _, p := range m.allPeers() {
		if p.RelayRefused != nil && !m.bWaitsFor(p, now) {
			m.rk10Tick(p, now)
		}
	}
}

// s9Start is S9's start: connection p's relay refused a standing token
// it issued for the vault's earlier key that is still the vault's key for
// p (in S1 toward p), token_revoked, at r (S9At). The 24-hour wait starts
// at the end of the first batch at the boundary from r (s9Boundary), and
// ends at p's token for the current key (S2). The token is dropped
// (its jti recorded) and the entry waits for a valid one; the "no valid
// standing token" path is not taken at once (S9's case, as before 0.88.2:
// a reconnect would meet the same follow); housekeeping's reconnect for a
// missing standing token still runs. A reconnect token's revocation never
// starts it (RK9). It reports whether it handled the answer.
func (m *Manager) s9Start(p *Peer, e *OutboxEntry, tok string, now time.Time) bool {
	if !m.inS1(p.ID) {
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	if sub, ok := tokenSub(tok); !ok || sub != rec.KeyFor || rec.Stale {
		return false
	}
	m.dropHeldToken(p, tok, now)
	m.audit(now, "standing_token_revoked", p.ID)
	if rec.S9At.IsZero() {
		// r is the refusal's own time, not the outbox drain's start (the
		// deposits before it may have taken a while).
		rec.S9At = m.now().UTC()
		if m.collector != nil && m.collectorStream {
			m.toPoll = true // 0.100.6 §12.2: by long-poll while S9 waits
		}
	}
	e.Token = ""
	e.NotBefore, e.AwaitToken = now.Add(time.Hour), true
	e.Attempts++
	m.dirty = true
	return true
}

// s9Waiting reports whether an S9 wait has not started yet: a refusal
// recorded (S9At) whose 24 hours do not run (S9Short), for a recipient
// still a peer and not stale. With m.mu held.
func (m *Manager) s9Waiting() bool {
	if !m.relayRotation() || m.st == nil {
		return false
	}
	for id, rec := range m.st.Relay.Recipients {
		if rec != nil && !rec.S9At.IsZero() && rec.S9Short.IsZero() && !rec.S9Done && !rec.Stale && m.peer(id) != nil {
			return true
		}
	}
	return false
}

// s9Note records a collected message for S9's boundary: one not processed
// is owed until it is (a rule-T deferral counts as processed), with its
// deposited_at. It is kept for this unlock whatever S9's state, so that a
// refusal after it still waits for it. With m.mu held.
func (m *Manager) s9Note(msg Message, processed bool) {
	if processed {
		delete(m.s9Owed, msg.MsgID)
		return
	}
	if m.s9Owed == nil {
		m.s9Owed = map[string]time.Time{}
	}
	m.s9Owed[msg.MsgID] = depositedTime(msg)
}

// s9OwedBy reports whether a collected message deposited by t (or with no
// deposited_at) is not yet handled (0.100.7 §12.2 "Handled": for S9 a
// disposition before r counts too). With m.mu held.
func (m *Manager) s9OwedBy(t time.Time) bool {
	for id, at := range m.s9Owed {
		if m.handled(id) {
			continue
		}
		if at.IsZero() || !at.After(t) {
			return true
		}
	}
	return false
}

// s9Boundary starts S9's 24 hours (S9Short) for each recipient whose wait
// has not started, at the end of the batch from c after which (§3.4.1 S9,
// 0.100.6): the unlock's drain is complete; with r its refusal (S9At),
// the set of mailboxes is not empty, every mailbox in it has returned a
// long-poll collect started DrainPointAfter after r or later with fewer
// than max messages, and every collected message deposited by r +
// DrainSkew has been processed. A refusal from before this unlock (the
// vault locked first) is judged the same way, after this unlock's drain.
// With m.mu held, after the batch's messages.
func (m *Manager) s9Boundary(c Collector, end time.Time) {
	if !m.judging() || !m.s9Waiting() {
		return
	}
	set, live := m.collectSet(c)
	if !live || len(set) == 0 {
		return // with no mailbox left nothing can arrive: the wait does not start
	}
	for _, rec := range m.st.Relay.Recipients {
		if rec == nil || rec.S9At.IsZero() || !rec.S9Short.IsZero() || rec.S9Done || rec.Stale {
			continue
		}
		after, t := rec.S9At.Add(DrainPointAfter), rec.S9At.Add(DrainSkew)
		ok := !heldDeposited(c, t) && !m.s9OwedBy(t)
		for mb := range set {
			ok = ok && !m.shortAt[mb].Before(after)
		}
		if ok {
			rec.S9Short, m.dirty = end.UTC(), true // the decision's time, at the batch's end
		}
	}
}

// s9Tick: S9Wait after the short collect, with p's token for the current
// key still not arrived (the vault still in S1 toward p), p has followed
// someone else's update: connection.fork_suspected (ref relay_revoked)
// with its feed item, once.
func (m *Manager) s9Tick(p *Peer, rec *RelayRecipient, now time.Time) (fed bool) {
	if !m.judging() {
		// 0.100.6 §12.2: not judged before the unlock's drain completes;
		// first at the end of the batch that completes it (S1's tick in
		// batchEndFeatures follows the drain's check).
		return false
	}
	if rec.S9Done || rec.S9Short.IsZero() || now.Sub(rec.S9Short) < S9Wait || p.Kind != KindConnection {
		return false
	}
	rec.S9Done, m.dirty = true, true
	m.record(Activity{Kind: "connection.fork_suspected", ConnectionID: p.ID, Ref: "relay_revoked", Audit: true, Feed: true, Priority: "high"}, now)
	return true
}

// s1EndStale is S1's end for connection p: stale. Each cause of S9's
// warning at S1's end (§3.4.2 RK9, 0.100.7) is audited
// connection.fork_suspected (ref relay_revoked) once: a reconnect token
// for an earlier key revoked during S1, and a standing token's refusal
// recorded during S1 whose warning was not given (its 24-hour wait
// running, or not started: the owner's decision (a)). With a cause, the
// member gets one S9 item instead of connection.stale's, none when S9's
// 24 hours gave one in this batch (fedNow, "one visible warning") or the
// record was already stale with its item. Without one, connection.stale
// with its item, also after an S9 item of an earlier batch (the two say
// different things); after one of this batch, audited without its item.
// While the vault still holds RK14 deposits to p, the stale carries
// reason relay_moved (RK14 "When both sides' old mailboxes end"): on its
// connection.event always, on its feed item where that item is shown.
func (m *Manager) s1EndStale(p *Peer, rec *RelayRecipient, fedNow bool, now time.Time) {
	reason := ""
	if m.holdsRK14(p) {
		reason = "relay_moved"
	}
	causes := 0
	if rec.RCRevoked {
		causes++
	}
	if !rec.S9At.IsZero() && !rec.S9Done {
		causes++
	}
	if causes == 0 {
		// S9's 24 hours gave its item in this batch: the one visible
		// warning; the stale is audited without connection.stale's item.
		m.markStaleReason(p, !fedNow, reason, now)
		return
	}
	feed := !fedNow && p.State != PeerStale
	m.markStaleReason(p, false, reason, now) // S9's item is shown instead
	for ; causes > 0; causes-- {
		m.record(Activity{Kind: "connection.fork_suspected", ConnectionID: p.ID, Ref: "relay_revoked", Audit: true, Feed: feed, Priority: "high"}, now)
		feed = false
	}
	rec.S9Done, m.dirty = true, true
}

// holdsRK14 reports whether the vault holds a deposit to p that §3.4.2
// RK14 keeps: refused mailbox_unknown at p's current mailbox, which the
// relay has ended, so it waits to be moved. One refused at a mailbox p has
// already left is only waiting for the drain to re-address it: p moved,
// not both.
func (m *Manager) holdsRK14(p *Peer) bool {
	for _, e := range m.st.Outbox {
		if e.Op == OpDeposit && e.RelayHeld && !e.Done && e.PeerID == p.ID && e.Mailbox == p.Relay.Mailbox {
			return true
		}
	}
	return false
}
