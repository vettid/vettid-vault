package vault

import (
	"slices"
	"time"

	"github.com/vettid/vettid-vault/vms/suite"
)

// S1's clock and its end, and the old key's deletion (VAULT-MESSAGING
// §3.4.1 S1, §3.4.2 RK13, §3.4 "When the old key is deleted"), only with
// Options.RelayKeyRotation.

const (
	// S1Stale is S1's 30 days (divided by time_scale): a recipient whose key
	// for the vault is still an earlier key then becomes stale.
	S1Stale = 30 * 24 * time.Hour
	// S1Cap is RK13's cap: between two vaults the clock ends 60 days
	// (divided by time_scale) after the second write in any case.
	S1Cap = 60 * 24 * time.Hour
	// S1Quiet is RK13's 16 days: §8.4's durable ts window, real time.
	S1Quiet = 16 * 24 * time.Hour
)

// s1Bring brings rec's clock up to now: the time since it was last brought
// up to date counts, less any part of it within S1Quiet of the last
// authenticated message (RK13: "It does not run while P has accepted,
// within the last 16 days, an authenticated message from Q"). A device's
// clock is not paused (RK13 is between two vaults).
func (m *Manager) s1Bring(p *Peer, rec *RelayRecipient, now time.Time) {
	from := rec.S1At
	if from.IsZero() {
		from = rec.S1Since
	}
	if !now.After(from) {
		return
	}
	run := from
	if p.Kind == KindConnection {
		if q := rec.LastAuth.Add(S1Quiet); q.After(run) {
			run = q
		}
	}
	if now.After(run) {
		rec.S1Run += now.Sub(run)
	}
	rec.S1At, m.dirty = now.UTC(), true
}

// s1Heard is RK13's counted message from p (one under an epoch past dedupe
// and the ts window, or a verified hs.resp or hs.fin): p's clock stops for
// S1Quiet from now, the time before it counted as it was.
func (m *Manager) s1Heard(p *Peer, now time.Time) {
	if !m.relayRotation() || p == nil || p.Kind != KindConnection || m.st.Relay.Recipients == nil {
		return
	}
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil || !m.inS1(p.ID) {
		return
	}
	m.s1Bring(p, rec, now)
	rec.LastAuth, m.dirty = now.UTC(), true
}

// s1Ended reports whether rec's S1 has run out (§3.4.1 S1, RK13): between
// two vaults its clock reached S1Stale or the cap passed; for a device,
// S1Stale since the second write.
func (m *Manager) s1Ended(p *Peer, rec *RelayRecipient, now time.Time) bool {
	if p.Kind != KindConnection {
		return now.Sub(rec.S1Since) >= m.opt.scale(S1Stale)
	}
	return rec.S1Run >= m.opt.scale(S1Stale) || now.Sub(rec.S1Since) >= m.opt.scale(S1Cap)
}

// s1Tick runs S1's clock for each recipient still in S1: one whose S1 has
// run out becomes stale (§6.6 "Limits") and no longer keeps a key (its
// record ends). Then the old keys no one keeps any more are deleted.
func (m *Manager) s1Tick(now time.Time) {
	if !m.relayRotation() || m.st == nil || m.locked || m.Panicked() || m.st.Relay.Recipients == nil {
		return
	}
	if !m.judging() {
		// 0.100.7 §12.2: S1's end, and S9's 24 hours with it, are judged
		// only once the unlock's drain is complete, every mailbox in the
		// set (the old ones too) collected to its drain point, at the end
		// of a real batch: a token or a counted message waiting there would
		// come too late for the recipient it would have kept.
		return
	}
	for _, id := range sortedKeys(m.st.Relay.Recipients) {
		rec := m.st.Relay.Recipients[id]
		p := m.peer(id)
		if p == nil {
			delete(m.st.Relay.Recipients, id) // removed: its notice keeps the key on its own token
			m.dirty = true
			continue
		}
		if rec == nil || rec.Stale || !m.inS1(id) {
			continue
		}
		m.s1Bring(p, rec, now)
		fed := m.s9Tick(p, rec, now)
		// A refusal's fork warning that fell due while the vault was locked
		// comes first, and RK9's S9 at S1's end is judged with it.
		if !m.s1Ended(p, rec, now) {
			continue
		}
		if p.suspended() {
			// A rule-C suspension (a possible fork or compromise) is the
			// member's to resolve (connection.rotation.resolve): S1's end
			// does not make it stale, which would let a new invitation
			// replace it. Its record ends, so nothing is held for it and it
			// keeps no key; the suspension stands (the lead, GC #20719).
			delete(m.st.Relay.Recipients, id)
			m.dirty = true
			continue
		}
		rec.Stale, m.dirty = true, true
		if p.Kind == KindConnection {
			m.s1EndStale(p, rec, fed, now) // with RK9's S9 at S1's end
		} else if p.State == PeerActive {
			// §3.4.1 S1: device.list shows it "stale"; the member pairs it
			// again. Nothing more is sent to it.
			p.State = PeerStale
			m.audit(now, "device_stale", p.ID)
		}
	}
	m.deleteOldKeys(now)
}

// staleAfterSuspendedS1 marks stale a connection kept active by a
// resolve whose S1 ended while it was suspended: its record ended (none),
// and the token it holds still names an earlier key of the vault's, so
// it cannot sit active while what is sent to it is lost (the lead, GC
// #20787).
func (m *Manager) staleAfterSuspendedS1(p *Peer, now time.Time) {
	if !m.relayRotation() || p.suspended() || p.State != PeerActive {
		return
	}
	if m.st.Relay.Recipients != nil && m.st.Relay.Recipients[p.ID] != nil {
		return // still in S1 (or acknowledged): S1's own rules hold
	}
	if sub, ok := tokenSub(p.Standing.Token); ok && sub != m.ownRelaySub() {
		m.markStale(p, now)
	}
}

// deleteOldKeys deletes each old relay key no one keeps any more (§3.4
// "When the old key is deleted"; each old key on its own, 0.90.2).
func (m *Manager) deleteOldKeys(now time.Time) {
	if m.st.Deleting != nil {
		return // the vault's deletion runs: it ends every key itself
	}
	for i := len(m.st.Relay.Old) - 1; i >= 0; i-- {
		if m.oldKeyKept(i, now) {
			continue
		}
		m.deleteOldKey(i, now)
	}
}

// oldKeyKept reports whether old key i is still kept:
//   - it is some recipient's key for the vault (every one that has not
//     acknowledged it is not yet stale);
//   - a deposit still in the outbox, to a peer that is not stale, would be
//     signed with it (a notice to a removed device or a transfer's outcome
//     among them: §3.4 "not while a notice to a removed device is
//     undelivered"), or the transfer's held notice to the old app names it
//     while its token lives;
//   - its mailbox's collects have not ended (RK14 step 1): what still waits
//     there needs the key, for a vault with devices only too;
//   - toward a peer vault (all advertise relay_follow by the gate, so all
//     implement §3.4.2), relay.mailbox.closed is not yet queued (TellingDue;
//     queueTellings queues it in the run that records the stop).
func (m *Manager) oldKeyKept(i int, now time.Time) bool {
	if i >= len(m.keys.oldRelay) {
		return true
	}
	sub := encodeRelayKey(pubOf(m.keys.oldRelay[i]))
	for _, rec := range m.st.Relay.Recipients {
		if rec != nil && rec.KeyFor == sub && !rec.Stale {
			return true
		}
	}
	for _, e := range m.st.Outbox {
		if e.Done || e.Op != OpDeposit {
			continue
		}
		tok := e.Token
		p := m.peer(e.PeerID)
		if tok == "" && p != nil {
			tok = p.Standing.Token
		}
		if p != nil && (p.State == PeerStale || p.suspended()) {
			// A stale recipient no longer keeps a key (§3.4.1 S1); a
			// suspended one keeps it through its record while that lasts.
			continue
		}
		if rec := m.st.Relay.Recipients[e.PeerID]; rec != nil && rec.Stale {
			continue // its S1 ended, whatever its state since (a reconnect, a device not active)
		}
		if tok != "" && m.depositSub(tok) == sub {
			return true
		}
	}
	if u := m.st.PendingUnlink; u != nil && !u.expired(now) && m.depositSub(u.Token) == sub {
		return true
	}
	c := m.st.Relay.Old[i].Collect
	if c.Stopped.IsZero() {
		return true // its mailbox is still collected (RK14 step 1): what waits there needs the key
	}
	if len(m.st.Connections) > 0 && c.TellingDue {
		return true
	}
	return false
}

// deleteOldKey deletes old key i: its seed and key are wiped and dropped,
// with its relay client (its key copy wiped, Release), from the state and
// from memory.
func (m *Manager) deleteOldKey(i int, now time.Time) {
	m.st.Relay.seqs() // the keys left keep their numbers
	o := m.st.Relay.Old[i]
	if i < len(m.rk.old) {
		m.release(m.rk.old[i])
		m.rk.old = slices.Delete(m.rk.old, i, i+1)
	}
	if i < len(m.keys.oldRelay) {
		k := m.keys.oldRelay[i]
		m.keys.oldRelay = slices.Delete(m.keys.oldRelay, i, i+1)
		suite.Wipe(k)
	}
	m.st.Relay.Old = slices.Delete(m.st.Relay.Old, i, i+1)
	suite.Wipe(o.Seed)
	m.audit(now, "relay_old_key_deleted", "")
	m.dirty = true
}
