package calls

import (
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// The ring timer (CALLS-PLAN V2) and call liveness (V3, decision D12),
// VAULT-MESSAGING §10.10 (C2).
const (
	// KeepaliveEvery is how often a watched call's device sends
	// call.keepalive; KeepaliveSilence the silence after which the vault
	// ends the call (judged at the end of each batch, so at the first
	// collect after the 90 s, at least every 25 s, §12.2; later during a
	// relay-key rotation's hold, BatchEnd).
	KeepaliveEvery   = 30 * time.Second
	KeepaliveSilence = 90 * time.Second
	// CollectGap: a longer time between two collects that returned is time the
	// vault was not collecting (a relay blip, a task swap). The device's
	// keep-alives may not have reached it, so the count starts again, as
	// at the unlock.
	CollectGap = 30 * time.Second
)

// Tick implements vault.TickObserver: housekeeping (every collect, at least
// every 25 s, §12.2, before the batch's messages) ends a ringing call at its
// exp, and (0.98.0) clears an open call.update offer at its limit. After a
// gap in collecting it starts the watched calls' count again: a time
// between two collects that returned, or one of the mailboxes a relay-key
// rotation's collector collects going uncollected (Session.CollectGap: an
// old mailbox whose relay asked to wait, or whose collects failed, whose
// keep-alives may be past their exp once collected). A round in
// which no collect of the current mailbox returned (Session.Collected false:
// the relay refuses collects, or only an old mailbox was polled during a
// relay-key rotation) is no collecting: it neither ends a gap nor judges one, so a
// gap of refused collects is seen at the next collect that returns.
func (f *Feature) Tick(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := s.Now()
	gap := false
	if s.Collected() {
		gap = !f.lastTick.IsZero() && now.Sub(f.lastTick) > CollectGap || s.CollectGap() > CollectGap
		f.lastTick = now
	}
	f.sweepLimited(s, now) // a limit that lapsed with time is announced
	f.iceSrc.Prime(s, now) // the pool is refilled when it runs short and the limits allow
	for _, id := range f.sorted() {
		c := f.calls[id]
		sweepUpdate(c, now) // (0.98.0) an open update offer past its time is cleared
		switch {
		case c.State == StateRinging && !now.Before(c.Exp):
			f.ringTimeout(s, c)
		case gap && c.State == StateActive && c.Watched:
			t, ok := f.alive[c.ID]
			if !ok || t.Before(now) {
				f.alive[c.ID] = now
			}
			if !ok {
				f.heard[c.ID] = now // a first look (after an unlock) hears from it, as lastAlive's does
			}
		}
	}
}

// BatchEnd implements vault.BatchEndObserver: after the batch's messages
// (so its keep-alives count), a watched active call whose device has been
// silent more than 90 s ends failed; the peer vault and the owner devices
// are told. Not in a round in which no collect of the current mailbox
// returned: the device's keep-alives could not have arrived (the gap is
// judged at the next collect that returns, Tick). The silence is judged at
// Session.HandledThrough: while a relay-key rotation's collector holds
// messages back for their order, a keep-alive among them has reached the
// vault but not been handled, so the silence runs only to the start of the
// earliest collect still held, and no later than each mailbox's latest
// collect (a keep-alive in an old mailbox whose relay asked to wait, or
// whose collects fail, is no silence either; its gap starts the count
// again, Tick). A dead device still ends about one hold after its 90 s while
// every mailbox is collected; while one is not, its call is judged once
// that mailbox is collected again, and at the latest once the call is
// MaxCallDuration old: from then its silence is also judged at the batch's
// time from its last keep-alive handled (not from a gap's restart), so a
// call the vault has not heard from in 90 s ends at its 12 h.
func (f *Feature) BatchEnd(s *vault.Session) {
	if !s.Collected() {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now, through := s.Now(), s.HandledThrough()
	for _, id := range f.sorted() {
		c := f.calls[id]
		if c.State != StateActive || !c.Watched {
			continue
		}
		silent := through.Sub(f.lastAlive(c, now)) > KeepaliveSilence
		if now.Sub(c.Answered) >= MaxCallDuration {
			// The 12 h bound: judged at the batch's time from when the device
			// was last heard from, neither held off by a hold nor started
			// again by a gap in collecting.
			silent = silent || now.Sub(f.heard[c.ID]) > KeepaliveSilence
		}
		if silent {
			f.finish(s, c, "failed")
			_ = s.SendToConnection(c.Conn, "call.end", endJSON(c.ID, "failed"))
			endToDevices(s, c, "failed", "")
		}
	}
}

// ringTimeout is the ring timer's end of an unanswered call: ended with
// reason timeout and call.end{timeout} to the owner devices; an outgoing
// call's peer vault is told too (an S10 peer records its missed call from
// it), an incoming one is a missed call and its caller's vault is told
// nothing (it ends its own record by its own timer).
func (f *Feature) ringTimeout(s *vault.Session, c *Call) {
	f.finish(s, c, "timeout")
	endToDevices(s, c, "timeout", "")
	if c.Dir == DirOut {
		_ = s.SendToConnection(c.Conn, "call.end", endJSON(c.ID, "timeout"))
		return
	}
	f.missed(s, c)
}

// lastAlive is when a watched call's device last showed it was alive: its
// last keep-alive, else the answer or, for a call already active when the
// vault was unlocked (memory only, so nothing of it is in the state), the
// first look after the unlock.
func (f *Feature) lastAlive(c *Call, now time.Time) time.Time {
	if t, ok := f.alive[c.ID]; ok {
		return t
	}
	f.alive[c.ID], f.heard[c.ID] = now, now
	return now
}

// keepalive: the call's device is alive (ephemeral; in memory only: no
// state is written, nothing forwarded or audited). One from another device
// is dropped; one for a call that is not active is answered
// call.end{unavailable} (ephemeral, as the keep-alive), so the device
// learns its vault no longer holds it; so is one for a call past the 12 h
// limit.
func (f *Feature) keepalive(s *vault.Session, body []byte) error {
	id, err := callIDOnly(body)
	if err != nil {
		return err
	}
	c := f.calls[id]
	if c != nil && c.Device != "" && c.Device != s.From().ID {
		return nil
	}
	if c == nil || c.State != StateActive || !c.live(s.Now()) {
		_ = s.SendCallSignal(s.From().ID, "call.end", endJSON(id, "unavailable"), eph(s.Now()))
		return nil
	}
	f.alive[id] = s.HandledAt() // as the answer's: when handled, not at the batch's start
	f.heard[id] = f.alive[id]
	return nil
}

// keepaliveFlag reads the optional keepalive member of call.start and a
// device's call.answer: absent (an app from before C2: the call is not
// watched) or true.
func keepaliveFlag(o strictjson.Object) (bool, error) {
	if !o.Has("keepalive") {
		return false, nil
	}
	v, err := o.Bool("keepalive")
	if err != nil || !v {
		return false, errBad
	}
	return true, nil
}
