package vault

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// The daily owner check and the hold (VAULT-MESSAGING 0.13.0, §3.6; owner
// decisions of 2026-10-05 and 2026-10-06). At least once per interval the
// member proves to the vault, with the PIN and the credential password
// together (vault.owner_check, handled by the credential feature), that
// they still hold the app. Past the deadline the app is gated: it may send
// only the check and what the check needs (owner_check_required, or
// drop.owner_check). With the hold on (the default), the rest of the vault
// holds too: desktops' access sessions are suspended, agents are paused
// (no LEASH status statements), calls do not ring, presence is not
// answered and the owner's devices get no fan-out but the content-free
// vault.held counts. The vault keeps serving its peers throughout.
//
// The record lives in DEK state (State.OwnerCheck), so it survives locks;
// the clock runs on the vault's own clock (Options.Now).

// TypeOwnerCheck is the owner check's message type (§3.6.1, §10.2):
// "vault.owner-check" (owner decision of 2026-10-06, VAULT-MESSAGING
// 0.15.2; 0.13.0's "vault.owner_check" broke §5.3's type grammar).
const TypeOwnerCheck = "vault.owner-check"

// Owner-check constants (§3.6.2, §3.6.3, §3.6.4, §3.6.7).
const (
	DefaultOwnerCheckInterval = 24 * time.Hour
	MinOwnerCheckInterval     = time.Hour
	MaxHoldOff                = 30 * 24 * time.Hour
	OwnerCheckLockAfter       = 10
	HeldNoticeEvery           = 10 * time.Minute
	LockOwnerCheck            = "owner_check" // vault.locking reason (§3.6.4)
)

// Owner-check states as vault.status reports them (§10.2).
const (
	OwnerCheckOK   = "ok"
	OwnerCheckDue  = "due"  // past the deadline, the hold off: only the app is gated
	OwnerCheckHeld = "held" // past the deadline, the hold on
)

// OwnerCheck is the owner-check record (§3.6.1): {last_at, deadline,
// failures}, plus the hold's own bookkeeping. A zero Deadline means the
// clock has not started (a vault before its first credential.create).
type OwnerCheck struct {
	LastAt   time.Time `json:"last_at,omitempty"`
	Deadline time.Time `json:"deadline,omitempty"`
	Failures int       `json:"failures,omitempty"`
	// Gate is the state the vault last acted on ("", "due" or "held"):
	// entering the hold runs once, and the counts start at the deadline.
	Gate string `json:"gate,omitempty"`
	// Waiting are vault.held's counts since the deadline; Notices the last
	// vault.held per device (at most one per HeldNoticeEvery, §3.6.3).
	Waiting HeldCounts            `json:"waiting"`
	Notices map[string]HeldNotice `json:"notices,omitempty"`
	// IdleAfter is idle_lock.after_seconds as it was at the last
	// successful check (§3.6.8): a longer value applies only from the
	// next one. 0 in a record from before release L.
	IdleAfter uint64 `json:"idle_after,omitempty"`
	// Reached latches the deadline: a reading of the clock at or past it
	// (ownerCheckStateOn) sets it, and only a successful check, or what
	// §3.6.1 counts as one (a new interval, startClock: a transfer's
	// approval, a recovery, a new credential), clears it. While it is set,
	// or Gate is (a crossing the tick acted on, in a record stored before
	// Reached was), the vault is at least due whatever the clock reads
	// later, so a wall clock stepped back below the deadline does not
	// serve restricted owner requests again (§3.6.3: none after the
	// deadline until a check succeeds). It is part of the record, so a
	// restart keeps it.
	Reached bool `json:"reached,omitempty"`
	// HoldOffEnded latches hold_off_until the same way (§3.6.7): a reading
	// at or past it while the hold is off sets it, and the hold is then on
	// whatever the clock reads later, until the tick ends the hold-off in
	// the settings or a successful check starts a new interval.
	HoldOffEnded bool `json:"hold_off_ended,omitempty"`
}

// HeldCounts are vault.held's content-free counts (§3.6.3).
type HeldCounts struct {
	Messages uint64 `json:"messages"`
	Requests uint64 `json:"requests"`
	Calls    uint64 `json:"calls"`
	Other    uint64 `json:"other"`
}

// HeldNotice is the last vault.held sent to one device.
type HeldNotice struct {
	At     time.Time  `json:"at"`
	Counts HeldCounts `json:"counts"`
	// Start: the notice sent when the gate began; the first count change
	// after it is sent at once (0.19.0, §3.6.3).
	Start bool `json:"start,omitempty"`
}

// OwnerCheckInterval is the setting owner_check.interval_seconds (§3.6.2).
func (s Settings) OwnerCheckInterval() time.Duration {
	if s.OwnerCheckSeconds == 0 {
		return DefaultOwnerCheckInterval
	}
	return time.Duration(s.OwnerCheckSeconds) * time.Second
}

// HoldOn reports whether the vault holds past the deadline (§3.6.7):
// owner_check.hold, back on by itself at hold_off_until.
func (s Settings) HoldOn(now time.Time) bool {
	return !s.HoldOff || s.HoldOffUntil != nil && !now.Before(*s.HoldOffUntil)
}

// HoldChange is a hold change carried by a vault.owner_check (§3.6.7):
// On, or off (Until zero: until the member turns it on).
type HoldChange struct {
	On    bool
	Until time.Time
}

// OwnerCheckInfo is what a successful check answers (§3.6.1).
type OwnerCheckInfo struct {
	Deadline     time.Time
	Interval     time.Duration
	Hold         bool
	HoldOffUntil *time.Time
}

// Members adds {deadline, interval_seconds, hold, hold_off_until?}.
func (i OwnerCheckInfo) Members(b *strictjson.Builder) {
	b.String("deadline", envelope.FormatTS(i.Deadline)).Uint("interval_seconds", uint64(i.Interval/time.Second)).Bool("hold", i.Hold)
	if i.HoldOffUntil != nil {
		b.String("hold_off_until", envelope.FormatTS(*i.HoldOffUntil))
	}
}

// OwnerCheckHost is the runtime side of the owner check, for the features
// (the credential feature runs vault.owner_check; calls, presence and
// LEASH consult the hold). The Manager implements it.
type OwnerCheckHost interface {
	// OwnerCheckState is "ok", "due" or "held" (§3.6.3, §3.6.7), by the
	// vault's clock when asked.
	OwnerCheckState() string
	// CheckTime is the time the owner check compares when asked: the
	// vault's clock (zero: the host has none, the session's time is used).
	CheckTime() time.Time
	// OwnerCheckPassed records a successful check (or what starts the
	// clock like one: a completed transfer or recovery, §3.6.1), applies
	// a hold change and ends a hold. audit: audit owner_check.passed.
	OwnerCheckPassed(change *HoldChange, audit bool, by string, now time.Time) OwnerCheckInfo
	// OwnerCheckFailed counts a failed check (ref "pin" or "password");
	// the tenth consecutive one locks the vault after the batch (§3.6.4).
	OwnerCheckFailed(ref string, now time.Time)
	// OwnerCheckEnrolled starts the clock fresh at a credential.create
	// (§3.6.1; owner decision of 2026-10-06: every new credential).
	OwnerCheckEnrolled(now time.Time)
}

// OwnerHoldObserver is implemented by features that act when the hold
// begins or ends (§3.6.3): the credential's unlock window ends, a ringing
// call stops ringing, agents get fresh status statements after a check.
type OwnerHoldObserver interface {
	OwnerHoldStarted(s *Session)
	OwnerHoldEnded(s *Session)
}

// CallGate is implemented by the calls feature: whether a device answered
// a call, still active, before t (its call.ice and call.end pass the gate,
// §3.6.3).
type CallGate interface {
	// CallAnsweredBefore: callID is the device's call, answered before t
	// and still live at now (not past the 12 h limit).
	CallAnsweredBefore(deviceID, callID string, t, now time.Time) bool
	// CallActive: callID is an active call of the device, still live at
	// now. Its own call.keepalive, call.ice and call.end pass an expired
	// access session (§6.8): the call continues until it ends.
	CallActive(deviceID, callID string, now time.Time) bool
	// CallRingingOut: callID is the device's own outgoing call, still
	// ringing at now. Its call.end (only) passes an expired access
	// session: a desktop can always hang up the call it placed (§6.8,
	// 0.88.13, owner decision 2026-11-11).
	CallRingingOut(deviceID, callID string, now time.Time) bool
	// EndCallsAnsweredFrom ends, when the hold begins, every active call
	// answered at or after t (the deadline): only a call answered before
	// it continues through the hold (§3.6.3). The peer and the owner
	// devices are told.
	EndCallsAnsweredFrom(s *Session, t time.Time)
}

// CredentialAlarm is implemented by the credential feature: the open clone
// alarm's state ("" for none), whose path stays open while held (§3.5.9).
type CredentialAlarm interface {
	AlarmState() string
}

func (s *Session) ownerHost() (OwnerCheckHost, bool) {
	h, ok := s.host.(OwnerCheckHost)
	return h, ok
}

// OwnerCheckState returns "ok", "due" or "held" (§3.6.3); "ok" on a host
// without the owner check.
func (s *Session) OwnerCheckState() string {
	if h, ok := s.ownerHost(); ok {
		return h.OwnerCheckState()
	}
	return OwnerCheckOK
}

// CheckTime is the time the owner check judges against now, not the
// batch's start: a time a feature records to be compared with the deadline
// later (a call's answer) is taken with it. The session's time on a host
// without the owner check.
func (s *Session) CheckTime() time.Time {
	if h, ok := s.ownerHost(); ok {
		if t := h.CheckTime(); !t.IsZero() {
			return t
		}
	}
	return s.now
}

// OwnerHeld reports whether the vault is held (the hold on, past the
// deadline).
func (s *Session) OwnerHeld() bool { return s.OwnerCheckState() == OwnerCheckHeld }

// OwnerCheckPassed records a successful owner check by the sender.
func (s *Session) OwnerCheckPassed(change *HoldChange, audit bool) (OwnerCheckInfo, error) {
	h, ok := s.ownerHost()
	if !ok {
		return OwnerCheckInfo{}, errUnavailable
	}
	return h.OwnerCheckPassed(change, audit, s.from.ID, s.now), nil
}

// OwnerCheckFailed counts a failed owner check.
func (s *Session) OwnerCheckFailed(ref string) {
	if h, ok := s.ownerHost(); ok {
		h.OwnerCheckFailed(ref, s.now)
	}
}

// OwnerCheckEnrolled starts the clock at enrollment.
func (s *Session) OwnerCheckEnrolled() {
	if h, ok := s.ownerHost(); ok {
		h.OwnerCheckEnrolled(s.now)
	}
}

// IsCode reports whether err is a handler error with code.
func IsCode(err error, code string) bool {
	var he *HandlerError
	return errors.As(err, &he) && he.Code == code
}

func (h managerHost) OwnerCheckState() string { return h.m.ownerCheckState() }

// CheckTime implements OwnerCheckHost: the vault's clock as the owner check reads it.
func (h managerHost) CheckTime() time.Time { return h.m.ocTime(h.m.now()) }

func (h managerHost) OwnerCheckPassed(c *HoldChange, audit bool, by string, now time.Time) OwnerCheckInfo {
	return h.m.ownerCheckPassed(c, audit, by, now)
}

func (h managerHost) OwnerCheckFailed(ref string, now time.Time) { h.m.ownerCheckFailed(ref, now) }

func (h managerHost) OwnerCheckEnrolled(now time.Time) { h.m.ownerCheckEnrolled(now) }

// ownerCheckRunning: the vault has a credential (the check needs one) and
// its clock has started.
func (m *Manager) ownerCheckRunning() bool {
	return m.st != nil && m.st.OwnerCheck != nil && !m.st.OwnerCheck.Deadline.IsZero() && m.ocCred
}

// refreshOwnerCred caches whether the vault has a credential, for the
// owner check. It asks the credential feature, so it runs only where no
// feature holds its own lock (before each batch and message, after each
// handler): the hold's checks also run inside handlers (fan-out).
func (m *Manager) refreshOwnerCred() {
	m.ocCred = m.st != nil && m.hasGate() && m.credentialExists()
}

// ownerCheckState is "ok", "due" or "held" (§3.6.3), by the vault's clock
// when it is asked, not a batch's start: a restricted request handled late
// in a long batch is judged at its own time, so none is served after the
// deadline. A vault without a credential is never gated: the check needs
// the credential, and a restricted vault (§3.5.7) must still be able to
// create one.
//
// The clock is the enclave's wall clock as Go reads it (Options.Now,
// time.Now: the enclave kernel's CLOCK_REALTIME). It comes from the Nitro
// hypervisor, not the parent (VAULT-PLAN §5.2, VAULT-HOST-PROTOCOL's trust
// table): nothing in the enclave synchronises it, the parent cannot set it
// (it can stop the enclave and launch it again), and the vault neither sets
// nor checks it. What the hypervisor's clock does (a step back or forward, a
// slew, a stop) is outside the vault:
//   - A step back below the deadline or hold_off_until is closed by their
//     latches (OwnerCheck.Reached, HoldOffEnded).
//   - A step forward ends the interval (or a hold-off) early and is latched.
//     But a check that then passes counts its next deadline from the
//     stepped time, so a step forward, a check, then a step back leaves up
//     to the step plus an interval without a check: the latches do not
//     bound that.
//   - A clock slowed or stopped puts the deadline off, which the vault
//     cannot tell from its own clock.
//   - The idle lock (§3.6.8) reads it held from going back and advancing
//     at least as CLOCK_MONOTONIC does, which a step does not move
//     (idleNow), from the opening or the last new interval: a step back or
//     a stopped clock does not defer it, and a step forward counts until
//     the next successful check. Across a restart the monotonic clock
//     starts again, so a step back made while the vault was not running
//     is not seen.
func (m *Manager) ownerCheckState() string { return m.ownerCheckStateOn(m.ocTime(m.now())) }

// ownerCheckStateOn is the state at oc, a time already read as the owner
// check reads it (ocTime): for the tick, which judges everything at one time.
// The first reading at or past the deadline latches it (OwnerCheck.Reached):
// a later reading before the deadline never lowers the state below due.
func (m *Manager) ownerCheckStateOn(oc time.Time) string {
	if !m.ownerCheckRunning() {
		return OwnerCheckOK
	}
	rec := m.st.OwnerCheck
	// hold_off_until is latched by any reading at or past it, the deadline
	// ahead or not: a hold-off that ends before the deadline is over too,
	// and a check after a step back must not carry it into the next
	// interval (ownerCheckPassed).
	held := m.holdOnAt(rec, oc)
	if !rec.Reached {
		if rec.Gate == "" && oc.Before(rec.Deadline) {
			return OwnerCheckOK
		}
		rec.Reached = true
		m.dirty = true
	}
	if held {
		return OwnerCheckHeld
	}
	return OwnerCheckDue
}

// holdOnAt is Settings.HoldOn at oc with hold_off_until latched
// (OwnerCheck.HoldOffEnded): once a reading reaches it, a clock stepped back
// below it does not turn the hold off again.
func (m *Manager) holdOnAt(rec *OwnerCheck, oc time.Time) bool {
	set := &m.st.Settings
	if !set.HoldOff {
		return true
	}
	if rec.HoldOffEnded {
		return true
	}
	if set.HoldOn(oc) {
		rec.HoldOffEnded = true
		m.dirty = true
		return true
	}
	return false
}

func (m *Manager) ownerCheckRecord() *OwnerCheck {
	if m.st.OwnerCheck == nil {
		m.st.OwnerCheck = &OwnerCheck{}
	}
	return m.st.OwnerCheck
}

// ownerCheckInit runs at every start (§3.6.1 "a vault from before
// 0.13.0"): a vault whose state has no record starts its clock now if it
// has a credential; otherwise its first credential.create starts it.
func (m *Manager) ownerCheckInit(now time.Time) {
	m.refreshOwnerCred()
	if m.st.OwnerCheck != nil || !m.hasGate() {
		return
	}
	rec := m.ownerCheckRecord()
	if m.ocCred {
		m.startClock(rec, now)
	}
	m.dirty = true
}

// ocTime is the time the owner check compares (Options.OwnerCheckClock,
// for tests; the vault's clock otherwise).
func (m *Manager) ocTime(now time.Time) time.Time {
	if c := m.opt.OwnerCheckClock; c != nil {
		return c()
	}
	return now
}

// startClock starts the interval at now. The setting is in real units;
// the deadline is now plus the interval divided by the time scale (0.43.0,
// STAGING-TIME-SCALE S1), kept as an absolute time.
func (m *Manager) startClock(rec *OwnerCheck, now time.Time) {
	now = m.ocTime(now).UTC().Truncate(time.Millisecond)
	rec.LastAt, rec.Deadline, rec.Failures = now, now.Add(m.opt.scale(m.st.Settings.OwnerCheckInterval())), 0
	// The idle lock's clock goes on from the clock this deadline is set
	// on (idleNow): after a step either way, a check gives the whole
	// interval and idle time again, and the time shown is the time kept.
	m.idleLast, m.idleLastMon = now, m.idleMono()
	// And the hour after an overdue unlock (§3.6.8) is over: the new
	// deadline decides, even if that unlock read a clock since corrected.
	m.idleGrace = time.Time{}
	rec.Reached, rec.HoldOffEnded = false, false // a new interval: the latches are the old ones
	// §3.6.8: the idle lock's setting as of this check.
	rec.IdleAfter = uint64(m.st.Settings.IdleLockAfter() / time.Second)
}

// ownerCheckEnrolled starts the clock at the vault's first
// credential.create (§3.6.1). Since 0.15.2 there is no later one (no
// credential.delete); were one to come, it would start the clock fresh,
// as every new credential does.
func (m *Manager) ownerCheckEnrolled(now time.Time) {
	rec := m.ownerCheckRecord()
	if !rec.Deadline.IsZero() {
		m.ownerCheckPassed(nil, false, "", now)
		return
	}
	m.startClock(rec, now)
	m.dirty = true
}

// ownerCheckPassed applies step 8 of §3.6.1 (the CEK has rotated): the
// record, a hold change (§3.6.7), the end of a hold, the audit and the
// other devices' sync.event.
func (m *Manager) ownerCheckPassed(c *HoldChange, audit bool, by string, now time.Time) OwnerCheckInfo {
	rec := m.ownerCheckRecord()
	was := rec.Gate
	// The check is judged, and its interval starts, by the clock as it reads
	// now, once: not by now, which may be the start of the batch the check
	// finished in.
	live := m.ocTime(m.now())
	// A hold-off whose end a reading already reached (HoldOffEnded), or the
	// clock reaches now, is over, as the tick judges it (ownerCheckTick):
	// the new interval must not take it on, whatever the clock reads later.
	set := &m.st.Settings
	expired := set.HoldOff && (rec.HoldOffEnded || set.HoldOffUntil != nil && !live.Before(*set.HoldOffUntil))
	m.startClock(rec, live)
	// The gate goes with the latch, before anything below records or
	// notifies: a feed item or a notice judged now (holdDelivers) must not
	// latch the old deadline again from a Gate left behind.
	rec.Gate, rec.Waiting, rec.Notices = "", HeldCounts{}, nil
	changed := false
	switch {
	case c == nil:
		if expired {
			// As the tick ends it (ownerCheckTick): a check that leaves the
			// hold as it is does not carry an expired hold-off into the new
			// interval. A check that sets a new hold-off (below) wins.
			set.HoldOff, set.HoldOffUntil, changed = false, nil, true
			m.record(Activity{Kind: "owner_check.hold_changed", Ref: "on:expired", Audit: true, Feed: true, Priority: "high"}, now)
		}
	case c.On && set.HoldOff:
		set.HoldOff, set.HoldOffUntil, changed = false, nil, true
		m.record(Activity{Kind: "owner_check.hold_changed", Ref: "on", Audit: true, Feed: true, Priority: "high"}, now)
	case !c.On:
		var until *time.Time
		ref := "off"
		if !c.Until.IsZero() {
			u := c.Until.UTC().Truncate(time.Millisecond)
			until, ref = &u, "off_until:"+envelope.FormatTS(u)
		}
		if !set.HoldOff || !sameTime(set.HoldOffUntil, until) {
			set.HoldOff, set.HoldOffUntil, changed = true, until, true
			m.record(Activity{Kind: "owner_check.hold_changed", Ref: ref, Audit: true, Feed: true, Priority: "high"}, now)
		}
	}
	m.dirty = true
	if audit {
		m.record(Activity{Kind: "owner_check.passed", DeviceID: by, Audit: true}, now)
	}
	if changed {
		set.Version++
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "settings.changed").Uint("version", set.Version).Bytes(), by, now)
	}
	m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "owner_check").
		String("deadline", envelope.FormatTS(rec.Deadline)).Bytes(), by, now)
	if was == OwnerCheckHeld {
		s := m.session(now)
		for _, f := range m.features {
			if o, ok := f.(OwnerHoldObserver); ok {
				o.OwnerHoldEnded(s) // agents get fresh status statements (§10.11)
			}
		}
	}
	return m.ownerCheckInfo()
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func (m *Manager) ownerCheckInfo() OwnerCheckInfo {
	set := m.st.Settings
	i := OwnerCheckInfo{Interval: set.OwnerCheckInterval(), Hold: !set.HoldOff}
	if rec := m.st.OwnerCheck; rec != nil {
		i.Deadline = rec.Deadline
	}
	if set.HoldOff && set.HoldOffUntil != nil {
		u := *set.HoldOffUntil
		i.HoldOffUntil = &u
	}
	return i
}

// ownerCheckFailed counts a failed check (§3.6.4).
func (m *Manager) ownerCheckFailed(ref string, now time.Time) {
	rec := m.ownerCheckRecord()
	rec.Failures++
	m.dirty = true
	m.record(Activity{Kind: "owner_check.failed", Ref: ref, Audit: true, Feed: true, Priority: "high"}, now)
	if rec.Failures >= OwnerCheckLockAfter {
		// Locks after the batch's flush, which answers the request first
		// (§3.6.4, §12.3).
		m.record(Activity{Kind: "owner_check.locked", Ref: uitoa(uint64(rec.Failures)), Audit: true, Feed: true, Priority: "urgent"}, now)
		m.lockPending, m.lockReason = true, LockOwnerCheck
	}
}

// ownerCheckTick compares the time with the deadline and hold_off_until
// (§3.6.3, §3.6.7): before each batch or housekeeping round (at most
// housekeepEvery apart, also while collects are refused), at the start and
// after a settings change. The gate does not wait for it: each request is
// judged by the clock when it is handled (ownerCheckState).
func (m *Manager) ownerCheckTick(now time.Time) {
	if m.st == nil || m.st.OwnerCheck == nil {
		return
	}
	rec := m.st.OwnerCheck
	set := &m.st.Settings
	oc := m.ocTime(now) // one time for every judgment of this tick
	if set.HoldOff && (rec.HoldOffEnded || set.HoldOffUntil != nil && !oc.Before(*set.HoldOffUntil)) {
		set.HoldOff, set.HoldOffUntil = false, nil
		rec.HoldOffEnded = false // the settings say it now
		set.Version++
		m.dirty = true
		m.record(Activity{Kind: "owner_check.hold_changed", Ref: "on:expired", Audit: true, Feed: true, Priority: "high"}, now)
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "settings.changed").Uint("version", set.Version).Bytes(), "", now)
	}
	gate := m.ownerCheckStateOn(oc)
	if gate == OwnerCheckOK {
		gate = ""
	}
	force := false
	if gate != rec.Gate {
		if rec.Gate == "" {
			// Waiting is not reset here: it counts from the deadline, and
			// events after a crossing in the batch before this tick are
			// counted already (countHeld). A passed check resets it.
			rec.Notices = nil
		}
		if gate == "" {
			// The gate cleared without a passed check (the credential
			// gone, so the check no longer runs): the counts were the
			// gate's and go with it, as a passed check resets them.
			rec.Waiting = HeldCounts{}
		}
		rec.Gate = gate
		m.dirty = true
		force = gate != ""
		if gate == OwnerCheckHeld {
			m.enterHold(now)
		}
	}
	if rec.Gate != "" {
		m.heldNotices(now, oc, force)
	}
	m.idleLockTick(now) // §3.6.8 (0.29.0, release L)
}

// enterHold runs once when the hold begins (§3.6.3), at the batch's start
// (housekeeping, before its messages).
func (m *Manager) enterHold(now time.Time) {
	s := m.session(now)
	for _, f := range m.features {
		if o, ok := f.(OwnerHoldObserver); ok {
			o.OwnerHoldStarted(s) // the unlock window ends; ringing stops
		}
		if c, ok := f.(CallGate); ok {
			c.EndCallsAnsweredFrom(s, m.st.OwnerCheck.Deadline)
		}
	}
	for _, id := range sortedKeys(m.st.Held) {
		m.answerHeld(m.st.Held[id], "owner_check_required", now)
		m.dropHeld(id)
	}
	for id := range m.st.AccessRequests {
		delete(m.st.AccessRequests, id)
	}
	m.dirty = true
	m.record(Activity{Kind: "owner_check.held", Audit: true}, now)
}

// sortedKeys returns mp's keys in order. The vault also iterates its
// peers, handshakes, invites, requests and confirmations in this order, so
// that what it does does not depend on Go's random map order (replayable
// runs of the random pair search).
func sortedKeys[V any](mp map[string]V) []string {
	out := make([]string, 0, len(mp))
	for k := range mp {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// heldNotices sends vault.held to the app (and, held, to desktops in an
// access session) when the gate begins, then when the counts changed, at
// most once per device every HeldNoticeEvery (§3.6.3).
func (m *Manager) heldNotices(now, oc time.Time, force bool) {
	rec := m.st.OwnerCheck
	if rec.Notices == nil {
		rec.Notices = map[string]HeldNotice{}
	}
	hb := strictjson.NewBuilder().String("deadline", envelope.FormatTS(rec.Deadline)).
		Raw("waiting", heldCountsJSON(rec.Waiting))
	if at, ok := m.idleLockAt(now); ok {
		hb.String("idle_lock_at", envelope.FormatTS(at)) // §3.6.8 (0.29.0, release L)
	}
	body := hb.Bytes()
	for _, p := range m.ownerDevices() {
		if p.Kind != KindApp && rec.Gate != OwnerCheckHeld {
			continue // with the hold off only the app is gated
		}
		n, sent := rec.Notices[p.ID]
		// 0.19.0: the first count change after the start notice goes at
		// once; the 10 minutes run from that notice.
		if sent && !n.Start && oc.Sub(n.At) < HeldNoticeEvery {
			continue
		}
		if !force && (sent && n.Counts == rec.Waiting || !sent && rec.Waiting == (HeldCounts{})) {
			continue
		}
		if m.sendTo(p, "vault.held", body, now) != "" {
			rec.Notices[p.ID] = HeldNotice{At: oc, Counts: rec.Waiting, Start: force}
			m.dirty = true
		}
	}
}

// countHeld counts an event that would have created a feed item while the
// owner's devices are gated (vault.held, §3.6.3). Gated is judged by the
// clock now, not only by the tick's last reading (rec.Gate): an event after
// a crossing in the middle of a batch is held from the app (holdDelivers),
// so it is counted too.
func (m *Manager) countHeld(a Activity) {
	rec := m.st.OwnerCheck
	if rec == nil || !a.Feed || rec.Gate == "" && m.ownerCheckState() == OwnerCheckOK {
		return
	}
	switch a.Kind {
	case "message.received":
		rec.Waiting.Messages++
	case "connection.request":
		rec.Waiting.Requests++
	case "call.missed":
		rec.Waiting.Calls++
	default:
		rec.Waiting.Other++
	}
	m.dirty = true
}

// holdAllows is the hold's allow list (§3.6.3) for a message from owner
// device p while the vault is due or held.
func (m *Manager) holdAllows(p *Peer, typ string, body []byte, state string) bool {
	switch typ {
	case tokenIssuedType, tokenRefreshType, "relay.address.update", TypeDeviceFeatures:
		return true // any device: the transport types (device.features, §10.2)
	}
	deadline := m.st.OwnerCheck.Deadline
	switch p.Kind {
	case KindApp: // the holder: gated whether or not the hold is on
		switch typ {
		case TypeOwnerCheck, "vault.status", "vault.lock", "credential.utk.get", "credential.get", "credential.ack",
			"credential.version", "credential.lock", "call.end",
			"push.register", "push.confirm", "push.unregister", // 0.24.0: the held wakes need a current token
			"location.share.stop": // 0.35.0: ending a disclosure is always possible, as locking is
			return true
		case "credential.alarm.confirm":
			return m.alarmState() != ""
		case "credential.rotate":
			return m.alarmState() == "rotation_required"
		case "device.transfer.approve", "device.transfer.reject":
			return m.st.Transfer != nil // a transfer opened before the hold
		case "call.ice", "call.update", "call.keepalive": // a call answered before the deadline continues (C2: its liveness too; 0.98.0: its updates)
			return m.callAnsweredBefore(p.ID, body, deadline)
		}
		return false
	case KindDesktop:
		if state != OwnerCheckHeld {
			return true
		}
		switch typ {
		case "vault.status", "vault.lock", "device.session.end", "location.share.stop":
			return true
		case "call.end", "call.ice", "call.update", "call.keepalive":
			return m.callAnsweredBefore(p.ID, body, deadline)
		}
		return false
	case KindAgent:
		return state != OwnerCheckHeld || typ == "vault.status" || typ == "device.session.end"
	}
	return true
}

// holdDelivers reports whether a message to owner device p goes out while
// the vault is due or held (§3.6.3 "What the vault still sends its
// owner's devices"). Responses are not filtered. relay.address.update is
// listed as one the vault sends (its own relay-key rotation, §3.4); an
// incoming one is refused whatever the hold (hAddressUpdate).
func (m *Manager) holdDelivers(p *Peer, typ string, body json.RawMessage) bool {
	if p.Kind == KindConnection || p.Recovering {
		return true
	}
	state := m.ownerCheckState()
	if state == OwnerCheckOK || state == OwnerCheckDue && p.Kind != KindApp {
		return true
	}
	switch typ {
	case "vault.held", "vault.locking", "credential.alarm", "device.transfer.pending", "device.unlinked", TypePushTokenNeeded,
		tokenIssuedType, tokenRefreshType, "relay.address.update", "identity.rotate", "call.end", "call.ice",
		"call.update": // (0.98.0) a continuing call's updates, as its call.ice
		return true
	case "sync.event", "feed.event":
		o, err := strictjson.ParseObject(body)
		if err != nil {
			return false
		}
		k, _ := o.String("kind")
		return k == "credential.alarm"
	case "call.offer", "call.ringing":
		return state == OwnerCheckDue // with the hold off a call rings on the app
	}
	return false
}

func (m *Manager) alarmState() string {
	for _, f := range m.features {
		if a, ok := f.(CredentialAlarm); ok {
			return a.AlarmState()
		}
	}
	return ""
}

func (m *Manager) callActive(device string, body []byte, now time.Time) bool {
	callID := bodyCallID(body)
	if callID == "" {
		return false
	}
	for _, f := range m.features {
		if c, ok := f.(CallGate); ok && c.CallActive(device, callID, now) {
			return true
		}
	}
	return false
}

func (m *Manager) callRingingOut(device string, body []byte, now time.Time) bool {
	callID := bodyCallID(body)
	if callID == "" {
		return false
	}
	for _, f := range m.features {
		if c, ok := f.(CallGate); ok && c.CallRingingOut(device, callID, now) {
			return true
		}
	}
	return false
}

func (m *Manager) callAnsweredBefore(device string, body []byte, t time.Time) bool {
	callID := bodyCallID(body)
	if callID == "" {
		return false
	}
	for _, f := range m.features {
		if c, ok := f.(CallGate); ok && c.CallAnsweredBefore(device, callID, t, m.now()) {
			return true
		}
	}
	return false
}

// bodyCallID is a call message's call_id, or "".
func bodyCallID(body []byte) string {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return ""
	}
	id, err := o.String("call_id")
	if err != nil {
		return ""
	}
	return id
}

// ownerCheckStatus is vault.status's owner_check member (§10.2): the
// state alone to agents; since 0.19.0 with waiting (the vault.held
// counts) while due or held, for a device that receives vault.held.
func (m *Manager) ownerCheckStatus(p *Peer, now time.Time) []byte {
	state := m.ownerCheckState()
	b := strictjson.NewBuilder().String("state", state)
	if p.Kind == KindAgent {
		return b.Bytes()
	}
	i := m.ownerCheckInfo()
	if m.ownerCheckRunning() {
		b.String("deadline", envelope.FormatTS(i.Deadline))
	}
	b.Uint("interval_seconds", uint64(i.Interval/time.Second))
	failures := 0
	if rec := m.st.OwnerCheck; rec != nil {
		failures = rec.Failures
	}
	b.Uint("failures", uint64(failures)).Bool("hold", i.Hold)
	if i.HoldOffUntil != nil {
		b.String("hold_off_until", envelope.FormatTS(*i.HoldOffUntil))
	}
	if rec := m.st.OwnerCheck; rec != nil && state != OwnerCheckOK && m.getsHeld(p, state, now) {
		b.Raw("waiting", heldCountsJSON(rec.Waiting))
	}
	// §3.6.8 (0.29.0, release L): when the vault will lock itself if no
	// check is passed, to the app and desktops; absent without a
	// credential.
	if at, ok := m.idleLockAt(now); ok && (p.Kind == KindApp || p.Kind == KindDesktop) {
		b.String("idle_lock_at", envelope.FormatTS(at))
	}
	return b.Bytes()
}

// getsHeld reports whether owner device p receives vault.held in state
// (§3.6.3): the app; a desktop with an access session while held.
func (m *Manager) getsHeld(p *Peer, state string, now time.Time) bool {
	return p.Kind == KindApp || p.Kind == KindDesktop && state == OwnerCheckHeld && m.hasAccess(p, now)
}

func heldCountsJSON(w HeldCounts) []byte {
	return strictjson.NewBuilder().Uint("messages", w.Messages).Uint("requests", w.Requests).
		Uint("calls", w.Calls).Uint("other", w.Other).Bytes()
}

// settingsOwnerCheck applies an accepted settings.set to the record
// (§3.6.2, §3.6.7): a shorter interval moves the deadline earlier at once
// (a longer one waits for the next check), and turning the hold on is
// audited; the hold then applies at once if the deadline has passed.
func (m *Manager) settingsOwnerCheck(prev, next Settings, now time.Time) {
	// §3.6.8 (owner decision 2026-10-23: keep the shorter): the lowest
	// idle-lock value set since the last check stays in force until the
	// next check, so a longer value set afterwards cannot buy time.
	if rec := m.st.OwnerCheck; rec != nil {
		inForce := DefaultIdleLockAfter // a record from before release L
		if rec.IdleAfter != 0 {
			inForce = time.Duration(rec.IdleAfter) * time.Second
		}
		if next.IdleLockAfter() < inForce {
			rec.IdleAfter = uint64(next.IdleLockAfter() / time.Second)
			m.dirty = true
		}
	}
	if rec := m.st.OwnerCheck; rec != nil && !rec.Deadline.IsZero() && next.OwnerCheckInterval() < prev.OwnerCheckInterval() {
		// The settings compare in real units; the new deadline is scaled
		// as startClock's (0.43.0, S1).
		if d := rec.LastAt.Add(m.opt.scale(next.OwnerCheckInterval())); d.Before(rec.Deadline) {
			rec.Deadline = d
			m.dirty = true
		}
	}
	if prev.HoldOff && !next.HoldOff {
		m.record(Activity{Kind: "owner_check.hold_changed", Ref: "on", Audit: true, Feed: true, Priority: "high"}, now)
	}
	m.ownerCheckTick(now)
}

// ownerCheckKeys are the settings only the holder may change (§3.6.2,
// §3.6.7): a desktop naming one is refused at once, never held.
var ownerCheckKeys = []string{"owner_check.interval_seconds", "owner_check.hold", "owner_check.hold_off_until",
	"idle_lock.after_seconds"} // §3.6.8 (0.29.0, release L): the app only
