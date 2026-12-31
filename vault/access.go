package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Access sessions and approvals for desktops and agents (VAULT-MESSAGING
// §6.8, §10.3). An access session is an owner app's time-limited
// authorization for a paired desktop or agent to act; it is not the E2E
// session of §6.1. Within it, a desktop's requests of step-up types
// (TypeSpec.DesktopApproval) and an agent's requests that its policy
// (AgentPolicy, LEASH) refers to the owner are held until an app approves
// each one.
const (
	DefaultAccessSeconds = 3600
	MinAccessSeconds     = 60
	MaxAccessSeconds     = 24 * 3600
	AccessRequestTTL     = 10 * time.Minute
	// AccessRequestEvery bounds a device's device.session.request (0.40.0):
	// at most one accepted every 10 minutes, counted from the last one
	// accepted whatever became of it since.
	AccessRequestEvery = 10 * time.Minute
	ApprovalTTL        = 5 * time.Minute
	MaxHeldPerDevice   = 8
)

// accessExempt are the types a desktop or agent may send without an
// access session (§6.8).
var accessExempt = map[string]bool{"vault.status": true, "device.session.request": true, "device.session.end": true,
	tokenIssuedType: true, tokenRefreshType: true, "relay.address.update": true, TypeDeviceFeatures: true}

// callSignal are a call's own messages from its device, which pass an
// expired access session while that device's call is active (§6.8;
// (0.98.0) call.update too).
var callSignal = map[string]bool{"call.keepalive": true, "call.ice": true, "call.update": true, "call.end": true}

// callOutlivesSession reports whether a desktop's message without an
// access session belongs to a call that outlives it (§6.8, 0.88.13): the
// keep-alive, ICE or end of its live active call, or the end of its own
// outgoing call still ringing.
func (m *Manager) callOutlivesSession(device, typ string, body []byte, now time.Time) bool {
	switch {
	case callSignal[typ] && m.callActive(device, body, now):
		return true
	case typ == "call.end":
		return m.callRingingOut(device, body, now)
	}
	return false
}

// needsAccess reports whether a principal kind needs an access session.
func needsAccess(kind string) bool { return kind == KindDesktop || kind == KindAgent }

// hasAccess reports whether p may act now.
func (m *Manager) hasAccess(p *Peer, now time.Time) bool {
	return !needsAccess(p.Kind) || p.Access != nil && now.Before(p.Access.Expires)
}

func accessSeconds(o strictjson.Object, name string) (uint64, bool, error) {
	v, present, err := o.OptUint(name, MinAccessSeconds, MaxAccessSeconds)
	if err != nil {
		return 0, false, errBadRequest
	}
	if !present {
		v = DefaultAccessSeconds
	}
	return v, present, nil
}

func (m *Manager) registerAccess() {
	r := func(t string, from []string, h HandlerFunc) {
		m.register(TypeSpec{Type: t, Request: true, From: from}, h)
	}
	r("device.session.request", []string{KindDesktop, KindAgent}, m.hSessionRequest)
	r("device.session.approve", apps, m.hSessionApprove)
	r("device.session.deny", apps, m.hSessionDeny)
	r("device.session.end", devices, m.hSessionEnd)
	r("approval.decide", apps, m.hApprovalDecide)
}

// hSessionRequest: a desktop or agent asks for an access session (or an
// extension); the apps are asked.
func (m *Manager) hSessionRequest(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	secs, _, err := accessSeconds(o, "seconds")
	if err != nil {
		return nil, err
	}
	// §6.8 step 2 (0.40.0): one within AccessRequestEvery of the last
	// accepted request is answered too_soon and reaches no app; it does
	// not replace the pending request, and it does not move the window.
	if t := s.peer.AccessRequestedAt; !t.IsZero() && s.now.Sub(t) < AccessRequestEvery {
		return nil, &HandlerError{Code: "too_soon", Body: strictjson.NewBuilder().String("allowed_after", envelope.FormatTS(t.Add(AccessRequestEvery))).Bytes()}
	}
	s.peer.AccessRequestedAt = s.now.UTC().Truncate(time.Millisecond) // as allowed_after is written
	for id, r := range m.st.AccessRequests {
		if r.DeviceID == s.peer.ID {
			delete(m.st.AccessRequests, id) // the newest request replaces an older one
		}
	}
	r := &AccessRequest{ID: m.newID(s.now), DeviceID: s.peer.ID, Seconds: secs, Created: s.now, Expires: s.now.Add(AccessRequestTTL)}
	m.st.AccessRequests[r.ID] = r
	exp := envelope.FormatTS(r.Expires)
	m.notifyApps("device.session.pending", sessionPendingBody(r, s.peer), s.now)
	m.record(Activity{Kind: "device.session.pending", DeviceID: s.peer.ID, Ref: r.ID, Feed: true, Priority: "high"}, s.now)
	m.dirty = true
	return strictjson.NewBuilder().String("request_id", r.ID).String("exp", exp).Bytes(), nil
}

// sessionPendingBody is the body of the device.session.pending event
// (§6.8) and of the `session` entry of pending.list (§10.4.2).
func sessionPendingBody(r *AccessRequest, p *Peer) []byte {
	return strictjson.NewBuilder().String("request_id", r.ID).String("device_id", p.ID).
		String("role", p.Kind).String("name", p.Name).Uint("seconds", r.Seconds).String("exp", envelope.FormatTS(r.Expires)).Bytes()
}

// approvalPendingBody is the body of the approval.pending event (§6.8)
// and of the `approval` entry of pending.list (§10.4.2).
func approvalPendingBody(h *HeldRequest, p *Peer, in *envelope.Inner) []byte {
	b := strictjson.NewBuilder().String("approval_id", h.ID).String("device_id", p.ID).
		String("role", p.Kind).String("name", p.Name).String("type", in.Type).Raw("body", in.Body).String("exp", envelope.FormatTS(h.Expires))
	if len(h.Flags) > 0 {
		// (0.42.0) the warnings the vault sets for an agent's request (§10.11).
		arr := []byte{'['}
		for i, f := range h.Flags {
			if i > 0 {
				arr = append(arr, ',')
			}
			arr = append(arr, strictjson.MarshalString(f)...)
		}
		b.Raw("flags", append(arr, ']'))
	}
	if h.PreviousSHA256 != "" {
		// (0.85.3) the pin a program_changed run differs from (§10.11).
		b.String("previous_sha256", h.PreviousSHA256).String("previous_path", h.PreviousPath)
	}
	if h.Replaces != "" {
		// (0.85.3) the approval this one replaces: it was approved, and the
		// request referred again (§10.11).
		b.String("replaces", h.Replaces)
	}
	if h.Proxy != nil {
		// (0.92.0) an item.proxy's bound host, header and prefix: the values
		// the vault will send, which the app shows (§10.11).
		b.Raw("proxy", strictjson.NewBuilder().String("host", h.Proxy.Host).String("header", h.Proxy.Header).
			String("prefix", h.Proxy.Prefix).Bytes())
	}
	if h.Folders != nil {
		// (0.93.0) an item.run's matched folders entries, from the held
		// settings: what the app shows, never its own copy (§10.11).
		f := strictjson.NewBuilder()
		if h.Folders.Cwd != nil {
			f.Raw("cwd", strictjson.NewBuilder().String("path", h.Folders.Cwd.Path).Bool("write", h.Folders.Cwd.Write).Bytes())
		}
		if h.Folders.Output != nil {
			f.Raw("output", strictjson.NewBuilder().String("path", h.Folders.Output.Path).Bool("write", h.Folders.Output.Write).Bytes())
		}
		b.Raw("folders", f.Bytes())
	}
	if h.Git != nil {
		// (0.101.0) an item.run's transfer and the entry's user (§10.11 "Git
		// transfers").
		b.Raw("git", strictjson.NewBuilder().String("op", h.Git.Op).String("url", h.Git.URL).String("branch", h.Git.Branch).
			String("user", h.Git.User).Bytes())
	}
	if len(h.GitPins) > 0 {
		// (0.101.0) the transfer pins that apply again once the program pin
		// is approved (git_pins).
		arr := []byte{'['}
		for i, g := range h.GitPins {
			if i > 0 {
				arr = append(arr, ',')
			}
			arr = append(arr, strictjson.NewBuilder().String("op", g.Op).String("url", g.URL).String("branch", g.Branch).Bytes()...)
		}
		b.Raw("git_pins", append(arr, ']'))
	}
	return b.Bytes()
}

// grantAccess starts or extends p's access session.
func (m *Manager) grantAccess(p *Peer, secs uint64, by string, now time.Time) {
	p.Access = &AccessSession{ID: m.newID(now), Expires: now.Add(time.Duration(secs) * time.Second).UTC().Truncate(time.Millisecond), GrantedBy: by}
	m.dirty = true
}

func (m *Manager) hSessionApprove(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	rid, err := str(o, "request_id")
	if err != nil {
		return nil, err
	}
	r := m.st.AccessRequests[rid]
	if r == nil || !s.now.Before(r.Expires) {
		return nil, errNotFound
	}
	secs, present, err := accessSeconds(o, "seconds")
	if err != nil {
		return nil, err
	}
	if !present {
		secs = r.Seconds
	}
	p := m.st.Devices[r.DeviceID]
	delete(m.st.AccessRequests, rid)
	if p == nil || p.State != PeerActive {
		return nil, errNotFound
	}
	m.grantAccess(p, secs, s.peer.ID, s.now)
	exp := envelope.FormatTS(p.Access.Expires)
	m.sendTo(p, "device.session.granted", strictjson.NewBuilder().String("session_id", p.Access.ID).String("expires_at", exp).Bytes(), s.now)
	m.record(Activity{Kind: "device.session.granted", DeviceID: p.ID, Ref: p.Access.ID, Audit: true}, s.now)
	m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "device.session").String("device_id", p.ID).
		String("expires_at", exp).Bytes(), s.peer.ID, s.now)
	return strictjson.NewBuilder().String("device_id", p.ID).String("session_id", p.Access.ID).String("expires_at", exp).Bytes(), nil
}

func (m *Manager) hSessionDeny(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	rid, err := str(o, "request_id")
	if err != nil {
		return nil, err
	}
	r := m.st.AccessRequests[rid]
	if r == nil || !s.now.Before(r.Expires) {
		return nil, errNotFound // expiry is not audited (§6.8)
	}
	delete(m.st.AccessRequests, rid)
	m.dirty = true
	b := strictjson.NewBuilder().String("kind", "device.session").String("device_id", r.DeviceID)
	if p := m.st.Devices[r.DeviceID]; p != nil {
		if p.State == PeerActive {
			m.sendTo(p, "device.session.ended", strictjson.NewBuilder().String("reason", "denied").Bytes(), s.now)
		}
		// A deny does not end a current session (§6.8, 0.77.0).
		if p.Access != nil && s.now.Before(p.Access.Expires) {
			b = b.String("expires_at", envelope.FormatTS(p.Access.Expires))
		}
	}
	m.record(Activity{Kind: "device.session.denied", DeviceID: r.DeviceID, Ref: rid, Audit: true}, s.now)
	m.notifyDevices("sync.event", b.Bytes(), s.peer.ID, s.now)
	return nil, nil
}

// hSessionEnd ends an access session: an app names the device, a desktop
// or agent ends its own. Requests it has held for approval are answered
// `denied`. Either form may name the session it ends (`session_id`,
// VAULT-MESSAGING 0.82.5 §6.8 "Ending"): unless it is the target's
// current, unexpired session the answer is `{}` and nothing changes.
func (m *Manager) hSessionEnd(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	target := s.peer
	if s.peer.Kind == KindApp {
		id, err := str(o, "device_id")
		if err != nil {
			return nil, err
		}
		if target = m.st.Devices[id]; target == nil || !needsAccess(target.Kind) {
			return nil, errNotFound
		}
	}
	// Absent or null: the end applies to all of the device's access. A
	// value must be a non-empty string of at most 4096 bytes (str).
	if raw, ok := o["session_id"]; ok && string(raw) != "null" {
		sid, err := str(o, "session_id")
		if err != nil {
			return nil, err
		}
		if target.Access == nil || target.Access.ID != sid || !s.now.Before(target.Access.Expires) {
			return nil, nil
		}
	}
	// The sender gets no sync.event: an app drops the asks itself (§6.8, §10.1).
	m.endAccess(ctx, target, s.peer.ID != target.ID, "ended", s.peer.ID, s.now)
	m.record(Activity{Kind: "device.session.ended", DeviceID: target.ID, Audit: true}, s.now)
	fs := m.session(s.now)
	for _, f := range m.features {
		if o, ok := f.(AccessEndedObserver); ok {
			o.AccessEnded(fs, target.ID) // ended on purpose: its call ends too (0.88.13)
		}
	}
	return nil, nil
}

// endAccess ends p's access session, drops its pending request and answers
// its held requests (notify: tell p). Each held request answered `denied`
// is audited approval.denied and sent as sync.event approval.decided, and
// device.session is sent when p had a session or a pending request, to the
// owner's devices except `except` (§6.8, 0.77.0).
func (m *Manager) endAccess(ctx context.Context, p *Peer, notify bool, reason, except string, now time.Time) {
	had := p.Access != nil
	p.Access = nil
	for id, r := range m.st.AccessRequests {
		if r.DeviceID == p.ID {
			delete(m.st.AccessRequests, id)
			had = true
		}
	}
	var held []string
	for id, h := range m.st.Held {
		if h.DeviceID == p.ID {
			m.answerHeld(h, "denied", now)
			m.dropHeld(id)
			held = append(held, id)
		}
	}
	sort.Strings(held)
	for _, id := range held {
		m.record(Activity{Kind: "approval.denied", DeviceID: p.ID, Ref: id, Audit: true}, now)
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "approval.decided").String("approval_id", id).
			Bool("approved", false).Bytes(), except, now)
	}
	m.dirty = true
	if notify && p.State == PeerActive {
		m.sendTo(p, "device.session.ended", strictjson.NewBuilder().String("reason", reason).Bytes(), now)
	}
	if had {
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "device.session").String("device_id", p.ID).Bytes(), except, now)
	}
}

// hold keeps a request for an owner app's approval (§6.8). A volatile
// request (§8.2) is held like any other: its id is seen while it waits, so
// a retransmission then is a duplicate, and forgotten when it is answered
// (heldKey), so that a later one is executed again; no answer to it is
// cached, errors included.
//
// For an agent, a holds what the LEASH policy set (flags, the previous
// pin, an item.proxy's shown values, its note); for anyone else it is
// ignored. It returns the new
// approval's id, or the error code the request was answered with instead
// (limit, internal).
func (m *Manager) hold(p *Peer, in *envelope.Inner, key string, volatile bool, a Approval, now time.Time) (id, code string) {
	return m.holdAs(p, in, nil, key, volatile, a, now) // its room taken by holdRoom (§7.5)
}

// holdRoom's verdicts.
const (
	holdOK = iota
	holdLater
	holdFull
	holdTooMany
)

// holdRoom admits a request about to be held on the sender's reserve, at
// its held size (§7.5), and takes that room: holdLater when only the
// estimate refuses (it comes again after the write).
func (m *Manager) holdRoom(p *Peer, in *envelope.Inner) int {
	n := 0
	for _, h := range m.st.Held {
		if h.DeviceID == p.ID {
			n++
		}
	}
	if n >= MaxHeldPerDevice {
		return holdTooMany
	}
	// The gate has taken this message's own cost already: the hold is
	// judged without it (so it is never counted twice, and a copy that
	// comes again after the write is judged as the first was), and only
	// the held copy's cost beyond it is taken.
	held := m.stateInCostN(len(in.Body)) + stateMarkCost
	inPart := m.size.connGrown != nil && !m.gateChargeGrownOnly // the gate charged its part too
	m.size.grown -= m.gateCharge
	if inPart {
		m.size.connGrown[p.ID] -= m.gateCharge
	}
	ok, _, later := m.stateRoomReservePeek(p.ID, held)
	m.size.grown += m.gateCharge
	if inPart {
		m.size.connGrown[p.ID] += m.gateCharge
	}
	if extra := max(held-m.gateCharge, 0); ok && extra > 0 {
		m.stateCharge(extra)
		if m.size.connGrown == nil {
			m.size.connGrown = map[string]int{}
		}
		m.size.connGrown[p.ID] += extra
	}
	switch {
	case ok:
		return holdOK
	case later:
		return holdLater
	}
	return holdFull
}

// gateMeasured is the gate for what an approval starts (§7.5): its class,
// its sender, its own size (its body as stored, at most, and its mark),
// less the held copy it releases (held: its stored bytes), at least a
// mark; taken when it fits. Only the estimate refusing does not stop it.
// Past the limit its answer goes from memory.
func (m *Manager) gateMeasured(p *Peer, in *envelope.Inner, held int) bool {
	if !m.stateFits(0) {
		m.stateNoCache = true
	}
	n := max(m.stateInCostN(len(in.Body))+stateMarkCost-(base64.StdEncoding.EncodedLen(held)+256), stateMarkCost)
	var ok, later bool
	switch gateClassIn(p.Kind, in, false, true) { // its own class: a step-up was held as a hold, it runs as itself
	case gateKeep, gateRead:
		m.stateCharge(n)
		return true
	case gateReserve:
		ok, _, later = m.stateRoomReserve(p.ID, n)
	default:
		ok, _, later = m.stateRoomLater(p.ID, n)
	}
	if !ok && later {
		m.stateCharge(n)
		return true
	}
	return ok
}

// holdAs is hold with the request's stored bytes given: [stored] when not
// nil (a request held again, kept as approved), else [in] marshalled. The
// held request owns what it is given.
func (m *Manager) holdAs(p *Peer, in *envelope.Inner, stored []byte, key string, volatile bool, a Approval, now time.Time) (id, code string) {
	rkey := key
	if volatile {
		rkey = volatileKey
	}
	n := 0
	for _, h := range m.st.Held {
		if h.DeviceID == p.ID {
			n++
		}
	}
	if n >= MaxHeldPerDevice {
		m.respondErrorBody(p, in, rkey, "limit", "", limitBody("held_approvals", MaxHeldPerDevice, -1), now)
		return "", "limit"
	}
	raw, err := stored, error(nil)
	if raw == nil {
		c := *in
		c.Seq = 0 // kept without the session's seq, like cached responses
		raw, err = c.Marshal(envelope.ModeSealed)
	}
	if err != nil {
		m.respondError(p, in, rkey, "internal", "", now)
		return "", "internal"
	}
	if volatile {
		m.st.SeenInner[key] = now
	}
	h := &HeldRequest{ID: m.newID(now), DeviceID: p.ID, Key: key, Inner: raw, Created: now, Expires: now.Add(ApprovalTTL)}
	if p.Kind == KindAgent {
		// Set by the LEASH policy (§10.11: 0.42.0 flags, 0.85.3 the
		// previous pin); the note is the policy's own.
		a = a.clone()
		if len(a.Flags) > 0 {
			h.Flags = a.Flags
		}
		if a.PreviousSHA256 != "" {
			h.PreviousSHA256, h.PreviousPath = a.PreviousSHA256, a.PreviousPath
		}
		if len(a.Note) > 0 {
			h.Note = a.Note
		}
		h.Proxy = a.Proxy                   // an item.proxy's host, header and prefix, shown (0.92.0)
		h.Folders = a.Folders               // an item.run's matched folders entries, shown (0.93.0)
		h.Git, h.GitPins = a.Git, a.GitPins // an item.run's transfer and pins, shown (0.101.0)
		h.Replaces = a.replaces             // a re-referral names the approval it replaces
	}
	m.st.Held[h.ID] = h
	exp := envelope.FormatTS(h.Expires)
	m.notifyApps("approval.pending", approvalPendingBody(h, p, in), now)
	m.sendTo(p, "approval.waiting", strictjson.NewBuilder().String("approval_id", h.ID).String("request_id", in.ID).
		String("exp", exp).Bytes(), now)
	m.record(Activity{Kind: "approval.pending", DeviceID: p.ID, Ref: h.ID, Feed: true, Priority: "high"}, now)
	m.dirty = true
	return h.ID, ""
}

// answerHeld sends the held request's requester an error response.
func (m *Manager) answerHeld(h *HeldRequest, code string, now time.Time) {
	p := m.st.Devices[h.DeviceID]
	in, err := envelope.ParseInner(h.Inner, envelope.ModeSealed)
	if p == nil || err != nil {
		wipeInner(in)
		return
	}
	defer wipeInner(in) // a parsed copy: the answer is sealed from it at once
	m.respondError(p, in, m.heldKey(h, in), code, "", now)
}

// dropHeld deletes held request id from the state and wipes its stored
// inner (the request's plaintext, kept since it was held). Nothing reads a
// dropped request again: a state write that fails keeps the memory ahead,
// and a restart reads the stored state, not these bytes.
func (m *Manager) dropHeld(id string) {
	if h := m.st.Held[id]; h != nil {
		suite.Wipe(h.Inner)
	}
	delete(m.st.Held, id)
}

// heldKey is the key a held request's answer is cached under: its own, or
// for a volatile request (§8.2) none, and its id is forgotten so that a
// retransmission is executed again.
func (m *Manager) heldKey(h *HeldRequest, in *envelope.Inner) string {
	if te := m.registry[in.Type]; te != nil && te.spec.Volatile && te.spec.Request {
		delete(m.st.SeenInner, h.Key)
		return volatileKey
	}
	return h.Key
}

// hApprovalDecide: an app approves or denies a held request. An approved
// request is executed as its sender's, now, and answered to it.
func (m *Manager) hApprovalDecide(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	aid, err := str(o, "approval_id")
	if err != nil {
		return nil, err
	}
	approve, err := o.Bool("approve")
	if err != nil {
		return nil, errBadRequest
	}
	h := m.st.Held[aid]
	if h == nil || !s.now.Before(h.Expires) {
		return nil, errNotFound
	}
	delete(m.st.Held, aid)
	defer suite.Wipe(h.Inner) // dropped: wiped once it has been answered or run (dropHeld)
	m.dirty = true
	decided := func(referred bool) {
		b := strictjson.NewBuilder().String("kind", "approval.decided").String("approval_id", aid).Bool("approved", approve)
		if referred {
			b.Bool("referred", true)
		}
		m.notifyDevices("sync.event", b.Bytes(), s.peer.ID, s.now)
	}
	result := "denied"
	if !approve {
		decided(false)
		m.answerHeld(h, "denied", s.now)
		m.record(Activity{Kind: "approval.denied", DeviceID: h.DeviceID, Ref: aid, Audit: true}, s.now)
		return strictjson.NewBuilder().String("result", result).Bytes(), nil
	}
	// An approval whose request was referred again (§10.11, 0.85.3) sent
	// nothing: it is audited approval.referred, not approval.granted, and
	// the new approval names it (replaces).
	result = m.runHeld(ctx, h, s.now)
	decided(result == "referred")
	if result == "referred" {
		m.record(Activity{Kind: "approval.referred", DeviceID: h.DeviceID, Ref: aid, Audit: true}, s.now)
	} else {
		m.record(Activity{Kind: "approval.granted", DeviceID: h.DeviceID, Ref: aid, Audit: true}, s.now)
	}
	return strictjson.NewBuilder().String("result", result).Bytes(), nil
}

// runHeld executes an approved request as its sender and answers it. It
// returns "ok" or the error code sent.
func (m *Manager) runHeld(ctx context.Context, h *HeldRequest, now time.Time) string {
	p := m.st.Devices[h.DeviceID]
	in, err := envelope.ParseInner(h.Inner, envelope.ModeSealed)
	defer wipeInner(in) // a parsed copy: what outlives the run is a copy, as for a dispatched message
	if p == nil || p.State != PeerActive || err != nil {
		return "not_found"
	}
	code := ""
	te := m.registry[in.Type]
	key := m.heldKey(h, in)
	switch {
	case te == nil:
		code = "unsupported_type"
	case p.Kind == KindDesktop && !te.allows(KindDesktop):
		// The type became app-only while the request was held (a held
		// connection.invite.create from before the owner decision of
		// 2026-10-13, for instance): never run it for a desktop.
		code = "forbidden"
	case (p.Kind == KindDesktop || p.Kind == KindAgent) && m.appOnlyCore(in.Type, in.Body):
		// (0.95.0) A form that declines a connection request or withdraws
		// the member's own, held before it became the app's alone (an
		// agent's block.add{pending_id} its policy referred): never run.
		code = "forbidden"
	case !m.hasAccess(p, now):
		code = "session_required"
	case !m.credentialReady():
		code = "credential_required"
	case !m.gateMeasured(p, in, len(h.Inner)):
		// §7.5: what an approval starts goes through the gate anew.
		code = "limit"
		m.stateNoCache = true // §7.5: a refusal for room is answered from memory
	}
	s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), ctx: ctx, now: now, inner: in, approved: true}
	if p.Kind == KindAgent {
		s.heldNote = append(json.RawMessage(nil), h.Note...)
	}
	if code == "" && p.Kind == KindAgent && (te.spec.AgentPolicy || !te.allows(KindAgent)) && !m.agentCovered(s, te, in) {
		code = "forbidden" // no grant covers it any more (§6.8, §10.11)
	}
	if code != "" {
		var body json.RawMessage
		if code == "credential_required" && m.credentialExists() {
			body = json.RawMessage(NoHolderBody) // a credential without a live holder (§3.5.9, 0.52.0)
		}
		if code == "limit" {
			body = limitBody("storage", m.stateLimit(), -1)
		}
		m.respondErrorBody(p, in, key, code, "", body, now)
		return code
	}
	body, herr := te.handler.Handle(ctx, s, in)
	var he *HandlerError
	var ra *ReferAgainError
	switch {
	case herr == nil:
		m.respondCached(p, in, key, body, s.cacheBody, s.sentOnce, s.holdCall, now) // the handler's cached form too (CacheResponseAs)
		return "ok"
	case errors.As(herr, &ra) && p.Kind == KindAgent:
		// (§10.11, 0.85.3) Held again, the same request byte for byte,
		// under a new approval; this one was decided once and is gone.
		// Nothing is answered to the agent yet.
		volatile := te.spec.Volatile && te.spec.Request && in.Re == ""
		a := ra.Approval
		a.replaces = h.ID
		// Kept as approved, not re-encoded: no other copy is made.
		stored := append([]byte(nil), h.Inner...)
		_, code := m.holdAs(p, in, stored, h.Key, volatile, a, now)
		if code != "" {
			suite.Wipe(stored) // not held (the limit): nothing keeps it
			return code
		}
		return "referred"
	case errors.As(herr, &he):
		m.respondErrorBody(p, in, key, he.Code, he.Message, he.Body, now)
		return he.Code
	default:
		m.respondError(p, in, key, "internal", "", now)
		return "internal"
	}
}

// expireAccess drops expired access requests and answers expired held
// requests `approval_timeout` (housekeeping).
func (m *Manager) expireAccess(now time.Time) {
	for id, r := range m.st.AccessRequests {
		if !now.Before(r.Expires) {
			delete(m.st.AccessRequests, id)
			m.dirty = true
		}
	}
	for id, h := range m.st.Held {
		if !now.Before(h.Expires) {
			m.answerHeld(h, "approval_timeout", now)
			m.dropHeld(id)
			m.dirty = true
		}
	}
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.Access != nil && !now.Before(p.Access.Expires) {
			p.Access = nil
			m.dirty = true
		}
	}
}

// agentDecision consults the AgentPolicy feature (LEASH) for an agent's
// request of an owner type it is not listed for, or of an AgentPolicy
// type. Without one, or for an app-only type, the answer is AgentDeny.
func (m *Manager) agentDecision(s *Session, te *typeEntry, in *envelope.Inner) AgentDecision {
	if !te.spec.AgentPolicy && !te.allows(KindDesktop) {
		return AgentDeny // app-only types are never delegated
	}
	for _, f := range m.features {
		if pol, ok := f.(AgentPolicy); ok {
			return pol.AgentDecision(s, in.Type, in.Body)
		}
	}
	return AgentDeny
}

// agentCovered reports whether the LEASH policy still covers an agent's
// referred request that an app approved: AgentCoverage if the policy
// implements it (no rate counting), else its decision.
func (m *Manager) agentCovered(s *Session, te *typeEntry, in *envelope.Inner) bool {
	if !te.spec.AgentPolicy && !te.allows(KindDesktop) {
		return false
	}
	for _, f := range m.features {
		if c, ok := f.(AgentCoverage); ok {
			return c.AgentCovered(s, in.Type, in.Body)
		}
	}
	return m.agentDecision(s, te, in) != AgentDeny
}

// agentGrantor returns the feature that installs an agent's initial grants
// (LEASH), or nil.
func (m *Manager) agentGrantor() AgentGrantor {
	for _, f := range m.features {
		if g, ok := f.(AgentGrantor); ok {
			return g
		}
	}
	return nil
}
