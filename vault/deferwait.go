package vault

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// A request answered after a short wait without the vault's lock (VAULT-MESSAGING §10.10 "Never waiting, almost":
// call.start may wait up to 2 s for the TURN pool's request in flight). The handler starts the wait with DeferWait
// and returns ErrDeferred; once the wait ends (wait closed, or bound passed), the vault takes its lock again,
// checks the request's device as dispatch does, runs the continuation as the handler and answers with what it
// returns. A retransmission meanwhile is a seen request with no answer yet, and is dropped (§8.2).

// WaitCall continues a deferred request: it runs with the vault's lock held, like a handler, and returns the
// response body or an error response. It may use the session's CacheResponseAs forms.
type WaitCall func(s *Session) (json.RawMessage, error)

// WaitEnded runs with the vault's lock held once the wait has ended, on every path (before the continuation, or
// instead of it when the request is refused, the device is gone or the vault locked): the handler's books on the
// request are closed there.
type WaitEnded func()

// WaitHost is implemented by the Host of the Manager's sessions (and by the test host).
type WaitHost interface {
	// DeferWait starts the wait for the request being handled and returns at once; the handler returns
	// ErrDeferred. ErrNoWait: the request cannot wait here (go on without waiting).
	DeferWait(s *Session, wait <-chan struct{}, bound time.Duration, call WaitCall, ended WaitEnded) error
}

// ErrNoWait from DeferWait: the request cannot be answered later here; the handler goes on without waiting.
var ErrNoWait = errors.New("vault: no wait here")

// DeferWait answers the request being handled after wait is closed or bound has passed, whichever comes first,
// with the result of call; ended runs first, on every path, once the wait has ended. The handler returns
// ErrDeferred when it returns nil. At most one wait per device: a second request from the device while one waits
// is refused busy. Only a durable request whose answer is cached waits: a volatile or ephemeral one gets ErrNoWait.
func (s *Session) DeferWait(wait <-chan struct{}, bound time.Duration, call WaitCall, ended WaitEnded) error {
	h, ok := s.host.(WaitHost)
	if !ok || s.inner == nil {
		return ErrNoWait
	}
	return h.DeferWait(s, wait, bound, call, ended)
}

// stopping reports whether Run has been cancelled or has returned (m.mu held): a deferred request then answers
// nothing, as for a lock. False before Run starts.
func (m *Manager) stopping() bool { return m.runCtx != nil && m.runCtx.Err() != nil }

func (h managerHost) DeferWait(s *Session, wait <-chan struct{}, bound time.Duration, call WaitCall, ended WaitEnded) error {
	m := h.m
	if s.peer == nil || s.inner == nil || s.inner.Re != "" || s.approved {
		return ErrNoWait
	}
	if te := m.registry[s.inner.Type]; te == nil || !te.spec.Request || te.spec.Volatile || te.spec.Ephemeral {
		return ErrNoWait
	}
	p, req := s.peer, *s.inner
	req.Body = nil // the wait outlives the request's handling, which wipes the body
	// The same request again (should it be handled twice) reuses the wait running.
	if cur, ok := m.waitBusy[p.ID]; ok {
		if cur == req.ID {
			return nil
		}
		return NewError("busy", "")
	}
	if m.waitBusy == nil {
		m.waitBusy = map[string]string{}
	}
	m.waitBusy[p.ID] = req.ID
	pid, rkey := p.ID, p.ID+"|"+req.ID
	m.Go(func() { m.runWait(pid, req, rkey, wait, bound, call, ended) })
	return nil
}

// runWait waits without the vault's lock, then takes it to run the continuation and answer. A vault locked
// meanwhile answers nothing (this Manager's opening has ended), nor does one stopping (Run cancelled or returned)
// or one whose device is gone.
func (m *Manager) runWait(deviceID string, req envelope.Inner, rkey string, wait <-chan struct{}, bound time.Duration,
	call WaitCall, ended WaitEnded) {
	t := time.NewTimer(bound)
	select {
	case <-wait:
	case <-t.C:
	}
	t.Stop()
	m.mu.Lock()
	defer m.unlockOnPanic()
	if h := m.opt.Hooks.WaitEnded; h != nil {
		defer h(deviceID, req.ID)
	}
	if m.waitBusy[deviceID] == req.ID {
		delete(m.waitBusy, deviceID)
	}
	if ended != nil {
		ended()
	}
	if m.locked || m.st == nil || m.stopping() {
		return
	}
	p := m.st.Devices[deviceID]
	if p == nil || p.State != PeerActive {
		return
	}
	now := m.now()
	ctx := context.Background()
	// The credential, recovery and the hold are checked again as dispatch does, and the device's access session:
	// any may have changed during the wait.
	code := m.ownerFetchRefusal(p, req.Type)
	if code == "" && !accessExempt[req.Type] && !m.hasAccess(p, now) {
		code = "session_required"
	}
	if code != "" {
		m.respondErrorBody(p, &req, rkey, code, "", m.refusalBody(code), now)
	} else {
		s := &Session{m: m, peer: p, host: managerHost{m}, from: info(p), ctx: ctx, now: now, inner: &req}
		body, herr := call(s)
		var he *HandlerError
		switch {
		case herr == nil:
			m.respondCached(p, &req, rkey, body, s.cacheBody, s.sentOnce, s.holdCall, now)
		case errors.As(herr, &he):
			m.respondErrorBody(p, &req, rkey, he.Code, he.Message, he.Body, now)
		default:
			m.respondError(p, &req, rkey, "internal", "", now)
		}
	}
	m.dirty = true
	_ = m.flushIfDirty(ctx)
	m.drainOutbox(ctx)
}
