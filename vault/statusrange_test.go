package vault

import (
	"errors"
	"fmt"
	"testing"

	"github.com/vettid/vettid-relay/relayclient"
)

// The vault's relay status checks take a 4xx as 400–499 and a 5xx as
// 500–599. A status of 600 or above, which no relay sends, is neither,
// nor is a status relayclient returned as an error for a Register answered
// with neither 200 nor 201 (a success status, or 0 for a status line of 000).

func TestStatusClasses(t *testing.T) {
	for _, c := range []struct {
		st             int
		client, server bool
	}{
		{0, false, false},
		{202, false, false},
		{399, false, false},
		{400, true, false},
		{429, true, false},
		{499, true, false},
		{500, false, true},
		{599, false, true},
		{600, false, false},
		{999, false, false},
	} {
		if got := clientStatus(c.st); got != c.client {
			t.Errorf("clientStatus(%d) = %v, want %v", c.st, got, c.client)
		}
		if got := serverStatus(c.st); got != c.server {
			t.Errorf("serverStatus(%d) = %v, want %v", c.st, got, c.server)
		}
	}
}

// statusCase is an error and the answer a check should give for it.
type statusCase struct {
	err  error
	want bool
}

func checkStatuses(t *testing.T, name string, f func(error) bool, cases []statusCase) {
	t.Helper()
	for _, c := range cases {
		if got := f(c.err); got != c.want {
			t.Errorf("%s(%v) = %v, want %v", name, c.err, got, c.want)
		}
	}
}

// transient: a transport error, a 5xx or a 429 rate limit is retried; a
// quota, a 4xx, a status of 600 or above and a success status are not.
func TestTransientStatusRange(t *testing.T) {
	checkStatuses(t, "transient", transient, []statusCase{
		{nil, false},
		{errors.New("connection reset"), true},
		{relayErr(0, "http_0"), false},
		{relayErr(202, "http_202"), false},
		{relayErr(429, "rate_limited"), true},
		{relayErr(429, CodeQuotaExceeded), false},
		{relayErr(499, "x"), false},
		{relayErr(500, "internal"), true},
		{fmt.Errorf("fetch: %w", relayErr(599, "http_599")), true},
		{relayErr(600, "internal"), false},
		{relayErr(999, "http_999"), false},
	})
}

// mayHaveStored and mayHaveBeenCarriedOut: only a 4xx is a refusal. A 5xx,
// no answer, a status of 600 or above and a success status may each have
// been carried out.
func TestCarriedOutStatusRange(t *testing.T) {
	cases := []statusCase{
		{errors.New("connection reset"), true},
		{relayErr(0, "http_0"), true},
		{relayErr(202, "http_202"), true},
		{relayErr(399, "http_399"), true},
		{relayErr(400, "bad_request"), false},
		{relayErr(429, "rate_limited"), false},
		{relayErr(499, "x"), false},
		{relayErr(500, "internal"), true},
		{relayErr(599, "http_599"), true},
		{relayErr(600, "internal"), true},
		{relayErr(999, "http_999"), true},
	}
	checkStatuses(t, "mayHaveStored", mayHaveStored, cases)
	checkStatuses(t, "mayHaveBeenCarriedOut", mayHaveBeenCarriedOut, cases)
	if !mayHaveStored(nil) {
		t.Error("an accepted deposit is not taken as stored")
	}
}

// definiteRefusal: a 4xx other than those a fresh request can pass; never
// a 5xx, a status of 600 or above, a success status or no answer.
func TestDefiniteRefusalStatusRange(t *testing.T) {
	checkStatuses(t, "definiteRefusal", definiteRefusal, []statusCase{
		{errors.New("connection reset"), false},
		{relayErr(0, "http_0"), false},
		{relayErr(202, "http_202"), false},
		{relayErr(399, "x"), false},
		{relayErr(400, "bad_request"), true},
		{relayErr(429, "rate_limited"), false},
		{relayErr(429, CodeQuotaExceeded), true},
		{relayErr(499, "x"), true},
		{relayErr(500, "x"), false},
		{relayErr(599, "x"), false},
		{relayErr(600, "x"), false},
		{relayErr(999, "x"), false},
	})
}

// rotationRefused (RK9, RK10) acts on a 4xx other than 429 only: the same
// token_revoked with any other status leaves the try running.
func TestRotationRefusedStatusRange(t *testing.T) {
	for _, c := range []struct {
		st   int
		want bool
	}{
		{0, false},
		{202, false},
		{399, false},
		{400, true},
		{429, false},
		{499, true},
		{500, false},
		{599, false},
		{600, false},
		{999, false},
	} {
		t.Run(fmt.Sprint(c.st), func(t *testing.T) {
			fx := inS1Fx(t)
			e := rcInit(t, fx, fx.connID(), oldKey0)
			fx.do(func(m *Manager) {
				if got := m.rotationRefused(e, relayErr(c.st, CodeTokenRevoked), m.now()); got != c.want {
					t.Fatalf("rotationRefused(%d) = %v, want %v", c.st, got, c.want)
				}
				if e.Done != c.want {
					t.Fatalf("status %d: the try ended %v, want %v", c.st, e.Done, c.want)
				}
			})
		})
	}
}

// The outbox's refused paths (a quota_exceeded deposit for the mailbox's
// quota, token_invalid, any other code) end a member deposit, told, for a
// 4xx other than 429 only: a 5xx or a status of 600 or above leaves it to
// be retried.
func TestOutboxRefusedStatusRange(t *testing.T) {
	for _, code := range []string{"x", CodeTokenInvalid, CodeQuotaExceeded} {
		for _, c := range []struct {
			st   int
			told bool
		}{
			{0, false},
			{202, false},
			{399, false},
			{400, true},
			{499, true},
			{500, false},
			{599, false},
			{600, false},
			{999, false},
		} {
			f := newR29Fx(t)
			f.longTokens()
			r := f.d[0].relay
			r.mu.Lock()
			re := &relayclient.Error{Status: c.st, Code: code}
			if code == CodeQuotaExceeded {
				re.Quota = relayclient.QuotaMailbox // not the token's: no refresh
			}
			r.failMailbox = map[string]error{f.m(1).st.Relay.Mailbox: re}
			r.mu.Unlock()
			var e *OutboxEntry
			f.do(0, func(m *Manager, p *Peer) {
				m.sendTo(p, "test.note", []byte(`{"n":"status"}`), f.clk)
				e = m.st.Outbox[len(m.st.Outbox)-1]
			})
			if told := f.auditedRef(0, "undelivered_refused", e.InnerID); told != c.told || e.Done != c.told {
				t.Errorf("%s %d: done %v, told %v, want %v", code, c.st, e.Done, told, c.told)
			}
		}
	}
}
