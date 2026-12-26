package vault_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/features/messaging"
	"github.com/vettid/vettid-vault/vault"
)

// VAULT-MESSAGING 0.101.3 §8.3 "Each message's outcome", under two real
// vaults with the real messaging feature (card GC #33615).

const day = 24 * time.Hour

type extPair struct {
	*vault.OutcomePair
	msg [2]*messaging.Feature
}

func newExt(t *testing.T) *extPair {
	t.Helper()
	x := &extPair{}
	x.OutcomePair = vault.NewOutcomePair(t, func(s int) vault.Feature {
		x.msg[s] = messaging.New()
		return x.msg[s]
	})
	return x
}

// send sends text from side 0 and returns its message id.
func (x *extPair) send(t *testing.T, text string) string {
	t.Helper()
	var r struct {
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal(x.Send(t, 0, text), &r); err != nil || r.MessageID == "" {
		t.Fatalf("send: %v", err)
	}
	return r.MessageID
}

// out is side 0's stored message id.
func (x *extPair) out(t *testing.T, id string) messaging.Message {
	t.Helper()
	for _, m := range x.msg[0].Conversation(x.Conn(0)) {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no message %s", id)
	return messaging.Message{}
}

// shown is what side 0's app is shown for id (its outcome, "" if none).
func (x *extPair) shown(t *testing.T, id string) string {
	t.Helper()
	var r struct {
		Outcome string `json:"outcome"`
	}
	body := x.Request(t, 0, "message.get", `{"connection_id":"`+x.Conn(0)+`","message_id":"`+id+`"}`)
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("get: %v (%s)", err, body)
	}
	return r.Outcome
}

// A 4xx whose code is not the relay's (a proxy's own JSON) may have
// followed a stored copy: the message's end is not_confirmed. The relay's
// own refusal is not_delivered.
func TestExtProxy4xxCode(t *testing.T) {
	for _, c := range []struct {
		err  *relayclient.Error
		want string
	}{
		{&relayclient.Error{Status: 403, Code: "AccessDenied"}, vault.OutcomeNotConfirmed},
		{&relayclient.Error{Status: 400, Code: "bad_request"}, vault.OutcomeNotDelivered},
	} {
		t.Run(c.err.Code, func(t *testing.T) {
			x := newExt(t)
			x.FailDeposits(0, c.err)
			id := x.send(t, "hi")
			x.Release(0)
			if got := x.out(t, id).Outcome; got != c.want {
				t.Fatalf("stored %q, want %q", got, c.want)
			}
			if got := x.shown(t, id); got != c.want {
				t.Fatalf("shown %q", got)
			}
		})
	}
}

// A crash after the deposit's answer was lost: the load without a clean
// end sets the fact on the waiting message, so its later end is
// not_confirmed, not not_delivered.
func TestExtCrashSetsTheFact(t *testing.T) {
	x := newExt(t)
	x.FailDeposits(0, &relayclient.Error{Status: 429, Code: "rate_limited"})
	id := x.send(t, "hi")
	x.Release(0)
	if x.out(t, id).Tried {
		t.Fatal("setup: tried before the crash")
	}
	x.Crash(0)
	if !x.out(t, id).Tried {
		t.Fatal("the unclean load did not set the fact")
	}
	x.FailDeposits(0, &relayclient.Error{Status: 400, Code: "bad_request"})
	x.Release(0)
	if got := x.out(t, id).Outcome; got != vault.OutcomeNotConfirmed {
		t.Fatalf("stored %q after a crash", got)
	}
}

// After an unlock, a collect counts as complete only from DrainPointAfter
// on; then the message past its deadline shows not_confirmed, told once,
// and that survives a restart (its told mark saved and loaded).
func TestExtCompleteCollectAfterUnlock(t *testing.T) {
	x := newExt(t)
	id := x.send(t, "hi")
	x.Release(0) // deposited (201); side 1 never collects it
	if !x.out(t, id).Tried {
		t.Fatal("setup: not deposited")
	}
	x.LockFor(0, 17*day)
	x.Tick(0)
	if got := x.shown(t, id); got != "" {
		t.Fatalf("shown %q by a collect right after the unlock", got)
	}
	x.Advance(vault.DrainPointAfter + time.Minute)
	x.Tick(0)
	if got := x.shown(t, id); got != vault.OutcomeNotConfirmed {
		t.Fatalf("shown %q after a complete collect (%s)", got, x.Times(0))
	}
	n := x.Notices(0, vault.NoticeUnconfirmed)
	if n != 1 {
		t.Fatalf("%d notices", n)
	}
	x.Restart(0)
	x.Advance(vault.DrainPointAfter + time.Minute)
	x.Tick(0)
	if got := x.out(t, id); got.Told.IsZero() || x.Notices(0, vault.NoticeUnconfirmed) != n {
		t.Fatalf("after a restart: told %v, notices %d", got.Told, x.Notices(0, vault.NoticeUnconfirmed))
	}
}

// A receipt reaches the member's message through the real handler and the
// early path together: delivered, once.
func TestExtReceipt(t *testing.T) {
	x := newExt(t)
	id := x.send(t, "hi")
	x.Release(0)
	x.Settle()
	if m := x.out(t, id); !m.Delivered || m.Outcome != "" {
		t.Fatalf("after the receipt: %+v", m)
	}
}

// A vault only ever unlocked for a minute a week judges a message once it
// is 17 days past its deadline (at day 33), not before.
func TestExtShortUnlocks(t *testing.T) {
	x := newExt(t)
	id := x.send(t, "hi")
	x.Release(0) // deposited; side 1 never collects it
	for week := 1; week <= 5; week++ {
		x.LockFor(0, 7*day)
		x.Tick(0) // a minute's collect, right after the unlock
		want := ""
		if week*7 >= 16+17 {
			want = vault.OutcomeNotConfirmed
		}
		if got := x.shown(t, id); got != want {
			t.Fatalf("week %d: shown %q, want %q", week, got, want)
		}
	}
}

// A deadline moved by a 201 more than an hour after sent_at is stored and
// read back after a restart.
func TestExtDeadlineSaved(t *testing.T) {
	x := newExt(t)
	x.FailDeposits(0, &relayclient.Error{Status: 503})
	id := x.send(t, "hi")
	x.Release(0)
	x.FailDeposits(0, nil)
	x.Advance(2 * time.Hour)
	x.Release(0) // the 201, two hours after sent_at
	want := x.Now().Add(vault.ConfirmWindow)
	x.Restart(0)
	if got := x.out(t, id).Deadline; got.Sub(want).Abs() > time.Minute {
		t.Fatalf("deadline %v after a restart, want about %v", got, want)
	}
}
