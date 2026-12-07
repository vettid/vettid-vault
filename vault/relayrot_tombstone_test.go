package vault

import (
	"context"
	"testing"
	"time"
)

// RELAY-PROTOCOL 0.13.0 §6.7 "Tombstones at rotation": a rotate answer that
// reports a tombstone time T for the successor's id. The vault mints no
// token for the new key until its clock reads T plus the skew, then mints
// every held token again with iat at or after T. The tests use the spec's
// 90 s (RELAY-PROTOCOL §6.1 "Field present"), not the constant.

const specSkew = 90 * time.Second

// honestMax is the latest tombstone time the vault reads, after its answer
// (RELAY-PROTOCOL 0.14.2's bound): its literal, not the constant.
const honestMax = 240 * time.Second

// ownIats are the iat of every standing and reconnect token the vault
// issued its recipients.
func ownIats(t *testing.T, fx *rotFx) map[string]time.Time {
	t.Helper()
	out := map[string]time.Time{}
	fx.do(func(m *Manager) {
		for id, r := range m.st.Relay.Recipients {
			for kind, s := range map[string]string{"standing": r.Standing, "reconnect": r.Reconnect} {
				if s == "" {
					continue
				}
				c, err := parseOwnToken(m, s)
				if err != nil {
					t.Fatalf("%s %s: %v", id, kind, err)
				}
				out[id+"/"+kind] = c.Iat
			}
		}
	})
	if len(out) == 0 {
		t.Fatal("no recipient tokens")
	}
	return out
}

// tombstoneFx stores a pending key whose first rotate got no answer, so
// that the rotate of the next batch, after two minutes, is the one tested.
func tombstoneFx(t *testing.T) (fx *rotFx, pmb, held string) {
	t.Helper()
	fx = newRotFx(t)
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Truncate(time.Second).Add(2 * time.Minute))
	return fx, fx.pendingMailbox(), fx.pending().Held["c1"].Standing
}

// The vettid-relay #29 case: the rotate removed the successor's old
// mailbox first, so T is about 90 s after it. The key is completed only
// once the vault's clock reads T plus the skew, and its tokens then all
// have iat at or after T, none of them the held ones minted before.
func TestRelayRotTombstoneWaitsThenMintsAfterIt(t *testing.T) {
	fx, pmb, held := tombstoneFx(t)
	at := fx.clk.Add(90 * time.Second)
	fx.w.notBefore = at
	fx.batch()
	if pr := fx.pending(); fx.mailbox() == pmb || pr == nil || !pr.TokensNotBefore.Equal(at) {
		t.Fatalf("completed before the tombstone's time, or not stored: %+v", pr)
	}
	fx.setClk(at.Add(specSkew - time.Second))
	fx.batch()
	if fx.mailbox() == pmb {
		t.Fatal("completed before the tombstone's time plus the skew")
	}
	fx.setClk(at.Add(specSkew))
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatalf("mailbox %s, want %s after the wait", fx.mailbox(), pmb)
	}
	fx.do(func(m *Manager) {
		if m.st.Relay.Recipients["c1"].Standing == held {
			t.Fatal("the held token, minted before the tombstone, was kept")
		}
	})
	for k, iat := range ownIats(t, fx) {
		if iat.Before(at) {
			t.Fatalf("%s: iat %v before the tombstone's time %v", k, iat, at)
		}
	}
}

// The wait is stored with the key: a restart inside it completes nothing
// until the wait is over, and the tokens then have iat at or after T.
func TestRelayRotTombstoneWaitSurvivesARestart(t *testing.T) {
	fx, pmb, _ := tombstoneFx(t)
	at := fx.clk.Add(honestMax) // its wait (to T + 90 s) past the 241 s of a mailbox made afresh
	fx.w.notBefore = at
	// The sooner retry alone, then a crash: no later write of the batch's
	// stores the time, only the attempt's own.
	fx.do(func(m *Manager) {
		m.relayKeyStep(context.Background(), false)
		// Under the vault's lock, so no batch of the collect loop writes in
		// between: the attempt wrote the wait itself, and retries after it.
		if m.dirty || !m.rk.next.Equal(at.Add(specSkew)) {
			t.Fatalf("dirty %v, retry at %v: want the wait written and the retry at %v", m.dirty, m.rk.next, at.Add(specSkew))
		}
	})
	fx.crash()
	if pr := fx.pending(); fx.mailbox() == pmb || pr == nil || !pr.TokensNotBefore.Equal(at) {
		t.Fatalf("the tombstone's time was not stored: %+v", pr)
	}
	fx.setClk(at.Add(specSkew - time.Second))
	fx.batch()
	if fx.mailbox() == pmb {
		t.Fatal("completed inside the wait after a restart")
	}
	fx.setClk(at.Add(specSkew))
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("not made current after the wait")
	}
	for k, iat := range ownIats(t, fx) {
		if iat.Before(at) {
			t.Fatalf("%s: iat %v before the tombstone's time %v", k, iat, at)
		}
	}
}

// A crash before the answer's write: the attempt's own mark waits
// freshMailboxWait, and the rotate it then repeats reports T again (at the
// bound, its wait runs past the mark's): nothing is minted before T
// plus the skew.
func TestRelayRotTombstoneAnswerLostAtACrashWaits(t *testing.T) {
	fx, pmb, _ := tombstoneFx(t)
	at := fx.clk.Add(honestMax)
	fx.w.notBefore = at
	fx.w.onRotate = func() { fx.fs.setFail(1 << 20) }                       // every write after the rotate fails
	fx.do(func(m *Manager) { m.relayKeyStep(context.Background(), false) }) // the sooner retry
	if pr := fx.pending(); pr == nil || !pr.TokensNotBefore.Equal(at) || fx.mailbox() == pmb {
		t.Fatalf("not waiting in memory: %+v", pr)
	}
	fx.w.onRotate = nil
	fx.fs.setFail(0)
	fx.crash()
	pr := fx.pending()
	if pr == nil || !pr.TokensNotBefore.IsZero() || pr.Unconfirmed.IsZero() {
		t.Fatalf("pending %+v: want the attempt's mark and no stored time", pr)
	}
	fx.setClk(pr.Unconfirmed.Add(freshMailboxWait))
	fx.batch()
	if pr := fx.pending(); fx.mailbox() == pmb || pr == nil || !pr.TokensNotBefore.Equal(at) {
		t.Fatalf("completed before the repeated rotate's tombstone time: %+v", pr)
	}
	fx.setClk(at.Add(specSkew))
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("not made current after the wait")
	}
	for k, iat := range ownIats(t, fx) {
		if iat.Before(at) {
			t.Fatalf("%s: iat %v before the tombstone's time %v", k, iat, at)
		}
	}
}

// An older tombstone, T already behind the vault's clock plus the skew:
// no wait, but the held tokens are minted again (theirs may be before T).
func TestRelayRotPastTombstoneMintsAgainWithoutWaiting(t *testing.T) {
	fx, pmb, held := tombstoneFx(t)
	at := fx.clk.Add(-time.Hour)
	fx.w.notBefore = at
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("an old tombstone made the key wait")
	}
	fx.do(func(m *Manager) {
		if m.st.Relay.Recipients["c1"].Standing == held {
			t.Fatal("the held token was kept under a reported tombstone")
		}
	})
}

// An answer without a tombstone (no marker, or the marker without the
// field: a relay before 0.13.0, or none held) is as before: completed at
// once, the held tokens kept.
func TestRelayRotNoTombstoneAsBefore(t *testing.T) {
	fx, pmb, held := tombstoneFx(t)
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("not made current at once")
	}
	fx.do(func(m *Manager) {
		if m.st.Relay.Pending != nil || m.st.Relay.Recipients["c1"].Standing != held {
			t.Fatal("the held token was not the one delivered")
		}
	})
}

// A 201 after the rotate (the successor made afresh) with a tombstone time
// later than its 241 s: the key waits for the later, and its sooner retry
// is scheduled for it.
func TestRelayRotCreatedAndTombstoneWaitForTheLater(t *testing.T) {
	fx, pmb, _ := tombstoneFx(t)
	at := fx.clk.Add(honestMax)
	fx.w.notBefore = at
	fx.w.onRotate = func() {
		fx.w.mu.Lock()
		delete(fx.w.live, pmb) // gone again before the registration: a 201
		fx.w.mu.Unlock()
	}
	fx.do(func(m *Manager) {
		m.relayKeyStep(context.Background(), false)
		if pr := m.st.Relay.Pending; pr == nil || pr.Created.IsZero() || !m.rk.next.Equal(at.Add(specSkew)) {
			t.Fatalf("retry at %v, want %v (pending %+v)", m.rk.next, at.Add(specSkew), pr)
		}
	})
	fx.w.onRotate = nil
	fx.setClk(fx.pending().Created.Add(freshMailboxWait))
	fx.batch()
	if fx.mailbox() == pmb {
		t.Fatal("completed after the 241 s, before the tombstone's time plus the skew")
	}
	fx.setClk(at.Add(specSkew))
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("not made current after the wait")
	}
}

// T first reported in this answer, its wait over while the call ran (the
// relay client's retries): the tokens are judged and minted by the clock
// after the answer, so every iat is at or after T.
func TestRelayRotTombstoneJudgedByTheClockAfterTheAnswer(t *testing.T) {
	fx, pmb, _ := tombstoneFx(t)
	start := fx.clk
	at := start.Add(-50 * time.Second)
	fx.w.notBefore = at
	fx.w.onRotate = func() { fx.setClk(start.Add(45 * time.Second)) } // the call takes 45 s
	fx.batch()
	fx.w.onRotate = nil
	if fx.mailbox() != pmb {
		t.Fatal("not made current: the wait was over when the answer came")
	}
	for k, iat := range ownIats(t, fx) {
		if iat.Before(at) {
			t.Fatalf("%s: iat %v before the tombstone's time %v", k, iat, at)
		}
	}
}

// A key in the refused state gets its one attempt at an unlock; the rotate
// succeeds and reports a tombstone whose wait runs: the refused state ends
// (the relay has the mailbox), and a sooner retry after the wait completes
// the key, with no unlock.
func TestRelayRotTombstoneEndsTheRefusedState(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(503, ""), relayErr(403, "forbidden")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Truncate(time.Second).Add(2 * time.Minute))
	fx.batch()
	pmb := fx.pendingMailbox()
	if pr := fx.pending(); pr == nil || pr.Refused == "" {
		t.Fatal("not refused")
	}
	at := fx.clk.Add(honestMax)
	fx.w.notBefore = at
	fx.do(func(m *Manager) {
		m.rk.triedRefused = false
		m.relayKeyStep(context.Background(), true) // the unlock's one attempt
	})
	if pr := fx.pending(); pr == nil || pr.Refused != "" || !pr.TokensNotBefore.Equal(at) || fx.mailbox() == pmb {
		t.Fatalf("after the unlock's attempt: %+v", pr)
	}
	if st := fx.m.RelayKeyStatus(); st.PendingMailbox != pmb {
		t.Fatalf("status %+v", st)
	}
	fx.setClk(at.Add(specSkew))
	fx.batch()
	if fx.mailbox() != pmb {
		t.Fatal("not made current after the wait without an unlock")
	}
}

// A tombstone time no honest relay reports (later than the answer plus 240 s,
// RELAY-PROTOCOL 0.14.2): unreadable, so the no-report rule's 241 s wait from the
// answer, never stored, audited with the relay's value; the state is written
// throughout. A year-10000 time (which no state could be written with) and
// one a century out alike; at the bound itself, it is read.
func TestRelayRotTombstoneBeyondTheBoundIsUnreadable(t *testing.T) {
	for name, far := range map[string]func(time.Time) time.Time{
		"year 10000": func(time.Time) time.Time { return time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
		"a century":  func(now time.Time) time.Time { return now.AddDate(100, 0, 0) },
		"one second": func(now time.Time) time.Time { return now.Add(honestMax + time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			fx, pmb, _ := tombstoneFx(t)
			at := far(fx.clk)
			fx.w.notBefore = at
			answered := fx.clk
			fx.do(func(m *Manager) {
				n := len(m.st.Audit)
				m.relayKeyStep(context.Background(), false)
				pr := m.st.Relay.Pending
				if pr == nil || !pr.TokensNotBefore.IsZero() || !pr.Unconfirmed.Equal(answered) || m.dirty {
					t.Fatalf("not the no-report rule, or not written: %+v dirty %v", pr, m.dirty)
				}
				found := false
				for _, a := range m.st.Audit[n:] {
					found = found || a.Event == "relay_tombstone_unreadable" && a.Ref == at.UTC().Format(time.RFC3339Nano)
				}
				if !found {
					t.Fatal("not audited with the relay's value")
				}
			})
			fx.crash() // the state reads back
			fx.setClk(answered.Add(freshMailboxWait))
			fx.batch()
			if name == "one second" {
				// The rotate repeated after the wait reports it again, now
				// within its answer's bound: read, and waited for.
				if pr := fx.pending(); pr == nil || !pr.TokensNotBefore.Equal(at) {
					t.Fatalf("the repeat's time not read: %+v", pr)
				}
				fx.setClk(at.Add(specSkew))
				fx.batch()
			}
			if fx.mailbox() != pmb {
				pr := fx.pending()
				t.Fatalf("not made current after the 241 s: %+v (now %v)", pr, fx.clk)
			}
		})
	}
	// At the bound itself: read, and waited for.
	fx, pmb, _ := tombstoneFx(t)
	at := fx.clk.Add(honestMax)
	fx.w.notBefore = at
	fx.batch()
	if pr := fx.pending(); pr == nil || !pr.TokensNotBefore.Equal(at) || fx.mailbox() == pmb {
		t.Fatalf("a time at the bound not read: %+v", pr)
	}
}

// (RELAY-PROTOCOL 0.14.2) The bound judges the time as received, before it
// is rounded up: a T just within it, whose rounding goes past it, is read
// (and stored rounded); one just past it is unreadable, audited as received.
func TestRelayRotTombstoneBoundBeforeRounding(t *testing.T) {
	fx, pmb, _ := tombstoneFx(t)
	fx.setClk(fx.clk.Add(100 * time.Millisecond)) // the answer's clock A, a fraction past the second
	answered := fx.clk
	within := answered.Add(honestMax - 50*time.Millisecond) // A + 239.95 s: rounds up to A + 240.9 s
	fx.w.notBefore = within
	fx.batch()
	if pr := fx.pending(); pr == nil || !pr.TokensNotBefore.Equal(roundUpSecond(within)) || fx.mailbox() == pmb {
		t.Fatalf("a time within the bound as received was not read, rounded: %+v", pr)
	}

	fx2, _, _ := tombstoneFx(t)
	fx2.setClk(fx2.clk.Add(100 * time.Millisecond))
	past := fx2.clk.Add(honestMax + 50*time.Millisecond)
	fx2.w.notBefore = past
	fx2.do(func(m *Manager) {
		n := len(m.st.Audit)
		m.relayKeyStep(context.Background(), false)
		pr := m.st.Relay.Pending
		if pr == nil || !pr.TokensNotBefore.IsZero() || pr.Unconfirmed.IsZero() {
			t.Fatalf("a time past the bound as received was read: %+v", pr)
		}
		found := false
		for _, a := range m.st.Audit[n:] {
			found = found || a.Event == "relay_tombstone_unreadable" && a.Ref == past.UTC().Format(time.RFC3339Nano)
		}
		if !found {
			t.Fatal("not audited with the value as received")
		}
	})
}

// The tokens' backdate is within the skew the tombstone's wait allows for:
// a mint at T plus the skew has iat at or after T.
func TestTokenBackdateWithinTheTombstoneSkew(t *testing.T) {
	if tokenBackdate > tombstoneSkew {
		t.Fatalf("backdate %v over the skew %v", tokenBackdate, tombstoneSkew)
	}
}

// freshWaitEnd: the later of a mailbox made afresh's wait and T plus the
// skew.
func TestRelayRotFreshWaitEndTakesTheLater(t *testing.T) {
	t0 := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		pr   PendingRelay
		want time.Time
	}{
		{PendingRelay{}, time.Time{}},
		{PendingRelay{TokensNotBefore: t0}, t0.Add(specSkew)},
		{PendingRelay{Created: t0, TokensNotBefore: t0}, t0.Add(freshMailboxWait)},
		{PendingRelay{Created: t0, TokensNotBefore: t0.Add(time.Hour)}, t0.Add(time.Hour + specSkew)},
		{PendingRelay{Unconfirmed: t0, TokensNotBefore: t0.Add(time.Hour)}, t0.Add(time.Hour + specSkew)},
	} {
		if got := freshWaitEnd(&c.pr); !got.Equal(c.want) {
			t.Fatalf("%+v: %v, want %v", c.pr, got, c.want)
		}
	}
	if !mayBeFresh(&PendingRelay{TokensNotBefore: t0}, false) || mayBeFresh(&PendingRelay{}, false) {
		t.Fatal("mayBeFresh does not follow a reported tombstone")
	}
}
