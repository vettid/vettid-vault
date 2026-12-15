package items_test

import (
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/features/items"
	"github.com/vettid/vettid-vault/vault"
)

// The feature resends owed updates at the batch ends.
var _ vault.BatchEndObserver = (*items.Feature)(nil)

// owes reports whether the feature's saved state marks connection id owed.
func owes(t *testing.T, e *env, id string) bool {
	t.Helper()
	raw, err := e.set.Items.Save()
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	i := strings.Index(s, `"owed":{`)
	if i < 0 {
		return false
	}
	j := strings.Index(s[i:], "}")
	return strings.Contains(s[i:i+j], `"`+id+`":true`)
}

// markOwed makes the next send to id fail, so that it is owed.
func markOwed(t *testing.T, e *env, s *vault.Session, id string) {
	t.Helper()
	e.h.DownConns[id] = true
	e.set.Items.ConnectionRotated(s, id)
	e.h.DownConns[id] = false
	if !owes(t, e, id) {
		t.Fatalf("setup: %s not owed", id)
	}
}

// A removed connection's mark goes with its record (ConnectionRemoved). A new invitation gets a new id, so this is a
// guard: nothing owed is left behind under an id that is gone.
func TestOwedMarkGoesWithTheConnection(t *testing.T) {
	e, s := owedEnv(t)
	markOwed(t, e, s, "cA")
	e.set.Items.ConnectionRemoved(s, "cA")
	if owes(t, e, "cA") {
		t.Fatal("the mark outlived the connection's removal")
	}
	if n := batchEnds(e, s, "cA", 1); n != 0 {
		t.Fatalf("sent %d to a connection removed while owed", n)
	}
}

// A gone or fork-suspended connection's mark goes at the batch end even while the core is incomplete (the names
// missing): it does not linger until the names come back.
func TestOwedMarkOfAGoneConnectionGoesWithoutTheCore(t *testing.T) {
	for _, how := range []string{"gone", "fork-suspended"} {
		t.Run(how, func(t *testing.T) {
			e, s := owedEnv(t)
			markOwed(t, e, s, "cA")
			if how == "gone" {
				delete(e.h.Conns, "cA")
			} else {
				c := e.h.Conns["cA"]
				c.ForkSuspended = true
				e.h.Conns["cA"] = c
			}
			e.h.FirstName = "" // no complete core: nothing can be sent
			batchEnds(e, s, "cA", 1)
			if owes(t, e, "cA") {
				t.Fatal("the mark lingered while the names were missing")
			}
		})
	}
}

// A connection suspended on a rotation conflict is skipped with its mark kept: once the conflict is resolved, the
// next batch end sends it.
func TestOwedKeptWhileConflictSuspended(t *testing.T) {
	e, s := owedEnv(t)
	markOwed(t, e, s, "cA")
	c := e.h.Conns["cA"]
	c.ConflictSuspended = true
	e.h.Conns["cA"] = c
	if n := batchEnds(e, s, "cA", 2); n != 0 || !owes(t, e, "cA") {
		t.Fatalf("sent %d while suspended on a conflict, or the mark went", n)
	}
	c.ConflictSuspended = false
	e.h.Conns["cA"] = c
	if n := batchEnds(e, s, "cA", 2); n != 1 {
		t.Fatalf("%d updates once resolved, want 1", n)
	}
}

// While the vault's deletion is pending (§12.5) the batch ends send no owed update, and the advertising pass sends
// nothing either (reporting nothing more owed); the marks stay.
func TestNothingSentWhileTheDeletionIsPending(t *testing.T) {
	e, s := owedEnv(t)
	markOwed(t, e, s, "cA")
	e.h.Deleting = true
	if n := batchEnds(e, s, "cA", 2); n != 0 || !owes(t, e, "cA") {
		t.Fatalf("sent %d while the deletion was pending, or the mark went", n)
	}
	c := e.h.Conns["cB"]
	c.PeerKind = "service" // untold of this image's features and contract
	e.h.Conns["cB"] = c
	before := len(e.h.Sent)
	if !e.set.Items.AppFeaturesChanged(s) || len(e.h.Sent) != before {
		t.Fatalf("the advertising pass sent %d while the deletion was pending", len(e.h.Sent)-before)
	}
	e.h.Deleting = false
	if n := batchEnds(e, s, "cA", 1); n != 1 {
		t.Fatalf("%d updates after the deletion was no longer pending, want 1", n)
	}
}

// Two connections owed at one batch end are each sent it once, with the same version.
func TestTwoOwedInOneBatchEnd(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"], e.h.DownConns["cB"] = true, true
	e.h.FirstName = "Augusta"
	e.set.Items.ProfileCoreChanged(s)
	e.h.DownConns["cA"], e.h.DownConns["cB"] = false, false
	e.set.Items.BatchEnd(s)
	a, b := e.sentTo("cA", "profile.update"), e.sentTo("cB", "profile.update")
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("sent %d to cA and %d to cB at one batch end, want 1 each", len(a), len(b))
	}
	if !strings.Contains(string(a[0].Body), `"version":2`) || !strings.Contains(string(b[0].Body), `"version":2`) {
		t.Fatalf("not both the current version: %s / %s", a[0].Body, b[0].Body)
	}
	if owes(t, e, "cA") || owes(t, e, "cB") {
		t.Fatal("a mark stayed after its update went out")
	}
}

// A failed send to a service connection (ConnectionAdded, ConnectionRotated) is owed, and the batch end sends the
// service its body (items [], its features and contract).
func TestOwedServiceSend(t *testing.T) {
	for _, how := range []string{"added", "rotated"} {
		t.Run(how, func(t *testing.T) {
			e, s := owedEnv(t)
			id := "cB"
			if how == "added" {
				id = "cS"
				e.h.AddConnection(id)
			}
			c := e.h.Conns[id]
			c.PeerKind = "service"
			e.h.Conns[id] = c
			e.h.DownConns[id] = true
			if how == "added" {
				e.set.Items.ConnectionAdded(s, id)
			} else {
				e.set.Items.ConnectionRotated(s, id)
			}
			e.h.DownConns[id] = false
			if !owes(t, e, id) {
				t.Fatal("a failed send to a service was not owed")
			}
			if n := batchEnds(e, s, id, 3); n != 1 {
				t.Fatalf("%d updates at three batch ends, want 1", n)
			}
			sent := e.sentTo(id, "profile.update")
			if b := string(sent[len(sent)-1].Body); !strings.Contains(b, `"items":[]`) || !strings.Contains(b, `"contract":`) {
				t.Fatalf("not a service's body: %s", b)
			}
		})
	}
}

// A core that changed without ProfileCoreChanged is counted at the batch end (syncCore, a defence) and sent to every
// connection.
func TestBatchEndCountsAChangedCore(t *testing.T) {
	e, s := owedEnv(t)
	e.h.FirstName = "Augusta"
	e.set.Items.BatchEnd(s)
	for _, id := range []string{"cA", "cB"} {
		sent := e.sentTo(id, "profile.update")
		if len(sent) != 1 || !strings.Contains(string(sent[0].Body), "Augusta") {
			t.Fatalf("%s: %d updates with the changed core", id, len(sent))
		}
	}
}
