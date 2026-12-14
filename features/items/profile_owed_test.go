package items_test

import (
	"context"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vault"
)

// owedEnv has person connections cA and cB, sent the shared profile (version 1).
func owedEnv(t *testing.T) (*env, *vault.Session) {
	t.Helper()
	e := newEnv(t)
	e.ok(e.call("app", "profile.set", `{"version":0,"name":"Al"}`))
	e.h.Reset()
	return e, vault.NewSession(context.Background(), e.h, vault.PeerInfo{}, e.clk.T, nil)
}

// batchEnds runs n batch ends and returns how many profile.update went to id in them.
func batchEnds(e *env, s *vault.Session, id string, n int) int {
	before := len(e.sentTo(id, "profile.update"))
	for range n {
		e.set.Items.BatchEnd(s)
	}
	return len(e.sentTo(id, "profile.update")) - before
}

// An epoch activation's update (ConnectionRotated) that fails while the connection's names already match is owed:
// the next batch end sends it, once.
func TestOwedAfterAFailedRotatedSend(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"] = true
	if !e.set.Items.ConnectionRotated(s, "cA") {
		t.Fatal("setup: the names already match, so it is reported told")
	}
	if n := len(e.sentTo("cA", "profile.update")); n != 0 {
		t.Fatalf("setup: %d sent while down", n)
	}
	e.h.DownConns["cA"] = false
	if n := batchEnds(e, s, "cA", 3); n != 1 {
		t.Fatalf("%d updates at three batch ends, want 1", n)
	}
}

// A failed send to a new connection (ConnectionAdded) is owed.
func TestOwedAfterAFailedAddedSend(t *testing.T) {
	e, s := owedEnv(t)
	e.h.AddConnection("cN")
	e.h.DownConns["cN"] = true
	e.set.Items.ConnectionAdded(s, "cN")
	e.h.DownConns["cN"] = false
	if n := batchEnds(e, s, "cN", 3); n != 1 {
		t.Fatalf("%d updates at three batch ends, want 1", n)
	}
}

// A failed send of a core change to every connection (sendAll) is owed to the one it failed to, with the new core;
// the one it reached is not sent it again.
func TestOwedAfterAFailedSendToAll(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"] = true
	e.h.FirstName = "Augusta"
	e.set.Items.ProfileCoreChanged(s)
	if len(e.sentTo("cB", "profile.update")) != 1 || len(e.sentTo("cA", "profile.update")) != 0 {
		t.Fatalf("setup: sent %v", e.h.Sent)
	}
	e.h.DownConns["cA"] = false
	if n := batchEnds(e, s, "cA", 3); n != 1 {
		t.Fatalf("%d updates to cA at three batch ends, want 1", n)
	}
	if n := batchEnds(e, s, "cB", 1); n != 0 {
		t.Fatalf("cB, which had it, was sent it again (%d)", n)
	}
	sent := e.sentTo("cA", "profile.update")
	if got := string(sent[len(sent)-1].Body); !strings.Contains(got, "Augusta") {
		t.Fatalf("the retry did not carry the new core: %s", got)
	}
}

// A send that is still failing at a batch end keeps it owed; the batch end after it comes back sends it.
func TestOwedKeptWhileTheSendFails(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"] = true
	e.set.Items.ConnectionRotated(s, "cA")
	if n := batchEnds(e, s, "cA", 2); n != 0 {
		t.Fatalf("%d went out while down", n)
	}
	e.h.DownConns["cA"] = false
	if n := batchEnds(e, s, "cA", 2); n != 1 {
		t.Fatalf("%d updates once up, want 1", n)
	}
}

// A later send that goes out by another way clears the mark: the batch end sends nothing more.
func TestOwedClearedByALaterSend(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"] = true
	e.set.Items.ConnectionRotated(s, "cA")
	e.h.DownConns["cA"] = false
	e.h.FirstName = "Augusta" // a core change, sent to every connection
	e.set.Items.ProfileCoreChanged(s)
	if n := len(e.sentTo("cA", "profile.update")); n != 1 {
		t.Fatalf("setup: %d updates to cA", n)
	}
	if n := batchEnds(e, s, "cA", 2); n != 0 {
		t.Fatalf("sent again at the batch ends (%d) after it went out", n)
	}
}

// A connection that is gone, or suspended on fork evidence, is never sent it, and its mark goes: it is not sent
// later either.
func TestOwedNotRetriedToAGoneOrForkSuspendedConnection(t *testing.T) {
	for _, how := range []string{"gone", "fork-suspended"} {
		t.Run(how, func(t *testing.T) {
			e, s := owedEnv(t)
			e.h.DownConns["cA"] = true
			e.set.Items.ConnectionRotated(s, "cA")
			e.h.DownConns["cA"] = false
			c := e.h.Conns["cA"]
			if how == "gone" {
				delete(e.h.Conns, "cA")
			} else {
				c.ForkSuspended = true
				e.h.Conns["cA"] = c
			}
			changed := e.h.Changed
			if n := batchEnds(e, s, "cA", 1); n != 0 {
				t.Fatalf("sent %d", n)
			}
			if e.h.Changed == changed {
				t.Fatal("the mark's removal was not written")
			}
			c.ForkSuspended = false
			e.h.Conns["cA"] = c // back (as the same id): the mark is gone
			if n := batchEnds(e, s, "cA", 1); n != 0 {
				t.Fatalf("sent %d after the mark went", n)
			}
		})
	}
}

// A connection whose rotation is pending, or not active, is skipped and stays owed: it is sent once it can be.
func TestOwedKeptWhileRotationPendingOrNotActive(t *testing.T) {
	for _, how := range []string{"rotation pending", "stale"} {
		t.Run(how, func(t *testing.T) {
			e, s := owedEnv(t)
			e.h.DownConns["cA"] = true
			e.set.Items.ConnectionRotated(s, "cA")
			e.h.DownConns["cA"] = false
			c := e.h.Conns["cA"]
			if how == "stale" {
				c.State = vault.PeerStale
			} else {
				c.RotationPending = true
			}
			e.h.Conns["cA"] = c
			if n := batchEnds(e, s, "cA", 2); n != 0 {
				t.Fatalf("sent %d while %s", n, how)
			}
			c.State, c.RotationPending = vault.PeerActive, false
			e.h.Conns["cA"] = c
			if n := batchEnds(e, s, "cA", 2); n != 1 {
				t.Fatalf("%d updates once it can be sent, want 1", n)
			}
		})
	}
}

// Marking and clearing are written (the mark is the feature's state).
func TestOwedMarkIsWritten(t *testing.T) {
	e, s := owedEnv(t)
	e.h.DownConns["cA"] = true
	changed := e.h.Changed
	e.set.Items.ConnectionRotated(s, "cA")
	if e.h.Changed == changed {
		t.Fatal("the mark was not written")
	}
	e.h.DownConns["cA"] = false
	changed = e.h.Changed
	e.set.Items.BatchEnd(s)
	if e.h.Changed == changed {
		t.Fatal("the mark's clearing was not written")
	}
}

// A service connection a core change failed to reach is owed its reduced profile; one the batch-end advertising
// pass reaches meanwhile is no longer owed.
func TestOwedServiceSendAndAdvertiseClears(t *testing.T) {
	for _, advertised := range []bool{false, true} {
		e, s := serviceEnv(t)
		e.set.Items.AppFeaturesChanged(s) // both services told the app's names
		e.h.DownConns["cC"] = true
		e.h.FirstName = "Augusta"
		e.set.Items.ProfileCoreChanged(s) // cB reached, cC owed
		e.h.DownConns["cC"] = false
		if advertised {
			e.h.AppFeatures = nil // a change of the app's names: the advertising pass reaches cC
			if !e.set.Items.AppFeaturesChanged(s) {
				t.Fatal("setup: the advertising pass did not reach cC")
			}
		}
		want := 1
		if advertised {
			want = 0
		}
		if n := batchEnds(e, s, "cC", 2); n != want {
			t.Fatalf("advertised %v: %d updates to cC at the batch ends, want %d", advertised, n, want)
		}
		if !advertised {
			sent := e.sentTo("cC", "profile.update")
			if b := string(sent[len(sent)-1].Body); !strings.Contains(b, `"contract"`) || !strings.Contains(b, "Augusta") {
				t.Fatalf("not the service's profile with the new core: %s", b)
			}
		}
	}
}
