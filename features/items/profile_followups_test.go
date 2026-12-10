package items_test

import (
	"context"
	"testing"

	"github.com/vettid/vettid-vault/vault"
)

// serviceEnv has cB and cC as service connections, the shared profile sent (version 1), and the member's app
// listing approval_document, so both services are owed an update.
func serviceEnv(t *testing.T) (*env, *vault.Session) {
	t.Helper()
	e := newEnv(t)
	e.h.AddConnection("cC")
	for _, id := range []string{"cB", "cC"} {
		c := e.h.Conns[id]
		c.PeerKind = "service"
		e.h.Conns[id] = c
	}
	e.ok(e.call("app", "profile.set", `{"version":0,"name":"Al"}`))
	e.h.AppFeatures = []string{"approval_document"}
	e.h.Reset()
	return e, vault.NewSession(context.Background(), e.h, vault.PeerInfo{}, e.clk.T, nil)
}

func coreMissing(e *env) int {
	n := 0
	for _, a := range e.h.Activities {
		if a.Kind == "profile.core_missing" {
			n++
		}
	}
	return n
}

// profile.core_missing is audited once per episode: not at every retry while the core is missing, again after the
// core came back and went missing anew.
func TestAdvertiseCoreMissingAuditedOncePerEpisode(t *testing.T) {
	e, s := serviceEnv(t)
	first, last := e.h.FirstName, e.h.LastName
	e.h.FirstName, e.h.LastName = "", ""
	for range 3 {
		if e.set.Items.AppFeaturesChanged(s) {
			t.Fatal("told with no core")
		}
	}
	if n := coreMissing(e); n != 1 {
		t.Fatalf("audited %d times in one episode", n)
	}
	e.h.FirstName, e.h.LastName = first, last
	if !e.set.Items.AppFeaturesChanged(s) {
		t.Fatal("not told once the core came back")
	}
	e.h.AppFeatures = nil // a change owed again
	e.h.FirstName, e.h.LastName = "", ""
	e.set.Items.AppFeaturesChanged(s)
	if n := coreMissing(e); n != 2 {
		t.Fatalf("a new episode audited %d in all, want 2", n)
	}
}

// A pass that told one service and failed another marks the state changed (the version and the names sent are
// the feature's state), and reports not everyone told.
func TestAdvertisePartialSuccessMarksTheStateChanged(t *testing.T) {
	e, s := serviceEnv(t)
	e.h.DownConns["cC"] = true
	changed := e.h.Changed
	if e.set.Items.AppFeaturesChanged(s) {
		t.Fatal("reported told with cC down")
	}
	if len(e.sentTo("cB", "profile.update")) != 1 || e.h.Changed != changed+1 {
		t.Fatalf("partial success: sent %v, changed %d", e.h.Sent, e.h.Changed-changed)
	}
}

// With no shared profile yet nothing is sent: the first update carries the names. Nothing changes and nobody is
// owed a retry.
func TestAdvertiseWithNoCoreYetSendsNothing(t *testing.T) {
	e := newEnv(t)
	c := e.h.Conns["cB"]
	c.PeerKind = "service"
	e.h.Conns["cB"] = c
	e.h.AppFeatures = []string{"approval_document"}
	s := vault.NewSession(context.Background(), e.h, vault.PeerInfo{}, e.clk.T, nil)
	if !e.set.Items.AppFeaturesChanged(s) || len(e.h.Sent) != 0 || e.h.Changed != 0 || coreMissing(e) != 0 {
		t.Fatalf("no core yet: sent %v, changed %d, audits %v", e.h.Sent, e.h.Changed, e.h.Activities)
	}
}

// A service suspended on fork evidence is never told (only a new invitation, which replaces it, ends that): it is
// not tried, and it keeps no retry going.
func TestAdvertiseSkipsAForkSuspendedService(t *testing.T) {
	e, s := serviceEnv(t)
	c := e.h.Conns["cC"]
	c.ForkSuspended = true
	e.h.Conns["cC"] = c
	e.h.DownConns["cC"] = true // as the vault: nothing is sent to it
	if !e.set.Items.AppFeaturesChanged(s) {
		t.Fatal("a fork-suspended service keeps the retry going")
	}
	if len(e.sentTo("cB", "profile.update")) != 1 || len(e.sentTo("cC", "profile.update")) != 0 {
		t.Fatalf("sent %v", e.h.Sent)
	}
}

// A service whose rotation was pending, skipped by the batch ends and counted told, gets its update when its epoch
// under the new ik is active; ConnectionRotated reports whether it now has its names, so that a failed send keeps
// the retry going.
func TestConnectionRotatedReportsWhetherTheNamesWentOut(t *testing.T) {
	e, s := serviceEnv(t)
	c := e.h.Conns["cB"]
	c.RotationPending = true
	e.h.Conns["cB"] = c
	if !e.set.Items.AppFeaturesChanged(s) || len(e.sentTo("cB", "profile.update")) != 0 {
		t.Fatalf("rotation pending: %v", e.h.Sent)
	}
	c.RotationPending = false
	e.h.Conns["cB"] = c
	e.h.DownConns["cB"] = true
	if e.set.Items.ConnectionRotated(s, "cB") {
		t.Fatal("reported told after a failed send")
	}
	e.h.DownConns["cB"] = false
	if !e.set.Items.AppFeaturesChanged(s) || len(e.sentTo("cB", "profile.update")) != 1 {
		t.Fatalf("the batch end's retry: %v", e.h.Sent)
	}
	if !e.set.Items.ConnectionRotated(s, "cB") {
		t.Fatal("reported not told once it has its names")
	}
	// The names match, but a new image's contract is due and its send fails: not told.
	e.set.Items.SetContract("9.9")
	e.h.DownConns["cB"] = true
	if e.set.Items.ConnectionRotated(s, "cB") {
		t.Fatal("reported told with the contract due after a failed send")
	}
	e.h.DownConns["cB"] = false
	if !e.set.Items.ConnectionRotated(s, "gone") {
		t.Fatal("a connection that is gone was reported not told: it would keep the retry going")
	}
}

// The send at the epoch's activation that goes out: reported told, with that one send and no retry before it.
func TestConnectionRotatedToldWhenItsSendGoesOut(t *testing.T) {
	e, s := serviceEnv(t)
	c := e.h.Conns["cB"]
	c.RotationPending = true
	e.h.Conns["cB"] = c
	e.set.Items.AppFeaturesChanged(s) // cB skipped, cC told
	c.RotationPending = false
	e.h.Conns["cB"] = c
	e.h.Reset()
	if !e.set.Items.ConnectionRotated(s, "cB") || len(e.sentTo("cB", "profile.update")) != 1 {
		t.Fatalf("activation: %v", e.h.Sent)
	}
}

// The activation that finds the core changed (syncCore, which sends to every connection): a service it could not
// reach is reported not told, one it reached told.
func TestConnectionRotatedAfterACoreChange(t *testing.T) {
	for _, down := range []bool{true, false} {
		e, s := serviceEnv(t)
		e.h.FirstName = "Augusta" // the core differs from the one last sent
		e.h.DownConns["cB"] = down
		if got := e.set.Items.ConnectionRotated(s, "cB"); got == down {
			t.Fatalf("down %v: reported told %v (sent %v)", down, got, e.h.Sent)
		}
		if n := len(e.sentTo("cC", "profile.update")); n != 1 {
			t.Fatalf("down %v: the other service got %d updates", down, n)
		}
	}
}
