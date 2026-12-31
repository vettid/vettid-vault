package leash

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

const xferURL = "https://github.com/acme/site.git"

// xferBody is an item.run with a git transfer.
func xferBody(item, sha, op, branch string) string {
	return `{"op":"item.run","item_id":"` + item + `","field_id":"f1","program":"/usr/bin/git","sha256":"` + sha +
		`","argv":["git"],"how":"env","git":{"op":"` + op + `","url":"` + xferURL + `","branch":"` + branch + `"}}`
}

func pinnedGit(pins ...itemspec.GitPin) itemspec.Program {
	return itemspec.Program{Program: "/usr/bin/git", SHA256: shaA, Path: "/usr/bin/git", Env: []string{}, Git: pins}
}

// §10.11 "Git transfers" (0.101.16), off: a transfer is refused
// bad_request, counted with its cooldown, and a run of git asks as
// before (a pinned one with each false runs unasked).
func TestGitTransfersOff(t *testing.T) {
	r := newRig(t)
	r.rule(t, Auto, 0, 60, r.wifi)
	// Switched off again after use: a user and a pin stored, unused.
	stored := pinnedGit(itemspec.GitPin{Op: "push", URL: xferURL, Branch: "main"})
	stored.User = "bot"
	r.setRun(r.wifi, 1, false, stored)
	d, s := r.decideS(t0, xferBody(r.wifi, shaA, "push", "main"))
	if d != vault.AgentDeny || s.AgentRefusal() == nil || s.AgentRefusal().Code != "bad_request" || !r.h.HasActivity(KindRefused) {
		t.Fatalf("off: a transfer %v %+v", d, s.AgentRefusal())
	}
	if d, _ := r.decideS(t0.Add(2*time.Hour), runBody(r.wifi, "/usr/bin/git", shaA, "")); d != vault.AgentAllow {
		t.Fatalf("off: a pinned run of git asks: %v", d)
	}
	if res := featuretest.Call(r.f, r.h, t0.Add(2*time.Hour), vault.KindAgent, "agent.request", xferBody(r.wifi, shaA, "push", "main")); res.Code != "bad_request" {
		t.Fatalf("off: the handler took a transfer: %q", res.Code)
	}
	// The settings shown to an app carry neither the user nor the pins.
	if shown := string(r.stored(r.wifi).JSONGit(agent, r.wifi, r.f.gitTransfers)); strings.Contains(shown, `"git"`) || strings.Contains(shown, `"user"`) {
		t.Fatalf("off: shown %s", shown)
	}
}

// On: a run of a git entry without a transfer always asks; a first
// transfer is referred git_transfer and git_unrecorded, with git and the
// default user, and approving records its pin; the same transfer then
// runs unasked, its answer carrying git.
func TestGitTransferRecordedThenUnasked(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, pinnedGit())
	if d, _ := r.decideS(t0, runBody(r.wifi, "/usr/bin/git", shaA, "")); d != vault.AgentAsk {
		t.Fatalf("a run of git without a transfer: %v", d)
	}
	body := xferBody(r.wifi, shaA, "push", "agent/fix-1")
	d, s := r.decideS(t0.Add(time.Second), body)
	a := s.HeldApproval()
	if d != vault.AgentAsk || strings.Join(a.Flags, ",") != "git_transfer,git_unrecorded" || a.Git == nil ||
		*a.Git != (vault.ApprovalGit{Op: "push", URL: xferURL, Branch: "agent/fix-1", User: itemspec.DefaultGitUser}) {
		t.Fatalf("first transfer: %v %+v", d, a)
	}
	r.h.Reset()
	out, err := r.approved(t0.Add(time.Second), body, a.Note)
	if err != nil || !strings.Contains(string(out), `"git":{"op":"push","url":"`+xferURL+`","branch":"agent/fix-1","user":"x-access-token"}`) {
		t.Fatalf("approved: %s %v", out, err)
	}
	w := r.stored(r.wifi)
	if p := w.Run.Programs[0]; len(p.Git) != 1 || p.Git[0] != (itemspec.GitPin{Op: "push", URL: xferURL, Branch: "agent/fix-1"}) || w.Version != 2 ||
		!r.h.HasActivity("leash.item.changed") {
		t.Fatalf("pin not recorded: %+v v%d", w.Run.Programs[0], w.Version)
	}
	if d, _ := r.decideS(t0.Add(2*time.Second), body); d != vault.AgentAllow {
		t.Fatalf("the same transfer after its pin: %v", d)
	}
	res := featuretest.Call(r.f, r.h, t0.Add(2*time.Second), vault.KindAgent, "agent.request", body)
	if !res.OK() || !strings.Contains(string(res.Body), `"git":{`) {
		t.Fatalf("unasked: %q %s", res.Code, res.Body)
	}
	// Another branch, op or url: asked again.
	if d, _ := r.decideS(t0.Add(3*time.Second), xferBody(r.wifi, shaA, "push", "agent/fix-2")); d != vault.AgentAsk {
		t.Fatalf("another branch: %v", d)
	}
	if d, _ := r.decideS(t0.Add(4*time.Second), xferBody(r.wifi, shaA, "fetch", "agent/fix-1")); d != vault.AgentAsk {
		t.Fatalf("another op: %v", d)
	}
	// A pattern pin matches every branch under it.
	r.it.ways[[2]string{agent, r.wifi}].Run.Programs[0].Git = []itemspec.GitPin{{Op: "push", URL: xferURL, Branch: "agent/*"}}
	if d, _ := r.decideS(t0.Add(5*time.Second), xferBody(r.wifi, shaA, "push", "agent/a/b")); d != vault.AgentAllow {
		t.Fatalf("under a pattern: %v", d)
	}
}

// each true, or 16 pins: approving runs the transfer once and records
// nothing; neither shows git_unrecorded.
func TestGitTransferEachAndFullRecordNothing(t *testing.T) {
	for _, c := range []struct {
		name  string
		each  bool
		pins  int
		flags string
	}{
		{"each", true, 0, "git_transfer"},
		{"16 pins", false, itemspec.MaxGitPins, "git_transfer,git_pins_full"},
	} {
		r := newRig(t)
		r.f.SetGitTransfers(true)
		r.rule(t, Auto, 0, 60, r.wifi)
		var pins []itemspec.GitPin
		for i := range c.pins {
			pins = append(pins, itemspec.GitPin{Op: "fetch", URL: xferURL, Branch: fmt.Sprintf("b%d", i)})
		}
		r.setRun(r.wifi, 1, c.each, pinnedGit(pins...))
		body := xferBody(r.wifi, shaA, "push", "main")
		d, s := r.decideS(t0, body)
		if d != vault.AgentAsk || strings.Join(s.HeldApproval().Flags, ",") != c.flags {
			t.Fatalf("%s: %v %v", c.name, d, s.HeldApproval().Flags)
		}
		if out, err := r.approved(t0, body, s.HeldApproval().Note); err != nil || !strings.Contains(string(out), "hunter22") {
			t.Fatalf("%s: approved %v", c.name, err)
		}
		if w := r.stored(r.wifi); w.Version != 1 || len(w.Run.Programs[0].Git) != c.pins {
			t.Fatalf("%s: recorded: v%d %d pins", c.name, w.Version, len(w.Run.Programs[0].Git))
		}
	}
}

// Two first transfers waiting side by side (0.101.16): approved one after
// the other, both run and both pins are recorded; the program pin the
// first records is no change for the second.
func TestTwoWaitingTransfersBothRecorded(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, itemspec.Program{Program: "git", Env: []string{}})
	a, b := xferBody(r.wifi, shaA, "push", "agent/a"), xferBody(r.wifi, shaA, "fetch", "main")
	_, sa := r.decideS(t0, a)
	_, sb := r.decideS(t0, b)
	for _, s := range []*vault.Session{sa, sb} {
		if f := strings.Join(s.HeldApproval().Flags, ","); f != "program_unrecorded,git_transfer,git_unrecorded" {
			t.Fatalf("flags %s", f)
		}
	}
	if _, err := r.approved(t0, a, sa.HeldApproval().Note); err != nil {
		t.Fatal(err)
	}
	if _, err := r.approved(t0, b, sb.HeldApproval().Note); err != nil {
		t.Fatalf("the second, after the first recorded the program pin: %v", err)
	}
	p := r.stored(r.wifi).Run.Programs[0]
	if p.SHA256 != shaA || len(p.Git) != 2 {
		t.Fatalf("pins: %+v", p)
	}
}

// The entry's user changed while a transfer waited: referred again; a
// program pin approval for a git entry with pins shows git_pins and the
// list, and is referred again when the list changed meanwhile.
func TestGitUserAndPinsChangedWhileHeld(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, pinnedGit())
	body := xferBody(r.wifi, shaA, "push", "main")
	_, s := r.decideS(t0, body)
	r.it.ways[[2]string{agent, r.wifi}].Run.Programs[0].User = "bot"
	_, err := r.approved(t0, body, s.HeldApproval().Note)
	var ra *vault.ReferAgainError
	if !errors.As(err, &ra) || ra.Approval.Git == nil || ra.Approval.Git.User != "bot" {
		t.Fatalf("user changed: %v", err)
	}
	// git_pins on a program_changed approval.
	pin := itemspec.GitPin{Op: "push", URL: xferURL, Branch: "main"}
	r.setRun(r.wifi, 3, false, pinnedGit(pin))
	changed := runBody(r.wifi, "/usr/bin/git", shaB, "")
	_, s = r.decideS(t0.Add(time.Hour), changed)
	ap := s.HeldApproval()
	if !strings.Contains(strings.Join(ap.Flags, ","), "git_pins") || len(ap.GitPins) != 1 || ap.GitPins[0] != (vault.ApprovalGitPin{Op: "push", URL: xferURL, Branch: "main"}) {
		t.Fatalf("git_pins: %+v", ap)
	}
	r.it.ways[[2]string{agent, r.wifi}].Run.Programs[0].Git = nil // removed meanwhile
	_, err = r.approved(t0.Add(time.Hour), changed, ap.Note)
	if !errors.As(err, &ra) {
		t.Fatalf("pins changed: %v", err)
	}
	var n runNote
	if json.Unmarshal(ra.Approval.Note, &n) != nil {
		t.Fatal("note")
	}
}

// A transfer on an entry that is not git (or an unbound item) is
// bad_request at the decision, counted as refused.
func TestGitTransferOnlyOnAGitEntry(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, itemspec.Program{Program: "/usr/bin/gh", SHA256: shaA, Path: "/usr/bin/gh", Env: []string{}})
	body := strings.Replace(xferBody(r.wifi, shaA, "push", "main"), "/usr/bin/git", "/usr/bin/gh", 1)
	if d, s := r.decideS(t0, body); d != vault.AgentDeny || s.AgentRefusal() == nil || s.AgentRefusal().Code != "bad_request" {
		t.Fatalf("on gh: %v", d)
	}
	r.setRun(r.wifi, 2, false)
	if d, s := r.decideS(t0.Add(2*time.Hour), xferBody(r.wifi, shaA, "push", "main")); d != vault.AgentDeny || s.AgentRefusal() == nil || s.AgentRefusal().Code != "bad_request" {
		t.Fatalf("unbound: %v", d)
	}
}

// A transfer shown under each true (no git_unrecorded) and approved after
// each was turned off records nothing (0.101.16: only what the note showed).
func TestGitTransferRecordsOnlyWhatTheNoteShowed(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, true, pinnedGit())
	body := xferBody(r.wifi, shaA, "push", "main")
	_, s := r.decideS(t0, body)
	r.it.ways[[2]string{agent, r.wifi}].Run.Each = false
	if _, err := r.approved(t0, body, s.HeldApproval().Note); err != nil {
		t.Fatal(err)
	}
	if w := r.stored(r.wifi); w.Version != 1 || len(w.Run.Programs[0].Git) != 0 {
		t.Fatalf("recorded a pin the approval never showed: v%d %+v", w.Version, w.Run.Programs[0].Git)
	}
}

// (0.101.16, the lead's ruling (a)) A program pin recorded while transfers
// are off drops the entry's transfer pins: switched on again, the push
// asks with git_unrecorded. Off and on again without a git update keeps
// them. The user stays.
func TestGitPinsAcrossAnOffPeriod(t *testing.T) {
	pin := itemspec.GitPin{Op: "push", URL: xferURL, Branch: "main"}
	body := xferBody("", shaB, "push", "main")
	// Without an update: kept.
	r := newRig(t)
	r.rule(t, Auto, 0, 60, r.wifi)
	stored := pinnedGit(pin)
	stored.User = "bot"
	r.setRun(r.wifi, 1, false, stored)
	r.f.SetGitTransfers(true)
	if d, _ := r.decideS(t0, xferBody(r.wifi, shaA, "push", "main")); d != vault.AgentAllow {
		t.Fatalf("on, no update: %v", d)
	}
	// With one: off, a new git approved, on again.
	r.f.SetGitTransfers(false)
	update := runBody(r.wifi, "/usr/bin/git", shaB, "")
	d, s := r.decideS(t0.Add(time.Hour), update)
	if d != vault.AgentAsk || strings.Contains(strings.Join(s.HeldApproval().Flags, ","), "git_pins") {
		t.Fatalf("off, update: %v %v", d, s.HeldApproval().Flags)
	}
	if _, err := r.approved(t0.Add(time.Hour), update, s.HeldApproval().Note); err != nil {
		t.Fatal(err)
	}
	if p := r.stored(r.wifi).Run.Programs[0]; p.SHA256 != shaB || len(p.Git) != 0 || p.User != "bot" {
		t.Fatalf("off, the update approved: %+v", p)
	}
	r.f.SetGitTransfers(true)
	body = strings.Replace(body, `"item_id":""`, `"item_id":"`+r.wifi+`"`, 1)
	d, s = r.decideS(t0.Add(2*time.Hour), body)
	if d != vault.AgentAsk || strings.Join(s.HeldApproval().Flags, ",") != "git_transfer,git_unrecorded" {
		t.Fatalf("on again: %v %v", d, s.HeldApproval().Flags)
	}
}

// Review rows of §10.11's test list (0.101.16).
func TestGitTransferMoreRows(t *testing.T) {
	pin := itemspec.GitPin{Op: "push", URL: xferURL, Branch: "agent/*"}
	newOn := func(each bool, ps ...itemspec.Program) *rig {
		r := newRig(t)
		r.f.SetGitTransfers(true)
		r.rule(t, Auto, 0, 60, r.wifi)
		r.setRun(r.wifi, 1, each, ps...)
		return r
	}
	// A plain run of git still asks after a transfer was pinned.
	r := newOn(false, pinnedGit(pin))
	if d, _ := r.decideS(t0, runBody(r.wifi, "/usr/bin/git", shaA, "")); d != vault.AgentAsk {
		t.Fatalf("plain git after a pin: %v", d)
	}
	// A URL one byte off asks.
	if d, _ := r.decideS(t0.Add(time.Second), strings.Replace(xferBody(r.wifi, shaA, "push", "agent/x"), "site.git", "site.gix", 1)); d != vault.AgentAsk {
		t.Fatalf("one byte off: %v", d)
	}
	// The cached copy of a transfer's answer carries neither the value nor git.
	if c := string(runCached(r.wifi, "f1")); strings.Contains(c, "git") || strings.Contains(c, "value") {
		t.Fatalf("cached: %s", c)
	}
	// An ask rule refers the transfer; approving records nothing.
	ra := newRig(t)
	ra.f.SetGitTransfers(true)
	ra.rule(t, Ask, 0, 60, ra.wifi)
	ra.setRun(ra.wifi, 1, false, pinnedGit())
	body := xferBody(ra.wifi, shaA, "push", "main")
	d, s := ra.decideS(t0, body)
	if d != vault.AgentAsk || strings.Join(s.HeldApproval().Flags, ",") != "git_transfer" {
		t.Fatalf("ask rule: %v %v", d, s.HeldApproval().Flags)
	}
	if _, err := ra.approved(t0, body, s.HeldApproval().Note); err != nil || len(ra.stored(ra.wifi).Run.Programs[0].Git) != 0 {
		t.Fatalf("ask rule approved: %v %+v", err, ra.stored(ra.wifi).Run.Programs[0].Git)
	}
	// each turned on before the approval: runs once, records nothing.
	re := newOn(false, pinnedGit())
	body = xferBody(re.wifi, shaA, "push", "main")
	_, s = re.decideS(t0, body)
	re.it.ways[[2]string{agent, re.wifi}].Run.Each = true
	if _, err := re.approved(t0, body, s.HeldApproval().Note); err != nil || len(re.stored(re.wifi).Run.Programs[0].Git) != 0 {
		t.Fatalf("each turned on: %v", err)
	}
	// A transfer on a resting pin after a git update: program_changed and
	// git_pins, no git_unrecorded or git_pins_full; approving the new
	// version makes the pins apply again.
	rr := newOn(false, pinnedGit(pin))
	body = xferBody(rr.wifi, shaB, "push", "agent/x")
	d, s = rr.decideS(t0, body)
	if f := strings.Join(s.HeldApproval().Flags, ","); d != vault.AgentAsk || f != "program_changed,git_transfer,git_pins" {
		t.Fatalf("resting: %v %s", d, f)
	}
	if _, err := rr.approved(t0, body, s.HeldApproval().Note); err != nil {
		t.Fatal(err)
	}
	if d, _ := rr.decideS(t0.Add(time.Second), xferBody(rr.wifi, shaB, "push", "agent/y")); d != vault.AgentAllow {
		t.Fatalf("pins apply again: %v", d)
	}
	// Under each true: neither git_pins nor git_pins_full.
	rt := newOn(true, pinnedGit(pin))
	_, s = rt.decideS(t0, xferBody(rt.wifi, shaB, "push", "agent/x"))
	if f := strings.Join(s.HeldApproval().Flags, ","); f != "program_changed,git_transfer" {
		t.Fatalf("each true: %s", f)
	}
}

// The git_pins list changed while the approval waited, still not empty
// (a pattern narrowed): referred again with the new list.
func TestGitPinsListChangedWhileHeld(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, pinnedGit(itemspec.GitPin{Op: "push", URL: xferURL, Branch: "agent/*"}))
	changed := runBody(r.wifi, "/usr/bin/git", shaB, "")
	_, s := r.decideS(t0, changed)
	r.it.ways[[2]string{agent, r.wifi}].Run.Programs[0].Git = []itemspec.GitPin{{Op: "push", URL: xferURL, Branch: "agent/x"}}
	_, err := r.approved(t0, changed, s.HeldApproval().Note)
	var ra *vault.ReferAgainError
	if !errors.As(err, &ra) || len(ra.Approval.GitPins) != 1 || ra.Approval.GitPins[0].Branch != "agent/x" {
		t.Fatalf("list changed: %v", err)
	}
}

// leash.item.set: widening a pin to a pattern and changing the user need
// the unlock window (credential_locked outside it); a changed program
// drops the pins.
func TestItemSetGitWidenings(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, pinnedGit(itemspec.GitPin{Op: "push", URL: xferURL, Branch: "agent/fix-1"}))
	r.it.ways[[2]string{agent, r.wifi}].Run.Programs[0].User = "bot"
	set := func(extra string) featuretest.Result {
		return r.itemSet(`{"agent_id":"dev-agent","item_id":"` + r.wifi + `","version":1,"ways":["use","run"],"each":false,"run":{"each":false,"programs":[{"program":"/usr/bin/git","sha256":"` +
			shaA + `","path":"/usr/bin/git"` + extra + `}]}}`)
	}
	r.w.open = false
	for name, extra := range map[string]string{
		"widened": `,"user":"bot","git":[{"op":"push","url":"` + xferURL + `","branch":"agent/*"}]`,
		"user":    `,"user":"other","git":[{"op":"push","url":"` + xferURL + `","branch":"agent/fix-1"}]`,
	} {
		if res := set(extra); res.Code != "credential_locked" {
			t.Errorf("%s: %q %s", name, res.Code, res.Body)
		}
	}
	if res := set(`,"user":"bot"`); !res.OK() || len(r.stored(r.wifi).Run.Programs[0].Git) != 0 {
		t.Fatalf("removing the pin (a narrowing): %q %s", res.Code, res.Body)
	}
}

// An ask rule added while a first transfer waited (shown git_unrecorded):
// approving runs it once and records nothing.
func TestGitAskRuleAddedWhileHeldRecordsNothing(t *testing.T) {
	r := newRig(t)
	r.f.SetGitTransfers(true)
	r.rule(t, Auto, 0, 60, r.wifi)
	r.setRun(r.wifi, 1, false, pinnedGit())
	body := xferBody(r.wifi, shaA, "push", "main")
	_, s := r.decideS(t0, body)
	if f := strings.Join(s.HeldApproval().Flags, ","); f != "git_transfer,git_unrecorded" {
		t.Fatalf("setup: %s", f)
	}
	r.rule(t, Ask, 0, 60, r.wifi)
	if _, err := r.approved(t0, body, s.HeldApproval().Note); err != nil {
		t.Fatal(err)
	}
	if p := r.stored(r.wifi).Run.Programs[0]; len(p.Git) != 0 {
		t.Fatalf("recorded under an ask rule: %+v", p.Git)
	}
}
