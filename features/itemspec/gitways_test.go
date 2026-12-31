package itemspec

import (
	"errors"
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/vms/strictjson"
)

func parseWaysGit(t *testing.T, body string, cur *ItemWays, on bool) (*ItemWays, error) {
	t.Helper()
	o, err := strictjson.ParseObject([]byte(body))
	if err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return ParseWaysGit(o, cur, on)
}

const gitURL = "https://github.com/acme/site.git"

// gitCur is an item bound to git with two recorded transfer pins and a
// user.
func gitCur() *ItemWays {
	return &ItemWays{Version: 3, Ways: []string{WayUse, WayRun}, Run: &RunWays{Each: false, Programs: []Program{{
		Program: "/usr/bin/git", SHA256: strings.Repeat("a", 64), Path: "/usr/bin/git", Env: []string{}, User: "bot",
		Git: []GitPin{{Op: GitPush, URL: gitURL, Branch: "agent/fix-1"}, {Op: GitFetch, URL: gitURL, Branch: "main"}},
	}}}}
}

func gitBody(programExtra string) string {
	return `{"ways":["use","run"],"run":{"programs":[{"program":"/usr/bin/git","sha256":"` + strings.Repeat("a", 64) +
		`","path":"/usr/bin/git"` + programExtra + `}],"each":false}}`
}

func refusedAt(t *testing.T, err error, member string) {
	t.Helper()
	var r *Refusal
	if !errors.As(err, &r) || r.Member != member {
		t.Fatalf("err %v, want a refusal at %s", err, member)
	}
}

// §10.11 "Git transfers" (0.101.16): the pins a member may send for a git
// entry, and which of them widen.
func TestGitPinsSent(t *testing.T) {
	cur := gitCur()
	// The same pins and user: kept, no widening.
	w, err := parseWaysGit(t, gitBody(`,"user":"bot","git":[{"op":"push","url":"`+gitURL+`","branch":"agent/fix-1"},{"op":"fetch","url":"`+gitURL+`","branch":"main"}]`), cur, true)
	if err != nil || len(w.Run.Programs[0].Git) != 2 || Widens(cur, w) {
		t.Fatalf("kept: %v %+v widens %v", err, w, Widens(cur, w))
	}
	// An exact branch widened to a pattern whose prefix it has: allowed, a widening.
	w, err = parseWaysGit(t, gitBody(`,"user":"bot","git":[{"op":"push","url":"`+gitURL+`","branch":"agent/*"}]`), cur, true)
	if err != nil || !Widens(cur, w) {
		t.Fatalf("widened to a pattern: %v, widens %v", err, w != nil && Widens(cur, w))
	}
	// A pin removed, and back to it narrowed: no widening.
	w, err = parseWaysGit(t, gitBody(`,"user":"bot","git":[{"op":"fetch","url":"`+gitURL+`","branch":"main"}]`), cur, true)
	if err != nil || Widens(cur, w) {
		t.Fatalf("a pin removed: %v, widens", err)
	}
	// A pattern narrowed to a branch under it.
	pat := gitCur()
	pat.Run.Programs[0].Git = []GitPin{{Op: GitPush, URL: gitURL, Branch: "agent/*"}}
	w, err = parseWaysGit(t, gitBody(`,"user":"bot","git":[{"op":"push","url":"`+gitURL+`","branch":"agent/x"}]`), pat, true)
	if err != nil || Widens(pat, w) {
		t.Fatalf("narrowed to a branch: %v", err)
	}
	for _, c := range []struct {
		name, extra, member string
		cur                 *ItemWays
	}{
		{"a pin added", `,"user":"bot","git":[{"op":"push","url":"` + gitURL + `","branch":"other"}]`, "run.programs[0].git[0]", cur},
		{"op changed", `,"user":"bot","git":[{"op":"fetch","url":"` + gitURL + `","branch":"agent/fix-1"}]`, "run.programs[0].git[0]", cur},
		{"url changed", `,"user":"bot","git":[{"op":"push","url":"https://github.com/acme/other","branch":"agent/fix-1"}]`, "run.programs[0].git[0]", cur},
		{"a prefix it does not have", `,"user":"bot","git":[{"op":"push","url":"` + gitURL + `","branch":"agent-1/*"}]`, "run.programs[0].git[0]", cur},
		{"pattern to pattern", `,"user":"bot","git":[{"op":"push","url":"` + gitURL + `","branch":"agent/x/*"}]`, "run.programs[0].git[0]", pat},
		{"two equal", `,"user":"bot","git":[{"op":"fetch","url":"` + gitURL + `","branch":"main"},{"op":"fetch","url":"` + gitURL + `","branch":"main"}]`, "run.programs[0].git[1]", cur},
		{"more than recorded", `,"user":"bot","git":[{"op":"push","url":"` + gitURL + `","branch":"agent/fix-1"},{"op":"push","url":"` + gitURL + `","branch":"agent/*"},{"op":"fetch","url":"` + gitURL + `","branch":"main"}]`, "run.programs[0].git", cur},
		{"a bad url", `,"user":"bot","git":[{"op":"push","url":"http://x.example/r","branch":"agent/fix-1"}]`, "run.programs[0].git[0].url", cur},
		{"a bad op", `,"user":"bot","git":[{"op":"clone","url":"` + gitURL + `","branch":"agent/fix-1"}]`, "run.programs[0].git[0].op", cur},
		{"a bad branch", `,"user":"bot","git":[{"op":"push","url":"` + gitURL + `","branch":"a*"}]`, "run.programs[0].git[0].branch", cur},
		{"a bad user", `,"user":"a b"`, "run.programs[0].user", cur},
	} {
		_, err := parseWaysGit(t, gitBody(c.extra), c.cur, true)
		if err == nil {
			t.Fatalf("%s: accepted", c.name)
		}
		refusedAt(t, err, c.member)
	}
}

// user and pins belong to git or git.exe only; git.cmd asks as git does
// but holds neither (0.101.16).
func TestGitMembersOnlyOnAGitEntry(t *testing.T) {
	for _, prog := range []string{"/usr/bin/git", "C:/Git/git.EXE", "GIT"} {
		if !GitTransferEntry(prog) {
			t.Errorf("%s not a git entry", prog)
		}
	}
	for _, prog := range []string{"/usr/bin/gh", "git.cmd", "/x/git.bat", "gitk"} {
		if GitTransferEntry(prog) {
			t.Errorf("%s taken as a git entry", prog)
		}
	}
	if !GitAsksEntry("git.cmd") || !GitAsksEntry("/usr/bin/git") || GitAsksEntry("gh") {
		t.Fatal("GitAsksEntry")
	}
	_, err := parseWaysGit(t, `{"ways":["use","run"],"run":{"programs":[{"program":"git.cmd","user":"bot"}],"each":false}}`, nil, true)
	refusedAt(t, err, "run.programs[0].user")
}

// user: set, changed and removed each widen.
func TestGitUserWidens(t *testing.T) {
	cur := gitCur()
	pins := `,"git":[{"op":"push","url":"` + gitURL + `","branch":"agent/fix-1"},{"op":"fetch","url":"` + gitURL + `","branch":"main"}]`
	for _, extra := range []string{`,"user":"other"` + pins, pins} {
		w, err := parseWaysGit(t, gitBody(extra), cur, true)
		if err != nil || !Widens(cur, w) {
			t.Fatalf("%s: %v, widens %v", extra, err, w != nil && Widens(cur, w))
		}
	}
}

// Transfers off (0.101.16): user and pins sent are refused; what is
// stored stays, unseen (not in the settings shown) and unused.
func TestGitOffKeepsWhatIsStoredUnseen(t *testing.T) {
	cur := gitCur()
	_, err := parseWaysGit(t, gitBody(`,"user":"bot"`), cur, false)
	refusedAt(t, err, "run.programs[0].user")
	_, err = parseWaysGit(t, gitBody(`,"git":[{"op":"fetch","url":"`+gitURL+`","branch":"main"}]`), cur, false)
	refusedAt(t, err, "run.programs[0].git")
	w, err := parseWaysGit(t, gitBody(``), cur, false)
	if err != nil {
		t.Fatal(err)
	}
	if p := w.Run.Programs[0]; p.User != "bot" || len(p.Git) != 2 || Widens(cur, w) {
		t.Fatalf("off: what was stored not kept as it was: %+v", p)
	}
	if shown := string(w.JSONGit("a", "i", false)); strings.Contains(shown, `"git"`) || strings.Contains(shown, `"user"`) {
		t.Fatalf("off: shown %s", shown)
	}
	if shown := string(w.JSONGit("a", "i", true)); !strings.Contains(shown, `"git":[`) || !strings.Contains(shown, `"user":"bot"`) {
		t.Fatalf("on: not shown %s", shown)
	}
	if strings.Contains(string(w.CatalogPrograms()), "git") && strings.Contains(string(w.CatalogPrograms()), `"user"`) {
		t.Fatal("the catalog carries the user")
	}
}
