package itemspec

import (
	"github.com/vettid/vettid-vault/vms/strictjson"
	"strings"
	"testing"
)

// §10.11 "Git transfers": the URL table, every row.
func TestGitURLVectors(t *testing.T) {
	long := func(n int) string {
		base := "https://h.example/"
		seg := strings.Repeat("a", 200)
		u := base + seg
		for len(u) < n {
			add := min(n-len(u)-1, 200)
			if add < 1 {
				u += "a"
				continue
			}
			u += "/" + strings.Repeat("b", add)
		}
		return u[:n]
	}
	u512 := long(512)
	for _, c := range []struct {
		url   string
		valid bool
	}{
		{"https://github.com/acme/site.git", true},
		{"https://git.example.com:8443/team/site", true},
		{"https://xn--bcher-kva.example/r", true},
		{"https://GitHub.com/acme/site.git", false},
		{"HTTPS://github.com/acme/site.git", false},
		{"https://github.com:443/acme/site.git", false},
		{"https://github.com:0443/acme/site.git", false},
		{"https://github.com/acme/site.git/", false},
		{"https://github.com/acme//site.git", false},
		{"https://github.com/acme/../site.git", false},
		{"https://user@github.com/acme/site.git", false},
		{"https://github.com/acme/site%2Egit", false},
		{"https://github.com/acme/site.git?x=1", false},
		{"https://192.0.2.7/r", false},
		{"https://127.1/r", false},
		{"https://2130706433/r", false},
		{"https://0x7f.0.0.1/r", false},
		{"https://[::1]/r", false},
		{"https://github.com./acme/site.git", false},
		{"http://github.com/acme/site.git", false},
		{"git@github.com:acme/site.git", false},
		{"https://github.com", false},
		{"https://h.example:1/r", true},
		{"https://h.example:65535/r", true},
		{"https://h.example:0/r", false},
		{"https://h.example:65536/r", false},
		{"https://h.example/" + strings.Repeat("a", 255), true},
		{"https://h.example/" + strings.Repeat("a", 256), false},
		{u512, true},
		{u512 + "c", false},
	} {
		if got := ValidGitURL(c.url); got != c.valid {
			t.Errorf("ValidGitURL(%.80q…) = %v, want %v", c.url, got, c.valid)
		}
	}
	if len(u512) != 512 || !strings.HasSuffix(u512, "b") {
		t.Fatalf("setup: %d bytes", len(u512))
	}
}

// §10.11 "Branch names": the vectors.
func TestGitBranchVectors(t *testing.T) {
	for _, b := range []string{"main", "agent/fix-1", "release/2.0", strings.Repeat("a", 200)} {
		if !ValidBranch(b) {
			t.Errorf("%q refused", b)
		}
	}
	for _, b := range []string{"-x", ".x", "a/.b", "a.", "a.lock", "a.lock/b", "a//b", "a..b", "a/", strings.Repeat("a", 201), "", "/a", "a b", "a*"} {
		if ValidBranch(b) {
			t.Errorf("%q taken as a branch", b)
		}
	}
	for _, p := range []string{"agent/*", "main"} {
		if !ValidBranchPattern(p) {
			t.Errorf("pattern %q refused", p)
		}
	}
	for _, p := range []string{"*", "a*", "a/*/b", "/*", "-a/*"} {
		if ValidBranchPattern(p) {
			t.Errorf("pattern %q taken", p)
		}
	}
	for _, c := range []struct {
		pattern, branch string
		match           bool
	}{
		{"agent/*", "agent/x", true},
		{"agent/*", "agent/a/b", true},
		{"agent/*", "agent", false},
		{"agent/*", "agents/x", false},
		{"main", "main", true},
		{"main", "main2", false},
	} {
		if got := BranchMatches(c.pattern, c.branch); got != c.match {
			t.Errorf("BranchMatches(%q, %q) = %v", c.pattern, c.branch, got)
		}
	}
}

// A git entry's user: 1-128 bytes of A-Z a-z 0-9 . _ - + @.
func TestGitUser(t *testing.T) {
	for _, u := range []string{"x-access-token", "a.b_c-d+e@f", strings.Repeat("u", 128)} {
		if !ValidGitUser(u) {
			t.Errorf("%q refused", u)
		}
	}
	for _, u := range []string{"", strings.Repeat("u", 129), "a b", "a:b", "a/b"} {
		if ValidGitUser(u) {
			t.Errorf("%q taken", u)
		}
	}
}

// §10.11 "Git transfers": item.run with git: argv only the program, how
// env with no name, no cwd, env, inputs or output; op, url and an exact
// branch valid. Each other form is bad_request.
func TestParseRunGit(t *testing.T) {
	base := `"field_id":"f1","program":"/usr/bin/git","sha256":"` + strings.Repeat("a", 64) + `"`
	git := `"git":{"op":"push","url":"https://github.com/acme/site.git","branch":"agent/fix-1"}`
	ok := `{` + base + `,"argv":["git"],"how":"env",` + git + `}`
	o, err := strictjson.ParseObject([]byte(ok))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRun(o)
	if err != nil || r.Git == nil || *r.Git != (RunGit{Op: "push", URL: "https://github.com/acme/site.git", Branch: "agent/fix-1"}) {
		t.Fatalf("valid: %v %+v", err, r)
	}
	for name, body := range map[string]string{
		"two argv":      `{` + base + `,"argv":["git","push"],"how":"env",` + git + `}`,
		"how stdin":     `{` + base + `,"argv":["git"],"how":"stdin",` + git + `}`,
		"a name":        `{` + base + `,"argv":["git"],"how":"env","name":"TOKEN",` + git + `}`,
		"a cwd":         `{` + base + `,"argv":["git"],"how":"env","cwd":"/home/a",` + git + `}`,
		"env":           `{` + base + `,"argv":["git"],"how":"env","env":{},` + git + `}`,
		"inputs":        `{` + base + `,"argv":["git"],"how":"env","inputs":[],` + git + `}`,
		"output":        `{` + base + `,"argv":["git"],"how":"env","output":{},` + git + `}`,
		"op":            `{` + base + `,"argv":["git"],"how":"env","git":{"op":"clone","url":"https://github.com/acme/site.git","branch":"main"}}`,
		"url":           `{` + base + `,"argv":["git"],"how":"env","git":{"op":"push","url":"http://github.com/acme/site.git","branch":"main"}}`,
		"pattern":       `{` + base + `,"argv":["git"],"how":"env","git":{"op":"push","url":"https://github.com/acme/site.git","branch":"agent/*"}}`,
		"missing field": `{` + base + `,"argv":["git"],"how":"env","git":{"op":"push","url":"https://github.com/acme/site.git"}}`,
		"not an object": `{` + base + `,"argv":["git"],"how":"env","git":"push"}`,
	} {
		o, err := strictjson.ParseObject([]byte(body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := ParseRun(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
