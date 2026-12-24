package scripts

import (
	"crypto/sha256"
	"encoding/hex"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

var (
	// specHeading is a numbered heading of the spec: "### 3.4 Rotation".
	specHeading = regexp.MustCompile(`^#{2,6} (\d+(?:\.\d+)*)[ .]`)
	// specCite is a section citation: "§3.4.1", "§ 3.4.1" (a space or a
	// no-break space), or a range "§6.1-6.7" ("§6.1–6.7", "§6.1—6.7",
	// "§6.1–§6.7", "§6.1-7"), whose end is the second group. Not read: a
	// list without its own § ("§3.4, 3.5", "§3 and 4", "§3.4/3.5"), which
	// the code writes for versions ("§6.7, 0.10.5"); each section is cited
	// with its own §.
	specCite = regexp.MustCompile(`§[\s\x{00A0}]?(\d+(?:\.\d+)*)(?:[\s\x{00A0}]?[-–—][\s\x{00A0}]?§?[\s\x{00A0}]?(\d+(?:\.\d+)*))?`)
	// docName is another document, as comments name one before its
	// sections: a VettID document (RELAY-PROTOCOL, VAULT-HOST-PROTOCOL,
	// AGENT-PLAN: hyphenated capitals ending in a document word, so that
	// R29-K9, SHA-256 or UTF-8 are none), an RFC, or the Relay Protocol in
	// prose. VAULT-MESSAGING itself matches too: it names the spec checked.
	docName = regexp.MustCompile(`\b(?:(?:[A-Z][A-Z0-9]*-)+(?:PROTOCOL|PLAN|SERVICE|GATEWAY|RELEASES|SCALE|SCALING|CODES|CONTRACT|MESSAGING|LOCK|MIGRATION|SITE|UPDATES|ITEMS|INDEPENDENCE|CREDENTIAL|API|ACCOUNT|NOTES|COVERAGE)|RFC ?\d+|[Rr]elay [Pp]rotocol)\b`)
	// sentenceBreak ends a sentence, or a clause after a semicolon: a
	// document named before it does not own the sections after it ("RELAY-
	// PROTOCOL §4; see §3.6" cites VAULT-MESSAGING's §3.6).
	sentenceBreak = regexp.MustCompile(`\.\)?\s+(?:[A-Z(]|$)|;\)?\s+`)
	// leashDoc is the LEASH spec named right before a section ("LEASH
	// §3.5"); elsewhere LEASH is the feature, whose sections are
	// VAULT-MESSAGING's ("LEASH grants (§10.11)").
	leashDoc = regexp.MustCompile(`\bLEASH(?: \d+(?:\.\d+)*)? ?$`)
	// endsWithDoc is a comment line that ends with a document's name, whose
	// sections the next line goes on to cite.
	endsWithDoc = regexp.MustCompile(`(?:` + docName.String() + `)[\s,(]*$`)
)

// citeDoc is the document a § citation at c[at:] belongs to: the last one
// named before it on its line, within its sentence, or prev (named at the
// end of the line before) when none is; "" for VAULT-MESSAGING (the code
// cites it by default; vms/doc.go).
func citeDoc(c string, at int, prev string) string {
	before := c[:at]
	if b := sentenceBreak.FindAllStringIndex(before, -1); len(b) > 0 {
		before, prev = before[b[len(b)-1][1]-1:], ""
	}
	if docs := docName.FindAllString(before, -1); len(docs) > 0 {
		prev = docs[len(docs)-1]
	}
	if leashDoc.MatchString(before) {
		return "LEASH"
	}
	if prev == "VAULT-MESSAGING" {
		return ""
	}
	return prev
}

// citesIn returns the VAULT-MESSAGING sections a Go file's comments (// and
// /* */) and string literals cite, each section of a range included. A
// comment line ending with a document's name passes it to the next
// comment line (citeDoc); a string literal is read on its own.
func citesIn(src []byte) []string {
	var out []string
	add := func(text, prev string) {
		for _, m := range specCite.FindAllStringSubmatchIndex(text, -1) {
			if citeDoc(text, m[0], prev) != "" {
				continue
			}
			from := text[m[2]:m[3]]
			if m[4] < 0 {
				out = append(out, from)
				continue
			}
			out = append(out, expandRange(from, text[m[4]:m[5]])...)
		}
	}
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var sc scanner.Scanner
	// Errors are ignored: the file is Go that builds, and the scanner goes
	// on past one.
	sc.Init(file, src, nil, scanner.ScanComments)
	prev, prevLine := "", -1
	for {
		pos, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		line := file.Line(pos)
		switch tok {
		case token.COMMENT:
			if line != prevLine+1 {
				prev = ""
			}
			for i, l := range strings.Split(lit, "\n") {
				add(l, prev)
				prev = ""
				if m := endsWithDoc.FindStringSubmatch(l); m != nil {
					prev = docName.FindString(m[0])
				}
				prevLine = line + i
			}
		case token.STRING, token.CHAR:
			add(lit, "")
		}
	}
	return out
}

// expandRange is every section from from to to: "6.1", "6.7" gives 6.1 to
// 6.7; an end with fewer parts takes the start's ("6.1", "7" is 6.1 to
// 6.7). A range it cannot read gives its two ends.
func expandRange(from, to string) []string {
	f := strings.Split(from, ".")
	e := strings.Split(to, ".")
	if len(e) < len(f) {
		e = append(append([]string(nil), f[:len(f)-len(e)]...), e...)
	}
	if len(e) != len(f) || strings.Join(f[:len(f)-1], ".") != strings.Join(e[:len(e)-1], ".") {
		return []string{from, to}
	}
	a, err1 := strconv.Atoi(f[len(f)-1])
	b, err2 := strconv.Atoi(e[len(e)-1])
	if err1 != nil || err2 != nil || b < a || b-a > 50 {
		return []string{from, to}
	}
	pre := strings.Join(f[:len(f)-1], ".")
	var out []string
	for i := a; i <= b; i++ {
		if pre == "" {
			out = append(out, strconv.Itoa(i))
		} else {
			out = append(out, pre+"."+strconv.Itoa(i))
		}
	}
	return out
}

// specFile is the spec file VAULT_MESSAGING_SPEC names, and whether the
// check is required to run (VAULT_MESSAGING_REQUIRED set, by the jobs that
// fetch the spec), where its absence fails instead of skipping. CI alone
// does not require it: the test job runs `go test ./...` without the spec.
func specFile(getenv func(string) string) (path string, required bool) {
	return getenv("VAULT_MESSAGING_SPEC"), getenv("VAULT_MESSAGING_REQUIRED") != ""
}

// TestSpecFile: only VAULT_MESSAGING_REQUIRED makes a missing spec fail.
func TestSpecFile(t *testing.T) {
	for _, c := range []struct {
		env      map[string]string
		path     string
		required bool
	}{
		{map[string]string{"VAULT_MESSAGING_REQUIRED": "1"}, "", true},
		{map[string]string{"CI": "true"}, "", false},
		{map[string]string{"VAULT_MESSAGING_SPEC": "/x"}, "/x", false},
	} {
		if p, r := specFile(func(k string) string { return c.env[k] }); p != c.path || r != c.required {
			t.Errorf("%v: %q %v, want %q %v", c.env, p, r, c.path, c.required)
		}
	}
}

// minCites is fewer citations than the code has (3,142 at 0.100.29): fewer
// read means the scan is broken (no files, or a pattern that matches
// nothing), not that the code stopped citing.
const minCites = 2500

// readLock reads KEY=VALUE lines (comments with #).
func readLock(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			t.Fatalf("%s: %q is not KEY=VALUE", path, l)
		}
		out[k] = v
	}
	return out
}

// goCites returns, for each Go file git tracks under root, the
// VAULT-MESSAGING sections it cites (citesIn): "path §N".
func goCites(t *testing.T, root string) map[string]bool {
	t.Helper()
	ls, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.go").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	out := map[string]bool{}
	for _, rel := range strings.Split(strings.TrimRight(string(ls), "\x00"), "\x00") {
		if rel == "" || rel == "scripts/speccite_test.go" {
			// This file's cites are TestCitesIn's examples.
			continue
		}
		// Read, but two generated vector descriptions keep a "§16" after
		// another document's name (vms/vectors/releaser_gen.go,
		// appkey_gen.go): editing them would change the vectors, and their
		// §16 is filed under that document, so nothing fails.
		src, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range citesIn(src) {
			out[rel+" §"+c] = true
		}
	}
	return out
}

// Every VAULT-MESSAGING section a Go comment cites is a numbered heading of
// the spec at the commit scripts/vault-messaging.lock pins (the spec lives in
// vettid.org; docs/VAULT-MESSAGING.md points there). VAULT_MESSAGING_SPEC
// names the spec file, which CI fetches at that commit; the test checks its
// SHA-256 against the lock and skips without it. Citations already missing
// are listed in vault-messaging-cites.baseline: a new one fails, and one the
// baseline lists that is no longer missing is reported, to be taken out.
func TestVaultMessagingCitations(t *testing.T) {
	lock := readLock(t, "vault-messaging.lock")
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(lock["commit"]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(lock["sha256"]) {
		t.Fatalf("vault-messaging.lock: commit %q, sha256 %q", lock["commit"], lock["sha256"])
	}
	path, required := specFile(os.Getenv)
	if path == "" && required {
		t.Fatalf("VAULT_MESSAGING_SPEC unset with VAULT_MESSAGING_REQUIRED: the spec at %s was not fetched", lock["commit"])
	}
	if path == "" {
		t.Skipf("VAULT_MESSAGING_SPEC unset: fetch vettid.org's docs/VAULT-MESSAGING.md at %s (CI does)", lock["commit"])
	}
	spec, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// VAULT_MESSAGING_UNPINNED: a spec other than the pinned one (the
	// scheduled run against vettid.org's master, which shows a stale pin).
	if sum := sha256.Sum256(spec); os.Getenv("VAULT_MESSAGING_UNPINNED") == "" && hex.EncodeToString(sum[:]) != lock["sha256"] {
		t.Fatalf("%s: SHA-256 %x, the lock pins %s (commit %s)", path, sum, lock["sha256"], lock["commit"])
	}
	heads := map[string]bool{}
	for _, l := range strings.Split(string(spec), "\n") {
		if m := specHeading.FindStringSubmatch(l); m != nil {
			heads[m[1]] = true
		}
	}
	if len(heads) < 100 {
		t.Fatalf("%d numbered headings in the spec: not the spec", len(heads))
	}
	base := map[string]bool{}
	b, err := os.ReadFile("vault-messaging-cites.baseline")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			base[l] = true
		}
	}
	var missing, gone []string
	cited := goCites(t, "..")
	t.Logf("%d distinct (file, section) citations of VAULT-MESSAGING", len(cited))
	if len(cited) < minCites {
		t.Fatalf("%d citations read, fewer than %d: the scan is broken", len(cited), minCites)
	}
	for c := range cited {
		sec := c[strings.LastIndex(c, "§")+len("§"):]
		if !heads[sec] && !base[c] {
			missing = append(missing, c)
		}
	}
	for c := range base {
		sec := c[strings.LastIndex(c, "§")+len("§"):]
		if !cited[c] || heads[sec] {
			gone = append(gone, c)
		}
	}
	sort.Strings(missing)
	sort.Strings(gone)
	if len(missing) > 0 {
		t.Errorf("cited VAULT-MESSAGING sections the spec at %.12s does not have:\n%s", lock["commit"], strings.Join(missing, "\n"))
	}
	if len(gone) > 0 {
		// The baseline only shrinks: an entry left would let a new bad
		// citation of that section in that file pass.
		t.Errorf("in vault-messaging-cites.baseline but no longer cited and missing (take them out):\n%s", strings.Join(gone, "\n"))
	}
}

// TestCitesIn: what citesIn reads as VAULT-MESSAGING citations.
func TestCitesIn(t *testing.T) {
	for _, c := range []struct {
		name, src string
		want      []string
	}{
		{"line comment", "package p\n// see §3.4.1\n", []string{"3.4.1"}},
		{"with a space", "package p\n// see § 3.4\n", []string{"3.4"}},
		{"block comment", "package p\n/* first\n   then §6.2 */\n", []string{"6.2"}},
		{"string", "package p\nvar s = \"answered as in §8.6\"\n", []string{"8.6"}},
		{"raw string", "package p\nvar s = `§8.7`\n", []string{"8.7"}},
		{"// in a string is no comment", "package p\nvar u = \"https://x\" + \"y\" // §2.1\n", []string{"2.1"}},
		{"// in a string hides nothing", "package p\nvar u = \"https://x/§9\"\n", []string{"9"}},
		{"range", "package p\n// §6.1-6.3\n", []string{"6.1", "6.2", "6.3"}},
		{"range, short end", "package p\n// §6.1–3\n", []string{"6.1", "6.2", "6.3"}},
		{"another document", "package p\n// RELAY-PROTOCOL §5.2\n", nil},
		{"another document's range", "package p\n// RELAY-PROTOCOL §6.1-6.7\n", nil},
		{"carried to the next line", "package p\n// as RELAY-PROTOCOL\n// §6.10 says\n", nil},
		{"not past a code line", "package p\n// as RELAY-PROTOCOL\nvar x = 1\n// §6.10 says\n", []string{"6.10"}},
		{"not past a semicolon", "package p\n// RELAY-PROTOCOL §4; see §3.6\n", []string{"3.6"}},
		{"not past a sentence", "package p\n// RELAY-PROTOCOL §4. Then §3.6\n", []string{"3.6"}},
		{"§ right after a semicolon", "package p\n// RELAY-PROTOCOL §4.1; §3.6\n", []string{"3.6"}},
		{"§ right after a full stop", "package p\n// RELAY-PROTOCOL §4.1. §3.6\n", []string{"3.6"}},
		{"a version's dots are no full stop", "package p\n// RELAY-PROTOCOL 0.14.0 §6.9.1\n", nil},
		{"VAULT-MESSAGING named", "package p\n// VAULT-MESSAGING §3.6\n", []string{"3.6"}},
		{"range with two §", "package p\n// §10.6–§10.8\n", []string{"10.6", "10.7", "10.8"}},
		{"em-dash range", "package p\n// §10.6—10.7\n", []string{"10.6", "10.7"}},
		{"no-break space", "package p\n// §\u00a03.4\n", []string{"3.4"}},
		{"a version after a comma is no section", "package p\n// (§6.7, 0.10.5)\n", []string{"6.7"}},
		{"the LEASH spec", "package p\n// (LEASH §3.5): iss\n", nil},
		{"the LEASH feature", "package p\n// LEASH grants (§10.11)\n", []string{"10.11"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := citesIn([]byte(c.src))
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}
