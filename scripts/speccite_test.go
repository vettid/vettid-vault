package scripts

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var (
	// specHeading is a numbered heading of the spec: "### 3.4 Rotation".
	specHeading = regexp.MustCompile(`^#{2,6} (\d+(?:\.\d+)*)[ .]`)
	// specCite is a section citation: "§3.4.1".
	specCite = regexp.MustCompile(`§(\d+(?:\.\d+)*)`)
	// docName is another document, as comments name one before its
	// sections: a VettID document (RELAY-PROTOCOL, VAULT-HOST-PROTOCOL,
	// AGENT-PLAN: hyphenated capitals ending in a document word, so that
	// R29-K9, SHA-256 or UTF-8 are none), an RFC, or the Relay Protocol in
	// prose. VAULT-MESSAGING itself matches too: it names the spec checked.
	docName = regexp.MustCompile(`\b(?:(?:[A-Z][A-Z0-9]*-)+(?:PROTOCOL|PLAN|SERVICE|GATEWAY|RELEASES|SCALE|SCALING|CODES|CONTRACT|MESSAGING|LOCK|MIGRATION|SITE|UPDATES|ITEMS|INDEPENDENCE|CREDENTIAL|API|ACCOUNT|NOTES|COVERAGE)|RFC ?\d+|[Rr]elay [Pp]rotocol)\b`)
	// sentenceBreak ends a sentence: a document named before it does not
	// own the sections after it.
	sentenceBreak = regexp.MustCompile(`[.;]\)?\s+[A-Z(]`)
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
	if prev == "VAULT-MESSAGING" {
		return ""
	}
	return prev
}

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
// VAULT-MESSAGING sections its // comments cite: "path §N" (citeDoc).
func goCites(t *testing.T, root string) map[string]bool {
	t.Helper()
	ls, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", "*.go").Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	out := map[string]bool{}
	for _, rel := range strings.Split(strings.TrimRight(string(ls), "\x00"), "\x00") {
		if rel == "" {
			continue
		}
		f, err := os.Open(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		prev := ""
		for s.Scan() {
			line := s.Text()
			i := strings.Index(line, "//")
			if i < 0 {
				prev = ""
				continue
			}
			c := line[i:]
			for _, m := range specCite.FindAllStringSubmatchIndex(c, -1) {
				if citeDoc(c, m[0], prev) == "" {
					out[rel+" §"+c[m[2]:m[3]]] = true
				}
			}
			prev = ""
			if m := endsWithDoc.FindStringSubmatch(c); m != nil {
				prev = docName.FindString(m[0])
			}
		}
		err = s.Err()
		f.Close()
		if err != nil {
			t.Fatal(err)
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
	path := os.Getenv("VAULT_MESSAGING_SPEC")
	if path == "" {
		t.Skipf("VAULT_MESSAGING_SPEC unset: fetch vettid.org's docs/VAULT-MESSAGING.md at %s (CI does)", lock["commit"])
	}
	spec, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(spec); hex.EncodeToString(sum[:]) != lock["sha256"] {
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
