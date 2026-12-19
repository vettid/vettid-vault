package scripts

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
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
	// docName is a document name, as comments cite one before its sections:
	// RELAY-PROTOCOL, VAULT-HOST-PROTOCOL.
	docName = regexp.MustCompile(`[A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+`)
)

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

// goCites returns, for each Go file under root, the VAULT-MESSAGING sections
// its // comments cite: "path §N". A citation is VAULT-MESSAGING's unless
// another document is named before it on the same line (the code cites
// VAULT-MESSAGING by default; vms/doc.go).
func goCites(t *testing.T, root string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "testdata" && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 1<<20), 1<<20)
		for s.Scan() {
			line := s.Text()
			i := strings.Index(line, "//")
			if i < 0 {
				continue
			}
			c := line[i:]
			for _, m := range specCite.FindAllStringSubmatchIndex(c, -1) {
				if docs := docName.FindAllString(c[:m[0]], -1); len(docs) > 0 && docs[len(docs)-1] != "VAULT-MESSAGING" {
					continue // another document's section
				}
				out[rel+" §"+c[m[2]:m[3]]] = true
			}
		}
		return s.Err()
	})
	if err != nil {
		t.Fatal(err)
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
	for _, c := range gone {
		t.Logf("in the baseline, no longer missing (take it out): %s", c)
	}
	if len(missing) > 0 {
		t.Fatalf("cited VAULT-MESSAGING sections the spec at %.12s does not have:\n%s", lock["commit"], strings.Join(missing, "\n"))
	}
}
