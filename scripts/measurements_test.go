package scripts

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The fields of measurements.json: those scripts/build-eif.sh writes are
// the ones docs/RELEASING.md's table describes, and each is one that
// `eifinfo match` either requires to match or prints when it differs.
// Every field the build reads from the lock comes from a line the lock has.
func TestMeasurementsFields(t *testing.T) {
	sh := read(t, "build-eif.sh")
	i := strings.Index(sh, "print(json.dumps({")
	j := strings.Index(sh, "}, indent=2))")
	if i < 0 || j < i {
		t.Fatal("build-eif.sh: the measurements block is not found")
	}
	// Every key, several on a line included ("pcr0": e["pcr0"], "pcr1": ...);
	// a value's e["..."] has no colon after it.
	var built []string
	for _, m := range regexp.MustCompile(`"([a-z0-9_]+)"\s*:`).FindAllStringSubmatch(sh[i:j], -1) {
		if !slices.Contains(built, m[1]) {
			built = append(built, m[1])
		}
	}
	if len(built) < 10 {
		t.Fatalf("build-eif.sh: only %d measurements found: %v", len(built), built)
	}

	doc := read(t, "../docs/RELEASING.md")
	k := strings.Index(doc, "| Field | Meaning |")
	if k < 0 {
		t.Fatal("RELEASING.md: the measurements table is not found")
	}
	var documented []string
	for _, line := range strings.Split(doc[k:], "\n")[2:] {
		if !strings.HasPrefix(line, "|") {
			break
		}
		first := strings.SplitN(line, "|", 3)[1]
		for _, m := range regexp.MustCompile("`([a-z0-9_]+)`").FindAllStringSubmatch(first, -1) {
			documented = append(documented, m[1])
		}
	}
	for _, f := range built {
		if !slices.Contains(documented, f) {
			t.Errorf("measurements.json field %s is not in RELEASING.md's table", f)
		}
	}
	for _, f := range documented {
		if !slices.Contains(built, f) {
			t.Errorf("RELEASING.md's table names %s, which build-eif.sh does not write", f)
		}
	}

	ei := read(t, "../cmd/eifinfo/main.go")
	var compared []string
	for _, re := range []string{`(?s)var mustMatch = \[\]string\{(.*?)\}`, `for _, k := range \[\]string\{(.*?)\}`} {
		m := regexp.MustCompile(re).FindStringSubmatch(ei)
		if m == nil {
			t.Fatalf("eifinfo: %s not found", re)
		}
		for _, q := range regexp.MustCompile(`"([a-z0-9_]+)"`).FindAllStringSubmatch(m[1], -1) {
			compared = append(compared, q[1])
		}
	}
	for _, f := range built {
		if !slices.Contains(compared, f) {
			t.Errorf("eifinfo match neither requires nor prints %s", f)
		}
	}

	lock := read(t, "../release/eif-toolchain.lock")
	reads := regexp.MustCompile(`sed -n 's/\^([a-z0-9_]+)=//p' release/eif-toolchain.lock`).FindAllStringSubmatch(sh, -1)
	if len(reads) < 2 {
		t.Fatalf("build-eif.sh: %d lock lines read, want blobs_version and kernel_lock_sha256 at least", len(reads))
	}
	for _, m := range reads {
		if !regexp.MustCompile(`(?m)^` + m[1] + `=\S+$`).MatchString(lock) {
			t.Errorf("build-eif.sh reads %s, which the lock does not set", m[1])
		}
	}
}
