package scripts

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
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

	// Each lock line the build reads (lockval) is one the lock sets, once;
	// kernel_lock_sha256 only for a source-built kernel: on AWS's
	// (kernel_hardened=false) it is absent or empty.
	lock := read(t, "../release/eif-toolchain.lock")
	hardened := regexp.MustCompile(`(?m)^kernel_hardened=true$`).MatchString(read(t, "../release/enclave-kernel"))
	reads := regexp.MustCompile(`\$\(lockval ([a-z0-9_]+)\)`).FindAllStringSubmatch(sh, -1)
	if len(reads) < 2 {
		t.Fatalf("build-eif.sh: %d lock lines read, want blobs_version and kernel_lock_sha256 at least", len(reads))
	}
	for _, m := range reads {
		n := len(regexp.MustCompile(`(?m)^`+m[1]+`=\S+$`).FindAllString(lock, -1))
		switch {
		case m[1] == "kernel_lock_sha256" && !hardened:
			if n != 0 {
				t.Errorf("the lock sets kernel_lock_sha256 for AWS's kernel")
			}
		case n != 1:
			t.Errorf("build-eif.sh reads %s, which the lock sets %d times, want once", m[1], n)
		}
	}
}

// The measurements block of build-eif.sh, run with a distinct value in
// each argument: every field takes the argument it names (a field reading
// its neighbour's argument passes the checks of names alone).
func TestMeasurementsBlockArgs(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	sh := read(t, "build-eif.sh")
	call := regexp.MustCompile(`(?m)^python3 - "\$out/eif\.json" (.*) <<'PY' \| tee "\$out/measurements\.json"\n((?s:.*?))\nPY\n`).FindStringSubmatch(sh)
	if call == nil {
		t.Fatal("build-eif.sh: the measurements block is not found")
	}
	var args []string
	for _, a := range regexp.MustCompile(`"\$([A-Za-z_]+)"`).FindAllStringSubmatch(call[1], -1) {
		args = append(args, a[1])
	}
	// What each field must hold, by the shell variable it comes from.
	from := map[string]string{
		"source_commit": "commit", "binary_sha256": "binsum", "channel": "channel", "releasecfg_sha256": "cfgsum",
		"release": "release", "parent_sha256": "parentsum", "nitro_cli_version": "nitro_version",
		"toolchain_lock_sha256": "locksum", "source_date_epoch": "SOURCE_DATE_EPOCH", "blobs_version": "blobsver",
		"kernel_lock_sha256": "kernlock",
	}
	val := func(v string) string { // numbers for the int() fields, a tag for the rest
		for i, a := range args {
			if a == v {
				if v == "release" || v == "SOURCE_DATE_EPOCH" {
					return fmt.Sprint(1000 + i)
				}
				return "v-" + v
			}
		}
		return ""
	}
	dir := t.TempDir()
	eif := filepath.Join(dir, "eif.json")
	if err := os.WriteFile(eif, []byte(`{"eif_sha256":"e","eif_measured_sha256":"m","pcr0":"0","pcr1":"1","pcr2":"2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	argv := []string{"-I", "-", eif}
	for _, a := range args {
		argv = append(argv, val(a))
	}
	cmd := exec.Command("python3", argv...)
	cmd.Stdin = strings.NewReader(call[2])
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("the measurements block: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	for field, v := range from {
		want := val(v)
		if want == "" {
			t.Errorf("build-eif.sh does not pass $%s to the measurements block", v)
			continue
		}
		if got := fmt.Sprint(m[field]); got != want {
			t.Errorf("measurements.json %s is %q, want $%s (%q)", field, got, v, want)
		}
	}
}

// The checks build-eif.sh makes of the lock before a pinned-toolchain
// build, run on a copy of this tree's lock files and on broken ones.
func TestBuildEIFLockChecks(t *testing.T) {
	sh := read(t, "build-eif.sh")
	i, j := strings.Index(sh, "lockval() {"), strings.Index(sh, "command -v docker")
	if i < 0 || j < i {
		t.Fatal("build-eif.sh: the lock checks are not found")
	}
	script := "set -euo pipefail\nlog() { echo \"build-eif: $*\" >&2; }\n" + sh[i:j] + "echo \"$blobsver $kernlock\"\n"
	lock, ek, kl := read(t, "../release/eif-toolchain.lock"), read(t, "../release/enclave-kernel"), read(t, "../release/kernel/kernel.lock")
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(kl)))
	klLine := regexp.MustCompile(`(?m)^kernel_lock_sha256=.*\n`)
	hard := regexp.MustCompile(`(?m)^kernel_hardened=true$`)
	cases := []struct {
		name     string
		lock, ek string
		ok       bool
	}{
		{"this tree", lock, ek, true},
		{"line twice", lock + klLine.FindString(lock), ek, false},
		{"line missing", klLine.ReplaceAllString(lock, ""), ek, false},
		{"another hash", klLine.ReplaceAllString(lock, "kernel_lock_sha256="+strings.Repeat("0", 64)+"\n"), ek, false},
		{"AWS's kernel with the line", lock, hard.ReplaceAllString(ek, "kernel_hardened=false"), false},
		{"AWS's kernel without it", klLine.ReplaceAllString(lock, "kernel_lock_sha256=\n"), hard.ReplaceAllString(ek, "kernel_hardened=false"), true},
		{"blobs_version missing", regexp.MustCompile(`(?m)^blobs_version=.*\n`).ReplaceAllString(lock, ""), ek, false},
	}
	if !hard.MatchString(ek) {
		t.Skip("this tree uses AWS's kernel: the source-built cases do not apply")
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			for p, s := range map[string]string{"release/eif-toolchain.lock": c.lock, "release/enclave-kernel": c.ek, "release/kernel/kernel.lock": kl} {
				if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, p), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "-c", script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "EIF_BUILDER=x")
			out, err := cmd.CombinedOutput()
			if c.ok != (err == nil) {
				t.Fatalf("ok %v, want %v: %s", err == nil, c.ok, out)
			}
			if c.ok && c.name == "this tree" && !strings.Contains(string(out), " "+sum) {
				t.Fatalf("kernel_lock_sha256 read as %q, want kernel.lock's %s", out, sum)
			}
		})
	}
}
