package scripts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// stubCurl answers check-current.sh's fetches from files in dir: it writes
// the file for the URL (the last argument) to -o's path, or to stdout.
const stubCurl = `#!/usr/bin/env bash
set -eu
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    --retry) shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
case "$url" in
  https://www.kernel.org/releases.json) f=releases.json ;;
  https://cdn.kernel.org/pub/linux/kernel/v6.x/) f=index.html ;;
  https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc) f=sha256sums.asc ;;
  */releases/latest) f=aws-latest.json ;;
  */commits/HEAD) f=aws-head.json ;;
  *) echo "stub curl: unknown URL $url" >&2; exit 22 ;;
esac
if [ ! -e "$STUB_DIR/$f" ]; then echo "stub curl: $url: 404" >&2; exit 22; fi
if [ -n "$out" ]; then cp "$STUB_DIR/$f" "$out"; else cat "$STUB_DIR/$f"; fi
`

// check-current.sh on kernel.org's list naming 6.6.166 as the newest 6.6
// release. The first release after the pin is dated from the CDN index;
// when the index does not list it yet and it is the newest, from
// releases.json; that date decides exit 12 (more than MAX_DAYS_BEHIND
// behind). It used to exit silently under pipefail when the index lacked
// it. An older release missing from the index, an index date date(1)
// cannot read and an index that cannot be fetched fail the check.
func TestCheckCurrentFirstNewerRelease(t *testing.T) {
	for _, tool := range []string{"jq", "awk", "date"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
	}
	if out, err := exec.Command("date", "-u", "-d", "2026-12-19", "+%s").Output(); err != nil || len(out) == 0 {
		t.Skip("no GNU date")
	}
	lock, err := os.ReadFile("../release/kernel/kernel.lock")
	if err != nil {
		t.Fatal(err)
	}
	var awsCommit string
	for _, l := range strings.Split(string(lock), "\n") {
		if v, ok := strings.CutPrefix(l, "aws_bootstrap_commit="); ok {
			awsCommit = v
		}
	}
	const line165 = `<a href="linux-6.6.165.tar.xz">linux-6.6.165.tar.xz</a>  14-Dec-2026 10:00  1`
	for _, tc := range []struct {
		name, pinned, released, index, maxDays string
		noIndex                                bool
		exit                                   int    // -1: a failed check (not 0, not 10 to 13)
		report                                 string // in the report
	}{
		{"newest not in the index", "6.6.165", "2026-12-19", line165, "100000", false, 10, "came out 2026-12-19"},
		{"newest not in the index, long ago", "6.6.165", "2026-01-02", line165, "30", false, 12, "came out 2026-01-02"},
		{"in the index", "6.6.165", "2026-12-19", line165 + "\n" + `<a href="linux-6.6.166.tar.xz">linux-6.6.166.tar.xz</a>  19-Dec-2026 09:00  1`, "100000", false, 10, "came out 19-Dec-2026"},
		{"an older release not in the index", "6.6.163", "2026-12-19", line165, "100000", false, -1, ""},
		{"a date date(1) cannot read", "6.6.165", "2026-12-19", line165 + "\n" + `<a href="linux-6.6.166.tar.xz">linux-6.6.166.tar.xz</a>  19-Foo-2026 09:00  1`, "100000", false, -1, ""},
		{"no index", "6.6.165", "2026-12-19", "", "100000", true, -1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o755); err != nil {
				t.Fatal(err)
			}
			files := map[string]string{
				"bin/curl":        stubCurl,
				"releases.json":   `{"releases":[{"moniker":"longterm","version":"6.6.166","iseol":false,"released":{"isodate":"` + tc.released + `"}}]}`,
				"index.html":      tc.index,
				"sha256sums.asc":  "0000000000000000000000000000000000000000000000000000000000000000  linux-6.6.166.tar.xz\n",
				"aws-latest.json": `{"tag_name":"v6.6.79","published_at":"2025-02-24T10:47:45Z"}`,
				"aws-head.json":   `{"sha":"` + awsCommit + `"}`,
			}
			if tc.noIndex {
				delete(files, "index.html") // its fetch fails
			}
			for name, body := range files {
				mode := os.FileMode(0o644)
				if name == "bin/curl" {
					mode = 0o755
				}
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			report := filepath.Join(dir, "report.md")
			cmd := exec.Command("bash", "../release/kernel/check-current.sh", report)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "STUB_DIR="+dir, "KERNEL_VERSION="+tc.pinned, "MAX_DAYS_BEHIND="+tc.maxDays)
			out, err := cmd.CombinedOutput()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if tc.exit == -1 {
				if code == 0 || code >= 10 && code <= 13 {
					t.Fatalf("exit %d, want a failed check; output:\n%s", code, out)
				}
				return
			}
			if code != tc.exit {
				t.Fatalf("exit %d, want %d; output:\n%s", code, tc.exit, out)
			}
			r, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(r), "**Linux 6.6.166 is out**") || !strings.Contains(string(r), tc.report) {
				t.Fatalf("report\n%s\nwant %q", r, tc.report)
			}
		})
	}
}
