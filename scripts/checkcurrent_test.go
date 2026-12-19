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

// check-current.sh with kernel.org's list naming a newer release (6.6.166)
// whose first newer release (pinned 6.6.165, so 6.6.166) is not in the
// CDN index yet: an unknown date, exit 10, the report written. It used to
// exit silently under pipefail at the date's grep. With the release in the
// index, its date is read. An index that cannot be fetched still fails the
// check (curl's exit code, under set -e).
func TestCheckCurrentFirstReleaseNotInTheIndexYet(t *testing.T) {
	for _, tool := range []string{"jq", "awk", "date"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s", tool)
		}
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
	for _, tc := range []struct{ inIndex, noIndex bool }{{false, false}, {true, false}, {false, true}} {
		inIndex := tc.inIndex
		dir := t.TempDir()
		bin := filepath.Join(dir, "bin")
		if err := os.Mkdir(bin, 0o755); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{
			"bin/curl":        stubCurl,
			"releases.json":   `{"releases":[{"moniker":"longterm","version":"6.6.166","iseol":false,"released":{"isodate":"2026-12-19"}}]}`,
			"index.html":      `<a href="linux-6.6.165.tar.xz">linux-6.6.165.tar.xz</a>  14-Dec-2026 10:00  1`,
			"sha256sums.asc":  "0000000000000000000000000000000000000000000000000000000000000000  linux-6.6.166.tar.xz\n",
			"aws-latest.json": `{"tag_name":"v6.6.79","published_at":"2025-02-24T10:47:45Z"}`,
			"aws-head.json":   `{"sha":"` + awsCommit + `"}`,
		}
		if inIndex {
			files["index.html"] += "\n" + `<a href="linux-6.6.166.tar.xz">linux-6.6.166.tar.xz</a>  19-Dec-2026 09:00  1`
		}
		if tc.noIndex {
			delete(files, "index.html") // the index's fetch fails: still a failed check, exit 1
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
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "STUB_DIR="+dir, "KERNEL_VERSION=6.6.165", "MAX_DAYS_BEHIND=100000")
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if tc.noIndex {
			// A failed check: not 0 (current) nor 10 to 13 (a report). Under
			// set -e the script exits with curl's own code (22 here).
			if !errors.As(err, &exit) || exit.ExitCode() == 0 || exit.ExitCode() >= 10 && exit.ExitCode() <= 13 {
				t.Fatalf("no index: %v, want a failed check; output:\n%s", err, out)
			}
			continue
		}
		if !errors.As(err, &exit) || exit.ExitCode() != 10 {
			t.Fatalf("in the index %v: %v, want exit 10; output:\n%s", inIndex, err, out)
		}
		r, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		want := "came out on an unknown date"
		if inIndex {
			want = "came out 19-Dec-2026"
		}
		if !strings.Contains(string(r), "**Linux 6.6.166 is out**") || !strings.Contains(string(r), want) {
			t.Fatalf("in the index %v: report\n%s\nwant %q", inIndex, r, want)
		}
	}
}
