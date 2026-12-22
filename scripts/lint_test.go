// Package scripts holds the checks of the enclave image build, the
// smoke-test scripts (docs/SMOKE.md) and the host files (deploy/host);
// there is no Go code here.
package scripts

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func arg(t *testing.T, s, name string) string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*(?:ARG\s+)?` + name + `=([0-9a-f.]+)\s*$`).FindStringSubmatch(s)
	if m == nil {
		t.Fatalf("%s not set", name)
	}
	return m[1]
}

// The enclave image is reproducible and minimal (VAULT-PLAN D3).
func TestDockerfileEnclave(t *testing.T) {
	d := read(t, "../Dockerfile.enclave")
	stages := map[string]bool{}
	for _, line := range regexp.MustCompile(`(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?`).FindAllStringSubmatch(d, -1) {
		if line[1] != "scratch" && !stages[line[1]] && !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(line[1]) {
			t.Errorf("base image not pinned by digest: %s", line[1])
		}
		if line[2] != "" {
			stages[line[2]] = true
		}
	}
	// The enclave image is the default (last) stage.
	if !regexp.MustCompile(`FROM scratch\nCOPY --from=build /out/vault-enclave /vault-enclave\n# The supervisor re-executes this binary for every vault process \(D4\).\nCMD \["/vault-enclave"\]\n$`).MatchString(d) {
		t.Error("the enclave image is not the last stage of Dockerfile.enclave")
	}
	if !strings.Contains(d, "FROM scratch") {
		t.Error("the final image is not empty (FROM scratch)")
	}
	for _, want := range []string{"CGO_ENABLED=0", "-trimpath", "-buildvcs=false", "-buildid=", "GOTOOLCHAIN=local", "-mod=readonly",
		"sha256sum -c", "go mod verify", "SOURCE_DATE_EPOCH", `CMD ["/vault-enclave"]`} {
		if !strings.Contains(d, want) {
			t.Errorf("Dockerfile.enclave lacks %q", want)
		}
	}
	if n := strings.Count(d, "COPY --from=build"); n != 1 {
		t.Errorf("the final image copies %d files; only the enclave binary belongs there", n)
	}
	// The host script pins the same toolchain.
	h := read(t, "smoke/run-on-host.sh")
	for _, n := range []string{"GO_VERSION", "GO_SHA256_ARM64", "GO_SHA256_AMD64"} {
		if a, b := arg(t, d, n), arg(t, h, n); a != b {
			t.Errorf("%s differs: Dockerfile %s, run-on-host %s", n, a, b)
		}
	}
	// go.mod's toolchain line names the same release, so that CI's
	// setup-go (go-version-file: go.mod) runs the tests on it too.
	m := regexp.MustCompile(`(?m)^toolchain\s+go(\S+)\s*$`).FindStringSubmatch(read(t, "../go.mod"))
	if m == nil {
		t.Error("go.mod has no toolchain line")
	} else if v := arg(t, d, "GO_VERSION"); m[1] != v {
		t.Errorf("go.mod's toolchain is go%s, Dockerfile's GO_VERSION is %s", m[1], v)
	}
}

func TestScripts(t *testing.T) {
	for _, p := range []string{"build-eif.sh", "smoke/run-on-host.sh", "compat-matrix.sh", "../release/rebuild.sh",
		"../release/kernel/build.sh", "../release/kernel/check-config.sh", "../release/kernel/check-current.sh", "../release/kernel/eif-with-blobs.sh", "../release/kernel/rebuild-check.sh"} {
		s := read(t, p)
		if !strings.HasPrefix(s, "#!/usr/bin/env bash\n") || !strings.Contains(s, "set -euo pipefail") {
			t.Errorf("%s: missing shebang or set -euo pipefail", p)
		}
		if strings.Contains(s, "--debug-mode") {
			t.Errorf("%s runs the enclave in debug mode", p)
		}
		if regexp.MustCompile(`AKIA[0-9A-Z]{16}|aws_secret_access_key`).MatchString(s) {
			t.Errorf("%s contains credentials", p)
		}
		if st, err := os.Stat(p); err != nil || st.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable", p)
		}
	}
}

// The host files (deploy/host): SHA256SUMS lists every other file with its
// current hash (vettid.org pins SHA256SUMS per release; `make host-sums`),
// the scripts parse, nothing runs the enclave in debug mode, and the
// scripts call no AWS service beyond the host's DNS allowlist.
func TestHostFiles(t *testing.T) {
	const dir = "../deploy/host"
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, e := range ents {
		if e.IsDir() {
			t.Errorf("deploy/host/%s: no subdirectories (the AMI build fetches a flat list)", e.Name())
			continue
		}
		b := []byte(read(t, filepath.Join(dir, e.Name())))
		if strings.Contains(string(b), "debug-mode") {
			t.Errorf("deploy/host/%s mentions debug-mode", e.Name())
		}
		if regexp.MustCompile(`AKIA[0-9A-Z]{16}|aws_secret_access_key`).Match(b) {
			t.Errorf("deploy/host/%s contains credentials", e.Name())
		}
		if e.Name() == "SHA256SUMS" {
			continue
		}
		want = append(want, fmt.Sprintf("%x  %s", sha256.Sum256(b), e.Name()))
	}
	// os.ReadDir sorts by name (byte order, as LC_ALL=C sort does).
	if got := read(t, filepath.Join(dir, "SHA256SUMS")); got != strings.Join(want, "\n")+"\n" {
		t.Errorf("deploy/host/SHA256SUMS is stale (make host-sums):\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}

	for _, s := range []string{"install.sh", "vault-host-config", "vault-lifecycle", "chrony-sources-check", "chrony-units-check", "vault-time-check"} {
		p := filepath.Join(dir, s)
		src := read(t, p)
		// vault-time-check only logs: no -e, so it never stops part way.
		set := "set -euo pipefail"
		if s == "vault-time-check" {
			set = "set -uo pipefail"
		}
		if !strings.HasPrefix(src, "#!/usr/bin/env bash\n") || !strings.Contains(src, "\n"+set+"\n") {
			t.Errorf("%s: missing shebang or %s", s, set)
		}
		if st, err := os.Stat(p); err != nil || st.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable", s)
		}
		// jq is not on the host; STS is not on the DNS allowlist.
		if regexp.MustCompile(`\bjq\b|\bsts\b`).MatchString(src) {
			t.Errorf("%s uses jq or STS", s)
		}
		if out, err := exec.Command("bash", "-n", p).CombinedOutput(); err != nil {
			t.Errorf("bash -n %s: %v\n%s", s, err, out)
		}
	}

	// The units run what install.sh installs, the enclave in production
	// mode with the allocator's resources.
	enc := read(t, filepath.Join(dir, "vault-enclave.service"))
	if !strings.Contains(enc, "ExecStart=/usr/bin/nitro-cli run-enclave --eif-path /opt/vettid/vault-enclave.eif --cpu-count 1 --memory 5120 --enclave-cid 16\n") {
		t.Error("vault-enclave.service: unexpected run-enclave command")
	}
	alloc := read(t, filepath.Join(dir, "allocator.yaml"))
	if !strings.Contains(alloc, "\nmemory_mib: 5120\n") || !strings.Contains(alloc, "\ncpu_count: 1\n") {
		t.Error("allocator.yaml does not match the enclave's resources")
	}
	par := read(t, filepath.Join(dir, "vault-parent.service"))
	for _, f := range []string{"-instance-id", "-region", "-bucket", "-table-vaults", "-table-instances", "-table-requests",
		"-queue-prefix", "-dlq-arn", "-relay-host", "-queue-policy-param"} {
		if !strings.Contains(par, "    "+f+" ${VAULT_") {
			t.Errorf("vault-parent.service lacks %s", f)
		}
	}
	env := read(t, filepath.Join(dir, "vault-host-config"))
	for _, v := range regexp.MustCompile(`\$\{(VAULT_[A-Z_]+)\}`).FindAllStringSubmatch(par, -1) {
		if !strings.Contains(env, "\n"+v[1]+"=") {
			t.Errorf("vault-host-config does not write %s", v[1])
		}
	}
}

// The host's time and its background lookups: chronyd's one source is
// Amazon Time Sync at its link-local address (no name to resolve), the
// units that look up time.aws.com, the public NTP pool or the package
// repositories are masked, and the image build checks there is no other
// source.
func TestHostTimeAndLookups(t *testing.T) {
	const dir = "../deploy/host"
	src := read(t, filepath.Join(dir, "chrony-link-local.sources"))
	var directives []string
	for _, l := range strings.Split(src, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			directives = append(directives, l)
		}
	}
	if len(directives) != 1 || directives[0] != "server 169.254.169.123 prefer iburst minpoll 4 maxpoll 4" {
		t.Errorf("chrony-link-local.sources: %q, want the one link-local server", directives)
	}
	// Its directives: only the [Service] section and the run directory.
	dropin := read(t, filepath.Join(dir, "chronyd-default-sources.conf"))
	var lines []string
	for _, l := range strings.Split(dropin, "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	if strings.Join(lines, "\n") != "[Service]\nExecStartPre=/usr/bin/mkdir -p /run/chrony.d" {
		t.Errorf("chronyd-default-sources.conf: %q", lines)
	}
	inst := read(t, filepath.Join(dir, "install.sh"))
	for _, want := range []string{
		"install -m 0755 vault-host-config vault-lifecycle vault-time-check /opt/vettid/bin/\n",
		"install -m 0644 chrony-link-local.sources /etc/chrony.d/link-local-ipv4.sources\n",
		"install -m 0644 chronyd-default-sources.conf /etc/systemd/system/chronyd.service.d/default-sources.conf\n",
		"masked=(update-motd.service update-motd.timer update-motd-onboot.timer chrony-config.service chrony-config.timer)\n" +
			"for u in \"${masked[@]}\"; do\n\tsystemctl disable --now \"$u\" 2>/dev/null || true\n\tsystemctl mask \"$u\"\ndone\n" +
			"systemctl enable chronyd.service\nsystemctl daemon-reload\n",
		"if [[ -f /var/lib/update-motd/motd ]]; then\n\t: >/var/lib/update-motd/motd\nfi\n",
		// The image build's checks: the files (TestChronySourcesCheck),
		// then the units (TestChronyUnitsCheck), with the masked list.
		"\nbash chrony-sources-check /\nbash chrony-units-check / \"${masked[@]}\"\n",
	} {
		if !strings.Contains(inst, want) {
			t.Errorf("install.sh lacks %q", want)
		}
	}
	// chrony-config with USE_AMAZON_NTP_POOL=no links the public NTP pool.
	if strings.Contains(inst, "USE_AMAZON_NTP_POOL=") {
		t.Error("install.sh sets USE_AMAZON_NTP_POOL")
	}
	tc := read(t, filepath.Join(dir, "vault-time-check"))
	for _, want := range []string{"out=$(timeout -k 1 3 chronyc -n sources -a 2>/dev/null) || failed=1\n", "< <(timeout -k 1 3 chronyc -N sources -a 2>/dev/null |"} {
		if !strings.Contains(tc, want) {
			t.Errorf("vault-time-check lacks %q", want)
		}
	}
	cfg := read(t, filepath.Join(dir, "vault-host-config"))
	for _, want := range []string{
		"time_budget=$((TIME_CHECK_END_S - SECONDS))\n((time_budget <= 60)) || time_budget=60\n((time_budget >= 0)) || time_budget=0\n",
		"\ntime_rc=0\n" +
			"timeout -k 2 $((time_budget + 10)) /opt/vettid/bin/vault-time-check \"$time_budget\" || time_rc=$?\n" +
			"case $time_rc in\n0) ;;\n124 | 137) log \"warning: time: vault-time-check timed out\" ;;\n" +
			"*) log \"warning: time: vault-time-check failed ($time_rc)\" ;;\nesac\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("vault-host-config lacks %q", want)
		}
	}
	unit := read(t, filepath.Join(dir, "vault-host-config.service"))
	if !regexp.MustCompile(`(?m)^After=.*\bchronyd\.service\b`).MatchString(unit) {
		t.Error("vault-host-config.service is not ordered after chronyd")
	}
	// The time check ends (TIME_CHECK_END_S, plus one chronyc call and a
	// sleep) before systemd's TimeoutStartSec kills the unit.
	end := regexp.MustCompile(`\nTIME_CHECK_END_S=\$\{TIME_CHECK_END_S:-(\d+)\}\n`).FindStringSubmatch(cfg)
	stop := regexp.MustCompile(`(?m)^TimeoutStartSec=(\d+)$`).FindStringSubmatch(unit)
	if end == nil || stop == nil {
		t.Fatalf("TIME_CHECK_END_S %q, TimeoutStartSec %q", end, stop)
	}
	e, _ := strconv.Atoi(end[1])
	o, _ := strconv.Atoi(stop[1])
	// The outer timeout: the budget + 10 s, then 2 s to kill.
	if e+12 >= o {
		t.Errorf("TIME_CHECK_END_S %d + 12 s reaches TimeoutStartSec %d", e, o)
	}
}

// The EIF toolchain (VAULT-RELEASES §5.1): the builder's base image is the
// lock's, pinned by digest; the lock pins the nitro-cli packages and every
// blob by SHA-256; the release workflow pins every action by commit.
func TestEIFToolchain(t *testing.T) {
	lock := read(t, "../release/eif-toolchain.lock")
	val := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(\S+)$`).FindStringSubmatch(lock)
		if m == nil {
			t.Fatalf("lock lacks %s", k)
		}
		return m[1]
	}
	d := read(t, "../release/Dockerfile.eif-builder")
	froms := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(d, -1)
	if len(froms) != 1 || froms[0][1] != val("base_image") || !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(froms[0][1]) {
		t.Errorf("builder base image %v, lock %s", froms, val("base_image"))
	}
	if val("arch") != "aarch64" || !regexp.MustCompile(`^2023\.\d+\.\d{8}$`).MatchString(val("releasever")) {
		t.Error("lock arch or releasever")
	}
	// The kernel the binary expects (release/enclave-kernel, embedded)
	// matches the blobs the lock pins: AWS's release, or vettid-vault's
	// own build of release/kernel/kernel.lock.
	ek := read(t, "../release/enclave-kernel")
	ekv := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(\S+)$`).FindStringSubmatch(ek)
		if m == nil {
			t.Fatalf("release/enclave-kernel lacks %s", k)
		}
		return m[1]
	}
	krel, khard := ekv("kernel_release"), ekv("kernel_hardened")
	// blobs_version names release assets and files: a plain name.
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(val("blobs_version")) {
		t.Errorf("blobs_version %q", val("blobs_version"))
	}
	if regexp.MustCompile(`(?m)^kernel_(release|hardened)=`).MatchString(lock) {
		t.Error("the lock names the kernel itself; it belongs in release/enclave-kernel")
	}
	switch khard {
	case "false":
		if val("blobs_version") != "v"+krel {
			t.Errorf("kernel_release %s does not match blobs_version %s", krel, val("blobs_version"))
		}
		if !strings.HasPrefix(val("blobs_url"), "https://github.com/aws/") {
			t.Errorf("kernel_hardened=false but blobs_url %s is not AWS's", val("blobs_url"))
		}
	case "true":
		if !strings.Contains(read(t, "../release/kernel/kernel.lock"), "\nkernel_version="+krel+"\n") {
			t.Errorf("kernel_release %s is not release/kernel/kernel.lock's kernel_version", krel)
		}
		if !strings.HasPrefix(val("blobs_url"), "https://github.com/vettid/vettid-vault/releases/download/") || val("blobs_dir") != "vettid-enclave-blobs/aarch64" {
			t.Errorf("kernel_hardened=true but blobs_url %s / blobs_dir %s are not vettid-vault's release", val("blobs_url"), val("blobs_dir"))
		}
		// The set was built from the committed kernel inputs, and its six
		// files are the ones release/kernel/SHA256SUMS records.
		kl, err := os.ReadFile("../release/kernel/kernel.lock")
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(val("kernel_source_sha256")) {
			t.Error("kernel_source_sha256: the recipe source archive's SHA-256")
		}
		if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(val("kernel_commit")) {
			t.Errorf("kernel_commit %q is not a full commit id", val("kernel_commit"))
		} else if err := kernelCommitInHistory("..", val("kernel_commit")); err != nil {
			if os.Getenv("GITHUB_ACTIONS") != "true" && errors.Is(err, errNoHistory) {
				t.Logf("kernel_commit ancestry not checked: %v", err)
			} else {
				t.Error(err)
			}
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(kl)); val("kernel_lock_sha256") != got {
			t.Errorf("kernel_lock_sha256 %s, release/kernel/kernel.lock is %s", val("kernel_lock_sha256"), got)
		}
		for _, line := range strings.Split(strings.TrimSpace(read(t, "../release/kernel/SHA256SUMS")), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 || !regexp.MustCompile(`(?m)^`+f[0]+`  /usr/share/nitro_enclaves/blobs/`+regexp.QuoteMeta(f[1])+`$`).MatchString(lock) {
				t.Errorf("the lock does not pin %s as release/kernel/SHA256SUMS does", line)
			}
		}
	default:
		t.Errorf("kernel_hardened %q is not true or false", khard)
	}
	ver := val("nitro_cli_version")
	for _, f := range []string{
		"/toolchain/aws-nitro-enclaves-cli-" + ver + ".aarch64.rpm", "/toolchain/aws-nitro-enclaves-cli-devel-" + ver + ".aarch64.rpm", "/toolchain/enclaves-blobs.txz",
		"/usr/share/nitro_enclaves/blobs/Image", "/usr/share/nitro_enclaves/blobs/Image.config", "/usr/share/nitro_enclaves/blobs/cmdline",
		"/usr/share/nitro_enclaves/blobs/init", "/usr/share/nitro_enclaves/blobs/linuxkit", "/usr/share/nitro_enclaves/blobs/nsm.ko",
	} {
		if !regexp.MustCompile(`(?m)^[0-9a-f]{64}  ` + regexp.QuoteMeta(f) + `$`).MatchString(lock) {
			t.Errorf("lock does not pin %s", f)
		}
	}
	for _, want := range []string{"sha256sum -c", "--releasever", "dnf -q --releasever=\"$rv\" download"} {
		if !strings.Contains(d, want) {
			t.Errorf("builder lacks %q", want)
		}
	}
	for _, wf := range []string{"../.github/workflows/release.yml", "../.github/workflows/compat.yml", "../.github/workflows/ci.yml",
		"../.github/workflows/enclave-kernel.yml", "../.github/workflows/kernel-freshness.yml", "../.github/workflows/vulns.yml"} {
		w := read(t, wf)
		for _, m := range regexp.MustCompile(`(?m)^\s*-?\s*uses:\s*(\S+)`).FindAllStringSubmatch(w, -1) {
			if !regexp.MustCompile(`@[0-9a-f]{40}$`).MatchString(m[1]) {
				t.Errorf("%s: action not pinned by commit: %s", wf, m[1])
			}
		}
	}
}

// The enclave kernel built from source (docs/KERNEL.md): every input is
// pinned in release/kernel/kernel.lock (source by SHA-256 and signer
// fingerprint, the Nix image by digest, nixpkgs by hash), the files
// copied from AWS's recipe are unchanged (aws/SHA256SUMS), and the config
// fragment keeps module loading off with the NSM driver built in.
func TestEnclaveKernel(t *testing.T) {
	const dir = "../release/kernel"
	lock := read(t, dir+"/kernel.lock")
	val := func(k string) string {
		m := regexp.MustCompile(`(?m)^` + k + `=(\S+)$`).FindStringSubmatch(lock)
		if m == nil {
			t.Fatalf("kernel.lock lacks %s", k)
		}
		return m[1]
	}
	v := val("kernel_version")
	if !regexp.MustCompile(`^6\.6\.\d+$`).MatchString(v) {
		t.Errorf("kernel_version %s is not a 6.6.y release", v)
	}
	if want := "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-" + v + ".tar.xz"; val("kernel_url") != want {
		t.Errorf("kernel_url %s, want %s", val("kernel_url"), want)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(val("kernel_sha256")) {
		t.Error("kernel_sha256")
	}
	if !regexp.MustCompile(`^[0-9A-F]{40}(,[0-9A-F]{40})*$`).MatchString(val("kernel_signers")) {
		t.Error("kernel_signers: full fingerprints, comma separated")
	}
	if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(val("nix_image")) {
		t.Errorf("nix_image %s is not pinned by digest", val("nix_image"))
	}
	if !regexp.MustCompile(`^[0-9a-z]{52}$`).MatchString(val("nixpkgs_sha256")) || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(val("aws_bootstrap_commit")) {
		t.Error("nixpkgs_sha256 or aws_bootstrap_commit")
	}
	if val("arch") != "aarch64" {
		t.Error("arch")
	}
	tc := regexp.MustCompile(`(?m)^toolchain=(\w+) /nix/store/[0-9a-z]{32}-\S+ sha256:[0-9a-z]{52}$`).FindAllStringSubmatch(lock, -1)
	if !regexp.MustCompile(`(?m)^toolchain_closure_sha256=[0-9a-f]{64}$`).MatchString(lock) {
		t.Error("kernel.lock lacks toolchain_closure_sha256")
	}
	if names := len(tc); names != 5 {
		t.Errorf("kernel.lock pins %d toolchain paths, want 5 (gcc, binutils, muslGcc, musl, go)", names)
	}
	sums := read(t, dir+"/aws/SHA256SUMS")
	n := 0
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			t.Fatalf("aws/SHA256SUMS: %q", line)
		}
		b, err := os.ReadFile(filepath.Join(dir, "aws", f[1]))
		if err != nil {
			t.Error(err)
			continue
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(b)); got != f[0] {
			t.Errorf("aws/%s changed: AWS's files stay as copied; changes go in patches/ or config/", f[1])
		}
		n++
	}
	if n < 9 {
		t.Errorf("aws/SHA256SUMS lists %d files", n)
	}
	frag := read(t, dir+"/config/hardening.config")
	for _, want := range []string{"# CONFIG_MODULES is not set\n", "CONFIG_NSM=y\n", "CONFIG_SECURITY_YAMA=y\n", "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y\n"} {
		if !strings.Contains(frag, want) {
			t.Errorf("hardening.config lacks %q", want)
		}
	}
	if c := read(t, dir+"/cmdline"); strings.Contains(c, "\n") || strings.Contains(c, "nomodule") {
		t.Errorf("cmdline %q: one line, no newline, no module options (the kernel has no modules)", c)
	}
}

// errNoHistory: the checkout cannot answer whether a commit is in HEAD's
// history (not a git work tree, or a shallow clone). CI fails on it; a
// local run without the history only logs it.
var errNoHistory = errors.New("no full git history")

// kernelCommitInHistory reports whether commit, the recipe commit the
// pinned blob set was built and tagged at (release/eif-toolchain.lock
// kernel_commit), is an ancestor of HEAD in the repository at dir. The
// kernel pull request is merged with a merge commit (docs/KERNEL.md §6) so
// that it is; a squash would leave it reachable only from its tag.
func kernelCommitInHistory(dir, commit string) error {
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = gitFreeEnv()
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if _, err := exec.LookPath("git"); err != nil {
		return fmt.Errorf("%w: %v", errNoHistory, err)
	}
	if out, err := git("rev-parse", "--is-shallow-repository"); err != nil {
		return fmt.Errorf("%w: %v: %s", errNoHistory, err, out)
	} else if out == "true" {
		return fmt.Errorf("%w: a shallow clone (fetch-depth: 0 is needed)", errNoHistory)
	}
	if _, err := git("cat-file", "-e", commit+"^{commit}"); err != nil {
		return fmt.Errorf("kernel_commit %s is not in this repository (was the kernel pull request squashed or rebased, or its kernel/<version>-<n> tag not fetched?)", commit)
	}
	if _, err := git("merge-base", "--is-ancestor", commit, "HEAD"); err != nil {
		return fmt.Errorf("kernel_commit %s is not in HEAD's history: merge the kernel pull request with a merge commit, not a squash or a rebase (docs/KERNEL.md §6)", commit)
	}
	return nil
}

// gitFreeEnv is the environment without the GIT_ variables a git hook
// exports (GIT_DIR, GIT_INDEX_FILE, GIT_WORK_TREE, ...), so that a git run
// here acts on the directory it is given and never on the repository of a
// hook that runs the tests.
func gitFreeEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	return env
}

// A merge commit keeps the recipe commit in the history; a squash of the
// same pull request does not, though a tag still holds it.
func TestKernelCommitInHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	// No user or system git config, and none of a hook's GIT_ variables.
	gitEnv := func() []string {
		return append(gitFreeEnv(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t",
			"GIT_COMMITTER_EMAIL=t@example.org")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(file, msg string) string {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(msg), 0o644); err != nil {
			t.Fatal(err)
		}
		git("add", file)
		git("commit", "-q", "-m", msg)
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "-b", "main")
	// A GIT_DIR or GIT_INDEX_FILE from a hook running the tests is not used.
	t.Setenv("GIT_DIR", filepath.Join(t.TempDir(), "not-this"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(t.TempDir(), "not-this-index"))
	commit("a", "base")
	git("checkout", "-q", "-b", "kernel")
	recipe := commit("kernel.lock", "recipe")
	commit("eif-toolchain.lock", "pin")
	git("tag", "kernel/x-1", recipe)
	git("checkout", "-q", "main")
	commit("b", "another change on main")

	git("checkout", "-q", "-b", "merged", "main")
	git("merge", "-q", "--no-ff", "-m", "merge", "kernel")
	if err := kernelCommitInHistory(dir, recipe); err != nil {
		t.Errorf("merge commit: %v", err)
	}

	git("checkout", "-q", "-b", "squashed", "main")
	git("merge", "-q", "--squash", "kernel")
	git("commit", "-q", "-m", "squash")
	if err := kernelCommitInHistory(dir, recipe); err == nil || errors.Is(err, errNoHistory) {
		t.Errorf("squash: %v, want not in history", err)
	}
	if err := kernelCommitInHistory(dir, strings.Repeat("0", 40)); err == nil {
		t.Error("an unknown commit passed")
	}

	shallow := t.TempDir()
	clone := exec.Command("git", "clone", "-q", "--depth", "1", "--branch", "merged", "file://"+dir, shallow)
	clone.Env = gitEnv()
	if out, err := clone.CombinedOutput(); err != nil {
		t.Fatalf("shallow clone: %v\n%s", err, out)
	}
	if err := kernelCommitInHistory(shallow, recipe); !errors.Is(err, errNoHistory) {
		t.Errorf("shallow clone: %v, want errNoHistory", err)
	}
}

// chrony-sources-check, as install.sh runs it at the image build, on a
// root shaped as AL2023's chrony leaves it: it passes only when chronyd
// reads /etc/chrony.d and no source but the link-local server.
func TestChronySourcesCheck(t *testing.T) {
	const stock = "# Use public servers from the pool.ntp.org project.\n#pool 2.pool.ntp.org iburst\n" +
		"sourcedir /run/chrony.d\nconfdir /etc/chrony.d\nsourcedir /etc/chrony.d\n" +
		"driftfile /var/lib/chrony/drift\nmakestep 1.0 3\nrtcsync\nkeyfile /etc/chrony.keys\n"
	const other = "other time sources, directories, control characters or long lines in "
	long := "#" + strings.Repeat("a", 2046) + "pool evil.example iburst\n"
	ours := read(t, "../deploy/host/chrony-link-local.sources")
	cases := []struct {
		name       string
		files      map[string]string // relative to the root; "" leaves the file out
		unreadable string            // a file made mode 000
		dir        string            // a directory made in the file's place
		want       string            // "" passes; else a part of the error
		absent     string            // must not be in the output
		stub       string            // a command that fails, after a raw diagnostic, ...
		stubArg    string            // ... when an argument matches this bash pattern
	}{
		{name: "stock"},
		{name: "a README with server in it", files: map[string]string{"etc/chrony.d/README": "server 1.2.3.4\n"}},
		{name: "SourceDir in capitals", files: map[string]string{"etc/chrony.conf": strings.Replace(stock, "sourcedir /etc/chrony.d\n", "SourceDir /etc/chrony.d\n", 1)}},
		{name: "comments in ours", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": "# x\n! y\n\n" + ours}},
		{name: "pool in chrony.conf", files: map[string]string{"etc/chrony.conf": stock + "pool time.aws.com iburst\n"}, want: other + "/etc/chrony.conf"},
		{name: "Pool in capitals", files: map[string]string{"etc/chrony.d/x.sources": "Pool time.aws.com iburst\n"}, want: other + "/etc/chrony.d/x.sources"},
		{name: "indented peer", files: map[string]string{"etc/chrony.conf": stock + "  peer 10.0.0.1\n"}, want: other + "/etc/chrony.conf"},
		{name: "server in a .conf", files: map[string]string{"etc/chrony.d/foo.conf": "server 10.0.0.2 iburst\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "another .sources", files: map[string]string{"etc/chrony.d/amazon-pool.sources": "pool time.aws.com iburst\n"}, want: other + "/etc/chrony.d/amazon-pool.sources"},
		{name: "refclock", files: map[string]string{"etc/chrony.d/foo.conf": "refclock PHC /dev/ptp0\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "initstepslew", files: map[string]string{"etc/chrony.d/foo.conf": "InitStepSlew 10 pool.ntp.org\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "include", files: map[string]string{"etc/chrony.conf": stock + "include /etc/ntp.conf\n"}, want: other + "/etc/chrony.conf"},
		{name: "another sourcedir", files: map[string]string{"etc/chrony.conf": stock + "sourcedir /var/lib/sources\n"}, want: other + "/etc/chrony.conf"},
		{name: "another confdir", files: map[string]string{"etc/chrony.conf": stock + "CONFDIR /etc/more\n"}, want: other + "/etc/chrony.conf"},
		{name: "a confdir with two directories", files: map[string]string{"etc/chrony.conf": strings.Replace(stock, "confdir /etc/chrony.d\n", "confdir /etc/chrony.d /etc/more\n", 1)}, want: other + "/etc/chrony.conf"},
		{name: "a NUL line named with its line", files: map[string]string{"etc/chrony.d/foo.conf": "# x\n\x00\n"}, want: "chrony-sources-check: /etc/chrony.d/foo.conf: line 2: control character\n"},
		{name: "a line of only a NUL", files: map[string]string{"etc/chrony.d/foo.conf": "\x00\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "a directive named with its line", files: map[string]string{"etc/chrony.conf": stock + "pool time.aws.com iburst\n"},
			want: "chrony-sources-check: /etc/chrony.conf: line 10: pool time.aws.com iburst\n"},
		{name: "a pool after a long comment", files: map[string]string{"etc/chrony.d/foo.conf": long},
			want: "chrony-sources-check: /etc/chrony.d/foo.conf: line 1: longer than 1024 bytes\n"},
		{name: "a long comment in ours", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": long + ours},
			want: "chrony-sources-check: /etc/chrony.d/link-local-ipv4.sources: line 1: longer than 1024 bytes\n"},
		{name: "a control character in ours", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": "# x\rpool evil.example\n" + ours},
			want: "chrony-sources-check: /etc/chrony.d/link-local-ipv4.sources: line 1: control character\n"},
		{name: "a 1024-byte line", files: map[string]string{"etc/chrony.conf": stock + "#" + strings.Repeat("a", 1023) + "\n"}},
		{name: "a 1025-byte line", files: map[string]string{"etc/chrony.conf": stock + "#" + strings.Repeat("a", 1024) + "\n"},
			want: "chrony-sources-check: /etc/chrony.conf: line 10: longer than 1024 bytes\n"},
		{name: "a line counted in bytes", files: map[string]string{"etc/chrony.conf": stock + "#" + strings.Repeat("\u00e9", 600) + "\n"},
			want: "chrony-sources-check: /etc/chrony.conf: line 10: longer than 1024 bytes\n"},
		{name: "a directive with a C1 control and a direction mark", files: map[string]string{"etc/chrony.d/foo.conf": "pool a.example \u009b31m\u202eevil\n"},
			want: "chrony-sources-check: /etc/chrony.d/foo.conf: line 1: a directive with bytes over 127\n", absent: "\u202e"},
		{name: "a sourcedir with a direction mark", files: map[string]string{"etc/chrony.conf": stock + "sourcedir /var/\u202eb\n"},
			want: "chrony-sources-check: /etc/chrony.conf: line 10: a directive with bytes over 127\n", absent: "\u202e"},
		{name: "a direction mark in a file name", files: map[string]string{"etc/chrony.d/a\u202eb.sources": "pool time.aws.com\n"},
			want: "chrony-sources-check: $'/etc/chrony.d/a\\342\\200\\256b.sources': line 1: pool time.aws.com\n", absent: "\u202e"},
		{name: "non-ASCII in a comment", files: map[string]string{"etc/chrony.conf": stock + "# caf\u00e9\n"}},
		{name: "a control character in a file name", files: map[string]string{"etc/chrony.d/x\x1b[2Jy.sources": "pool time.aws.com\n"},
			want: "chrony-sources-check: $'/etc/chrony.d/x\\E[2Jy.sources': line 1: pool time.aws.com\n", absent: "\x1b"},
		{name: "a NUL before pool", files: map[string]string{"etc/chrony.d/foo.conf": "\x00pool time.aws.com iburst\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "a vertical tab before pool", files: map[string]string{"etc/chrony.d/foo.conf": "\vpool time.aws.com iburst\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "a form feed before server", files: map[string]string{"etc/chrony.conf": stock + "\fserver 10.0.0.4\n"}, want: other + "/etc/chrony.conf"},
		{name: "a carriage return", files: map[string]string{"etc/chrony.d/foo.conf": "# note\r\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "a tab is whitespace", files: map[string]string{"etc/chrony.d/foo.conf": "# a\tcomment\nmakestep\t1.0 3\n"}},
		{name: "a stock line outside chrony.conf", files: map[string]string{"etc/chrony.d/foo.conf": "sourcedir /run/chrony.d\n"}, want: other + "/etc/chrony.d/foo.conf"},
		{name: "no sourcedir /etc/chrony.d", files: map[string]string{"etc/chrony.conf": strings.Replace(stock, "sourcedir /etc/chrony.d\n", "", 1)}, want: "does not read /etc/chrony.d"},
		{name: "no link-local source", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": ""}, want: "cannot read /etc/chrony.d/link-local-ipv4.sources"},
		{name: "an empty link-local source", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": "# none\n"}, want: "is not just the link-local server"},
		{name: "another link-local address", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": "server 169.254.169.124 prefer iburst minpoll 4 maxpoll 4\n"}, want: "is not just the link-local server"},
		{name: "a second line in ours", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": ours + "server 10.0.0.3\n"}, want: "is not just the link-local server"},
		{name: "no chrony.conf", files: map[string]string{"etc/chrony.conf": ""}, want: "cannot read /etc/chrony.conf"},
		{name: "a directory", dir: "etc/chrony.d/extra.conf", want: "cannot read /etc/chrony.d/extra.conf"},
		{name: "unreadable", files: map[string]string{"etc/chrony.d/extra.sources": "\n"}, unreadable: "etc/chrony.d/extra.sources", want: "cannot read /etc/chrony.d/extra.sources"},
		{name: "a directory with a control character in its name", dir: "etc/chrony.d/x\x1b[2Jy.conf", want: "cannot read $'/etc/chrony.d/x\\E[2Jy.conf'\n"},
		{name: "an unreadable file with a control character in its name", files: map[string]string{"etc/chrony.d/x\x1b[2Jy.sources": "\n"},
			unreadable: "etc/chrony.d/x\x1b[2Jy.sources", want: "cannot read $'/etc/chrony.d/x\\E[2Jy.sources'\n"},
		{name: "a scan that fails on a control character name", files: map[string]string{"etc/chrony.d/x\x1b[2Jy.sources": "\n"}, stub: "awk", stubArg: `*$'\e'*`,
			want: "cannot read $'/etc/chrony.d/x\\E[2Jy.sources'\n"},
		{name: "a failed read of chrony.conf's sourcedir", stub: "grep", stubArg: "*/etc/chrony.conf",
			want: "chrony-sources-check: cannot read /etc/chrony.conf\n"},
		{name: "a failed read of our server line", stub: "grep", stubArg: "*/link-local-ipv4.sources",
			want: "chrony-sources-check: cannot read /etc/chrony.d/link-local-ipv4.sources\n"},
		{name: "a CR on our server line", files: map[string]string{"etc/chrony.d/link-local-ipv4.sources": strings.Replace(ours, "maxpoll 4\n", "maxpoll 4\r\n", 1)},
			want: "chrony-sources-check: /etc/chrony.d/link-local-ipv4.sources: line " + strconv.Itoa(strings.Count(ours, "\n")) + ": control character\n"},
		{name: "a backslash-t typed in a refused directive", files: map[string]string{"etc/chrony.d/foo.conf": "pool a\\tb\tc\n"},
			want: "chrony-sources-check: /etc/chrony.d/foo.conf: line 1: pool a\\\\tb\\tc\n"},
		{name: "tabs in a refused directive", files: map[string]string{"etc/chrony.d/foo.conf": "pool\ttime.aws.com\tiburst\n"},
			want: "chrony-sources-check: /etc/chrony.d/foo.conf: line 1: pool\\ttime.aws.com\\tiburst\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.unreadable != "" && os.Geteuid() == 0 {
				t.Skip("root reads a mode-000 file")
			}
			root := t.TempDir()
			files := map[string]string{"etc/chrony.conf": stock, "etc/chrony.d/link-local-ipv4.sources": ours}
			for k, v := range tc.files {
				files[k] = v
			}
			if err := os.MkdirAll(filepath.Join(root, "etc/chrony.d"), 0o755); err != nil {
				t.Fatal(err)
			}
			for k, v := range files {
				if v == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(root, k), []byte(v), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.dir != "" {
				if err := os.Mkdir(filepath.Join(root, tc.dir), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if tc.unreadable != "" {
				if err := os.Chmod(filepath.Join(root, tc.unreadable), 0); err != nil {
					t.Fatal(err)
				}
			}
			// A UTF-8 locale, as on a host, so the script must set the C
			// locale itself wherever it needs bytes.
			cmd := exec.Command("bash", "../deploy/host/chrony-sources-check", root)
			cmd.Env = append(os.Environ(), "LC_ALL=C.UTF-8")
			if tc.stub != "" {
				// Its diagnostic holds a tab, an ESC and the raw argument,
				// none of which may reach the script's stderr.
				bin := failingStub(t, tc.stub, tc.stubArg)
				cmd.Env = append(cmd.Env, "PATH="+bin+":"+os.Getenv("PATH"))
			}
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			out := stderr.String()
			switch {
			case stdout.Len() != 0:
				t.Fatalf("stdout %q, want nothing", stdout.String())
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v\n%s", err, out)
			case tc.want != "" && (err == nil || !strings.Contains(out, tc.want)):
				t.Fatalf("got %v %q, want a refusal with %q", err, out, tc.want)
			case tc.absent != "" && strings.Contains(out, tc.absent):
				t.Fatalf("got %q, holding %q", out, tc.absent)
			}
			// Every message prints in plain ASCII: no control byte but the
			// newline, and nothing over 126.
			for i := 0; i < len(out); i++ {
				if c := out[i]; (c < 0x20 && c != '\n') || c > 0x7e {
					t.Fatalf("stderr byte %d is %#x: %q", i, c, out)
				}
			}
		})
	}
}

// failingStub writes, in a new directory it returns, a command called name
// that stands in for the real one: when any argument matches the bash
// pattern, it prints "stub: cannot open", a tab, an ESC sequence and that
// argument raw to stderr and exits 2, as a tool that cannot read a file does;
// otherwise it runs the real command with the same arguments.
func failingStub(t *testing.T, name, pattern string) string {
	t.Helper()
	orig, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := fmt.Sprintf("#!/usr/bin/env bash\nfor a; do\n\tif [[ $a == %s ]]; then\n"+
		"\t\tprintf 'stub: cannot open\\t\\e[2J%%s\\n' \"$a\" >&2\n\t\texit 2\n\tfi\ndone\nexec %q \"$@\"\n", pattern, orig)
	if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

// TestFailingStub checks the stub TestChronySourcesCheck fails awk and grep
// with: for a matching argument it exits 2 and prints its diagnostic, control
// bytes and all (else the ASCII check there would pass on a silent stub); any
// other call reaches the real tool, with its output and exit status.
func TestFailingStub(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	esc := filepath.Join(dir, "x\x1b[2Jy")
	if err := os.WriteFile(esc, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, tool, pattern string
		args                []string
		code                int
		stdout, stderr      string
	}{
		{name: "grep on a matching path", tool: "grep", pattern: "*/plain", args: []string{"-q", "one", file},
			code: 2, stderr: "stub: cannot open\t\x1b[2J" + file + "\n"},
		{name: "grep on another path", tool: "grep", pattern: "*/other", args: []string{"-c", "o", file}, stdout: "2\n"},
		{name: "grep's own no-match status", tool: "grep", pattern: "*/other", args: []string{"-q", "three", file}, code: 1},
		{name: "awk on a name with an ESC", tool: "awk", pattern: `*$'\e'*`, args: []string{"{ print }", esc},
			code: 2, stderr: "stub: cannot open\t\x1b[2J" + esc + "\n"},
		{name: "awk on a plain name", tool: "awk", pattern: `*$'\e'*`, args: []string{"END { print NR }", file}, stdout: "2\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := failingStub(t, tc.tool, tc.pattern)
			cmd := exec.Command(filepath.Join(bin, tc.tool), tc.args...)
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			code := 0
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				code = exit.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != tc.code || stdout.String() != tc.stdout || stderr.String() != tc.stderr {
				t.Fatalf("got exit %d, stdout %q, stderr %q; want %d, %q, %q",
					code, stdout.String(), stderr.String(), tc.code, tc.stdout, tc.stderr)
			}
		})
	}
}

// vault-time-check against a stub chronyc: what it logs for each state of
// chronyd's sources, that it waits for the selection only within its
// budget, and that it always exits 0 (the time check never stops a boot).
func TestVaultTimeCheck(t *testing.T) {
	const (
		sel   = "^* 169.254.169.123               3   4   377    12    -21us[  -25us] +/-  301us\n"
		unsel = "^? 169.254.169.123               0   4     0     -     +0ns[   +0ns] +/-    0ns\n"
		extra = "^? 54.90.191.9                   4   6     1     2  -1105us[-1105us] +/- 7004us\n"
		head  = "MS Name/IP address         Stratum Poll Reach LastRx Last sample\n" +
			"===============================================================================\n"
		only     = "time: Amazon Time Sync (169.254.169.123) selected, the only source"
		notSel   = "warning: time: 169.254.169.123 not selected"
		besides  = "warning: time: sources besides 169.254.169.123: 54.90.191.9"
		noSource = "warning: time: chronyd lists no time source"
		noRead   = "warning: time: chronyc cannot read chronyd's sources"
		noTime   = "warning: time: no time left to check the sources"
		unres    = "^? ID#0000000001                0   6     0     -     +0ns[   +0ns] +/-    0ns\n"
	)
	script, err := filepath.Abs("../deploy/host/vault-time-check")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		outputs []string // chronyc's output on each call (the last repeats); "HANG" sleeps
		budget  string
		want    []string
		not     []string
		min     time.Duration // at least this long (it waited)
		max     time.Duration
		noCall  bool // chronyc is never run
		hangN   bool // chronyc -N hangs
	}{
		{name: "selected", outputs: []string{head + sel}, budget: "60", want: []string{only, "time source: ^* 169.254.169.123"}, not: []string{"warning"}, max: 3 * time.Second},
		{name: "selected on the third call", outputs: []string{"", head + unsel, head + sel}, budget: "60", want: []string{only}, not: []string{"warning"}, min: 3 * time.Second, max: 8 * time.Second},
		{name: "selected with another source", outputs: []string{head + sel + extra}, budget: "60", want: []string{besides, "time source: ^? 54.90.191.9"}, not: []string{only, notSel}, max: 3 * time.Second},
		{name: "not selected", outputs: []string{head + unsel + extra}, budget: "5", want: []string{notSel, besides}, not: []string{only}, min: 2 * time.Second, max: 8 * time.Second},
		{name: "chronyd down", outputs: []string{"506 Cannot talk to daemon\n"}, budget: "3", want: []string{noRead}, not: []string{only, notSel, noSource}, max: 6 * time.Second},
		{name: "no sources", outputs: []string{head}, budget: "3", want: []string{noSource}, not: []string{only, notSel, noRead}, max: 6 * time.Second},
		{name: "an unresolved pool, -N hanging", outputs: []string{head + sel + unres}, budget: "60", hangN: true, want: []string{"sources besides 169.254.169.123: ID#0000000001"}, not: []string{only, "time source name:"}, min: 3 * time.Second, max: 8 * time.Second},
		{name: "an unresolved pool", outputs: []string{head + sel + unres}, budget: "60", want: []string{"sources besides 169.254.169.123: ID#0000000001", "time source name: ^? ID#0000000001"}, not: []string{only}, max: 4 * time.Second},
		{name: "no budget", outputs: []string{head + sel}, budget: "0", want: []string{noTime}, not: []string{only, "time source:"}, max: 2 * time.Second, noCall: true},
		{name: "a bad budget", outputs: []string{head + sel}, budget: "x", want: []string{"warning: time: vault-time-check: not a number of seconds: x"}, not: []string{only, noTime}, max: 2 * time.Second, noCall: true},
		{name: "selected but chronyc failed", outputs: []string{"FAIL\n" + head + sel}, budget: "4", want: []string{noRead}, not: []string{only, noSource}, min: 2 * time.Second, max: 8 * time.Second},
		{name: "169.254.169.123 twice", outputs: []string{head + sel + unsel}, budget: "60", want: []string{"sources besides 169.254.169.123: 169.254.169.123"}, not: []string{only, notSel}, max: 3 * time.Second},
		{name: "another source selected", outputs: []string{head + unsel + "^* 54.90.191.9                   4   6   377     2  -1105us[-1105us] +/- 7004us\n"}, budget: "4", want: []string{notSel, besides}, not: []string{only}, min: 2 * time.Second, max: 8 * time.Second},
		{name: "chronyc hangs", outputs: []string{"HANG"}, budget: "4", want: []string{noRead}, min: 3 * time.Second, max: 9 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for i, o := range tc.outputs {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("out%d", i)), []byte(o), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hangN {
				if err := os.WriteFile(filepath.Join(dir, "hangN"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			// The stub counts its calls, records its arguments and prints
			// out<n>, the last one once the calls run past them; with
			// hangN, -N sleeps.
			stub := fmt.Sprintf(`#!/usr/bin/env bash
d=%q
[[ $1 == -N && -e $d/hangN ]] && { echo "$*" >>"$d/args"; exec sleep 30; }
n=$(cat "$d/n" 2>/dev/null || echo 0)
echo $((n + 1)) >"$d/n"
echo "$*" >>"$d/args"
((n < %d)) || n=%d
f="$d/out$n"
[[ $(<"$f") == HANG ]] && exec sleep 30
if [[ $(head -1 "$f") == FAIL ]]; then
	tail -n +2 "$f"
	exit 1
fi
cat "$f"
[[ -s $f && $(<"$f") != 506* ]]
`, dir, len(tc.outputs)-1, len(tc.outputs)-1)
			if err := os.WriteFile(filepath.Join(dir, "chronyc"), []byte(stub), 0o755); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", script, tc.budget)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			start := time.Now()
			out, err := cmd.CombinedOutput()
			took := time.Since(start)
			if err != nil {
				t.Fatalf("exit %v, want 0\n%s", err, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(string(out), w) {
					t.Errorf("lacks %q:\n%s", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(string(out), w) {
					t.Errorf("has %q:\n%s", w, out)
				}
			}
			if took < tc.min || took > tc.max {
				t.Errorf("took %v, want %v to %v", took, tc.min, tc.max)
			}
			if tc.noCall {
				if _, err := os.Stat(filepath.Join(dir, "args")); err == nil {
					t.Error("chronyc ran")
				}
				return
			}
			for _, a := range strings.Split(strings.TrimSpace(read(t, filepath.Join(dir, "args"))), "\n") {
				if a != "-n sources -a" && (a != "-N sources -a" || !strings.Contains(tc.name, "unresolved")) {
					t.Errorf("chronyc %q, want -n sources -a", a)
				}
			}
		})
	}
}

// chrony-units-check, as install.sh runs it at the image build, against a
// stub systemctl answering as AL2023 with install.sh's changes would: it
// passes only then, and fails on each departure and on any failed query.
func TestChronyUnitsCheck(t *testing.T) {
	script, err := filepath.Abs("../deploy/host/chrony-units-check")
	if err != nil {
		t.Fatal(err)
	}
	masked := []string{"update-motd.service", "update-motd.timer", "update-motd-onboot.timer", "chrony-config.service", "chrony-config.timer"}
	const (
		pre   = "ExecStartPre={ path=/usr/bin/mkdir ; argv[]=/usr/bin/mkdir -p /run/chrony.d ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
		start = "ExecStart={ path=/usr/sbin/chronyd ; argv[]=/usr/sbin/chronyd $OPTIONS ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
		list  = "chrony-config.service masked enabled\nchronyd.service enabled enabled\nupdate-motd.service masked disabled\n" +
			"chrony-config.timer masked enabled\nupdate-motd-onboot.timer masked enabled\nupdate-motd.timer masked enabled\n"
		sysconfig = "# Command-line options for chronyd\nOPTIONS=\"-F 2\"\n\nUSE_AMAZON_NTP_POOL=\"yes\"\n"
	)
	// Each file is one answer of the stub: name -> content; "FAIL" as its
	// first line makes the stub print the rest and exit 1.
	stock := map[string]string{
		"list":                  list,
		"show-exec":             pre + start,
		"show-Requires":         "sysinit.target system.slice\n",
		"show-Requisite":        "\n",
		"show-BindsTo":          "\n",
		"show-EnvironmentFiles": "/etc/sysconfig/chronyd (ignore_errors=yes)\n",
		"show-Environment":      "\n",
	}
	enabled := map[string]string{"chronyd.service": "enabled", "sysinit.target": "static", "system.slice": "static"}
	for _, u := range masked {
		enabled[u] = "masked"
	}
	cases := []struct {
		name      string
		answers   map[string]string // replaces stock answers
		state     map[string]string // replaces is-enabled states
		load      map[string]string // replaces LoadStates ("FAIL\n<rest>": prints <rest>, then fails)
		sysconfig string            // replaces the sysconfig file; "-" removes it
		noChronyd bool
		want      string // "" passes; else a part of the error
	}{
		{name: "as install.sh leaves it"},
		{name: "no chronyd", noChronyd: true, want: "chronyd is not installed"},
		{name: "chronyd disabled", state: map[string]string{"chronyd.service": "disabled"}, want: "chronyd.service is not enabled"},
		{name: "list-unit-files fails", answers: map[string]string{"list": "FAIL\n"}, want: "systemctl list-unit-files failed"},
		{name: "list-unit-files fails part way", answers: map[string]string{"list": "FAIL\nchronyd.service enabled enabled\n"}, want: "systemctl list-unit-files failed"},
		{name: "a listed unit not masked", answers: map[string]string{"list": list + "update-motd-extra.timer enabled enabled\n"}, state: map[string]string{"update-motd-extra.timer": "enabled"}, want: "update-motd-extra.timer is not masked"},
		{name: "a named unit not masked", state: map[string]string{"update-motd-onboot.timer": "enabled"}, want: "update-motd-onboot.timer is not masked"},
		{name: "a named unit missing", state: map[string]string{"chrony-config.timer": "not-found"}, want: "chrony-config.timer is not masked"},
		{name: "a named unit neither installed nor masked", answers: map[string]string{"list": strings.Replace(list, "update-motd-onboot.timer masked enabled\n", "", 1)},
			state: map[string]string{"update-motd-onboot.timer": "not-found"}, want: "update-motd-onboot.timer is not masked"},
		{name: "a listed unit masked at runtime only", state: map[string]string{"chrony-config.service": "masked-runtime"}, want: "chrony-config.service is not masked"},
		{name: "Requires a masked unit", answers: map[string]string{"show-Requires": "sysinit.target chrony-config.service\n"}, load: map[string]string{"chrony-config.service": "masked"},
			want: "chronyd.service Requires chrony-config.service is not loaded (masked)"},
		{name: "BindsTo a masked unit", answers: map[string]string{"show-BindsTo": "update-motd.service\n"}, load: map[string]string{"update-motd.service": "masked"},
			want: "chronyd.service BindsTo update-motd.service is not loaded (masked)"},
		{name: "Requires a missing unit", answers: map[string]string{"show-Requires": "sysinit.target nosuch.service\n"}, want: "chronyd.service Requires nosuch.service is not loaded (not-found)"},
		{name: "a failed LoadState lookup", load: map[string]string{"system.slice": "FAIL"}, want: "chronyd.service Requires system.slice is not loaded (no state)"},
		{name: "a LoadState printed, then the lookup fails", load: map[string]string{"system.slice": "FAIL\nloaded"}, want: "chronyd.service Requires system.slice is not loaded (no state)"},
		{name: "an unknown LoadState", load: map[string]string{"system.slice": "error"}, want: "chronyd.service Requires system.slice is not loaded (error)"},
		{name: "an empty LoadState", load: map[string]string{"sysinit.target": ""}, want: "chronyd.service Requires sysinit.target is not loaded (no state)"},
		{name: "show EnvironmentFiles fails part way", answers: map[string]string{"show-EnvironmentFiles": "FAIL\n/etc/sysconfig/chronyd (ignore_errors=yes)\n"}, want: "systemctl show chronyd.service failed"},
		{name: "show Requires fails", answers: map[string]string{"show-Requires": "FAIL\n"}, want: "systemctl show -p Requires chronyd.service failed"},
		{name: "show Requisite fails part way", answers: map[string]string{"show-Requisite": "FAIL\nsysinit.target\n"}, want: "systemctl show -p Requisite chronyd.service failed"},
		{name: "show of the commands fails", answers: map[string]string{"show-exec": "FAIL\n" + pre + start}, want: "systemctl show chronyd.service failed"},
		{name: "show Environment fails", answers: map[string]string{"show-Environment": "FAIL\n"}, want: "systemctl show chronyd.service failed"},
		{name: "another ExecStart", answers: map[string]string{"show-exec": pre + strings.Replace(start, "chronyd $OPTIONS", "chronyd -f /etc/alt.conf", 1)}, want: "does not start as AL2023 ships it"},
		{name: "another environment file", answers: map[string]string{"show-EnvironmentFiles": "/etc/default/chronyd (ignore_errors=yes)\n"}, want: "does not start as AL2023 ships it"},
		{name: "an Environment", answers: map[string]string{"show-Environment": "OPTIONS=-f/x\n"}, want: "does not start as AL2023 ships it"},
		{name: "other OPTIONS", sysconfig: "OPTIONS=\"-F 2 -f /etc/alt.conf\"\n", want: "does not start as AL2023 ships it"},
		{name: "OPTIONS with spaces", sysconfig: sysconfig + "OPTIONS = \"-f /etc/alt.conf\"\n", want: "does not start as AL2023 ships it"},
		{name: "a pool in ExecCondition", answers: map[string]string{"show-exec": "ExecCondition={ path=/bin/sh ; argv[]=/bin/sh -c ln -s /usr/share/chrony/ntp-pool.sources /run/chrony.d/ ; ignore_errors=no }\n" + pre + start},
			want: "a chronyd start command names a pool"},
		{name: "two OPTIONS", sysconfig: sysconfig + "export OPTIONS=\"-f /x\"\n", want: "does not start as AL2023 ships it"},
		{name: "no sysconfig", sysconfig: "-", want: "does not start as AL2023 ships it"},
		{name: "the stock pool drop-in", answers: map[string]string{"show-exec": pre +
			"ExecStartPre={ path=/bin/sh ; argv[]=/bin/sh -c [ -f /run/chrony.d/.configured ] || ln -s /usr/share/chrony/ntp-pool.sources /run/chrony.d/ ; ignore_errors=no }\n" + start},
			want: "a chronyd start command names a pool"},
		{name: "a source into /run/chrony.d", answers: map[string]string{"show-exec": pre +
			"ExecStartPre={ path=/bin/cp ; argv[]=/bin/cp /etc/x.sources /run/chrony.d/ ; ignore_errors=no }\n" + start},
			want: "a chronyd start command adds a source: /bin/cp /etc/x.sources /run/chrony.d/"},
		{name: "a source after our mkdir", answers: map[string]string{"show-exec": start +
			"ExecStartPre={ path=/bin/sh ; argv[]=/bin/sh -c /usr/bin/mkdir -p /run/chrony.d && cp /etc/x.sources /run/chrony.d/ ; ignore_errors=no }\n"},
			want: "a chronyd start command adds a source: /bin/sh -c /usr/bin/mkdir -p /run/chrony.d && cp /etc/x.sources /run/chrony.d/"},
		{name: "a pool after a semicolon", answers: map[string]string{"show-exec": pre + start +
			"ExecStartPost={ path=/bin/sh ; argv[]=/bin/sh -c true; ln -s /usr/share/chrony/ntp-pool.sources /var/x ; ignore_errors=no }\n"},
			want: "a chronyd start command names a pool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			root := filepath.Join(dir, "root")
			for _, d := range []string{"usr/sbin", "etc/sysconfig", "ans", "state", "load", "bin"} {
				if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write := func(p, v string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(p, []byte(v), mode); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.noChronyd {
				write(filepath.Join(root, "usr/sbin/chronyd"), "#!/bin/sh\n", 0o755)
			}
			sc := sysconfig
			if tc.sysconfig != "" {
				sc = tc.sysconfig
			}
			if sc != "-" {
				write(filepath.Join(root, "etc/sysconfig/chronyd"), sc, 0o644)
			}
			ans := map[string]string{}
			for k, v := range stock {
				ans[k] = v
			}
			for k, v := range tc.answers {
				ans[k] = v
			}
			for k, v := range ans {
				write(filepath.Join(root, "ans", k), v, 0o644)
			}
			st := map[string]string{}
			for k, v := range enabled {
				st[k] = v
			}
			for k, v := range tc.state {
				st[k] = v
			}
			for k, v := range st {
				write(filepath.Join(root, "state", k), v+"\n", 0o644)
			}
			ld := map[string]string{"sysinit.target": "loaded", "system.slice": "loaded"}
			for k, v := range tc.load {
				ld[k] = v
			}
			for k, v := range ld {
				write(filepath.Join(root, "load", k), v+"\n", 0o644)
			}
			// The stub answers the queries chrony-units-check makes, and
			// fails on any other.
			write(filepath.Join(root, "bin/systemctl"), fmt.Sprintf(`#!/usr/bin/env bash
d=%q
answer() {
	if [[ $(head -1 "$d/ans/$1") == FAIL ]]; then
		tail -n +2 "$d/ans/$1"
		exit 1
	fi
	cat "$d/ans/$1"
}
case "$*" in
"is-enabled -- "*)
	s=$(cat "$d/state/$3" 2>/dev/null || echo not-found)
	echo "$s"
	[[ $s == enabled || $s == static ]] ;;
"list-unit-files --no-legend --plain") answer list ;;
"show -p ExecCondition -p ExecStartPre -p ExecStart -p ExecStartPost chronyd.service") answer show-exec ;;
"show -p LoadState --value -- "*)
	f="$d/load/$6"
	[[ -f $f ]] || { echo not-found; exit 0; }
	if [[ $(head -1 "$f") == FAIL ]]; then
		tail -n +2 "$f"
		exit 1
	fi
	cat "$f" ;;
"show -p "*" --value chronyd.service") answer "show-$3" ;;
*) echo "stub systemctl: $*" >&2; exit 3 ;;
esac
`, root), 0o755)
			cmd := exec.Command("bash", append([]string{script, root}, masked...)...)
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v\n%s", err, out)
			case tc.want != "" && (err == nil || !strings.Contains(string(out), tc.want)):
				t.Fatalf("got %v %q, want a refusal with %q", err, out, tc.want)
			}
		})
	}
}
