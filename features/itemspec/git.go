package itemspec

import "strings"

// Git transfers (VAULT-MESSAGING §10.11 "Git transfers", 0.101.0).
const (
	// MaxGitURL bounds a transfer's URL, in bytes.
	MaxGitURL = 512
	// MaxGitBranch bounds a branch name, in bytes.
	MaxGitBranch = 200
	// MaxGitPins is the most transfer pins a git entry holds.
	MaxGitPins = 16
	// MaxGitUser bounds a git entry's user, in bytes.
	MaxGitUser = 128
	// DefaultGitUser is a git entry's user when it sets none.
	DefaultGitUser = "x-access-token"
	// The transfers.
	GitFetch = "fetch"
	GitPush  = "push"
)

// ValidGitURL reports whether u is a transfer's URL in its canonical
// form, compared byte for byte: "https://" + host + optional ":port" +
// path, at most MaxGitURL bytes, nothing else (§10.11). The host is a
// lowercase DNS name whose last label starts with a letter (no form of an
// IP address); the port is 1-65535 in decimal without leading zeros,
// never 443; the path is one or more segments of 1-255 bytes of
// A-Z a-z 0-9 . _ ~ -, none "." or "..", no trailing "/".
func ValidGitURL(u string) bool {
	if len(u) > MaxGitURL || !strings.HasPrefix(u, "https://") {
		return false
	}
	rest := u[len("https://"):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return false // no path
	}
	hostport, path := rest[:slash], rest[slash:]
	host, port, hasPort := strings.Cut(hostport, ":")
	if !validGitHost(host) || hasPort && !validGitPort(port) {
		return false
	}
	return validGitPath(path)
}

func validGitHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false // also a final dot, or two in a row
		}
		for i := 0; i < len(l); i++ {
			if c := l[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return last[0] >= 'a' && last[0] <= 'z' // refuses every form of an IP address
}

func validGitPort(p string) bool {
	if p == "" || len(p) > 5 || p[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return false
		}
		n = n*10 + int(c-'0')
	}
	return n >= 1 && n <= 65535 && n != 443
}

func validGitPath(p string) bool {
	if p == "" || p[len(p)-1] == '/' {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "" || len(seg) > 255 || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if c := seg[i]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '~' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidBranch reports whether b is a branch name (under refs/heads/,
// written without it): 1-200 bytes of A-Z a-z 0-9 . _ / -, not starting
// with "-" or "/", not ending with "/", no "//" and no ".."; no segment
// starts with "." or ends with "." or ".lock" (§10.11).
func ValidBranch(b string) bool {
	if b == "" || len(b) > MaxGitBranch || b[0] == '-' || b[0] == '/' || b[len(b)-1] == '/' ||
		strings.Contains(b, "//") || strings.Contains(b, "..") {
		return false
	}
	for i := 0; i < len(b); i++ {
		if c := b[i]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '/' || c == '-') {
			return false
		}
	}
	for _, seg := range strings.Split(b, "/") {
		if strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

// ValidBranchPattern reports whether p is a branch pattern, allowed in a
// pin only: a branch name, or "<prefix>/*" with prefix a branch name.
func ValidBranchPattern(p string) bool {
	if prefix, ok := strings.CutSuffix(p, "/*"); ok {
		return ValidBranch(prefix) && len(p) <= MaxGitBranch
	}
	return ValidBranch(p)
}

// BranchMatches reports whether branch matches pattern: the same name, or
// for "<prefix>/*" every branch that starts with "<prefix>/".
func BranchMatches(pattern, branch string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "/*"); ok {
		return strings.HasPrefix(branch, prefix+"/")
	}
	return pattern == branch
}

// ValidGitUser reports whether u is a git entry's user: 1-128 bytes of
// A-Z a-z 0-9 . _ - + @.
func ValidGitUser(u string) bool {
	if u == "" || len(u) > MaxGitUser {
		return false
	}
	for i := 0; i < len(u); i++ {
		if c := u[i]; !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '+' || c == '@') {
			return false
		}
	}
	return true
}

// GitTransferEntry reports whether program is a git entry for user,
// transfer pins and transfers (0.101.16): its last element is git or
// git.exe, without case. (The rule that a run of git without a transfer
// always asks reads git as the shell flag does, GitAsksEntry.)
func GitTransferEntry(program string) bool {
	b := strings.ToLower(LastElement(program))
	return b == "git" || b == "git.exe"
}

// GitAsksEntry reports whether program is git for the rule that a run of
// it without a transfer always asks (0.101.16): its last element read as
// the shell flag reads it (flagBase), so git.cmd too.
func GitAsksEntry(program string) bool {
	return flagBase(LastElement(program)) == "git"
}
