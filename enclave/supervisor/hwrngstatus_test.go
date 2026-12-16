package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The self-test records rng_current and rng_available as the kernel wrote them (quoted, so a space or a strange byte
// shows), and why a file could not be read; it is OK only on nsm-hwrng, exactly.
func TestHWRNGStatus(t *testing.T) {
	old := hwrngDir
	t.Cleanup(func() { hwrngDir = old })
	for _, c := range []struct {
		name       string
		cur, avail string // "" for a missing file
		want       string
		ok         bool
	}{
		{"nsm-hwrng", "nsm-hwrng\n", "nsm-hwrng smccc_trng\n", `current="nsm-hwrng" available="nsm-hwrng smccc_trng"`, true},
		{"another", "smccc_trng\n", "smccc_trng nsm-hwrng\n", `current="smccc_trng" available="smccc_trng nsm-hwrng"`, false},
		{"a space", "nsm-hwrng \n", "nsm-hwrng\n", `current="nsm-hwrng " available="nsm-hwrng"`, false},
		{"none", "none\n", "\n", `current="none" available=""`, false},
		{"missing", "", "", "current=(", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			hwrngDir = t.TempDir()
			for name, v := range map[string]string{"rng_current": c.cur, "rng_available": c.avail} {
				if v != "" {
					if err := os.WriteFile(filepath.Join(hwrngDir, name), []byte(v), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			got, ok := hwrngStatus()
			if ok != c.ok || !strings.HasPrefix(got, c.want) {
				t.Fatalf("hwrngStatus = %q, %v; want %q…, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

// Each file is read to a cap: the record stays a line.
func TestHWRNGStatusIsCapped(t *testing.T) {
	old := hwrngDir
	t.Cleanup(func() { hwrngDir = old })
	hwrngDir = t.TempDir()
	big := strings.Repeat("x", 1<<20)
	for _, name := range []string{"rng_current", "rng_available"} {
		if err := os.WriteFile(filepath.Join(hwrngDir, name), []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := hwrngStatus(); ok || len(got) > 2*hwrngStatusMax+64 {
		t.Fatalf("hwrngStatus: %d bytes, ok %v", len(got), ok)
	}
}

// The directory is the kernel's (Documentation/admin-guide/hw_random.rst), the one cmd/vault-enclave checks.
func TestHWRNGDirIsTheKernels(t *testing.T) {
	if hwrngDir != "/sys/devices/virtual/misc/hw_random" {
		t.Fatalf("hwrngDir = %q", hwrngDir)
	}
}
