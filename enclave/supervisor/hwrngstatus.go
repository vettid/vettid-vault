package supervisor

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// hwrngDir holds the kernel's hardware RNG files (a variable for the tests).
var hwrngDir = "/sys/devices/virtual/misc/hw_random"

// hwrngStatusMax caps each file's read: a provider's name, or a short list.
const hwrngStatusMax = 256

// hwrngStatus is the self-test's record of the kernel's hardware RNGs
// (docs/SMOKE.md, kernel.hwrng): rng_current, the provider selected at
// that instant, and rng_available, every one the kernel has. ok says
// rng_current is nsm-hwrng. A release enclave starts only then
// (cmd/vault-enclave, checkHWRNG), so the check is informational: it
// records, on each release's hardware, what else the kernel could select.
// It is a selection record only: it shows neither which source fed the
// CSPRNG nor that the NSM is its only one.
func hwrngStatus() (detail string, ok bool) {
	cur, cerr := readHWRNGFile("rng_current")
	avail, aerr := readHWRNGFile("rng_available")
	return fmt.Sprintf("current=%s available=%s", orErr(cur, cerr), orErr(avail, aerr)), cerr == nil && cur == "nsm-hwrng"
}

func readHWRNGFile(name string) (string, error) {
	f, err := os.Open(filepath.Join(hwrngDir, name))
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, hwrngStatusMax))
	return strings.TrimSuffix(string(b), "\n"), err
}

func orErr(v string, err error) string {
	if err != nil {
		return "(" + errText(err) + ")"
	}
	return fmt.Sprintf("%q", v)
}
