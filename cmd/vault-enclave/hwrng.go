package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
)

// hwrngPath is the kernel's current hardware RNG, under the root (sysfs):
// a device that feeds the kernel CSPRNG every key is drawn from (getrandom).
const hwrngPath = "sys/devices/virtual/misc/hw_random/rng_current"

// wantHWRNG is the Nitro Security Module's RNG (docs/KERNEL.md): the
// hardware RNG a release enclave requires.
const wantHWRNG = "nsm-hwrng"

// errHWRNG: the hardware RNG is not known to be the NSM's (another one, or
// the file cannot be read).
var errHWRNG = errors.New("the hardware RNG check failed (nsm-hwrng required)")

// checkHWRNG is the enclave's first check at start, before the first ETK or
// any other key is generated: the kernel's current hardware RNG (root's
// hwrngPath) must read nsm-hwrng. Any other value, an empty or missing
// file, or one that cannot be read stops a release build (fail closed: the
// enclave does not start). A development build (dev, -tags devenclave) has
// no NSM device to check and says so on log instead.
func checkHWRNG(root fs.FS, dev bool, log io.Writer) error {
	if dev {
		fmt.Fprintln(log, "vault-enclave: DEVELOPMENT build: the hardware RNG is not checked (a release enclave requires nsm-hwrng)")
		return nil
	}
	b, err := fs.ReadFile(root, hwrngPath)
	if err != nil {
		return fmt.Errorf("%w: /%s cannot be read: %v", errHWRNG, hwrngPath, err)
	}
	got := strings.TrimSpace(string(b))
	if got != wantHWRNG {
		if len(got) > 64 {
			got = got[:64]
		}
		return fmt.Errorf("%w: /%s reads %q", errHWRNG, hwrngPath, got)
	}
	return nil
}
