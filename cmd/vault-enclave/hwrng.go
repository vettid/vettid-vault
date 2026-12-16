package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// hwrngReadMax caps the read: the kernel writes the provider's name and a
// newline, a few bytes; more is no provider's name.
const hwrngReadMax = 64

// checkHWRNG is the enclave's first check at start, before the first ETK or
// any other key is generated: the kernel's current hardware RNG (root's
// hwrngPath) must read exactly nsm-hwrng, as the kernel writes it (with its
// newline, or without). Any other content (spaces, another case, another
// name around it, more than hwrngReadMax bytes), an empty or missing file,
// or one that cannot be read stops a release build (fail closed: the
// enclave does not start). It is a selection check: rng_current names the
// provider the kernel has selected at that instant. It shows neither that
// the NSM's bytes reached the CSPRNG before the first key, nor that the NSM
// is its only source (random.trust_cpu=on credits the CPU's too). A
// development build (dev, -tags devenclave) has no NSM device to check and
// says so on log instead.
func checkHWRNG(root fs.FS, dev bool, log io.Writer) error {
	if dev {
		fmt.Fprintln(log, "vault-enclave: DEVELOPMENT build: the hardware RNG is not checked (a release enclave requires nsm-hwrng)")
		return nil
	}
	f, err := root.Open(hwrngPath)
	if err != nil {
		return fmt.Errorf("%w: /%s cannot be read: %v", errHWRNG, hwrngPath, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, hwrngReadMax+1))
	if err != nil {
		return fmt.Errorf("%w: /%s cannot be read: %v", errHWRNG, hwrngPath, err)
	}
	if got := string(b); got != wantHWRNG && got != wantHWRNG+"\n" {
		return fmt.Errorf("%w: /%s reads %q", errHWRNG, hwrngPath, b[:min(len(b), hwrngReadMax)])
	}
	return nil
}
