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

// hwrngAvailablePath lists the hardware RNGs the kernel has (rng_available):
// named in a refusal, so the console shows what could have been selected.
const hwrngAvailablePath = "sys/devices/virtual/misc/hw_random/rng_available"

// wantHWRNG is the Nitro Security Module's RNG (docs/KERNEL.md): the
// hardware RNG a release enclave requires.
const wantHWRNG = "nsm-hwrng"

// errHWRNG: the hardware RNG is not known to be the NSM's (another one, or
// the file cannot be read).
var errHWRNG = errors.New("the hardware RNG check failed (nsm-hwrng required)")

// hwrngReadMax caps the read: the kernel writes the provider's name and a
// newline, a few bytes; more is no provider's name. rng_available, a list,
// is read to the same cap: it is only reported.
const hwrngReadMax = 64

// readHWRNG reads root's path, at most hwrngReadMax+1 bytes (one more than
// any value checkHWRNG accepts, so a longer file is seen as longer).
func readHWRNG(root fs.FS, path string) ([]byte, error) {
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, hwrngReadMax+1))
}

// hwrngAvailable is rng_available for a refusal's message, cut to
// hwrngReadMax bytes, or why it cannot be read.
func hwrngAvailable(root fs.FS) string {
	b, err := readHWRNG(root, hwrngAvailablePath)
	if err != nil {
		return fmt.Sprintf("/%s cannot be read: %v", hwrngAvailablePath, err)
	}
	return fmt.Sprintf("/%s reads %q", hwrngAvailablePath, b[:min(len(b), hwrngReadMax)])
}

// checkHWRNG is the enclave's first check at start, before the first ETK or
// any other key is generated: the kernel's current hardware RNG (root's
// hwrngPath) must read exactly nsm-hwrng, as the kernel writes it (with its
// newline, or without). Any other content (spaces, another case, another
// name around it, more than hwrngReadMax bytes), an empty or missing file,
// or one that cannot be read stops a release build (fail closed: the enclave
// does not start). It is a selection check: rng_current names the provider
// the kernel has selected at that instant. It shows neither that the NSM's
// bytes reached the CSPRNG before the first key, nor that the NSM is its
// only source (the hypervisor's boot seed is one too; the CPU's seed is
// mixed in, not counted: random.trust_cpu=off). A development build (dev,
// -tags devenclave) has no NSM device to check and says so on log instead.
func checkHWRNG(root fs.FS, dev bool, log io.Writer) error {
	if dev {
		fmt.Fprintln(log, "vault-enclave: DEVELOPMENT build: the hardware RNG is not checked (a release enclave requires nsm-hwrng)")
		return nil
	}
	b, err := readHWRNG(root, hwrngPath)
	if err != nil {
		return fmt.Errorf("%w: /%s cannot be read: %v; %s", errHWRNG, hwrngPath, err, hwrngAvailable(root))
	}
	if got := string(b); got != wantHWRNG && got != wantHWRNG+"\n" {
		return fmt.Errorf("%w: /%s reads %q; %s", errHWRNG, hwrngPath, b[:min(len(b), hwrngReadMax)], hwrngAvailable(root))
	}
	return nil
}
