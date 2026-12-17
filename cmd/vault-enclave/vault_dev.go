//go:build devenclave

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/vettid/vettid-vault/enclave/supervisor"
	"github.com/vettid/vettid-vault/enclave/vaultproc"
	"github.com/vettid/vettid-vault/internal/enclavetest"
)

// platform (development): TCP to the parent, the TEST-ONLY fake NSM with
// the PCRs of test release N, and the TEST-ONLY TLS root for every egress
// host (enclavetest.DevSupervisor). The supervisor, egress transport, KMS
// client (SigV4, TLS, Recipient CMS) and host protocol are the release
// code.
func platform() (supervisor.Config, error) {
	release := flag.Uint64("release", 3, "test release number (PCRs from enclavetest.Spec)")
	control := flag.String("control", "127.0.0.1:5000", "parent control address (TCP)")
	egress := flag.String("egress", "127.0.0.1:5001", "parent egress address (TCP)")
	relayURL := flag.String("relay-url", "https://relay.vettid.test", "relay base URL (its host is allowlisted)")
	maxVaults := flag.Int("max-vaults", 0, "vault cap (0 = none)")
	downLock := flag.Duration("down-lock", 30*time.Second, "lock every vault after this long without a ping from the parent (the parent's -heartbeat must be well under it)")
	uidBase := flag.Int("vault-uid-base", 0, "run vault processes under uid/gid base+i (needs root; 0: keep ids)")
	debug := flag.Bool("debug", false, "debug logging")
	devPolicy := flag.String("dev-device-policy", "", "JSON file extending the TEST device-attestation policy (DEVELOPMENT ONLY; enclavetest.DevDevicePolicy)")
	pushURL := flag.String("push-url", "", "push gateway stand-in, https://host (its host is allowlisted; DEVELOPMENT ONLY); empty: push.register is unavailable")
	callsURL := flag.String("calls-url", "", "calling service's issuer stand-in, https://host (its host is allowlisted; DEVELOPMENT ONLY); empty: calls carry no ICE servers")
	recClock := flag.String("dev-recovery-clock", "", "file holding the recovery clock's offset from real time, e.g. 24h, re-read at every check (DEVELOPMENT ONLY; enclavetest.DevRecoveryClock)")
	devFeatures := flag.String("dev-features", "all", "optional features the vaults register: all, none (production release 1's list) or a comma-separated list of actions,calls,intro,leash,location,presence,wallet (DEVELOPMENT ONLY; a release image's list is its embedded channel file's)")
	timeScale := flag.Uint64("dev-time-scale", 1, "time scale: the waits of STAGING-TIME-SCALE §2.1 are divided by it, e.g. 3600 makes the owner check's 24 h 24 s (1 to 86400; DEVELOPMENT ONLY; a release image's scale is its channel file's, 1 in production)")
	flag.Parse()
	if flag.NArg() != 0 {
		return supervisor.Config{}, fmt.Errorf("unexpected arguments %q", flag.Args())
	}
	_ = checkHWRNG(nil, true, os.Stderr) // no NSM: logs that the hardware RNG is not checked
	if *timeScale == 0 || *timeScale > 86400 {
		return supervisor.Config{}, fmt.Errorf("-dev-time-scale must be 1 to 86400")
	}
	if *timeScale > 1 {
		fmt.Fprintf(os.Stderr, "vault-enclave: DEVELOPMENT time scale %d: the waits of STAGING-TIME-SCALE §2.1 are divided by it\n", *timeScale)
	}
	var features []string // nil: every optional feature
	if *devFeatures != "all" {
		var err error
		if features, err = enclavetest.ParseDevFeatures(*devFeatures); err != nil {
			return supervisor.Config{}, fmt.Errorf("-dev-features: %w", err)
		}
		fmt.Fprintf(os.Stderr, "vault-enclave: DEVELOPMENT feature list: optional features %q\n", features)
	}
	var dp *enclavetest.DevDevicePolicy
	if *devPolicy != "" {
		b, err := readSmall(*devPolicy, enclavetest.MaxDevDevicePolicySize)
		if err != nil {
			return supervisor.Config{}, fmt.Errorf("-dev-device-policy: %w", err)
		}
		if dp, err = enclavetest.ParseDevDevicePolicy(b); err != nil {
			return supervisor.Config{}, fmt.Errorf("-dev-device-policy: %w", err)
		}
		fmt.Fprintf(os.Stderr, "vault-enclave: DEVELOPMENT device policy from %s extends the TEST policy: %v\n", *devPolicy, dp.Summary())
	}
	if *recClock != "" {
		abs, err := filepath.Abs(*recClock)
		if err != nil {
			return supervisor.Config{}, fmt.Errorf("-dev-recovery-clock: %w", err)
		}
		*recClock = abs
		fmt.Fprintf(os.Stderr, "vault-enclave: DEVELOPMENT recovery clock: real time plus the duration in %s\n", abs)
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	exe, err := os.Executable()
	if err != nil {
		return supervisor.Config{}, err
	}
	cfg, err := enclavetest.DevSupervisor(enclavetest.DevOptions{Release: *release, Control: *control, Egress: *egress,
		RelayURL: *relayURL, MaxVaults: *maxVaults, DownLock: *downLock, LogLevel: lvl, DevicePolicy: dp, RecoveryClock: *recClock, PushURL: *pushURL, CallsURL: *callsURL, TimeScale: *timeScale,
		VaultExec: append(append(append(append(append(append(append([]string{exe, vaultproc.Arg}, enclavetest.DevVaultArgs(*release, *relayURL)...),
			enclavetest.DevVaultPolicyArgs(dp)...), enclavetest.DevVaultRecoveryClockArgs(*recClock)...), enclavetest.DevVaultPushArgs(*pushURL)...), enclavetest.DevVaultCallsArgs(*callsURL)...), enclavetest.DevVaultFeatureArgs(features)...), enclavetest.DevVaultTimeScaleArgs(*timeScale)...)})
	cfg.Proc.UIDBase = *uidBase
	cfg.Harden = true
	return cfg, err
}

// vaultPlatform (development): the TEST-ONLY configuration of the test
// release, from the arguments the supervisor passed.
func vaultPlatform(args []string) (vaultproc.Platform, error) {
	return enclavetest.DevVaultPlatform(args)
}

// readSmall reads a regular file of at most max bytes.
func readSmall(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("file too large")
	}
	return b, nil
}
