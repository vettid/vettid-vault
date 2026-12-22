package enclave

import (
	"testing"

	"github.com/vettid/vettid-vault/enclave/releasecfg"
)

// The channel file's calls_url reaches the enclave's Config (and from there the vault processes' client).
func TestReleaseConfigCarriesCallsURL(t *testing.T) {
	rc := &releasecfg.Config{Channel: releasecfg.ChannelStaging, CallsURL: "https://calls.staging.vettid.org"}
	if cfg := releaseConfigFor(rc, "i-1", DefaultRelayURL); cfg.CallsURL != rc.CallsURL {
		t.Fatalf("CallsURL = %q", cfg.CallsURL)
	}
	if cfg := releaseConfigFor(&releasecfg.Config{Channel: releasecfg.ChannelStaging}, "i-1", DefaultRelayURL); cfg.CallsURL != "" {
		t.Fatalf("CallsURL without one = %q", cfg.CallsURL)
	}
}

// (VAULT-MESSAGING 0.100.24) calls_stun reaches the enclave's configuration, and from there the vault's options.
func TestReleaseConfigCarriesCallsSTUN(t *testing.T) {
	stun := []string{"stun:turn.staging.vettid.org:3478"}
	rc := &releasecfg.Config{Channel: releasecfg.ChannelStaging, CallsURL: "https://calls.staging.vettid.org", CallsSTUN: stun}
	if cfg := releaseConfigFor(rc, "i-1", DefaultRelayURL); len(cfg.CallsSTUN) != 1 || cfg.CallsSTUN[0] != stun[0] {
		t.Fatalf("CallsSTUN = %v", cfg.CallsSTUN)
	}
	if cfg := releaseConfigFor(&releasecfg.Config{Channel: releasecfg.ChannelStaging}, "i-1", DefaultRelayURL); cfg.CallsSTUN != nil {
		t.Fatalf("CallsSTUN without one = %v", cfg.CallsSTUN)
	}
}
