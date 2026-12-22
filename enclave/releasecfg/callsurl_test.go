package releasecfg

import (
	"errors"
	"strings"
	"testing"
)

// withCallsURL adds a calls_url member (raw JSON value) to a test file.
func withCallsURL(s, raw string) string {
	return strings.Replace(s, `"features":`, `"calls_url":`+raw+`,"features":`, 1)
}

// VAULT-MESSAGING §10.10, §11.10.8: calls_url is optional; a file that names one must name its own channel's
// issuer, and production has none until it has a calling service.
func TestCallsURL(t *testing.T) {
	if f, err := Check(ChannelStaging, []byte(staging(complete(t)))); err != nil || f.CallsURL != "" {
		t.Fatalf("absent: %q %v", f.CallsURL, err)
	}
	f, err := Check(ChannelStaging, []byte(withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `"https://calls.staging.vettid.org"`)))
	if err != nil || f.CallsURL != "https://calls.staging.vettid.org" {
		t.Fatalf("staging: %v", err)
	}
	for name, s := range map[string]string{
		"without the calls feature":  withCallsURL(staging(complete(t)), `"https://calls.staging.vettid.org"`),
		"staging names production's": withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `"https://calls.vettid.org"`),
		"staging names another host": withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `"https://calls.example.org"`),
		"staging, a path":            withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `"https://calls.staging.vettid.org/"`),
		"staging, not a string":      withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `1`),
		"staging, a prefix":          withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `"https://calls.staging.vettid.org.example.org"`),
		"staging, empty":             withCallsURL(withFeatures(staging(complete(t)), `["calls"]`), `""`),
		"production names staging's": withCallsURL(withFeatures(complete(t), `["calls"]`), `"https://calls.staging.vettid.org"`),
		"production names its own":   withCallsURL(withFeatures(complete(t), `["calls"]`), `"https://calls.vettid.org"`),
	} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// withCallsSTUN adds a calls_stun member (raw JSON value) to a test file.
func withCallsSTUN(s, raw string) string {
	return strings.Replace(s, `"features":`, `"calls_stun":`+raw+`,"features":`, 1)
}

// VAULT-MESSAGING 0.100.24 §11.10.8: calls_stun is optional, only with calls_url, and exactly the channel's pinned
// list; production has none.
func TestCallsSTUN(t *testing.T) {
	withURL := func(s string) string {
		return withCallsURL(withFeatures(s, `["calls"]`), `"https://calls.staging.vettid.org"`)
	}
	f, err := Check(ChannelStaging, []byte(withCallsSTUN(withURL(staging(complete(t))), `["stun:turn.staging.vettid.org:3478"]`)))
	if err != nil || len(f.CallsSTUN) != 1 || f.CallsSTUN[0] != "stun:turn.staging.vettid.org:3478" {
		t.Fatalf("staging: %v %v", f.CallsSTUN, err)
	}
	if f, err := Check(ChannelStaging, []byte(withURL(staging(complete(t))))); err != nil || f.CallsSTUN != nil {
		t.Fatalf("absent: %v %v", f.CallsSTUN, err)
	}
	for name, s := range map[string]string{
		"without calls_url":      withCallsSTUN(withFeatures(staging(complete(t)), `["calls"]`), `["stun:turn.staging.vettid.org:3478"]`),
		"another host":           withCallsSTUN(withURL(staging(complete(t))), `["stun:turn.example.org:3478"]`),
		"another port":           withCallsSTUN(withURL(staging(complete(t))), `["stun:turn.staging.vettid.org:3479"]`),
		"a turn URL":             withCallsSTUN(withURL(staging(complete(t))), `["turn:turn.staging.vettid.org:3478"]`),
		"one more":               withCallsSTUN(withURL(staging(complete(t))), `["stun:turn.staging.vettid.org:3478","stun:turn.staging.vettid.org:3478"]`),
		"empty":                  withCallsSTUN(withURL(staging(complete(t))), `[]`),
		"a string, not an array": withCallsSTUN(withURL(staging(complete(t))), `"stun:turn.staging.vettid.org:3478"`),
		"not a string":           withCallsSTUN(withURL(staging(complete(t))), `[1]`),
		"production has none":    withCallsSTUN(withFeatures(complete(t), `["calls"]`), `["stun:turn.staging.vettid.org:3478"]`),
	} {
		if _, err := Parse([]byte(s)); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
