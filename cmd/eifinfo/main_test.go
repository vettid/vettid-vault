package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeJSON(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "measurements.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// readMeasurements takes one JSON object and nothing after it, numbers as
// written.
func TestReadMeasurements(t *testing.T) {
	m, err := readMeasurements(writeJSON(t, "{\"release\": 39, \"source_date_epoch\": 1734567890}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := m["source_date_epoch"].(json.Number); !ok || n.String() != "1734567890" {
		t.Fatalf("source_date_epoch read as %#v, want the number as written", m["source_date_epoch"])
	}
	for name, s := range map[string]string{
		"a second object": `{"release": 39} {"release": 40}`,
		"trailing text":   `{"release": 39} x`,
		"an array":        `[1]`,
		"null":            `null`,
		"empty":           ``,
	} {
		if _, err := readMeasurements(writeJSON(t, s)); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}

// match requires the measured fields and only prints the others: a file
// without kernel_lock_sha256 (a release before it) still matches one with
// it, and a release number differing as written is reported as such.
func TestMatch(t *testing.T) {
	base := `"source_commit":"c","channel":"staging","releasecfg_sha256":"r","binary_sha256":"b","parent_sha256":"p",` +
		`"eif_measured_sha256":"m","pcr0":"0","pcr1":"1","pcr2":"2","eif_sha256":"e"`
	a := writeJSON(t, `{`+base+`,"release":39,"source_date_epoch":1734567890,"kernel_lock_sha256":"daf6"}`)
	b := writeJSON(t, `{`+base+`,"release":39,"source_date_epoch":1734567891}`)
	if err := match(a, b); err != nil {
		t.Fatalf("informational fields made the builds differ: %v", err)
	}
	c := writeJSON(t, `{`+base+`,"release":40}`)
	err := match(a, c)
	if err == nil || !strings.Contains(err.Error(), "release: 39 != 40") {
		t.Fatalf("a differing release: %v", err)
	}
}
