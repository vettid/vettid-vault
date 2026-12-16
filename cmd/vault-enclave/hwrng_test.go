package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

// The enclave starts only on nsm-hwrng: any other value, a missing file and an empty one are refused; a
// development build is not checked, and says so.
func TestCheckHWRNG(t *testing.T) {
	file := func(s string) fstest.MapFS { return fstest.MapFS{hwrngPath: {Data: []byte(s)}} }
	for _, c := range []struct {
		name string
		root fstest.MapFS
		ok   bool
	}{
		{"nsm-hwrng", file("nsm-hwrng\n"), true},
		{"nsm-hwrng without a newline", file("nsm-hwrng"), true},
		{"another RNG", file("virtio_rng.0\n"), false},
		{"a prefix of it", file("nsm-hwrn\n"), false},
		{"it and more", file("nsm-hwrng2\n"), false},
		{"none", file("none\n"), false},
		{"empty", file(""), false},
		{"missing", fstest.MapFS{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var log bytes.Buffer
			err := checkHWRNG(c.root, false, &log)
			if c.ok != (err == nil) {
				t.Fatalf("checkHWRNG = %v, want ok %v", err, c.ok)
			}
			if err != nil && !errors.Is(err, errHWRNG) {
				t.Fatalf("error %v is not errHWRNG", err)
			}
			if log.Len() != 0 {
				t.Fatalf("a release check wrote %q", log.String())
			}
		})
	}
}

// A development build (-tags devenclave) has no NSM: it starts on any RNG, and its log says the check is not made.
func TestCheckHWRNGDevelopment(t *testing.T) {
	var log bytes.Buffer
	if err := checkHWRNG(fstest.MapFS{}, true, &log); err != nil {
		t.Fatalf("a development build was refused: %v", err)
	}
	if !strings.Contains(log.String(), "DEVELOPMENT") || !strings.Contains(log.String(), "not checked") {
		t.Fatalf("the development exemption was not logged: %q", log.String())
	}
}

// A long value is cut in the error, so a strange file cannot flood the log.
func TestCheckHWRNGCutsALongValue(t *testing.T) {
	err := checkHWRNG(fstest.MapFS{hwrngPath: {Data: bytes.Repeat([]byte("x"), 4096)}}, false, &bytes.Buffer{})
	if err == nil || len(err.Error()) > 200 {
		t.Fatalf("error %d bytes long: %v", len(err.Error()), err)
	}
}

// The release platform makes the check first, and stops on its error: before the NSM is opened and before the
// supervisor (which makes the ETKs) exists. platform() needs the NSM device, so its order is read from the source.
func TestTheReleasePlatformChecksTheRNGFirst(t *testing.T) {
	src, err := os.ReadFile("release.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	start := strings.Index(s, "func platform() (supervisor.Config, error) {")
	if start < 0 {
		t.Fatal("release.go: no func platform()")
	}
	body := s[start:]
	end := strings.Index(body, "\n}\n")
	if end < 0 {
		t.Fatal("release.go: platform() does not end")
	}
	body = body[:end]
	check := strings.Index(body, "if err := checkHWRNG(os.DirFS(\"/\"), false, os.Stderr); err != nil {\n\t\treturn supervisor.Config{}, err\n\t}")
	open := strings.Index(body, "nsm.Open()")
	if check < 0 || open < 0 || check > open {
		t.Fatalf("release platform(): the RNG check (returning its error) at %d, the NSM opened at %d: the check must come first", check, open)
	}
}
