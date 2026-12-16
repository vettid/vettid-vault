package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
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
		{"another name before it", file("xnsm-hwrng\n"), false},
		{"another word before it", file("evil nsm-hwrng\n"), false},
		{"a leading space", file(" nsm-hwrng\n"), false},
		{"a trailing space", file("nsm-hwrng \n"), false},
		{"CRLF", file("nsm-hwrng\r\n"), false},
		{"two newlines", file("nsm-hwrng\n\n"), false},
		{"another case", file("NSM-HWRNG\n"), false},
		{"a NUL and more", file("nsm-hwrng\x00x"), false},
		{"oversized", file("nsm-hwrng\n" + strings.Repeat("x", 1<<20)), false},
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

// The path is the kernel's own (Documentation/admin-guide/hw_random.rst): rng_current, the selected provider, not
// rng_available or another file under it.
func TestTheHWRNGPathIsRngCurrent(t *testing.T) {
	if "/"+hwrngPath != "/sys/devices/virtual/misc/hw_random/rng_current" {
		t.Fatalf("the RNG check reads /%s", hwrngPath)
	}
}

// The release platform makes the check first: its first statement is the test-cost guard, and its second is the
// RNG check returning its error, before every other call (the NSM, the egress transport, the supervisor that makes the
// ETKs). platform() needs the NSM device, so its order is read from the source.
func TestTheReleasePlatformChecksTheRNGFirst(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "release.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var body []ast.Stmt
	for _, d := range file.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "platform" && fn.Recv == nil {
			body = fn.Body.List
		}
	}
	if len(body) < 3 {
		t.Fatalf("release.go: platform() has %d statements", len(body))
	}
	src := func(n ast.Node) string {
		var b bytes.Buffer
		if err := format.Node(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if g := src(body[0]); !strings.Contains(g, "recovery.TestCost || paircode.TestCost") {
		t.Fatalf("platform()'s first statement is not the test-cost guard:\n%s", g)
	}
	want := "if err := checkHWRNG(os.DirFS(\"/\"), false, os.Stderr); err != nil {\n\treturn supervisor.Config{}, err\n}"
	if g := src(body[1]); g != want {
		t.Fatalf("platform()'s second statement is not the RNG check returning its error:\n%s", g)
	}
}
