package main

import (
	"bytes"
	"errors"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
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

// A long value is cut in the error, rng_available's too, so a strange file cannot flood the log.
func TestCheckHWRNGCutsALongValue(t *testing.T) {
	long := &fstest.MapFile{Data: bytes.Repeat([]byte("x"), 4096)}
	err := checkHWRNG(fstest.MapFS{hwrngPath: long, hwrngAvailablePath: long}, false, &bytes.Buffer{})
	if err == nil || len(err.Error()) > 400 || strings.Contains(err.Error(), strings.Repeat("x", hwrngReadMax+1)) {
		t.Fatalf("error %d bytes long: %v", len(err.Error()), err)
	}
}

// A refusal names what the kernel has (rng_available), or why it cannot be read: a non-debug enclave has no shell,
// so the console's line is the record.
func TestARefusalNamesTheAvailableRNGs(t *testing.T) {
	for _, c := range []struct {
		name string
		root fstest.MapFS
		want string
	}{
		{"another RNG", fstest.MapFS{
			hwrngPath:          {Data: []byte("smccc_trng\n")},
			hwrngAvailablePath: {Data: []byte("smccc_trng nsm-hwrng\n")},
		}, `rng_available reads "smccc_trng nsm-hwrng\n"`},
		{"rng_current missing", fstest.MapFS{
			hwrngAvailablePath: {Data: []byte("nsm-hwrng\n")},
		}, `rng_available reads "nsm-hwrng\n"`},
		{"rng_available missing", fstest.MapFS{
			hwrngPath: {Data: []byte("none\n")},
		}, "rng_available cannot be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := checkHWRNG(c.root, false, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("checkHWRNG = %v, want it to contain %s", err, c.want)
			}
		})
	}
}

// countingFS serves rng_current (data) and, when avail is set, rng_available: reads past max bytes of either fail the
// test; rng_current fails after its data with err, when set.
type countingFS struct {
	t     *testing.T
	data  []byte
	avail []byte
	max   int
	err   error
}

func (c *countingFS) Open(name string) (fs.File, error) {
	switch {
	case name == hwrngPath:
		return &countingFile{fs: c, name: name, data: c.data, err: c.err}, nil
	case name == hwrngAvailablePath && c.avail != nil:
		return &countingFile{fs: c, name: name, data: c.avail}, nil
	}
	return nil, fs.ErrNotExist
}

type countingFile struct {
	fs   *countingFS
	name string
	data []byte
	err  error
	off  int
}

func (f *countingFile) Stat() (fs.FileInfo, error) { return nil, errors.New("no stat") }
func (f *countingFile) Close() error               { return nil }
func (f *countingFile) Read(p []byte) (int, error) {
	if f.off >= len(f.data) {
		if f.err != nil {
			return 0, f.err
		}
		return 0, io.EOF
	}
	n := copy(p, f.data[f.off:])
	f.off += n
	if f.fs.max > 0 && f.off > f.fs.max {
		f.fs.t.Errorf("read %d bytes of %s, more than %d", f.off, f.name, f.fs.max)
	}
	return n, nil
}

// The read stops one byte past the cap (hwrngReadMax+1), whatever the file's size: a huge or endless file is never read
// whole.
func TestTheReadIsCapped(t *testing.T) {
	root := &countingFS{t: t, data: append([]byte("nsm-hwrng\n"), bytes.Repeat([]byte("x"), 1<<20)...), max: hwrngReadMax + 1}
	if err := checkHWRNG(root, false, &bytes.Buffer{}); err == nil {
		t.Fatal("an oversized rng_current was accepted")
	}
}

// A refusal reads rng_available to the same cap: a huge list is never read whole.
func TestTheAvailableReadIsCapped(t *testing.T) {
	big := bytes.Repeat([]byte("x"), 1<<20)
	root := &countingFS{t: t, data: []byte("smccc_trng\n"), avail: big, max: hwrngReadMax + 1}
	if err := checkHWRNG(root, false, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "rng_available reads") {
		t.Fatalf("checkHWRNG = %v, want a refusal naming rng_available", err)
	}
}

// A read that returns the right name and then an I/O error is refused: the value is not known whole.
func TestAReadErrorAfterTheNameIsRefused(t *testing.T) {
	for _, data := range []string{"nsm-hwrng\n", "nsm-hwrng"} {
		root := &countingFS{t: t, data: []byte(data), err: errors.New("EIO")}
		err := checkHWRNG(root, false, &bytes.Buffer{})
		if err == nil || !errors.Is(err, errHWRNG) || !strings.Contains(err.Error(), "EIO") {
			t.Fatalf("%q then EIO: checkHWRNG = %v, want a refusal naming the error", data, err)
		}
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
