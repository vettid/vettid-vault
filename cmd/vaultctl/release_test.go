package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/enclave/releasecfg"
	"github.com/vettid/vettid-vault/internal/manifesttool"
	"github.com/vettid/vettid-vault/vms/manifest"
)

// Fixtures shared with internal/keycheck (a staging release-4 key in the
// test account, TEST ONLY).
const fixtures = "../../internal/keycheck/testdata"

func writeFile(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func genKey(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func spki(t *testing.T, k *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// stagingConfig writes a complete staging channel file pinning keys.
func stagingConfig(t *testing.T, dir string, keys ...*ecdsa.PrivateKey) string {
	var ks []string
	for _, k := range keys {
		ks = append(ks, `"`+base64.StdEncoding.EncodeToString(spki(t, k))+`"`)
	}
	return writeFile(t, dir, "staging.json", []byte(`{"channel":"staging","release":4,"manifest_keys":[`+strings.Join(ks, ",")+`],`+
		`"seal_account":"111122223333","seal_region":"us-east-1",`+
		`"retirement_principal":"arn:aws:iam::111122223333:role/vettid-org-vault-key-retirement","retirement_window_days":7,`+
		`"android_signers":[{"digest":"`+strings.Repeat("5a", 32)+`","class":"vettid"}],"relay_url":"https://relay.vettid.test","push_url":"https://push.staging.vettid.org",`+
		`"android_package":"com.vettid.app.staging","ios_app_id":"3X25CJ86MV.com.vettid.app.staging","features":["actions","calls","intro","leash","location","presence","wallet"]`+`,"recovery_counter":{"bucket":"vettid-org-vault-recovery-111122223333","account":"111122223333","region":"us-east-1"},"recovery_request_keys":[{"key_id":"test-key-1","spki":`+ks[0]+`}],"recovery_wait_unit_seconds":600,"recovery_quiet_seconds":259200,"recovery_offered":true,"android_min_version_code":100,"time_scale":1}`))
}

const arn4 = "arn:aws:kms:us-east-1:111122223333:key/00000004-0000-4000-8000-000000000004"

func draft() []byte {
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	return manifest.Build(9, at, []manifest.Release{
		{Number: 3, PCR0: strings.Repeat("ab", 48), PCR1: strings.Repeat("11", 48), PCR2: strings.Repeat("22", 48),
			SealKey: "arn:aws:kms:us-east-1:111122223333:key/00000003-0000-4000-8000-000000000003", Status: "deprecated", PublishedAt: at, Notes: "https://vettid.org/security/releases/3"},
		{Number: 4, PCR0: strings.Repeat("cd", 48), PCR1: strings.Repeat("33", 48), PCR2: strings.Repeat("44", 48),
			SealKey: arn4, Status: "active", PublishedAt: at, Notes: "https://vettid.org/security/releases/4"},
	})
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		return ee.code
	}
	return 1
}

// keycheck exits with the failing check's number.
func TestKeycheckExitStatus(t *testing.T) {
	dir := t.TempDir()
	k := genKey(t)
	cfg := stagingConfig(t, dir, k)
	mf := writeFile(t, dir, "draft.json", draft())
	ctx := context.Background()
	for fx, want := range map[string]int{"pass": 0, "check2-multiregion": 2, "check3-grant": 3, "check6-admin": 6, "check7-ifexists": 7, "check8-foreign": 8} {
		err := cmdKeycheck(ctx, nil, []string{"-key-arn", arn4, "-config", cfg, "-manifest", mf, "-fixtures", filepath.Join(fixtures, fx)})
		if got := exitCode(err); got != want {
			t.Errorf("%s: exit %d (%v), want %d", fx, got, err, want)
		}
	}
	// The served document, signed by the pinned key, works the same way.
	s, err := manifest.Sign(k, draft())
	if err != nil {
		t.Fatal(err)
	}
	served := writeFile(t, dir, "served.json", s.Marshal())
	if err := cmdKeycheck(ctx, nil, []string{"-key-arn", arn4, "-config", cfg, "-manifest", served, "-fixtures", filepath.Join(fixtures, "pass")}); err != nil {
		t.Fatal(err)
	}
	// Signed by another key: refused before any check (status 9).
	s2, _ := manifest.Sign(genKey(t), draft())
	other := writeFile(t, dir, "other.json", s2.Marshal())
	if got := exitCode(cmdKeycheck(ctx, nil, []string{"-key-arn", arn4, "-config", cfg, "-manifest", other, "-fixtures", filepath.Join(fixtures, "pass")})); got != keycheckOther {
		t.Fatalf("unpinned manifest key: exit %d", got)
	}
	// The committed channel files: one that still has placeholders has
	// nothing to check against yet (status 9, not a pass); a complete one
	// pins the real account, so the test account's key fails a numbered
	// check (1–8), never passes.
	for _, ch := range []string{"prod", "staging"} {
		path := "../../enclave/releasecfg/" + ch + ".json"
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		f, err := releasecfg.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		err = cmdKeycheck(ctx, nil, []string{"-key-arn", arn4, "-config", path, "-channel", ch, "-manifest", mf, "-fixtures", filepath.Join(fixtures, "pass")})
		if len(f.Missing) > 0 {
			if exitCode(err) != keycheckOther || !strings.Contains(err.Error(), "not final") {
				t.Fatalf("%s placeholders: %v", ch, err)
			}
		} else if code := exitCode(err); code < 1 || code > 8 {
			t.Fatalf("%s (complete) with the test account's key: exit %d (%v), want a failed check 1-8", ch, code, err)
		}
	}
	if exitCode(cmdKeycheck(ctx, nil, []string{"-key-arn", arn4})) != keycheckOther {
		t.Fatal("usage")
	}
}

// render -> check -> digest -> sign (file key A) and import-sig (key B).
func TestManifestCommands(t *testing.T) {
	dir := t.TempDir()
	a, b := genKey(t), genKey(t)
	cfg := stagingConfig(t, dir, a, b)
	ctx := context.Background()
	rel := strings.NewReplacer("P0", strings.Repeat("cd", 48), "P1", strings.Repeat("33", 48), "P2", strings.Repeat("44", 48)).Replace(
		`{"releases":[{"release":4,"pcr0":"P0","pcr1":"P1","pcr2":"P2","seal_key":"` + arn4 + `","status":"active","published_at":"2026-10-01T00:00:00Z","notes":"https://vettid.org/security/releases/4"}]}`)
	list := writeFile(t, dir, "releases.json", []byte(rel))
	m1 := filepath.Join(dir, "m1.json")
	if err := cmdManifest(ctx, nil, []string{"render", "-releases", list, "-serial", "1", "-issued-at", "2026-10-01T12:00:00Z", "-out", m1}); err != nil {
		t.Fatal(err)
	}
	if err := cmdManifest(ctx, nil, []string{"check", "-in", m1}); err != nil {
		t.Fatal(err)
	}
	ec, _ := x509.MarshalECPrivateKey(a)
	keyA := writeFile(t, dir, "a.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec}))
	s1 := filepath.Join(dir, "s1.json")
	if err := cmdManifest(ctx, nil, []string{"sign", "-in", m1, "-key", keyA, "-config", cfg, "-out", s1}); err != nil {
		t.Fatal(err)
	}
	if err := cmdManifest(ctx, nil, []string{"check", "-in", s1, "-config", cfg}); err != nil {
		t.Fatal(err)
	}
	// The next manifest: serial from the published one.
	m2 := filepath.Join(dir, "m2.json")
	if err := cmdManifest(ctx, nil, []string{"render", "-releases", list, "-previous", s1, "-out", m2}); err != nil {
		t.Fatal(err)
	}
	mb, _ := os.ReadFile(m2)
	m, err := manifest.Parse(mb)
	if err != nil || m.Serial != 2 {
		t.Fatalf("serial: %v", err)
	}
	if err := cmdManifest(ctx, nil, []string{"check", "-in", m2, "-previous", s1}); err != nil {
		t.Fatal(err)
	}
	if err := cmdManifest(ctx, nil, []string{"check", "-in", m1, "-previous", m2}); err == nil {
		t.Fatal("older serial accepted as the successor")
	}
	// Key B signs offline; its DER signature (hex) is imported.
	d := manifest.Digest(mb)
	der, _ := ecdsa.SignASN1(rand.Reader, b, d[:])
	sig := writeFile(t, dir, "sig.hex", []byte(hex.EncodeToString(der)))
	pubB := writeFile(t, dir, "b.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki(t, b)}))
	s2 := filepath.Join(dir, "s2.json")
	if err := cmdManifest(ctx, nil, []string{"import-sig", "-in", m2, "-sig", sig, "-signer-pub", pubB, "-config", cfg, "-out", s2}); err != nil {
		t.Fatal(err)
	}
	if err := cmdManifest(ctx, nil, []string{"check", "-in", s2, "-pin", pubB}); err != nil {
		t.Fatal(err)
	}
	// Not pinned: refused.
	c := genKey(t)
	pubC := writeFile(t, dir, "c.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki(t, c)}))
	if err := cmdManifest(ctx, nil, []string{"check", "-in", s2, "-pin", pubC}); err == nil {
		t.Fatal("served document verified under an unpinned key")
	}
	if err := cmdManifest(ctx, nil, []string{"import-sig", "-in", m2, "-sig", sig, "-signer-pub", pubB, "-pin", pubC, "-out", s2}); err == nil {
		t.Fatal("signature imported for an unpinned key")
	}
	// The committed channel files pin no key yet.
	if err := cmdManifest(ctx, nil, []string{"sign", "-in", m2, "-key", keyA, "-config", "../../enclave/releasecfg/prod.json", "-out", s2}); err == nil {
		t.Fatal("signed against the placeholder prod file")
	}
	if err := cmdManifest(ctx, nil, []string{"digest", "-in", m2}); err != nil {
		t.Fatal(err)
	}
}

// runManifest runs `vaultctl manifest args` and returns what it printed.
func runManifest(t *testing.T, args ...string) (map[string]any, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := cmdManifest(context.Background(), nil, args)
	os.Stdout = stdout
	_ = w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if runErr != nil {
		if len(b) != 0 {
			t.Fatalf("%v failed but printed %s", args, b)
		}
		return nil, runErr
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%v printed %s: %v", args, b, err)
	}
	return out, nil
}

// sign-envelope (key A), digest -envelope and import-envelope-sig (key B).
func TestManifestEnvelopeCommands(t *testing.T) {
	dir := t.TempDir()
	a, b, c := genKey(t), genKey(t), genKey(t)
	cfg := stagingConfig(t, dir, a, b)
	mf := writeFile(t, dir, "m.json", draft())
	pemKey := func(name string, k *ecdsa.PrivateKey) string {
		ec, _ := x509.MarshalECPrivateKey(k)
		return writeFile(t, dir, name, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec}))
	}
	keyA, keyC := pemKey("a.pem", a), pemKey("c.pem", c)
	path := func(name string) string { return filepath.Join(dir, name) }
	absent := func(name string) {
		t.Helper()
		if _, err := os.Lstat(path(name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was written: %v", name, err)
		}
	}

	out, err := runManifest(t, "sign-envelope", "-in", mf, "-key", keyA, "-config", cfg, "-out", path("env.json"))
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := manifest.KeyID(&a.PublicKey); out["key_id"] != id || len(out) != 2 || out["summary"] == nil {
		t.Fatalf("printed %v", out)
	}
	env, err := os.ReadFile(path("env.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := manifesttool.VerifyEnvelope(env, draft(), &a.PublicKey); err != nil {
		t.Fatal(err)
	}
	// Never overwritten.
	if _, err := runManifest(t, "sign-envelope", "-in", mf, "-key", keyA, "-config", cfg, "-out", path("env.json")); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Fatalf("existing -out: %v", err)
	}
	if again, _ := os.ReadFile(path("env.json")); string(again) != string(env) {
		t.Fatal("the envelope was overwritten")
	}

	// sign stays the staging flow's: the served document, same output,
	// written over an existing file.
	served := writeFile(t, dir, "served.json", []byte("old"))
	out, err = runManifest(t, "sign", "-in", mf, "-key", keyA, "-config", cfg, "-out", served)
	if err != nil || len(out) != 2 || out["key_id"] == nil || out["summary"] == nil {
		t.Fatalf("sign: %v, printed %v", err, out)
	}
	sb, _ := os.ReadFile(served)
	if s, err := manifest.ParseServed(sb); err != nil {
		t.Fatal(err)
	} else if _, err := manifest.Verify(s, []*ecdsa.PublicKey{&a.PublicKey}); err != nil {
		t.Fatal(err)
	}

	// Key B signs the printed digest offline; high s, as a token may.
	digest := func(args ...string) []byte {
		t.Helper()
		out, err := runManifest(t, append([]string{"digest", "-in", mf}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		if _, isEnvelope := out["payload_type"]; isEnvelope != (len(args) > 0) || (out["label"] == nil) != isEnvelope || len(out) != 4 {
			t.Fatalf("digest %v printed %v", args, out)
		}
		d, err := hex.DecodeString(out["digest_sha256"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	highSig := func(name string, d []byte) string {
		r, s, err := ecdsa.Sign(rand.Reader, b, d)
		if err != nil {
			t.Fatal(err)
		}
		if n := elliptic.P256().Params().N; s.Cmp(new(big.Int).Rsh(n, 1)) <= 0 {
			s.Sub(n, s)
		}
		raw := make([]byte, 64)
		r.FillBytes(raw[:32])
		s.FillBytes(raw[32:])
		return writeFile(t, dir, name, raw)
	}
	sigSum, envSum := digest(), digest("-envelope")
	pubB := writeFile(t, dir, "b.pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki(t, b)}))
	sig, envSig := highSig("sig.bin", sigSum), highSig("envsig.bin", envSum)
	// The import reads the text encodings too, as import-sig does.
	der, err := ecdsa.SignASN1(rand.Reader, b, envSum)
	if err != nil {
		t.Fatal(err)
	}
	for name, enc := range map[string][]byte{
		"hex":    []byte(hex.EncodeToString(der) + "\n"),
		"base64": []byte(base64.StdEncoding.EncodeToString(der) + "\n"),
		"pem":    pem.EncodeToMemory(&pem.Block{Type: "SIGNATURE", Bytes: der}),
	} {
		f := writeFile(t, dir, "envsig."+name, enc)
		if _, err := runManifest(t, "import-envelope-sig", "-in", mf, "-sig", f, "-signer-pub", pubB, "-config", cfg, "-out", path("env-"+name+".json")); err != nil {
			t.Errorf("%s signature: %v", name, err)
		}
	}
	if _, err := runManifest(t, "import-envelope-sig", "-in", mf, "-sig", envSig, "-signer-pub", pubB, "-config", cfg, "-out", path("envB.json")); err != nil {
		t.Fatal(err)
	}
	if env, err = os.ReadFile(path("envB.json")); err != nil {
		t.Fatal(err)
	}
	if err := manifesttool.VerifyEnvelope(env, draft(), &b.PublicKey); err != nil {
		t.Fatal(err)
	}
	if _, err := runManifest(t, "import-sig", "-in", mf, "-sig", sig, "-signer-pub", pubB, "-config", cfg, "-out", path("servedB.json")); err != nil {
		t.Fatal(err)
	}
	sb, _ = os.ReadFile(path("servedB.json"))
	if s, err := manifest.ParseServed(sb); err != nil || new(big.Int).SetBytes(s.Sig[32:]).Cmp(new(big.Int).Rsh(elliptic.P256().Params().N, 1)) > 0 {
		t.Fatalf("import-sig wrote a high s (%v)", err)
	}

	// Refused: nothing is printed (runManifest) and nothing written.
	for name, args := range map[string][]string{
		"served document":         {"sign-envelope", "-in", served, "-key", keyA, "-config", cfg},
		"unpinned key":            {"sign-envelope", "-in", mf, "-key", keyC, "-config", cfg},
		"no pins":                 {"sign-envelope", "-in", mf, "-key", keyA},
		"no key":                  {"sign-envelope", "-in", mf, "-config", cfg},
		"the served sig's digest": {"import-envelope-sig", "-in", mf, "-sig", sig, "-signer-pub", pubB, "-config", cfg},
		"the envelope's digest":   {"import-sig", "-in", mf, "-sig", envSig, "-signer-pub", pubB, "-config", cfg},
		"no signature":            {"import-envelope-sig", "-in", mf, "-signer-pub", pubB, "-config", cfg},
		"sign -envelope":          {"sign", "-envelope", "-in", mf, "-key", keyA, "-config", cfg},
	} {
		if _, err := runManifest(t, append(args, "-out", path("refused.json"))...); err == nil {
			t.Errorf("%s: accepted", name)
		}
		absent("refused.json")
	}
	if _, err := runManifest(t, "sign-envelope", "-in", mf, "-key", keyA, "-config", cfg); err == nil || err.Error() != "-out is required" {
		t.Errorf("no -out: %v", err)
	}
	if _, err := runManifest(t, "digest", "-envelope", "-in", served); err == nil {
		t.Error("envelope digest of a served document")
	}
}

// No manifest subcommand takes a positional argument: the flags after one
// would be ignored (digest would print the other digest).
func TestManifestStrayArguments(t *testing.T) {
	mf := writeFile(t, t.TempDir(), "m.json", draft())
	for _, sub := range []string{"render", "check", "digest", "sign", "import-sig", "sign-envelope", "import-envelope-sig"} {
		if _, err := runManifest(t, sub, "-in", mf, "x", "-out", mf); err == nil || !strings.Contains(err.Error(), `takes no argument "x"`) {
			t.Errorf("%s: %v", sub, err)
		}
	}
	if _, err := runManifest(t, "digest", "-in", mf, "x", "-envelope"); err == nil {
		t.Error("digest x -envelope: accepted")
	}
}

// kmsStandIn points the AWS SDK at a local stand-in that signs with k, and
// returns its count of Sign calls. onSign runs before each answer.
func kmsStandIn(t *testing.T, k *ecdsa.PrivateKey, onSign func()) *int {
	n := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var in struct{ Message []byte }
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GetPublicKey":
			_ = json.NewEncoder(w).Encode(map[string]any{"KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY", "PublicKey": spki(t, k)})
		case "TrentService.Sign":
			*n++
			onSign()
			der, _ := ecdsa.SignASN1(rand.Reader, k, in.Message)
			_ = json.NewEncoder(w).Encode(map[string]any{"Signature": der})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	for name, v := range map[string]string{"AWS_ENDPOINT_URL_KMS": srv.URL, "AWS_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "AKIDTEST",
		"AWS_SECRET_ACCESS_KEY": "test", "AWS_SESSION_TOKEN": "", "AWS_PROFILE": "", "AWS_CONFIG_FILE": os.DevNull,
		"AWS_SHARED_CREDENTIALS_FILE": os.DevNull, "AWS_EC2_METADATA_DISABLED": "true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": ""} {
		t.Setenv(name, v)
	}
	return n
}

func names(t *testing.T, dir string) string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

// A bad -out fails before the key signs, and no failure leaves a file.
func TestSignEnvelopeOut(t *testing.T) {
	dir, outDir := t.TempDir(), t.TempDir()
	k := genKey(t)
	cfg := stagingConfig(t, dir, k)
	mf := writeFile(t, dir, "m.json", draft())
	onSign := func() {}
	signs := kmsStandIn(t, k, func() { onSign() })
	sign := func(out string) error {
		_, err := runManifest(t, "sign-envelope", "-in", mf, "-kms-key", "k", "-config", cfg, "-out", out)
		return err
	}
	env := filepath.Join(outDir, "env.json")

	if err := sign(filepath.Join(outDir, "missing", "env.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing folder: %v", err)
	}
	if os.Geteuid() != 0 { // root writes anywhere
		if err := os.Chmod(outDir, 0o500); err != nil {
			t.Fatal(err)
		}
		if err := sign(env); !errors.Is(err, os.ErrPermission) {
			t.Errorf("read-only folder: %v", err)
		}
		if err := os.Chmod(outDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, outDir, "env.json", []byte("theirs"))
	if err := sign(env); err == nil || !strings.Contains(err.Error(), "exists") {
		t.Errorf("existing file: %v", err)
	}
	if *signs != 0 {
		t.Fatalf("%d signatures were made for a bad -out", *signs)
	}
	if b, _ := os.ReadFile(env); string(b) != "theirs" || names(t, outDir) != "env.json" {
		t.Fatalf("existing file: now %q, folder %s", b, names(t, outDir))
	}

	// The file appears while KMS signs.
	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	onSign = func() { writeFile(t, outDir, "env.json", []byte("theirs")) }
	if err := sign(env); !errors.Is(err, os.ErrExist) || *signs != 1 {
		t.Errorf("a file that appeared: %v (%d signatures)", err, *signs)
	}
	if b, _ := os.ReadFile(env); string(b) != "theirs" || names(t, outDir) != "env.json" {
		t.Fatalf("a file that appeared: now %q, folder %s", b, names(t, outDir))
	}

	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	onSign = func() { // prepared before signing, under another name
		if got := names(t, outDir); !strings.HasPrefix(got, ".env.json.tmp-") || strings.Contains(got, " ") {
			t.Errorf("folder while signing: %q", got)
		}
	}
	if err := sign(env); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := manifesttool.VerifyEnvelope(b, draft(), &k.PublicKey); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(env); err != nil || fi.Mode() != 0o600 || names(t, outDir) != "env.json" {
		t.Fatalf("%v %v, folder %s", fi.Mode(), err, names(t, outDir))
	}

	// A failure after the file is prepared: an unpinned key.
	if err := os.Remove(env); err != nil {
		t.Fatal(err)
	}
	cfg = stagingConfig(t, dir, genKey(t))
	if err := sign(env); err == nil || names(t, outDir) != "" {
		t.Fatalf("unpinned key: %v, folder %s", err, names(t, outDir))
	}
}

// Write and sync errors leave neither name; the content is synced before
// the final name exists, and the folder after the temporary name is gone.
func TestNewFilePublish(t *testing.T) {
	defer func() { syncFile = (*os.File).Sync }()
	errSync := errors.New("sync failed")
	for _, failAt := range []int{0, 1, 2} { // 0: none
		dir := t.TempDir()
		path := filepath.Join(dir, "f")
		n, err := createNew(path)
		if err != nil {
			t.Fatal(err)
		}
		tmp := filepath.Base(n.tmp.Name())
		calls := 0
		syncFile = func(f *os.File) error {
			calls++
			switch calls {
			case 1:
				if b, _ := os.ReadFile(n.tmp.Name()); f.Name() != n.tmp.Name() || string(b) != "content" || names(t, dir) != tmp {
					t.Errorf("first sync: %s holds %q, folder %s", f.Name(), b, names(t, dir))
				}
			case 2:
				if f.Name() != dir || names(t, dir) != "f" {
					t.Errorf("second sync: %s, folder %s", f.Name(), names(t, dir))
				}
			}
			if calls == failAt {
				return errSync
			}
			return f.Sync()
		}
		err = n.publish([]byte("content"))
		if failAt == 0 {
			if b, _ := os.ReadFile(path); err != nil || calls != 2 || string(b) != "content" {
				t.Fatalf("publish: %v, %d syncs, %q", err, calls, b)
			}
		} else if !errors.Is(err, errSync) || names(t, dir) != "" {
			t.Errorf("sync %d failed: %v, folder %q", failAt, err, names(t, dir))
		}
	}
	syncFile = (*os.File).Sync
	dir := t.TempDir()
	n, err := createNew(filepath.Join(dir, "f"))
	if err != nil {
		t.Fatal(err)
	}
	_ = n.tmp.Close()
	if n.tmp, err = os.Open(n.tmp.Name()); err != nil { // read-only: only the write fails
		t.Fatal(err)
	}
	if err := n.publish([]byte("content")); err == nil || names(t, dir) != "" {
		t.Errorf("write failed: %v, folder %q", err, names(t, dir))
	}
}
