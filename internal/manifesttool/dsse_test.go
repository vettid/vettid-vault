package manifesttool

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/manifest"
)

var halfN = new(big.Int).Rsh(elliptic.P256().Params().N, 1)

// withS returns the DER signature with its s in the high or the low half.
func withS(t testing.TB, der []byte, high bool) []byte {
	t.Helper()
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatal(err)
	}
	if (v.S.Cmp(halfN) > 0) != high {
		v.S = new(big.Int).Sub(elliptic.P256().Params().N, v.S)
	}
	out, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func signDER(t testing.TB, k *ecdsa.PrivateKey, d [32]byte) []byte {
	t.Helper()
	der, err := ecdsa.SignASN1(rand.Reader, k, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func envDigest(t testing.TB, b []byte) [32]byte {
	t.Helper()
	d, err := EnvelopeDigest(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

type envelopeJSON struct {
	Payload     string `json:"payload"`
	PayloadType string `json:"payloadType"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

func envSig(t testing.TB, env []byte) []byte {
	t.Helper()
	var e envelopeJSON
	if err := json.Unmarshal(env, &e); err != nil || len(e.Signatures) != 1 {
		t.Fatalf("envelope %s: %v", env, err)
	}
	der, err := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The example of the DSSE v1.0 protocol document
// (github.com/secure-systems-lab/dsse, protocol.md), signature included.
func TestPAESpecExample(t *testing.T) {
	msg := pae("http://example.com/HelloWorld", []byte("hello world"))
	if want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"; string(msg) != want {
		t.Fatalf("PAE %q, want %q", msg, want)
	}
	x, _ := new(big.Int).SetString("46950820868899156662930047687818585632848591499744589407958293238635476079160", 10)
	y, _ := new(big.Int).SetString("5640078356564379163099075877009565129882514886557779369047442380624545832820", 10)
	point := append([]byte{4}, append(x.FillBytes(make([]byte, 32)), y.FillBytes(make([]byte, 32))...)...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString("A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA==")
	d := sha256.Sum256(msg)
	if !ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the example's signature does not verify over our PAE")
	}
	// Lengths are in bytes, and an empty body keeps its separator.
	if got := string(pae("é", nil)); got != "DSSEv1 2 é 0 " {
		t.Fatalf("PAE %q", got)
	}
}

// Envelopes made with Sigstore's library: vettid.org d663ca33,
// testdata/release-log (mutation/positive.json,
// mutation/envelope-other-payload-type.json and
// synthetic/keys/test-manifest.pub.pem, copied unchanged).
func TestEnvelopeVectors(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile("testdata/release-log-" + name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	pub, err := ParsePublicKey(read("test-manifest.pub.pem"))
	if err != nil {
		t.Fatal(err)
	}
	// load returns the manifest bytes and the bundle's envelope with the
	// payload put back.
	load := func(name string) ([]byte, []byte) {
		var doc struct{ Manifest, Tlog []byte }
		if err := json.Unmarshal(read(name), &doc); err != nil {
			t.Fatal(err)
		}
		var bundle struct {
			Envelope envelopeJSON `json:"dsseEnvelope"`
		}
		if err := json.Unmarshal(doc.Tlog, &bundle); err != nil {
			t.Fatal(err)
		}
		bundle.Envelope.Payload = base64.StdEncoding.EncodeToString(doc.Manifest)
		env, err := json.Marshal(bundle.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		return doc.Manifest, env
	}
	m, env := load("positive.json")
	if err := VerifyEnvelope(env, m, pub); err != nil {
		t.Fatal(err)
	}
	// Importing the vector's signature, in either form, gives its envelope.
	want := envSig(t, env)
	for _, sig := range [][]byte{want, withS(t, want, true)} {
		got, id, err := AssembleEnvelope(m, sig, pub, []*ecdsa.PublicKey{pub})
		if err != nil || id != "2a8002223d1aaf1f" || !bytes.Equal(envSig(t, got), want) {
			t.Fatalf("%s %s: %v", got, id, err)
		}
	}
	m, env = load("other-payload-type.json")
	if err := VerifyEnvelope(env, m, pub); err == nil || !strings.Contains(err.Error(), "payload type") {
		t.Fatalf("another payload type: %v", err)
	}
	// Its signature covers its own type, so relabeling it doesn't help.
	if _, _, err := AssembleEnvelope(m, envSig(t, env), pub, []*ecdsa.PublicKey{pub}); err == nil || !strings.Contains(err.Error(), "signature invalid") {
		t.Fatalf("a signature over another payload type: %v", err)
	}
}

// Both documents are written in low s from KMS, a PEM key and an import.
func TestLowS(t *testing.T) {
	ctx := context.Background()
	k := key(t)
	pinned := []*ecdsa.PublicKey{&k.PublicKey}
	m := render(t, 5)
	check := func(name string, s *manifest.Served, env []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s != nil {
			if new(big.Int).SetBytes(s.Sig[32:]).Cmp(halfN) > 0 {
				t.Fatalf("%s: served sig has a high s", name)
			}
			if _, err := manifest.Verify(s, pinned); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return
		}
		der := envSig(t, env)
		if !bytes.Equal(der, withS(t, der, false)) {
			t.Fatalf("%s: envelope sig has a high s", name)
		}
		d := sha256.Sum256([]byte("DSSEv1 40 application/vnd.vettid.pcr-manifest+json " + big.NewInt(int64(len(m.Bytes))).String() + " " + string(m.Bytes)))
		if !ecdsa.VerifyASN1(&k.PublicKey, d[:], der) {
			t.Fatalf("%s: envelope signature invalid", name)
		}
	}
	srv := fakeKMS(t, k, "ECC_NIST_P256") // always high s
	defer srv.Close()
	kmsSigner := KMSSigner{API: kmsClient(srv.URL), KeyID: "k"}
	s, err := Sign(ctx, kmsSigner, m.Bytes, pinned)
	check("kms", s, nil, err)
	env, _, err := SignEnvelope(ctx, kmsSigner, m.Bytes, pinned)
	check("kms", nil, env, err)
	for range 64 { // a PEM key's s is high half of the time
		s, err := Sign(ctx, FileSigner{Key: k}, m.Bytes, pinned)
		check("pem", s, nil, err)
		env, _, err := SignEnvelope(ctx, FileSigner{Key: k}, m.Bytes, pinned)
		check("pem", nil, env, err)
	}
	for _, high := range []bool{true, false} {
		der := withS(t, signDER(t, k, manifest.Digest(m.Bytes)), high)
		s, err := Assemble(m.Bytes, der, &k.PublicKey, pinned)
		check("import", s, nil, err)
		der = withS(t, signDER(t, k, envDigest(t, m.Bytes)), high)
		raw, err := RawSignature(der)
		if err != nil {
			t.Fatal(err)
		}
		for _, sig := range [][]byte{der, raw} {
			env, _, err := AssembleEnvelope(m.Bytes, sig, &k.PublicKey, pinned)
			check("import", nil, env, err)
		}
	}
	// Parsers don't change: a document published with a high s verifies.
	raw, _ := RawSignature(withS(t, signDER(t, k, manifest.Digest(m.Bytes)), true))
	id, _ := manifest.KeyID(&k.PublicKey)
	old := &manifest.Served{Manifest: m.Bytes, Sig: raw, KeyID: id}
	if _, err := manifest.VerifyByHash(old.Marshal(), manifest.SHA256Hex(m.Bytes), 5, pinned); err != nil {
		t.Fatalf("old high-s document: %v", err)
	}
}

// The edges: n/2 is low, n/2 + 1 is not, and an s outside the group order
// is left alone.
func TestLowSEdges(t *testing.T) {
	n := elliptic.P256().Params().N
	add := func(a *big.Int, d int64) *big.Int { return new(big.Int).Add(a, big.NewInt(d)) }
	top := add(new(big.Int).Lsh(big.NewInt(1), 256), -1)
	for name, c := range map[string]struct{ s, want *big.Int }{
		"0":       {new(big.Int), new(big.Int)},
		"n/2":     {halfN, halfN},
		"n/2 + 1": {add(halfN, 1), halfN},
		"n - 1":   {add(n, -1), big.NewInt(1)},
		"n":       {n, n},
		"n + 1":   {add(n, 1), add(n, 1)},
		"2^256-1": {top, top},
	} {
		raw := append(bytes.Repeat([]byte{7}, 32), c.s.FillBytes(make([]byte, 32))...)
		want := append(bytes.Repeat([]byte{7}, 32), c.want.FillBytes(make([]byte, 32))...)
		if got := lowS(raw); !bytes.Equal(got, want) {
			t.Errorf("s = %s: %x, want %x", name, got[32:], want[32:])
		}
	}
}

// Neither signature is taken for the other, and neither message can be
// read as the other.
func TestSigAndEnvelopeApart(t *testing.T) {
	k := key(t)
	pinned := []*ecdsa.PublicKey{&k.PublicKey}
	m := render(t, 5)
	if _, _, err := AssembleEnvelope(m.Bytes, signDER(t, k, manifest.Digest(m.Bytes)), &k.PublicKey, pinned); err == nil {
		t.Fatal("the served sig was taken for the envelope's")
	}
	if _, err := Assemble(m.Bytes, signDER(t, k, envDigest(t, m.Bytes)), &k.PublicKey, pinned); err == nil {
		t.Fatal("the envelope's signature was taken for the served sig")
	}
	sigMsg := append([]byte(manifest.Label), 0)
	if d := sha256.Sum256(append(sigMsg, m.Bytes...)); d != manifest.Digest(m.Bytes) {
		t.Fatal("the served sig's message does not start with the label")
	}
	envMsg := pae(PayloadType, m.Bytes)
	if d := sha256.Sum256(envMsg); d != envDigest(t, m.Bytes) || !bytes.HasPrefix(envMsg, []byte("DSSEv1 ")) {
		t.Fatal("the envelope's message is not the PAE")
	}
	if manifest.Label[0] == envMsg[0] {
		t.Fatal("the two messages start alike")
	}
}

func TestVerifyEnvelopeRefuses(t *testing.T) {
	k, other := key(t), key(t)
	m := render(t, 5)
	good, _, err := SignEnvelope(context.Background(), FileSigner{Key: k}, m.Bytes, []*ecdsa.PublicKey{&k.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	der := envSig(t, good)
	// The exact form: DSSE's members, one signature, an empty keyid.
	if want := `{"payload":"` + b64(m.Bytes) + `","payloadType":"application/vnd.vettid.pcr-manifest+json","signatures":[{"keyid":"","sig":"` + b64(der) + `"}]}`; string(good) != want {
		t.Fatalf("envelope %s\nwant %s", good, want)
	}
	if err := VerifyEnvelope(good, m.Bytes, &k.PublicKey); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(good, m.Bytes, &other.PublicKey); err == nil || !strings.Contains(err.Error(), "signature invalid") {
		t.Errorf("wrong key: %v", err)
	}
	if err := VerifyEnvelope(good, render(t, 6).Bytes, &k.PublicKey); err == nil || !strings.Contains(err.Error(), "payload is not") {
		t.Errorf("other manifest bytes: %v", err)
	}
	var v struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &v); err != nil {
		t.Fatal(err)
	}
	longer, err := asn1.Marshal(struct{ R, S, X *big.Int }{v.R, v.S, big.NewInt(1)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := RawSignature(der)
	one := `{"keyid":"","sig":"` + b64(der) + `"}`
	for name, c := range map[string]struct{ old, new, want string }{
		"payload type":      {PayloadType, "application/json", "payload type"},
		"changed payload":   {b64(m.Bytes), b64(render(t, 6).Bytes), "payload is not"},
		"empty payload":     {b64(m.Bytes), "", "payload is not"},
		"no signature":      {one, "", "exactly one"},
		"two signatures":    {one, one + "," + one, "exactly one"},
		"keyid":             {`"keyid":""`, `"keyid":"k"`, "keyid"},
		"high s":            {b64(der), b64(withS(t, der, true)), "low s"},
		"truncated DER":     {b64(der), b64(der[:len(der)-1]), "DER"},
		"trailing byte":     {b64(der), b64(append(bytes.Clone(der), 0)), "DER"},
		"extra DER integer": {b64(der), b64(longer), "signature invalid"},
		"raw r || s":        {b64(der), b64(raw), "signature invalid"},
		"duplicate member":  {`{"payload":`, `{"payload":"","payload":`, "malformed"},
	} {
		bad := strings.Replace(string(good), c.old, c.new, 1)
		if bad == string(good) {
			t.Fatalf("%s: nothing changed", name)
		}
		if err := VerifyEnvelope([]byte(bad), m.Bytes, &k.PublicKey); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// countingSigner counts the signatures asked of a key.
type countingSigner struct {
	FileSigner
	n *int
}

func (c countingSigner) SignDigest(ctx context.Context, d [32]byte) ([]byte, error) {
	*c.n++
	return c.FileSigner.SignDigest(ctx, d)
}

// sized returns canonical manifest bytes of exactly n bytes.
func sized(t *testing.T, n int) []byte {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var rs []manifest.Release
	for {
		i := len(rs) + 1
		rs = append(rs, manifest.Release{Number: uint64(i), PCR0: strings.Repeat("a", 90) + big.NewInt(int64(100000+i)).String(), PCR1: pcr("11"), PCR2: pcr("22"),
			SealKey: "k", Status: manifest.StatusActive, PublishedAt: at, Notes: "https://vettid.org/"})
		if missing := n - len(manifest.Build(1, at, rs)); missing < 900 {
			rs[0].Notes += strings.Repeat("n", missing)
			b := manifest.Build(1, at, rs)
			if _, err := manifest.Parse(b); err != nil || len(b) != n {
				t.Fatalf("%d bytes, want %d: %v", len(b), n, err)
			}
			return b
		}
	}
}

// Nothing is signed for bytes that may not be logged or an unpinned key.
func TestSignEnvelopeRefusesBeforeSigning(t *testing.T) {
	ctx := context.Background()
	k, other := key(t), key(t)
	pinned := []*ecdsa.PublicKey{&k.PublicKey}
	m := render(t, 5)
	n := 0
	signer := countingSigner{FileSigner{Key: k}, &n}
	served, err := Sign(ctx, FileSigner{Key: k}, m.Bytes, pinned)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"served document": served.Marshal(),
		"not canonical":   []byte(strings.Replace(string(m.Bytes), `{"v":1,"serial":5,`, `{"serial":5,"v":1,`, 1)),
		"unknown member":  []byte(strings.Replace(string(m.Bytes), `{"v":1,`, `{"v":1,"x":1,`, 1)),
		"not a manifest":  []byte("{}"),
		"empty":           nil,
		"too large":       sized(t, 49153),
	} {
		if env, _, err := SignEnvelope(ctx, signer, b, pinned); err == nil || env != nil {
			t.Errorf("%s: signed", name)
		}
	}
	if env, _, err := SignEnvelope(ctx, signer, m.Bytes, []*ecdsa.PublicKey{&other.PublicKey}); err == nil || env != nil {
		t.Error("unpinned key: signed")
	}
	if n != 0 {
		t.Fatalf("%d signatures were made for refused input", n)
	}
	if _, _, err := SignEnvelope(ctx, signer, sized(t, 49152), pinned); err != nil || n != 1 {
		t.Fatalf("49,152 bytes: %v (%d signatures)", err, n)
	}
	// Imports: an unpinned key, another key's signature, a cut signature.
	der := signDER(t, k, envDigest(t, m.Bytes))
	if _, _, err := AssembleEnvelope(m.Bytes, der, &k.PublicKey, []*ecdsa.PublicKey{&other.PublicKey}); err == nil {
		t.Error("import for an unpinned key")
	}
	if _, _, err := AssembleEnvelope(m.Bytes, signDER(t, other, envDigest(t, m.Bytes)), &k.PublicKey, pinned); err == nil {
		t.Error("import of another key's signature")
	}
	if _, _, err := AssembleEnvelope(m.Bytes, der[:len(der)-1], &k.PublicKey, pinned); err == nil {
		t.Error("import of truncated DER")
	}
}
