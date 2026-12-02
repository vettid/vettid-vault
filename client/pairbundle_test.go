package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/suite"
)

// testRelay is the canonical relay URL (§6.7.2) the bundle tests use: a
// host name the test server's certificate holds, dialled to that server.
const testRelay = "https://example.com"

// bundleDevice is a new, unpaired device of role, on a fake TLS relay
// reached as testRelay, with a fake vault.
func bundleDevice(t *testing.T, role string, now func() time.Time) (*fakeRelay, *fakeVault, *Device) {
	t.Helper()
	r := &fakeRelay{t: t, boxes: map[string][]relayclient.Message{}}
	r.srv = httptest.NewTLSServer(r)
	t.Cleanup(r.srv.Close)
	tr := r.srv.Client().Transport.(*http.Transport).Clone()
	addr := r.srv.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	v := newFakeVault(t, r)
	d, err := Generate(Config{Role: role, Name: "laptop", RelayURL: testRelay, HTTP: &http.Client{Transport: tr}, PollWait: time.Second, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	v.dev, v.devIK = d.RelayAddr(), d.IdentityKey()
	return r, v, d
}

// testBundle is a pairing bundle of kind for v, expiring at exp.
func testBundle(t *testing.T, v *fakeVault, kind string, exp time.Time) *invite.Bundle {
	t.Helper()
	id, err := envelope.NewULID(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &invite.Bundle{Kind: kind, InviteID: id, Vault: handshake.Principal{IK: v.ik.Public().(ed25519.PublicKey),
		KEM: v.kem.Public(), Relay: handshake.RelayAddr{URL: testRelay, Mailbox: v.mailbox(), PK: v.relayPK()}}, Token: v.token(time.Hour), Exp: exp.UTC().Truncate(time.Second)}
}

// shortCtx bounds a call that should be refused at once: a check that
// failed to refuse would otherwise wait for a handshake that never comes.
func shortCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func marshalBundle(t *testing.T, b *invite.Bundle) []byte {
	t.Helper()
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// linkPath runs the link path's checks on raw: invite.OpenBundle on the
// sealed raw under a QR of qkind that expires at exp, the step Pair takes
// after fetching the claim.
func linkPath(t *testing.T, raw []byte, qkind invite.Kind, relay string, exp time.Time, now time.Time) error {
	t.Helper()
	blob, kb, h, err := invite.SealBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := &invite.QR{Kind: qkind, Relay: relay, ClaimID: "aaaaaaaaaaaaaaaaaaaaaaaaaa", Hash: h, Key: kb, Exp: exp.Unix()}
	_, err = invite.OpenBundle(blob, q, now)
	return err
}

// Every bundle check of PairBundle refuses what the link path refuses,
// with the same error, before anything is deposited or the vault record
// is set.
func TestPairBundleRefusesWhatTheLinkRefuses(t *testing.T) {
	ctx := shortCtx(t)
	// Whole seconds, as exp is: "exp now" is then exp equal to now.
	now := time.Now().Truncate(time.Second)
	clock := func() time.Time { return now }
	exp := now.Add(10 * time.Minute)
	for _, role := range []string{"agent", "desktop"} {
		r, v, d := bundleDevice(t, role, clock)
		other := map[string]string{"agent": "desktop", "desktop": "agent"}[role]
		qkind := map[string]invite.Kind{"agent": invite.KindAgent, "desktop": invite.KindDesktop}[role]
		good := marshalBundle(t, testBundle(t, v, role, exp))
		remote := bytes.Replace(good, []byte(`"remote":false`), []byte(`"remote":true`), 1)
		if bytes.Equal(remote, good) {
			t.Fatal("remote: no replacement")
		}
		cases := []struct {
			name string
			raw  []byte
			want error
		}{
			{"kind " + other, marshalBundle(t, testBundle(t, v, other, exp)), invite.ErrKind},
			{"kind app", marshalBundle(t, testBundle(t, v, "app", exp)), invite.ErrKind},
			{"kind connection", marshalBundle(t, testBundle(t, v, "connection", exp)), invite.ErrKind},
			{"remote", remote, invite.ErrBundle},
			{"expired", marshalBundle(t, testBundle(t, v, role, now.Add(-time.Second))), invite.ErrExpired},
			{"exp now", marshalBundle(t, testBundle(t, v, role, now.Truncate(time.Second))), invite.ErrExpired},
			{"not JSON", []byte("not json"), invite.ErrBundle},
			{"trailing", append(append([]byte(nil), good...), ' ', '{', '}'), invite.ErrBundle},
			{"version", bytes.Replace(good, []byte(`"v":1`), []byte(`"v":2`), 1), invite.ErrBundle},
		}
		for _, c := range cases {
			o, err := invite.ParseBundle(c.raw)
			bexp := exp
			if err == nil {
				bexp = o.Exp
			}
			lerr := linkPath(t, c.raw, qkind, testRelay, bexp, now)
			if !errors.Is(lerr, c.want) {
				t.Fatalf("%s %s: link path %v, want %v", role, c.name, lerr, c.want)
			}
			n := len(r.pending(v.mailbox()))
			if _, err := d.PairBundle(ctx, c.raw, testRelay); !errors.Is(err, c.want) {
				t.Fatalf("%s %s: PairBundle %v, want %v", role, c.name, err, c.want)
			}
			if len(r.pending(v.mailbox())) != n {
				t.Fatalf("%s %s: hs.init deposited", role, c.name)
			}
			if vaultSet(d) {
				t.Fatalf("%s %s: vault record set", role, c.name)
			}
		}
		// The good bundle passes the link path (the control).
		if err := linkPath(t, good, qkind, testRelay, exp, now); err != nil {
			t.Fatalf("%s: link path control: %v", role, err)
		}
	}
}

// vaultSet reports whether d holds a vault record.
func vaultSet(d *Device) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.Vault != nil
}

// PairBundle refuses a bundle whose vault relay is not, in canonical form,
// the relay the code was redeemed on, a cancelled caller, an app device and
// a refused device, before anything is deposited or the vault record set.
func TestPairBundleRefusals(t *testing.T) {
	ctx := shortCtx(t)
	exp := time.Now().Add(10 * time.Minute)
	r, v, d := bundleDevice(t, "agent", nil)
	good := marshalBundle(t, testBundle(t, v, "agent", exp))
	// A relay argument not in canonical form is the caller's error.
	for _, relay := range []string{"", testRelay + "/", "https://EXAMPLE.com", testRelay + ":443", "example.com", "http://example.com"} {
		if _, err := d.PairBundle(ctx, good, relay); !errors.Is(err, ErrProtocol) {
			t.Fatalf("relay %q: %v", relay, err)
		}
	}
	// A canonical relay that is not the vault's.
	for _, relay := range []string{"https://relay.example", testRelay + ":8443"} {
		if _, err := d.PairBundle(ctx, good, relay); !errors.Is(err, invite.ErrBundle) {
			t.Fatalf("relay %q: %v", relay, err)
		}
	}
	// A vault relay URL with no canonical form (an IP literal).
	ip := testBundle(t, v, "agent", exp)
	ip.Vault.Relay.URL = r.srv.URL
	if _, err := d.PairBundle(ctx, marshalBundle(t, ip), testRelay); !errors.Is(err, invite.ErrBundle) {
		t.Fatalf("IP literal: %v", err)
	}
	if len(r.pending(v.mailbox())) != 0 || vaultSet(d) {
		t.Fatal("relay mismatch: deposited or vault set")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.PairBundle(cancelled, good, testRelay); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	if len(r.pending(v.mailbox())) != 0 || vaultSet(d) {
		t.Fatal("cancelled: deposited or vault set")
	}

	ra, va, app := bundleDevice(t, "app", nil)
	if _, err := app.PairBundle(ctx, marshalBundle(t, testBundle(t, va, "app", exp)), testRelay); !errors.Is(err, ErrProtocol) {
		t.Fatalf("app: %v", err)
	}
	if len(ra.pending(va.mailbox())) != 0 || vaultSet(app) {
		t.Fatal("app: deposited or vault set")
	}

	d.mu.Lock()
	d.refused = ErrRefused
	d.mu.Unlock()
	if _, err := d.PairBundle(ctx, good, testRelay); !errors.Is(err, ErrRefused) {
		t.Fatalf("refused: %v", err)
	}
	if len(r.pending(v.mailbox())) != 0 || vaultSet(d) {
		t.Fatal("refused: deposited or vault set")
	}

	d.Close()
	if _, err := d.PairBundle(ctx, good, testRelay); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed: %v", err)
	}
}

// depositTokens records the deposit token of each deposit to mailbox.
func depositTokens(r *fakeRelay, mailbox string) func() []string {
	var mu sync.Mutex
	var toks []string
	inner := r.srv.Config.Handler
	r.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && req.URL.Path == "/v1/mailbox/"+mailbox {
			mu.Lock()
			toks = append(toks, strings.TrimPrefix(req.Header.Get("Authorization"), "VettID-Deposit "))
			mu.Unlock()
		}
		inner.ServeHTTP(w, req)
	})
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), toks...) }
}

// The happy path: PairBundle deposits hs.init (purpose the role, ctx the
// pairing id) on the bundle's open token to the bundle's vault, completes
// the handshake and returns the SAS the vault computes. The vault's relay
// URL may be in any form whose canonical form is the code's relay.
func TestPairBundle(t *testing.T) {
	for role, vaultURL := range map[string]string{"agent": testRelay + "/", "desktop": "https://EXAMPLE.com:443"} {
		r, v, d := bundleDevice(t, role, nil)
		toks := depositTokens(r, v.mailbox())
		b := testBundle(t, v, role, time.Now().Add(10*time.Minute))
		b.Vault.Relay.URL = vaultURL
		raw := marshalBundle(t, b)
		type result struct {
			sas string
			err error
		}
		done := make(chan result, 1)
		go func() {
			sas, err := d.PairBundle(context.Background(), raw, testRelay)
			done <- result{sas, err}
		}()
		var in []byte
		for deadline := time.Now().Add(10 * time.Second); in == nil; {
			if m := r.take(v.mailbox()); len(m) > 0 {
				if len(m) != 1 {
					t.Fatalf("%s: %d messages", role, len(m))
				}
				in = m[0].Payload
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: no hs.init", role)
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := toks(); len(got) != 1 || got[0] != b.Token {
			t.Fatalf("%s: hs.init not deposited on the bundle's token (%d deposits)", role, len(got))
		}
		now := time.Now()
		pi, err := handshake.OpenInit(in, func(k suite.Kid) *suite.PrivateKey {
			if k.Equal(v.kem.Public().Kid()) {
				return v.kem
			}
			return nil
		}, now)
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		if got := pi.Init(); got.Purpose != handshake.Purpose(role) || got.Ctx != b.InviteID || got.Token == "" ||
			string(got.Profile) != `{"name":"laptop"}` {
			t.Fatalf("%s: hs.init purpose %q ctx %q profile %s", role, got.Purpose, got.Ctx, got.Profile)
		}
		resp, env, err := pi.Respond(handshake.ResponderConfig{Identity: v.ik, Policy: handshake.PolicyVaultToDevice,
			CollectSender: v.dev.PK, Token: v.token(time.Hour), Now: now})
		if err != nil {
			t.Fatalf("%s: %v", role, err)
		}
		r.put(v.dev.Mailbox, v.relayPK(), env)
		var res result
		select {
		case res = <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: PairBundle did not return", role)
		}
		if res.err != nil {
			t.Fatalf("%s: %v", role, res.err)
		}
		fin := r.take(v.mailbox())
		if len(fin) != 1 {
			t.Fatalf("%s: hs.fin: %d messages", role, len(fin))
		}
		fr, err := resp.HandleFin(fin[0].Payload, v.dev.PK, time.Now())
		if err != nil {
			t.Fatalf("%s: hs.fin: %v", role, err)
		}
		if fr.SAS == "" || fr.SAS != res.sas {
			t.Fatalf("%s: SAS %q, vault %q", role, res.sas, fr.SAS)
		}
		d.mu.Lock()
		vr := d.st.Vault
		d.mu.Unlock()
		if vr == nil || vr.RelayURL != vaultURL || vr.Mailbox != v.mailbox() || !bytes.Equal(vr.IK, v.ik.Public().(ed25519.PublicKey)) {
			t.Fatalf("%s: vault record %+v", role, vr)
		}
	}
}
