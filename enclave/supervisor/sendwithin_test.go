package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/enclave/egress"
	"github.com/vettid/vettid-vault/internal/hostproto"
	"github.com/vettid/vettid-vault/internal/vaultipc"
	"github.com/vettid/vettid-vault/vault"
)

// RELAY-PROTOCOL 0.14.3 §6.3: a vault's signed relay request goes out no
// later than RelayRequestWithin after its signed time, however long it
// waited in the host's queue: one older than that is not sent (though the
// relay's freshness window would still take it), a fresh one is.
func TestSignedRelayRequestSentWithin(t *testing.T) {
	var dials atomic.Int32
	tr, err := egress.New(egress.Config{Hosts: []egress.Host{{Name: "relay.example", Roots: x509.NewCertPool(), HTTP2: true}},
		Dialer: egress.DialerFunc(func(context.Context, string, uint16) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("down")
		})})
	if err != nil {
		t.Fatal(err)
	}
	s := &Supervisor{cfg: Config{Egress: tr}, relays: map[string]bool{"relay.example": true}, relayHTTP: tr.Client(5 * time.Second),
		activity: map[string]time.Time{}}
	p := &vproc{h: &procHost{s: s}, vaultID: "aaaa"}
	_, key, _ := ed25519.GenerateKey(nil)
	get := func(at time.Time) string {
		h := http.Header{}
		relayauth.SetHeaders(h, key, http.MethodGet, "/v1/mailbox", at, relayauth.BodyHash(nil))
		r := p.handle(context.Background(), &hostproto.Frame{Kind: vaultipc.KindHTTP, ID: 1,
			Fields: [][]byte{[]byte(http.MethodGet), []byte("https://relay.example/v1/mailbox"), vaultipc.EncodeHeaders(h), nil}})
		return string(r[0])
	}
	if got := get(time.Now().Add(-vault.RelayRequestWithin - 5*time.Second)); got != hostproto.StatusError || dials.Load() != 0 {
		t.Fatalf("a request signed past the bound: %s, %d dials (want error, none)", got, dials.Load())
	}
	get(time.Now())
	if dials.Load() == 0 {
		t.Fatal("a fresh signed request was not sent")
	}
}
