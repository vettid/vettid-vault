package handshake

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// MaxRetired: past it the oldest retired epoch goes first, counted once.
func TestKeyringMaxRetired(t *testing.T) {
	now := t0
	a, b := newParty(t, 0x10), newParty(t, 0x20)
	var k Keyring
	var eps []*Epoch
	for i := 0; i < MaxRetired+4; i++ {
		e, _ := runHandshake(t, a, b, PurposeConnection)
		eps = append(eps, e)
		k.Activate(e, now.Add(time.Duration(i)*time.Minute))
	}
	// The current one plus MaxRetired kept; the 3 oldest dropped.
	if got := len(k.retired); got != MaxRetired {
		t.Fatalf("%d retired kept", got)
	}
	if k.retired[0].e != eps[3] {
		t.Fatal("not the oldest that went")
	}
	if n := k.TakeCapped(); n != 3 {
		t.Fatalf("counted %d", n)
	}
	if n := k.TakeCapped(); n != 0 {
		t.Fatalf("counted again: %d", n)
	}
}

// A retired epoch with neither a send key nor rk is stored slim and read
// back able to open what it opened before; one that keeps rk stays whole.
func TestRetiredSlimRoundTrip(t *testing.T) {
	a, b := newParty(t, 0x10), newParty(t, 0x20)
	ea, eb := runHandshake(t, a, b, PurposeConnection)
	env, err := ea.Seal(&envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "x", TS: t0, Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	var k Keyring
	k.Activate(eb, t0)
	next, _ := runHandshake(t, a, b, PurposeConnection)
	k.Activate(next, t0)
	s := k.Export()
	if len(s.Retired) != 1 || s.Retired[0].Epoch.SendSenderKid != nil || !s.Retired[0].Epoch.Created.IsZero() {
		t.Fatalf("not slim: %+v", s.Retired)
	}
	k2, err := ImportKeyring(s)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := envelope.Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := k2.Open(parsed, t0); err != nil {
		t.Fatalf("the slim epoch does not open: %v", err)
	}
	full := EpochState{SendKey: make([]byte, 32), RK: make([]byte, 32)}
	if got := slim(full); got.SendKey == nil || got.RK == nil {
		t.Fatal("an epoch with a send key or rk was slimmed")
	}
}
