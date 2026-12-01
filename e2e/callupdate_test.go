//go:build devenclave && e2e

package e2e

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/internal/relaytest"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/suite"
)

// VAULT-MESSAGING 0.98.0 §10.10 "Changing a call" through real vaults and
// the real relay: in an active form 2 call, the caller's device's
// call.update offer is answered {exp, now} and reaches the callee's device
// with exp, now, peer_ik and the two signatures over mu; the callee's
// answer is answered {} and reaches the caller's device. A stale seq is
// refused bad_request with {highest}. The device side is built from
// vms/callwire with each test device's own key.
func TestCallUpdateThroughVaults(t *testing.T) {
	r := relaytest.Start(t, nil)
	a := newTestVault(t, r.URL, "a", nil)
	b := newTestVault(t, r.URL, "b", nil)
	aToB, _ := connect(t, a, b, 600)
	ctx := ctxT(t, 120*time.Second)
	aDev, aIK := deviceKeys(t, a.app)
	bDev, bIK := deviceKeys(t, b.app)
	defer suite.Wipe(aDev)
	defer suite.Wipe(bDev)
	p := callwire.Parties{Caller: aIK, Callee: bIK}
	offered := []int{1}

	sk, err := callwire.NewOfferKey()
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Destroy()
	ek := sk.Public().Bytes()
	id := newCallULID(t)
	start2(ctx, t, a.app, aDev, aToB, id, ek, offered, p)
	waitEvent(t, b.app, "call.offer", has("call_id", id))
	enc, kCall, err := callwire.Answer2(ek, id, p)
	if err != nil {
		t.Fatal(err)
	}
	defer suite.Wipe(kCall)
	kc, err := callwire.ConfirmKey(kCall, id)
	if err != nil {
		t.Fatal(err)
	}
	defer suite.Wipe(kc)
	answer2(ctx, t, b.app, bDev, id, enc, 1, offered, callwire.Confirm(kc, 1, offered, id, p), p)
	waitEvent(t, a.app, "call.answer", has("call_id", id))

	update := func(d *client.Device, dev ed25519.PrivateKey, seq int, role, mrole string) (map[string]any, error) {
		sig, err := callwire.SignShare(dev, callwire.UpdateMessage(mrole, id, seq, "video", p))
		if err != nil {
			t.Fatal(err)
		}
		o, err := d.Op(ctx, "call.update", map[string]any{"call_id": id, "seq": seq, "role": role, "media": "video", "sdp": "v=0", "update_sig": sig})
		if err != nil {
			return nil, err
		}
		out := map[string]any{}
		for k := range o {
			out[k], _ = o.String(k)
		}
		return out, nil
	}
	resp, err := update(a.app, aDev, 1, "offer", callwire.RoleUpdateOffer)
	if err != nil || resp["exp"] == "" || resp["now"] == "" || len(resp) != 2 {
		t.Fatalf("the offer's answer: %v %v", resp, err)
	}
	ev := obj(t, waitEvent(t, b.app, "call.update", has("call_id", id)).Body)
	devIK, _ := ev.Base64("device_ik", ed25519.PublicKeySize)
	ds, _ := ev.Base64("device_sig", ed25519.SignatureSize)
	vs, _ := ev.Base64("vault_sig", ed25519.SignatureSize)
	peer, _ := ev.Base64("peer_ik", ed25519.PublicKeySize)
	exp, _ := ev.String("exp")
	now, _ := ev.String("now")
	// What the callee's device checks: peer_ik is the caller's vault, and
	// both signatures verify over mu as its own records name the call.
	if !bytes.Equal(peer, aIK) || !bytes.Equal(devIK, aDev.Public().(ed25519.PublicKey)) || exp != resp["exp"] || now == "" ||
		callwire.VerifyShare(peer, devIK, callwire.UpdateMessage(callwire.RoleUpdateOffer, id, 1, "video", p), ds, vs) != nil {
		t.Fatalf("the callee's device got %v", ev)
	}
	resp, err = update(b.app, bDev, 1, "answer", callwire.RoleUpdateAnswer)
	if err != nil || len(resp) != 0 {
		t.Fatalf("the answer's answer: %v %v", resp, err)
	}
	back := obj(t, waitEvent(t, a.app, "call.update", has("role", "answer")).Body)
	bd, _ := back.Base64("device_sig", ed25519.SignatureSize)
	bv, _ := back.Base64("vault_sig", ed25519.SignatureSize)
	if back.Has("exp") || callwire.VerifyShare(bIK, bDev.Public().(ed25519.PublicKey),
		callwire.UpdateMessage(callwire.RoleUpdateAnswer, id, 1, "video", p), bd, bv) != nil {
		t.Fatalf("the caller's device got %v", back)
	}
	// A replayed seq: bad_request with the highest.
	_, err = update(a.app, aDev, 1, "offer", callwire.RoleUpdateOffer)
	var oe *client.OpError
	if !errors.As(err, &oe) || oe.Code != "bad_request" || string(oe.Body) != `{"highest":1}` {
		t.Fatalf("a stale seq: %v", err)
	}
}
