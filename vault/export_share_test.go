package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Hooks for the external test of a contact's share of the shared reserve
// (reserveshare_ext_test.go): a real vault with a feature of the test's
// (the real calls feature, which package vault cannot import) and three
// contacts, the third holding filler so that a contact's quarter is far
// above its share.

// ShareVault is that fixture.
type ShareVault struct {
	d     *devFixture
	conns []*tdev
	seeds []byte
}

// NewShareVault makes the vault with feature f and its three contacts.
func NewShareVault(t *testing.T, f Feature, filler int) *ShareVault {
	t.Helper()
	d := newDevFixture(t)
	d.m.mu.Lock()
	d.m.addFeature(f)
	d.m.mu.Unlock()
	v := &ShareVault{d: d}
	for i, seed := range []byte{0x70, 0x74, 0x78} {
		v.conns = append(v.conns, d.asConnection(t, fmt.Sprintf("c%d", i), seed))
		v.seeds = append(v.seeds, seed)
	}
	d.m.mu.Lock()
	d.m.st.Connections["c2"].Profile = json.RawMessage(`"` + string(bytes.Repeat([]byte("x"), filler)) + `"`)
	d.m.dirty = true
	d.m.mu.Unlock()
	v.Offers(t, 2, 1) // a first write: the state measured with the filler
	return v
}

// AtLimit puts content's limit just under the state as measured.
func (v *ShareVault) AtLimit() {
	v.d.m.mu.Lock()
	defer v.d.m.mu.Unlock()
	v.d.m.opt.StateLimit = v.d.m.stateUsed() - 1
}

// Offers deposits n signed call.offers from contact i (exp 1 s), one batch
// each through ProcessBatch, and returns their call ids.
func (v *ShareVault) Offers(t *testing.T, i, n int) []string {
	t.Helper()
	td := v.conns[i]
	vaultIK := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{v.seeds[i]}, 32))
	dev := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x5a}, 32))
	devPub := dev.Public().(ed25519.PublicKey)
	b64 := base64.StdEncoding.EncodeToString
	var ids []string
	for range n {
		now := time.Now()
		id, _ := envelope.NewULID(now)
		ek, _ := callwire.NewOfferKey()
		m := callwire.ShareMessage(callwire.RoleOffer, id, "audio", ek.Public().Bytes())
		ds, _ := callwire.SignShare(dev, m)
		vs, _ := suite.Sign(vaultIK, callwire.LabelVouch, callwire.VouchMessage(devPub, m))
		body := `{"call_id":"` + id + `","media":"audio","sdp":"v=0","ek":"` + b64(ek.Public().Bytes()) + `","device_ik":"` + b64(devPub) +
			`","device_sig":"` + b64(ds) + `","vault_sig":"` + b64(vs) + `"}`
		inner, _ := envelope.NewULID(now)
		raw, err := td.ep.Seal(&envelope.Inner{ID: inner, Type: "call.offer", TS: now, Exp: now.Add(time.Second), Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		v.d.seq++
		msg := Message{MsgID: fmt.Sprintf("so%d", v.d.seq), Sender: relayauth.EncodeKey(td.peer.Relay.PK), JTI: "standing-" + td.peer.ID, Payload: raw}
		if err := v.d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// ShareGrowth is contact i's measured share growth over its mark (false:
// no mark).
func (v *ShareVault) ShareGrowth(i int) (int, bool) {
	v.d.m.mu.Lock()
	defer v.d.m.mu.Unlock()
	id := v.conns[i].peer.ID
	mark, ok := v.d.m.st.ReserveMarks[id]
	return v.d.m.sharePart(id) - mark, ok
}

// ShareReserve is a contact's share (stateShareReserve).
const ShareReserve = stateShareReserve

// HeavyState skips a long single-vault simulation under -race (heavyState).
func HeavyState(t *testing.T) { heavyState(t) }
