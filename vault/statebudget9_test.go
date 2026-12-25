package vault

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// addSessionConn adds connection i with a real epoch (as addDevice does,
// its keys from i, so that many can be made).
func (d *devFixture) addSessionConn(t testing.TB, i int) *Peer {
	t.Helper()
	m := d.m
	seed := func(tag string) []byte { h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", tag, i))); return h[:] }
	ik := ed25519.NewKeyFromSeed(seed("ik"))
	rk := ed25519.NewKeyFromSeed(seed("rk"))
	kem, _ := suite.NewPrivateKey(seed("kem"))
	pk := rk.Public().(ed25519.PublicKey)
	addr := handshake.RelayAddr{URL: "https://relay.example.org", Mailbox: relayauth.MailboxID(pk), PK: pk}
	now := time.Now()
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.Purpose(KindApp), Ctx: "01JB2Z6V9K3M4N5P6Q7R8S9T0V",
		Identity: ik, StaticKEM: kem.Public(), Relay: addr, Token: "v4.public.VEVTVA",
		ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: m.keys.relay.Public().(ed25519.PublicKey),
		Policy: handshake.PolicyVaultToDevice, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	pi, err := handshake.OpenInit(ini.Envelope(), m.lookupKEM, now)
	if err != nil {
		t.Fatal(err)
	}
	resp, renv, err := pi.Respond(handshake.ResponderConfig{Identity: m.keys.ik, Token: "v4.public.VEVTVA", Policy: handshake.PolicyVaultToDevice, CollectSender: pk, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ini.HandleResp(renv, m.keys.relay.Public().(ed25519.PublicKey), now)
	if err != nil {
		t.Fatal(err)
	}
	vfr, err := resp.HandleFin(res.Fin, pk, now)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("c%04d", i)
	p := &Peer{ID: id, Kind: KindConnection, Name: id, State: PeerActive, IK: ik.Public().(ed25519.PublicKey), KEM: kem.Public().Bytes(),
		CreatedAt: now, Relay: PeerRelay{URL: addr.URL, Mailbox: addr.Mailbox, PK: pk}, Standing: HeldToken{Token: "v4.public.VEVTVA", Exp: now.Add(20 * 24 * time.Hour)}}
	m.mu.Lock()
	m.st.Connections[id] = p
	m.sessions[id] = &handshake.Keyring{}
	m.sessions[id].Activate(vfr.Epoch, now)
	m.mu.Unlock()
	return p
}

// A5: everything at once: 1,000 contacts all due for a rekey and their
// tokens after a long lock, the vault past its limit. One housekeeping run
// stores at most stateOutsideBudget, measured on the real serialized state
// before the outbox drains, and starts at most stateUpkeepPerRun contacts'
// upkeep; the next run takes the next ones. (These contacts are paired with
// the device policy, so their rekeys wait and give their slots back; the
// tokens are the upkeep measured here. A rekey's own cost:
// TestStateUpkeepCost.)
func TestStateUpkeepBoundedPastTheLimit(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	d := newDevFixture(t)
	const n = 1000
	for i := 0; i < n; i++ {
		d.addSessionConn(t, i)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	later := time.Now().Add(400 * 24 * time.Hour)
	d.m.now = func() time.Time { return later }
	d.m.opt.StateLimit = 1 // past the limit
	size := func() int {
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	served := map[string]bool{}
	for run := 1; run <= 2; run++ {
		before := size()
		issued := len(d.m.st.Issued)
		d.m.housekeeping(later)
		grew := size() - before
		now := map[string]bool{}
		for _, it := range d.m.st.Issued[issued:] {
			now[it.PeerID] = true
			served[it.PeerID] = true
		}
		t.Logf("run %d: %d bytes stored, upkeep for %d contacts", run, grew, len(now))
		if grew > stateOutsideBudget {
			t.Fatalf("run %d stored %d bytes past the limit, more than its budget %d", run, grew, stateOutsideBudget)
		}
		if len(now) == 0 || len(now) > stateUpkeepPerRun {
			t.Fatalf("run %d: upkeep for %d contacts, want 1 to %d", run, len(now), stateUpkeepPerRun)
		}
	}
	if len(served) <= stateUpkeepPerRun {
		t.Fatal("the second run took none of the rest")
	}
}

// A2: the budget is enforced, not only counted: past the limit, durable
// sends outside a member's step queue only within this write's budget;
// the rest go from memory. With it used up, a contact's upkeep waits.
func TestStateOutsideBudgetEnforced(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 // past the limit
	d.m.stateOutsideStart()
	if !d.m.outsideOn {
		t.Fatal("setup: not past the limit")
	}
	queued0, vol0 := len(d.m.st.Outbox), len(d.m.volatile)
	body := []byte(`{"kind":"x","pad":"` + string(make([]byte, 0)) + `"}`)
	cost := 0
	for i := 0; i < 400; i++ {
		before := len(d.m.st.Outbox)
		d.m.sendTo(d.devPeer, "sync.event", body, d.m.now())
		if len(d.m.st.Outbox) > before {
			cost += d.m.outboxCost(len(body) + 768)
		}
	}
	queued, vol := len(d.m.st.Outbox)-queued0, len(d.m.volatile)-vol0
	t.Logf("400 notices past the limit: %d queued (%d bytes), %d from memory", queued, cost, vol)
	if cost > stateOutsideBudget || vol == 0 {
		t.Fatalf("the budget was not enforced: %d bytes queued, %d from memory", cost, vol)
	}
	if d.m.stateUpkeepTake() {
		t.Fatal("a contact's upkeep taken with the budget used up")
	}
}
