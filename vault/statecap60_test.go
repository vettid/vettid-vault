package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (card GC #34225, test C): everything at once for 60 simulated
// days, with 1,000 contacts of whom none, half or all answer; the relay
// down for 14 of them; one device away; an identity rotation in the
// middle; a member who withdraws from 200 contacts. After every write the
// state, as measured, fits C + M; at the end nothing is owed where the
// contact answered.
//
// The contacts are simulated: one that answers has its rekey or reconnect
// completed at the next run (its handshake records end, as at its hs.fin,
// and it is heard from), one that does not leaves it until the
// handshake's own end. The ceiling is the state at the start plus the
// real upkeep band (3 MiB: about 130 contacts' work at once), so that the
// owed marks are exercised with the real numbers; the margin is the real
// one too.
func TestStateCeiling60Days(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	for _, mode := range []string{"none", "half", "all"} {
		t.Run(mode, func(t *testing.T) { ceiling60(t, mode) })
	}
}

func ceiling60(t *testing.T, mode string) {
	const contacts = 1000
	d := newDevFixture(t)
	var ps []*Peer
	for i := range contacts {
		ps = append(ps, d.addSessionConn(t, i))
	}
	answers := func(i int) bool {
		switch mode {
		case "all":
			return true
		case "half":
			return i%2 == 0
		}
		return false
	}
	start := d.m.now()
	clk := start
	d.m.mu.Lock()
	d.m.now = func() time.Time { return clk }
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil { // measured with its contacts
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	// A full vault: the limit at the state as counted now (its standing
	// upkeep at the flat amount), the ceiling the real band above it.
	d.m.opt.StateLimit = d.m.stateTotal()
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + stateUpkeepBand
	for _, p := range ps {
		p.Standing.Exp = start.Add(400 * 24 * time.Hour)
		p.Reconnect.Exp = start.Add(400 * 24 * time.Hour)
	}
	ceiling := d.m.opt.StateCeiling
	d.m.mu.Unlock()
	relayDown := func(down bool) {
		d.relay.mu.Lock()
		defer d.relay.mu.Unlock()
		d.relay.failMailbox = map[string]error{}
		if down {
			for _, p := range ps {
				d.relay.failMailbox[p.Relay.Mailbox] = &relayclient.Error{Status: 503}
			}
		}
	}
	maxSize := 0
	var longestWait time.Duration  // the longest an answering contact was owed work
	var longestAfter time.Duration // the same, for marks made after the relay's outage
	// answer: the contacts that answer complete what the vault started with
	// them, as at their hs.fin, and are heard from.
	answer := func() {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		for i, p := range ps {
			if !answers(i) {
				continue
			}
			p.LastActiveAt, p.HeardAt = clk, clk
			done := false
			for id, og := range d.m.st.Outgoing {
				if og.PeerID == p.ID && og.New == nil {
					delete(d.m.outgoing, id)
					d.m.forgetOutgoing(id)
					d.m.dirty, done = true, true
				}
			}
			if done {
				// As its hs.fin would: a fresh epoch, made now.
				ep := freshEpoch(t, d.m, i, clk)
				d.m.sessions[p.ID].Activate(ep, clk)
				eid := ep.ID()
				p.LastEpochID = append([]byte(nil), eid[:]...)
			}
			if p.Pending != nil {
				p.Pending = nil
				d.m.dirty = true
			}
		}
	}
	// check: after every write the state, as measured, fits C + M.
	check := func(run int) {
		d.m.mu.Lock()
		used := d.m.size.used
		for i, p := range ps {
			if answers(i) && p.Owed != 0 && !p.OwedAt.IsZero() {
				if w := clk.Sub(p.OwedAt); w > longestWait {
					longestWait = w
				}
				if w := clk.Sub(p.OwedAt); p.OwedAt.After(start.Add(24*24*time.Hour)) && w > longestAfter {
					longestAfter = w
				}
			}
		}
		d.m.mu.Unlock()
		if used > maxSize {
			maxSize = used
		}
		if used > ceiling+stateMustMargin {
			t.Fatalf("%s, run %d: the state is %d bytes, past C + M (%d)", mode, run, used, ceiling+stateMustMargin)
		}
	}
	for run := 0; run < 60*4; run++ { // every 6 hours
		clk = start.Add(time.Duration(run) * 6 * time.Hour)
		day := run / 4
		relayDown(day >= 10 && day < 24)
		d.m.mu.Lock()
		switch run {
		case 20 * 4: // the member withdraws from 200 contacts
			for i, p := range ps[:200] {
				body := strictjson.NewBuilder().String("grant_id", fmt.Sprintf("g%04d", i)).Bytes()
				d.m.sendTo(p, "data.revoked", body, clk)
			}
		case 30 * 4: // an identity rotation in the middle
			if err := d.m.rotateIdentity(clk); err != nil {
				d.m.mu.Unlock()
				t.Fatal(err)
			}
		}
		d.m.mu.Unlock()
		// Within the 6 hours, rounds of the contacts' answers and the
		// vault's batches (a contact answers within minutes).
		for round := range 8 {
			clk = start.Add(time.Duration(run)*6*time.Hour + time.Duration(round)*45*time.Minute)
			answer()
			if err := d.batch(nil); err != nil { // housekeeping, the drain and the write; the device never collects
				t.Fatalf("run %d: %v", run, err)
			}
			check(run)
		}
		if testing.Verbose() && run%20 == 0 {
			d.m.mu.Lock()
			owed := 0
			for _, p := range ps {
				if p.Owed != 0 {
					owed++
				}
			}
			t.Logf("%s run %d: used %d, residue %d, counted %d (C %d), owed %d, outgoing %d, outbox %d", mode, run, d.m.size.used,
				d.m.size.residue, d.m.stateTotal(), ceiling, owed, len(d.m.st.Outgoing), len(d.m.st.Outbox))
			d.m.mu.Unlock()
		}
	}
	// The end: rounds without new due work (the clock held), until what
	// the answering contacts are owed is served.
	for round := range 40 {
		answer()
		if err := d.batch(nil); err != nil {
			t.Fatal(err)
		}
		check(60*4 + round)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	owedAnswering, owedSilent := 0, 0
	for i, p := range ps {
		if p.Owed == 0 {
			continue
		}
		if answers(i) {
			owedAnswering++
		} else {
			owedSilent++
		}
	}
	t.Logf("%s: at most %d bytes (C %d, C+M %d); owed at the end: %d answering, %d silent; longest wait of one answering %v (%v for marks after the relay's outage)",
		mode, maxSize, ceiling, ceiling+stateMustMargin, owedAnswering, owedSilent, longestWait, longestAfter)
	kinds := map[uint16]int{}
	for i, p := range ps {
		if answers(i) && p.Owed != 0 {
			kinds[p.Owed]++
		}
	}
	t.Logf("%s: owed kinds among those answering: %v", mode, kinds)
	if testing.Verbose() {
		parts := map[string]int{}
		var top map[string]json.RawMessage
		raw, _ := json.Marshal(d.m.st)
		_ = json.Unmarshal(raw, &top)
		for k, v := range top {
			parts[k] = len(v)
		}
		var conns map[string]map[string]json.RawMessage
		_ = json.Unmarshal(top["connections"], &conns)
		per := map[string]int{}
		for _, c := range conns {
			for k, v := range c {
				per[k] += len(v)
			}
		}
		t.Logf("%s: state parts %v", mode, parts)
		t.Logf("%s: connections' fields %v", mode, per)
	}
	if owedAnswering != 0 {
		t.Fatalf("%d contacts that answer are still owed work", owedAnswering)
	}
}

// freshEpoch makes a new vault-to-vault epoch with contact i of
// addSessionConn (its keys), as a completed rekey would, at now.
func freshEpoch(t *testing.T, m *Manager, i int, now time.Time) *handshake.Epoch {
	t.Helper()
	seed := func(tag string) []byte { h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", tag, i))); return h[:] }
	ik := ed25519.NewKeyFromSeed(seed("ik"))
	rk := ed25519.NewKeyFromSeed(seed("rk"))
	kem, _ := suite.NewPrivateKey(seed("kem"))
	pk := rk.Public().(ed25519.PublicKey)
	addr := handshake.RelayAddr{URL: "https://relay.example.org", Mailbox: relayauth.MailboxID(pk), PK: pk}
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeConnection, Ctx: "01JB2Z6V9K3M4N5P6Q7R8S9T0V",
		Identity: ik, StaticKEM: kem.Public(), Relay: addr, Token: "v4.public.VEVTVA",
		ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: m.keys.relay.Public().(ed25519.PublicKey),
		Policy: handshake.PolicyVaultToVault, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	pi, err := handshake.OpenInit(ini.Envelope(), m.lookupKEM, now)
	if err != nil {
		t.Fatal(err)
	}
	resp, renv, err := pi.Respond(handshake.ResponderConfig{Identity: m.keys.ik, Token: "v4.public.VEVTVA", Policy: handshake.PolicyVaultToVault, CollectSender: pk, Now: now})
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
	return vfr.Epoch
}

// Two vaults, both full, both away for 40 days (their standing tokens
// ended, neither heard from the other): they find each other again, each
// within the half of the band left to contacts not heard from lately.
func TestStateBothAway40Days(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pa := a.m.st.Connections[firstConn0(a.m)]
	pb := b.m.st.Connections[firstConn0(b.m)]
	start := time.Now().Add(40 * 24 * time.Hour)
	clk := start
	epochs := map[*devFixture][]byte{}
	for _, d := range []*devFixture{a, b} {
		d.m.mu.Lock()
		d.m.now = func() time.Time { return clk }
		d.m.dirty = true
		if err := d.m.persist(context.Background(), false); err != nil {
			d.m.mu.Unlock()
			t.Fatal(err)
		}
		d.m.opt.StateLimit = d.m.stateTotal()
		d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + stateUpkeepBand
		d.m.relay.(*stubRelay).now = func() time.Time { return clk }
		d.m.mu.Unlock()
	}
	epochs[a] = append([]byte(nil), pa.LastEpochID...)
	epochs[b] = append([]byte(nil), pb.LastEpochID...)
	for round := range 30 {
		clk = start.Add(time.Duration(round) * 10 * time.Minute)
		for _, d := range []*devFixture{a, b} {
			if err := d.batch(nil); err != nil {
				t.Fatal(err)
			}
		}
		pump(t, a, b)
		pump(t, b, a)
	}
	a.m.mu.Lock()
	b.m.mu.Lock()
	defer a.m.mu.Unlock()
	defer b.m.mu.Unlock()
	if string(pa.LastEpochID) == string(epochs[a]) || string(pb.LastEpochID) == string(epochs[b]) {
		var ev []string
		for _, d := range []*devFixture{a, b} {
			for _, x := range d.m.st.Audit {
				ev = append(ev, x.Event)
			}
		}
		t.Fatalf("they did not make a new epoch; audits %v; owed %d/%d", ev, pa.Owed, pb.Owed)
	}
	if pa.State != PeerActive || pb.State != PeerActive || pa.Owed != 0 || pb.Owed != 0 {
		t.Fatalf("states %s/%s, owed %d/%d", pa.State, pb.State, pa.Owed, pb.Owed)
	}
}
