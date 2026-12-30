package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/vettid/vettid-vault/vms/envelope"
	"os"
	"strings"
	"sync/atomic"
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
// middle; a member who withdraws from a fifth of them. After every write the
// state, as measured, fits C + M; at the end nothing is owed where the
// contact answered.
//
// The contacts are simulated: one that answers has its rekey or reconnect
// completed at the next run (its handshake records end, as at its hs.fin,
// and it is heard from), one that does not leaves it until the
// handshake's own end. L is content as counted at the start (each
// contact's whole reservation in it) and own work has the real 3 MiB, so
// that the owed marks are exercised with the real numbers.
// The full run, 1,000 contacts in each mode, is run by hand
// (VAULT_LONG=1); CI runs it at 40 contacts, half of them answering.
func TestStateCeiling60Days(t *testing.T) {
	if os.Getenv("VAULT_LONG") == "" {
		t.Skip("by hand: VAULT_LONG=1")
	}
	for _, mode := range []string{"none", "half", "all"} {
		t.Run(mode, func(t *testing.T) { ceiling60(t, mode, 1000) })
	}
}

func TestStateCeiling60DaysCI(t *testing.T) {
	heavyState(t)
	ceiling60(t, "half", 40)
}

// checkEveryWrite makes every write's measure a check (§7.5): the
// accounts add up to the encoding, and each one is within its bound.
func checkEveryWrite(t *testing.T) {
	t.Helper()
	failed := false
	var writes atomic.Int64
	testAfterMeasure = func(m *Manager, pt []byte, err error) {
		if rawCheckAlso.Load() {
			compareRaw(t, m, pt, err, writes.Add(1))
		}
		if failed {
			return
		}
		if err != nil {
			failed = true
			t.Errorf("a write's accounts: %v", err)
			return
		}
		if sum := m.acct.measured.sum(); sum != len(pt) {
			failed = true
			t.Errorf("a write's accounts add up to %d, the state is %d", sum, len(pt))
		}
		for _, a := range []Account{AcctOwn, AcctWithdraw, AcctCopies, AcctEvidence, AcctSpare, AcctAudit, AcctLinks, AcctRequests, AcctFeed} {
			if m.acctUsed(a) > m.accountBound(a) {
				failed = true
				t.Errorf("a write leaves %s at %d, past its bound %d", a, m.acctUsed(a), m.accountBound(a))
			}
		}
		// Content within L, unused reservations counted; each contact
		// within its quarter and its own reservation (taken without the
		// quarter), so that no contact grows content without end.
		if m.acct.unused < 0 {
			failed = true
			t.Errorf("a write counts %d bytes of unused reservations: a contact past its reservation lowered content", m.acct.unused)
		}
		if err := checkContent(m, pt); err != nil {
			failed = true
			var parts []string
			for id, p := range m.st.Connections {
				r, an := m.acct.measured.reserved[id], m.acct.measured.answers[id]
				parts = append(parts, fmt.Sprintf("%s: reserved %d answers %d R %d", id, r, an, m.reserveFor(p, r-an)))
			}
			t.Errorf("%v (measured %d, unused %d, grown %d; %v; audits %v)", err,
				m.acct.measured.total[AcctContent], m.acct.unused, m.acct.grown[AcctContent], parts, auditEvents(m))
		}
	}
	finOverRecord.Store(0)
	t.Cleanup(func() {
		testAfterMeasure = nil
		if n := finOverRecord.Load(); n > 0 {
			t.Errorf("%d hs.fin larger than the outgoing record whose room it takes", n)
		}
	})
}

func ceiling60(t *testing.T, mode string, contacts int) {
	checkEveryWrite(t)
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
	// reservation in it), own work the real band above what it holds.
	d.m.opt.StateLimit = d.m.stateUsed()
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + stateUpkeepBand
	for _, p := range ps {
		p.Standing.Exp = start.Add(400 * 24 * time.Hour)
		p.Reconnect.Exp = start.Add(400 * 24 * time.Hour)
	}
	limit := d.m.stateLimit()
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
	// check: after every write content, as counted, is within L (every
	// other account within its bound: checkEveryWrite).
	check := func(run int) {
		d.m.mu.Lock()
		used, counted := d.m.size.used, d.m.stateUsed()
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
		if counted > limit {
			t.Fatalf("%s, run %d: content counted at %d bytes, past L (%d)", mode, run, counted, limit)
		}
	}
	for run := 0; run < 60*4; run++ { // every 6 hours
		clk = start.Add(time.Duration(run) * 6 * time.Hour)
		day := run / 4
		relayDown(day >= 10 && day < 24)
		d.m.mu.Lock()
		switch run {
		case 20 * 4: // the member withdraws from 200 contacts
			for i, p := range ps[:contacts/5] {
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
			t.Logf("%s run %d: used %d, residue %d, content counted %d (L %d), own %d, owed %d, outgoing %d, outbox %d", mode, run, d.m.size.used,
				d.m.size.residue, d.m.stateUsed(), limit, d.m.acctUsed(AcctOwn), owed, len(d.m.st.Outgoing), len(d.m.st.Outbox))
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
	t.Logf("%s: at most %d bytes encoded (L %d); owed at the end: %d answering, %d silent; longest wait of one answering %v (%v for marks after the relay's outage)",
		mode, maxSize, limit, owedAnswering, owedSilent, longestWait, longestAfter)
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
	checkEveryWrite(t)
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
		d.m.opt.StateLimit = d.m.stateUsed()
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

// checkContent is the per-write check on content (§7.5), its two bounds:
// all of it within L, the shared reserve (2 MiB) and the member's app's
// own (256 KiB), and each contact's
// part within its quarter, its own reserve (256 KiB) and its reservation.
// What a door admitting past L took (ids, their marks, answers) stands
// within those, whatever it is.
func checkContent(m *Manager, pt []byte) error {
	if used, l := m.acctUsed(AcctContent), m.accountBound(AcctContent); used > l+stateAllReserve+stateAppReserve {
		return fmt.Errorf("a write leaves content at %d, past L %d, the shared reserve %d and the app's %d", used, l, stateAllReserve, stateAppReserve)
	}
	for id, p := range m.st.Connections {
		r, a := m.acct.measured.reserved[id], m.acct.measured.answers[id]
		if c, bound := m.acctContact(id), m.stateLimit()/4+stateConnReserve+m.reserveFor(p, r-a); c > bound {
			return fmt.Errorf("a write leaves contact %s at %d, past its quarter, its reserve and its reservation %d", id, c, bound)
		}
	}
	return nil
}

// The per-write content check (checkContent) holds its two bounds and no
// other: ids standing past L within a contact's own reserve pass, for one
// contact or for two at once; one contact past its own reserve fails; all
// contacts together past the shared reserve fail, though each is within
// its own.
func TestCheckContentBounds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contacts int     // contacts that take ids past L
		share    float64 // of each one's room past L (its quarter, reserve and reservation, less its part)
		want     string  // "" passes; else in the error
	}{
		{"one contact within its reserve", 1, 0.9, ""},
		{"two contacts, each within its own", 2, 0.9, ""},
		{"one contact past its reserve", 1, 1.3, "past its quarter"},
		{"all past the shared reserve, each within its own", 10, 0.9, "shared reserve"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDevFixture(t)
			for i := range tc.contacts {
				d.asConnection(t, fmt.Sprintf("c%d", i), byte(0x30+i))
			}
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			measure := func() []byte {
				d.m.exportLive()
				pt, err := json.Marshal(d.m.st)
				if err != nil {
					t.Fatal(err)
				}
				d.m.measureState(pt)
				return pt
			}
			pt := measure()
			d.m.opt.StateLimit = d.m.acctUsed(AcctContent) // content exactly full
			if err := checkContent(d.m, pt); err != nil {
				t.Fatalf("setup: %v", err)
			}
			at := keptAt(d.m.now())
			one, _ := json.Marshal(KeptID{At: at, Copy: at, Class: keptReserve, In: []KeptIn{{Mailbox: d.m.st.Relay.Mailbox, MsgID: strings.Repeat("0", keptMsgIDLength)}}})
			per := len(`"01JB2Z6V9K3M4N5P6Q7R800000":,`) + len(one) + keptGrowth(&Peer{DedupeKept: map[string]*KeptID{"x": {At: at, Copy: at, Class: keptReserve, In: []KeptIn{{Mailbox: d.m.st.Relay.Mailbox}}}}}, d.m.keptMailboxNames())
			for i := range tc.contacts {
				id := fmt.Sprintf("c%d", i)
				p := d.m.st.Connections[id]
				r, a := d.m.acct.measured.reserved[id], d.m.acct.measured.answers[id]
				room := d.m.stateLimit()/4 + stateConnReserve + d.m.reserveFor(p, r-a) - d.m.acctContact(id)
				n := int(float64(room)*tc.share) / per
				if p.DedupeKept == nil {
					p.DedupeKept = map[string]*KeptID{}
				}
				for j := range n {
					p.DedupeKept[fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8%05d", j)] = &KeptID{At: at, Copy: at, Class: keptReserve,
						In: []KeptIn{{Mailbox: d.m.st.Relay.Mailbox, MsgID: strings.Repeat("0", keptMsgIDLength)}}}
				}
			}
			err := checkContent(d.m, measure())
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("check: %v, want it to pass", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("check: %v, want %q", err, tc.want)
			}
		})
	}
}

// §7.5 "What may stand past L", at the ceiling: a full vault whose 1,043
// contacts each send keep requests past the limit (32 marks a contact at
// most) ends within the two bounds: the keep marks are taken in the shared
// reserve while it has room and the rest run without a mark, so content
// stays within L, the shared reserve and the app's whatever the number of
// contacts, which the parent's object holds (parent.TestStateLimitFitsMaxObject).
func TestKeepMarksAtTheCeiling(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	const contacts = 1043
	for i := range contacts {
		id := fmt.Sprintf("c%04d", i)
		d.m.st.Connections[id] = &Peer{ID: id, Kind: KindConnection, State: PeerActive}
	}
	measure := func() []byte {
		d.m.exportLive()
		pt, err := json.Marshal(d.m.st)
		if err != nil {
			t.Fatal(err)
		}
		d.m.measureState(pt)
		return pt
	}
	measure()
	d.m.opt.StateLimit = d.m.acctUsed(AcctContent) // content exactly full: L
	raw := make([]byte, 200)
	marked, unmarked := 0, 0
	at := d.m.now()
	for round := range 4 { // writes between rounds measure what was stored
		for i := range contacts {
			p := d.m.st.Connections[fmt.Sprintf("c%04d", i)]
			for j := range gateKeepMarks / 4 {
				d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.stateNoCache = false, false, false
				in := &envelope.Inner{ID: fmt.Sprintf("01JB2Z6V9K3M4N5P6Q%02d%04d%02d", round, i, j), Type: "connection.removed", TS: at}
				if v, _, _ := d.m.stateGate(p, in, raw, false, false); v != gateAdmit {
					t.Fatalf("a keep request refused past the limit (%v)", v)
				}
				switch {
				case d.m.gateKeepPast:
					key := p.ID + "|" + in.ID
					d.m.markSeen(p, key, in.ID, in.Type, at)
					d.m.gateKeepMark(p.ID, key)
					marked++
				case d.m.gateKeepNoMark:
					unmarked++
				default:
					t.Fatal("a keep request past the limit neither in the reserve nor unmarked")
				}
				d.m.gateKept, d.m.gateKeptSet = 0, false
			}
		}
		measure()
	}
	d.m.gateKeepPast, d.m.gateKeepNoMark, d.m.stateNoCache = false, false, false
	if unmarked == 0 || marked == 0 {
		t.Fatalf("setup: %d marked, %d without a mark", marked, unmarked)
	}
	used, l := d.m.acctUsed(AcctContent), d.m.accountBound(AcctContent)
	if used > l+stateAllReserve+stateAppReserve {
		t.Fatalf("%d contacts' keep marks take content to %d, past L %d and the reserves", contacts, used, l)
	}
	t.Logf("%d contacts: %d keep requests marked, %d without a mark; content %d past L", contacts, marked, unmarked, used-l)
}

// §7.5: L holds 1,000 contacts, each with its reservation and nothing else
// stored, without counting as full.
func TestStateHoldsAThousandContacts(t *testing.T) {
	if n := StateLimit / contactReservation; n < 1000 {
		t.Fatalf("L holds %d contacts' reservations (%d bytes each), want 1,000", n, contactReservation)
	}
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for i := range 1000 - len(d.m.st.Connections) {
		id := fmt.Sprintf("c%04d", i)
		d.m.st.Connections[id] = &Peer{ID: id, Kind: KindConnection, State: PeerActive}
	}
	d.m.exportLive()
	pt, err := json.Marshal(d.m.st)
	if err != nil {
		t.Fatal(err)
	}
	d.m.measureState(pt)
	if used := d.m.stateUsed(); used > StateLimit {
		t.Fatalf("1,000 contacts with nothing else stored count %d, past L %d", used, StateLimit)
	}
	t.Logf("1,000 contacts: %d of L %d (a reservation is %d)", d.m.stateUsed(), StateLimit, contactReservation)
}
