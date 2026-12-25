package vault

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"github.com/vettid/vettid-vault/vms/envelope"
	"strings"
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
	id := fmt.Sprintf("c%04d", i)
	p := &Peer{ID: id, Kind: KindConnection, Name: id, State: PeerActive, IK: ik.Public().(ed25519.PublicKey), KEM: kem.Public().Bytes(),
		CreatedAt: now, Relay: PeerRelay{URL: addr.URL, Mailbox: addr.Mailbox, PK: pk}, Standing: HeldToken{Token: "v4.public.VEVTVA", Exp: now.Add(20 * 24 * time.Hour)}}
	m.mu.Lock()
	m.st.Connections[id] = p
	m.sessions[id] = &handshake.Keyring{}
	m.sessions[id].Activate(vfr.Epoch, now)
	p.Reconnect = HeldToken{Token: "v4.public.VEVTVA", Exp: now.Add(365 * 24 * time.Hour)}
	eid := vfr.Epoch.ID()
	p.LastEpochID = append([]byte(nil), eid[:]...)
	m.mu.Unlock()
	return p
}

// A5: everything at once: 1,000 contacts all due for a rekey and their
// tokens after a long lock, the vault past its limit. One housekeeping run
// stores at most stateOutsideBudget, measured on the real serialized state
// before the outbox drains, and starts at most stateUpkeepPerRun contacts'
// upkeep; the next run takes the next ones.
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
	later := time.Now().Add(18 * 24 * time.Hour) // epochs and tokens due, the held ones not yet ended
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
		d.m.outsideArmed = false // as after the write between two runs
		d.m.housekeeping(later)
		grew := size() - before
		now := map[string]bool{}
		for id := range d.m.upkeepDone {
			now[id] = true
			served[id] = true
		}
		_ = issued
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
	if !d.m.stateOutsidePast() {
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

// D: keep and read requests pass a held-back queue; a normal one waits.
func TestStateKeepAndReadPastHeldBack(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.heldBack = map[string]heldBackEntry{d.devPeer.ID: {id: "held", until: d.m.now().Add(time.Minute)}}
	for typ, wait := range map[string]bool{"vault.lock": false, "vault.status": false, "connection.update": true} {
		te := d.m.registry[typ]
		in := &envelope.Inner{ID: "x-" + typ, Type: typ}
		disp, done := d.m.gateIn(d.devPeer, in, te, make([]byte, 300), false, d.m.now())
		if got := done && disp == noAck; got != wait {
			t.Errorf("%s behind a held-back message: waits %v, want %v", typ, got, wait)
		}
	}
}

// D: the per-conversation warning's latch holds across a real reopen.
func TestStateConvWarnLatchAfterReopen(t *testing.T) {
	d := newDevFixture(t)
	c := d.addConnection("c1", 0x9a)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 4000
	d.m.size = stateSize{used: 100, conn: map[string]int{c.ID: 900}}
	d.m.stateWarn(d.m.now())
	if !d.m.st.StorageConvWarned[c.ID] {
		d.m.mu.Unlock()
		t.Fatal("setup: not warned")
	}
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, _, err := Unlock(context.Background(), UnlockParams{Options: d.opts, VaultID: d.vid, PIN: testPIN, UnlockSecret: testSecret})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	m.mu.Lock()
	defer m.mu.Unlock()
	rs := &recSink{}
	m.addFeature(rs)
	m.opt.StateLimit = 4000
	m.size = stateSize{used: 100, conn: map[string]int{c.ID: 950}}
	m.stateWarn(m.now())
	for _, a := range rs.got {
		if a.Kind == "storage.conversation_warning" {
			t.Fatal("the conversation warned again after a reopen")
		}
	}
}

// D: the real path keeps only a stranger's names, and a 129th stranger is
// refused (request_limit) with its invitation left unused.
func TestStateStrangerRealPath(t *testing.T) {
	a, b := newVaultPair(t)
	inv, link := a.linkFor(t, time.Hour)
	b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	pump(t, b, a)
	a.m.mu.Lock()
	for _, aw := range a.m.st.Awaiting {
		if aw.New == nil || aw.New.Kind != KindConnection {
			continue
		}
		var v map[string]any
		if err := json.Unmarshal(aw.New.Profile, &v); err != nil || len(v) != 2 || v["first_name"] == nil || v["last_name"] == nil {
			a.m.mu.Unlock()
			t.Fatalf("a stranger's kept profile: %s", aw.New.Profile)
		}
		if aw.New.Name == "" {
			a.m.mu.Unlock()
			t.Fatal("a stranger shown without a name")
		}
	}
	a.m.mu.Unlock()
	_ = inv
}

// D: a 129th stranger is refused (request_limit), its invitation unused.
func TestStateRequest129Refused(t *testing.T) {
	a, b := newVaultPair(t)
	a.m.mu.Lock()
	now := a.m.now()
	for i := 0; a.m.countRequests(ReqIn) < MaxRequests; i++ {
		id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R%06d", i)
		a.m.st.Requests[id] = &Request{ID: id, Dir: ReqIn, Peer: &Peer{ID: id, Kind: KindConnection}, Created: now, Expires: now.Add(time.Hour)}
	}
	a.m.mu.Unlock()
	inv, link := a.linkFor(t, time.Hour)
	b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	pump(t, b, a)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	refused := false
	for _, e := range a.m.st.Audit {
		if e.Event == "request_limit" {
			refused = true
		}
	}
	if !refused || a.m.st.Invites[inv.ID] == nil || a.m.st.Invites[inv.ID].Used {
		t.Fatalf("the 129th: refused %v, invitation %+v", refused, a.m.st.Invites[inv.ID])
	}
}

// stepupStub stands in for a feature's type that a desktop may send only
// with the app's approval (a step-up), of the normal class.
type stepupStub struct{}

func (stepupStub) Name() string { return "stepup" }
func (stepupStub) Types() []TypeSpec {
	return []TypeSpec{{Type: "x.stepup", Request: true, From: []string{KindApp, KindDesktop}, DesktopApproval: true}}
}
func (stepupStub) Load(json.RawMessage) error     { return nil }
func (stepupStub) Save() (json.RawMessage, error) { return nil, nil }
func (stepupStub) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return json.RawMessage(`{}`), nil
}

// B2: a desktop's step-up (a normal type held for the app's approval),
// past its quarter within its reserve, is judged as the hold it becomes:
// held, not refused.
func TestStateDesktopStepUpJudgedAsHold(t *testing.T) {
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x9c)
	d.m.mu.Lock()
	d.m.addFeature(stepupStub{})
	desk.peer.Access = &AccessSession{ID: "s", Expires: time.Now().Add(time.Hour)}
	if c, _ := gateClassOf(KindDesktop, "x.stepup", false, true); c != gateNormal {
		d.m.mu.Unlock()
		t.Fatalf("setup: x.stepup is class %d, not normal", c)
	}
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1000, conn: map[string]int{desk.peer.ID: (1<<20)/4 + 1000}}
	d.m.mu.Unlock()
	d.sendFrom(t, desk, &envelope.Inner{Type: "x.stepup", Body: []byte(`{}`)})
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(d.m.st.Held) != 1 {
		t.Fatalf("%d held: a step-up past the quarter was refused as a normal request", len(d.m.st.Held))
	}
}

// B4: a stranger whose kept names show nothing (blank) is refused as one
// without names is.
func TestStateStrangerBlankNamesRefused(t *testing.T) {
	a, b := newVaultPair(t)
	b.m.mu.Lock()
	b.m.st.Account.FirstName, b.m.st.Account.LastName = "  ", " "
	b.m.mu.Unlock()
	_, link := a.linkFor(t, time.Hour)
	b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
	pump(t, b, a)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	refused := false
	for _, e := range a.m.st.Audit {
		if e.Event == "profile_malformed" {
			refused = true
		}
	}
	if !refused || len(a.m.st.Awaiting) != 0 {
		t.Fatalf("a stranger with blank names: refused %v, %d waiting", refused, len(a.m.st.Awaiting))
	}
}

// B1: copies of a handled message (the same inner id under new relay
// ids) keep no relay mark of their own.
func TestStateCopiesKeepNoRelayMark(t *testing.T) {
	d := newDevFixture(t)
	id, _ := envelope.NewULID(time.Now())
	raw, err := d.ep.Seal(&envelope.Inner{ID: id, Type: "settings.set", TS: time.Now(), Body: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	sender := relayauth.EncodeKey(d.devPeer.Relay.PK)
	for i := 0; i < 20; i++ {
		_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: fmt.Sprintf("copy-%d", i), Sender: sender, Payload: raw}})
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	n := 0
	for k := range d.m.st.SeenMsgIDs {
		if strings.HasPrefix(k, "copy-") {
			n++
		}
	}
	if n > 1 {
		t.Fatalf("%d relay marks for one message and its copies, want at most 1", n)
	}
}

// H1, H2: past the limit, no write skips the budget: the unlock's own
// re-mint and reconnects (Start), and housekeeping's token refresh, each
// store at most one write's budget with 1,000 contacts due.
func TestStateUpkeepBoundedOnEveryPath(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	d := newDevFixture(t)
	for i := 0; i < 1000; i++ {
		d.addSessionConn(t, i)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 // past the limit
	size := func() int {
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	check := func(name string, at time.Time, run func(time.Time)) {
		t.Helper()
		d.m.outsideArmed = false // as after a write
		d.m.now = func() time.Time { return at }
		before := size()
		run(at)
		if grew := size() - before; grew > stateOutsideBudget {
			t.Errorf("%s stored %d bytes past the limit, more than one write's budget %d", name, grew, stateOutsideBudget)
		} else {
			t.Logf("%s: %d bytes", name, grew)
		}
	}
	soon := time.Now().Add(18 * 24 * time.Hour) // every held token in its last 3 days
	check("the token refresh", soon, d.m.refreshHeld)
	later := time.Now().Add(400 * 24 * time.Hour) // every token due, every standing one expired
	check("the unlock's re-mint", later, d.m.remintIssued)
	check("the unlock's reconnects", later, d.m.reconnectExpired)
}

// Decision a: eight silent contacts hold the eight places past the limit;
// an active contact due for a rekey waits, keeping its key, and gets its
// place once one frees (a silent one's handshake abandoned after
// HandshakeTTL); sending to every contact works throughout.
func TestStateRekeyPlacesSilentAndActive(t *testing.T) {
	d := newDevFixture(t)
	var silent []*Peer
	for i := 0; i < stateUpkeepPerRun; i++ {
		silent = append(silent, d.addSessionConn(t, i))
	}
	active := d.addSessionConn(t, 99)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1 // past the limit
	start := time.Now()
	at := start.Add(2 * 24 * time.Hour) // every epoch due (24 h)
	d.m.now = func() time.Time { return at }
	for _, p := range silent {
		p.LastActiveAt = start.Add(-30 * 24 * time.Hour)
		d.m.startRekey(p, at) // already outstanding, unanswered
	}
	active.LastActiveAt = at
	sendsWork := func(when string) {
		t.Helper()
		for _, p := range append(append([]*Peer(nil), silent...), active) {
			if id := d.m.sendTo(p, "x.budget", []byte(`{}`), at); id == "" {
				t.Fatalf("%s: sending to %s failed", when, p.ID)
			}
		}
	}
	d.m.outsideArmed = false
	d.m.housekeeping(at)
	if d.m.hasOutgoing(active.ID, handshake.PurposeRekey) {
		t.Fatal("the active contact got a ninth place")
	}
	sendsWork("with the places taken")
	at = start.Add(2*24*time.Hour + HandshakeTTL + time.Hour) // the silent ones' handshakes end
	d.m.outsideArmed = false
	d.m.housekeeping(at)
	if !d.m.hasOutgoing(active.ID, handshake.PurposeRekey) {
		t.Fatalf("the active contact did not get a freed place (%d outstanding)", d.m.upkeepOutstanding())
	}
	sendsWork("after")
}

// Decision a: 1,000 contacts due, none answering, 17 daily runs past the
// limit (their tokens fresh: re-minting is bounded per run, and a re-minted
// token replaces one that ends within days): the rekeys outstanding stay at
// most eight, and the state grows by no more than eight of them.
func TestStateRekeysNoneAnswering16Days(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	d := newDevFixture(t)
	for i := 0; i < 1000; i++ {
		d.addSessionConn(t, i)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	start := time.Now()
	for _, p := range d.m.st.Connections { // their tokens, fresh (not due in these days)
		d.m.issueTo(p, TokStanding, start)
		d.m.issueTo(p, TokReconnect, start)
	}
	d.m.opt.StateLimit = 1
	size := func() int {
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	base := size()
	maxGrew := 0
	for day := 2; day <= 18; day++ {
		at := start.Add(time.Duration(day) * 24 * time.Hour)
		d.m.now = func() time.Time { return at }
		d.m.outsideArmed = false
		d.m.housekeeping(at)
		if o := d.m.upkeepOutstanding(); o > stateUpkeepPerRun {
			t.Fatalf("day %d: %d rekeys outstanding", day, o)
		}
		if g := size() - base; g > maxGrew {
			maxGrew = g
		}
	}
	t.Logf("17 days, none answering: at most %d bytes over the start", maxGrew)
	if maxGrew > stateUpkeepPerRun*stateUpkeepCost {
		t.Fatalf("the state grew by %d bytes over 17 days, past eight outstanding rekeys' %d", maxGrew, stateUpkeepPerRun*stateUpkeepCost)
	}
}

// H-a: housekeeping's reconnects (a contact's token ended) share the 8
// places outstanding past the limit: 200 such contacts, one run a minute
// for 30 runs, never more than 8 outstanding, and their records never more
// than 8 reconnects'. (Re-minted tokens' records are another matter, left
// open with the lead: they are logged here.)
func TestStateReconnectsOutstandingBounded(t *testing.T) {
	d := newDevFixture(t)
	for i := 0; i < 200; i++ {
		d.addSessionConn(t, i)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	start := time.Now()
	for _, p := range d.m.st.Connections { // their tokens fresh: the reconnects are measured
		d.m.issueTo(p, TokStanding, start)
		d.m.issueTo(p, TokReconnect, start)
	}
	d.m.opt.StateLimit = 1
	size := func() int { // the reconnects' own records and queued hs.init
		n := 0
		for _, og := range d.m.st.Outgoing {
			if _, isConn := d.m.st.Connections[og.PeerID]; !isConn {
				continue // the member's own devices are not in the pool
			}
			raw, _ := json.Marshal(og)
			n += len(raw)
			for _, e := range d.m.st.Outbox {
				if e.ID == og.InitOutbox && !e.Done {
					n += d.m.outboxCost(len(e.Payload) + len(e.Held))
				}
			}
		}
		return n
	}
	base, maxGrew, started := size(), 0, false
	for run := 0; run < 30; run++ {
		at := start.Add(21*24*time.Hour + time.Duration(run)*time.Minute) // every standing token ended
		d.m.now = func() time.Time { return at }
		d.m.outsideArmed = false
		d.m.housekeeping(at)
		o := d.m.upkeepOutstanding()
		if o > stateUpkeepPerRun {
			t.Fatalf("run %d: %d rekeys and reconnects outstanding", run, o)
		}
		if o > 0 {
			started = true
		}
		if g := size() - base; g > maxGrew {
			maxGrew = g
		}
	}
	if !started {
		t.Fatal("no reconnect started: the test measured nothing")
	}
	t.Logf("30 runs: the reconnects' records at most %d bytes over the start; %d token records", maxGrew, len(d.m.st.Issued))

	if maxGrew > stateUpkeepPerRun*stateUpkeepCost {
		t.Fatalf("grew %d bytes", maxGrew)
	}
}

// M-c: past the limit with 8 contacts' rekeys outstanding, a device's
// rekey still starts.
func TestStateDeviceRekeyNotHeldBack(t *testing.T) {
	d := newDevFixture(t)
	for i := 0; i < stateUpkeepPerRun; i++ {
		d.addSessionConn(t, i)
	}
	desk := d.addDevice(t, "desk1", KindDesktop, 0x9e)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = 1
	at := time.Now().Add(8 * 24 * time.Hour) // the device's 7 days and every contact's 24 hours passed
	d.m.now = func() time.Time { return at }
	for _, p := range d.m.st.Connections {
		p.Standing.Exp = at.Add(30 * 24 * time.Hour)
		d.m.startRekey(p, at)
	}
	if d.m.upkeepOutstanding() < stateUpkeepPerRun {
		t.Fatalf("setup: %d outstanding", d.m.upkeepOutstanding())
	}
	d.m.outsideArmed = false
	d.m.housekeeping(at)
	if !d.m.hasOutgoing(desk.peer.ID, handshake.PurposeRekey) {
		t.Fatal("the device's rekey was held back behind the contacts'")
	}
}

// One contact's reconnect, as stored (its outgoing record, its queued
// hs.init, what it revokes), within stateUpkeepCost.
func TestStateReconnectCost(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 1)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	size := func() int {
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	at := time.Now().Add(21 * 24 * time.Hour) // its standing token ended
	d.m.now = func() time.Time { return at }
	before := size()
	d.m.noStandingReconnect(p, at)
	if !d.m.hasOutgoing(p.ID, handshake.PurposeReconnect) {
		t.Fatal("setup: no reconnect started")
	}
	grew := size() - before
	t.Logf("one contact's reconnect: %d bytes", grew)
	if grew > stateUpkeepCost {
		t.Fatalf("one contact's reconnect is %d bytes, more than %d", grew, stateUpkeepCost)
	}
}
