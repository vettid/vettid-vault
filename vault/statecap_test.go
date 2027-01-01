package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// §7.5 (card GC #34225): one ceiling on the whole state, the work the
// vault starts admitted within it or owed, what must not be lost within
// the margin above it.

// capFix is a vault with n contacts that hold a live session, its
// ceiling set just above its state now (room for room bytes more).
func capFix(t *testing.T, n, room int) (*devFixture, []*Peer) {
	t.Helper()
	d := newDevFixture(t)
	var ps []*Peer
	for i := range n {
		p := d.addSessionConn(t, i)
		p.HeardAt = d.m.now() // heard from: the whole band (the half band is tested on its own)
		ps = append(ps, p)
	}
	d.m.mu.Lock()
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil { // measured with its contacts
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.opt.StateBand = max(1, d.m.acctUsed(AcctOwn)+room)
	d.m.mu.Unlock()
	return d, ps
}

// admit takes what fits and owes the rest; serving them later, with room,
// runs each owed path again.
func TestStateAdmitOwes(t *testing.T) {
	d, ps := capFix(t, 3, costRekey+costRekey/2)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now().Add(400 * 24 * time.Hour)
	for _, p := range ps {
		p.Standing.Exp, p.HeardAt = now.Add(30*24*time.Hour), now
		d.m.startRekey(p, now)
	}
	started, owed := 0, 0
	for _, p := range ps {
		if d.m.hasOutgoing(p.ID, handshake.PurposeRekey) {
			started++
		}
		if p.Owed&owedRekey != 0 {
			owed++
		}
	}
	if started != 1 || owed != 2 {
		t.Fatalf("%d started, %d owed: want 1 and 2", started, owed)
	}
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + 10*costRekey
	d.m.serveOwed(now)
	for _, p := range ps {
		if p.Owed != 0 || !d.m.hasOutgoing(p.ID, handshake.PurposeRekey) {
			t.Fatalf("%s: owed %d after serving with room", p.ID, p.Owed)
		}
	}
}

// Owed reconnects are served before owed rekeys, whoever was heard from
// last.
func TestStateOwedReconnectsFirst(t *testing.T) {
	d, ps := capFix(t, 2, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	ps[0].LastActiveAt, ps[1].LastActiveAt = now, now.Add(-time.Hour)
	d.m.oweWork(ps[0], owedRekey, now)
	d.m.oweWork(ps[1], owedReconnect, now)
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + costReconnect // room for one only
	d.m.serveOwed(now)
	if ps[1].Owed != 0 || ps[0].Owed&owedRekey == 0 {
		t.Fatalf("owed after serving: reconnect's %d, rekey's %d", ps[1].Owed, ps[0].Owed)
	}
}

// Accounts (§7.5): the vault's own work, its account full, never takes
// content's room: new content still fits.
func TestStateOwnFullContentFits(t *testing.T) {
	d, ps := capFix(t, 1, 0) // own work's account full
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = d.m.stateUsed() + 1<<20
	if d.m.admit(ps[0], owedRekey, costRekey, d.m.now()) {
		t.Fatal("own work admitted past its account")
	}
	if ok, _ := d.m.stateRoom(ps[0].ID, 100); !ok {
		t.Fatal("content refused while only own work is full")
	}
}

// A5: no re-mint for a contact whose token from it has ended.
func TestStateNoRemintForEndedToken(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now().Add(400 * 24 * time.Hour) // every token due, and the held one ended
	ps[0].HeardAt = now
	n := len(d.m.st.Issued)
	d.m.remintFor(ps[0], now)
	if len(d.m.st.Issued) != n || ps[0].Owed != 0 {
		t.Fatal("re-minted for a contact that cannot be reached")
	}
	ps[0].Standing.Exp = now.Add(time.Hour)
	d.m.remintFor(ps[0], now)
	if len(d.m.st.Issued) == n {
		t.Fatal("not re-minted once reachable")
	}
}

// Where a message goes when its account is full: a device's copy from
// memory, a contact's withdrawal owed, anything else to a contact refused;
// work admitted for the contact is its own work's.
func TestStateSendAccountFull(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	p := ps[0]
	queued := func() int { return len(d.m.st.Outbox) }
	d.m.opt.StateCopies = 1
	n := queued()
	if d.m.sendTo(d.devPeer, "sync.event", []byte(`{}`), now) == "" || queued() != n {
		t.Fatal("a device's notice with its term full was not sent from memory")
	}
	d.m.opt.StateLimit = 1
	if d.m.sendTo(p, "profile.update", []byte(`{}`), now) != "" || queued() != n {
		t.Fatal("a contact's fan-out with content full was not refused")
	}
	if d.m.sendTo(p, "data.revoked", []byte(`{"grant_id":"g1"}`), now) == "" || queued() != n+1 {
		t.Fatal("a withdrawal was not stored in its own account")
	}
	d.m.opt.StateMargin = 1
	if d.m.sendTo(p, "data.revoked", []byte(`{"grant_id":"g2"}`), now) != "" || queued() != n+1 {
		t.Fatal("a withdrawal past its account was stored") // its record keeps the mark (the feature's)
	}
	func() {
		defer d.m.admitted(p)()
		if d.m.sendTo(p, tokenIssuedType, []byte(`{}`), now) == "" {
			t.Fatal("admitted work refused")
		}
	}()
}

// The owed marks are stored with the peer and read back.
func TestStateOwedStored(t *testing.T) {
	p := &Peer{Owed: owedRekey | owedWithdraw, OwedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Peer
	if err := json.Unmarshal(raw, &q); err != nil || q.Owed != p.Owed || !q.OwedAt.Equal(p.OwedAt) {
		t.Fatalf("read back %+v from %s", q, raw)
	}
}

// Point 2: each kind of work's bound against what is really stored, at
// its peak through the work and the contact's answers (the real
// serialized state of the side that does it).
func TestStateWorkCosts(t *testing.T) {
	type run struct {
		name  string
		bound int
		start func(a, b *devFixture, pa, pb *Peer, now time.Time) // with both locks free; measured on a
	}
	size := func(d *devFixture) int {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	locked := func(d *devFixture, fn func()) {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		fn()
	}
	runs := []run{
		{"rekey", costRekey, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(a, func() { a.m.startRekey(pa, now) })
		}},
		{"reconnect", costReconnect, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(a, func() { a.m.startReconnect(pa, now) })
		}},
		{"tokens", costTokens, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(a, func() {
				a.m.issueTo(pa, TokStanding, now)
				a.m.issueTo(pa, TokReconnect, now)
			})
		}},
		{"refresh", costRefresh, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(a, func() {
				pa.Standing.Exp = now.Add(24 * time.Hour)
				a.m.refreshFor(pa, now)
			})
		}},
		{"peer rekey", costPeerHS, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(b, func() { b.m.startRekey(pb, now) })
		}},
		{"peer reconnect", costPeerHS, func(a, b *devFixture, pa, pb *Peer, now time.Time) {
			locked(b, func() { b.m.startReconnect(pb, now) })
		}},
	}
	for _, r := range runs {
		t.Run(r.name, func(t *testing.T) {
			a, b, _ := sbPair(t, 0)
			pa := a.m.st.Connections[firstConn0(a.m)]
			pb := b.m.st.Connections[firstConn0(b.m)]
			base := size(a)
			r.start(a, b, pa, pb, a.m.now())
			peak := size(a) - base
			for range 4 {
				pump(t, a, b)
				pump(t, b, a)
				if g := size(a) - base; g > peak {
					peak = g
				}
			}
			t.Logf("%s: %d bytes at its peak (bound %d)", r.name, peak, r.bound)
			if peak > r.bound {
				t.Fatalf("%s stores %d bytes, more than its bound %d", r.name, peak, r.bound)
			}
		})
	}
	// An identity rotation: per peer told (the contact and the app), less
	// what the rotation stores once for the vault.
	t.Run("identity", func(t *testing.T) {
		a, b, _ := sbPair(t, 0)
		base := size(a)
		a.m.mu.Lock()
		peers := 0
		for _, p := range a.m.allPeers() {
			if p.State == PeerActive {
				peers++
			}
		}
		if err := a.m.rotateIdentity(a.m.now()); err != nil {
			a.m.mu.Unlock()
			t.Fatal(err)
		}
		once, _ := json.Marshal(a.m.st.RetiredKEMs)
		once = append(once, a.m.st.Rotations[len(a.m.st.Rotations)-1]...)
		a.m.mu.Unlock()
		peak := size(a) - base
		for range 4 {
			pump(t, a, b)
			pump(t, b, a)
			if g := size(a) - base; g > peak {
				peak = g
			}
		}
		per := (peak - len(once)) / peers
		t.Logf("identity: %d bytes at its peak for %d peers, %d each (bound %d)", peak, peers, per, costIdentity)
		if per > costIdentity {
			t.Fatalf("an identity's telling stores %d bytes a peer, more than %d", per, costIdentity)
		}
	})
}

// deliveredTo counts the x.deliver messages d's sink took.
func deliveredTo(d *devFixture) int {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	for _, f := range d.m.features {
		if s, ok := f.(*connSink); ok {
			return len(s.got)
		}
	}
	return 0
}

// A contact's own rekey is answered within its reservation, with content
// and own work's account both full (§7.5: work inside the reservation is
// never refused); messages go on both ways.
func TestStateContactRekeyInReservation(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pb := b.m.st.Connections[firstConn0(b.m)]
	a.m.mu.Lock()
	a.m.opt.StateLimit = a.m.stateUsed() // content full
	a.m.opt.StateBand = 1                // own work full
	a.m.mu.Unlock()
	b.m.mu.Lock()
	b.m.startRekey(pb, b.m.now())
	b.m.mu.Unlock()
	pump(t, b, a)
	a.m.mu.Lock()
	answered := len(a.m.st.Awaiting)
	a.m.mu.Unlock()
	if answered != 1 {
		t.Fatalf("%d answers stored: the contact's rekey was refused within its reservation", answered)
	}
	for range 3 {
		pump(t, a, b)
		pump(t, b, a)
	}
	b.m.mu.Lock()
	rekeyed := !b.m.hasOutgoing(pb.ID, handshake.PurposeRekey)
	b.m.mu.Unlock()
	if !rekeyed {
		t.Fatal("the contact's rekey did not complete")
	}
}

// Point 5: an identity rotation whose telling is owed: until the contact
// is told it sees the old identity key, and the current epoch carries
// messages both ways; with room it is told.
func TestStateIdentityTellingOwed(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pa := a.m.st.Connections[firstConn0(a.m)]
	pb := b.m.st.Connections[firstConn0(b.m)]
	oldIK := append([]byte(nil), pb.IK...)
	a.m.mu.Lock()
	a.m.opt.StateBand = a.m.acctUsed(AcctOwn) + 8<<10
	if err := a.m.rotateIdentity(a.m.now()); err != nil {
		a.m.mu.Unlock()
		t.Fatal(err)
	}
	owed := pa.Owed&owedIdentity != 0
	a.m.mu.Unlock()
	if !owed {
		t.Fatal("the telling was not owed")
	}
	pump(t, a, b)
	b.m.mu.Lock()
	same := string(pb.IK) == string(oldIK)
	b.m.mu.Unlock()
	if !same {
		t.Fatal("the contact saw the new key before it was told")
	}
	if err := sbSendText(t, b, a, 1, 10, "to-a"); err != nil || deliveredTo(a) != 1 {
		t.Fatalf("b to a while owed: %v, %d", err, deliveredTo(a))
	}
	if err := sbSendText(t, a, b, 1, 10, "to-b"); err != nil || deliveredTo(b) != 1 {
		t.Fatalf("a to b while owed: %v, %d", err, deliveredTo(b))
	}
	a.m.mu.Lock()
	a.m.opt.StateBand = a.m.acctUsed(AcctOwn) + 1<<20
	a.m.serveOwed(a.m.now())
	a.m.mu.Unlock()
	for range 4 {
		pump(t, a, b)
		pump(t, b, a)
	}
	b.m.mu.Lock()
	told := string(pb.IK) != string(oldIK)
	b.m.mu.Unlock()
	if !told || pa.Owed != 0 {
		t.Fatalf("with room: told %v, owed %d", told, pa.Owed)
	}
}

// pinSizeClock sets m's clock to a fixed UTC time whose nanoseconds have
// nine digits and no trailing zero, also one nanosecond later: a time's
// JSON drops trailing zeros and gives a zone's offset, so a size measured
// at an ordinary moment depends on the moment and the zone. This is the
// largest a UTC time is stored.
func pinSizeClock(m *Manager) {
	at := time.Now().UTC().Truncate(time.Second).Add(123456781)
	m.now = func() time.Time { return at }
}

// realisticUpkeep is a contact's standing upkeep at the caps as
// TestStateStandingFlat measures it, held so that its growth is noticed.
// It is past the flat amount: the flat amount is a floor, and what goes
// past it is content (§7.5). It counts MaxIssuedPerKind + SentSpared token
// records of each kind, a full sent list and the held token. Measured with
// pinSizeClock, so it is the same at every moment and in every zone.
const realisticUpkeep = 26324

// A contact's standing upkeep (§7.5) at the caps, with realistic records:
// MaxRetired retired epochs and MaxIssuedPerKind token records of each
// kind, epoch records with the flags an ordinary epoch carries, the
// kept-line marks and one cut-off of a resolve, the relay provenance,
// against the same contact with none.

func TestStateStandingFlat(t *testing.T) {
	d := newDevFixture(t)
	pinSizeClock(d.m)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	upkeep := func() int {
		d.m.exportLive()
		raw, _ := json.Marshal(d.m.st)
		acc, err := d.m.measureAccounts(raw)
		if err != nil {
			t.Fatal(err)
		}
		return acc.reserved[p.ID] - acc.answers[p.ID]
	}
	base := upkeep()
	now := d.m.now()
	// Its times set, as every contact's are once it has been heard from
	// and owed something.
	p.HeardAt, p.LastActiveAt, p.OwedAt, p.ConfirmAt = now.Add(time.Nanosecond), now.Add(time.Nanosecond), now.Add(time.Nanosecond), now.Add(time.Nanosecond)
	p.Owed, p.Heard = owedReconnect|owedIdentity|owedRekey|owedTokens|owedRefresh|owedWithdraw, true
	// A storage pause (§7.5): kept in the record, so in the flat amount.
	p.Fork = &ForkSuspension{At: now.Add(time.Nanosecond), Reason: "storage"}
	record := upkeep()
	for i := 0; i < handshake.MaxRetired+1; i++ {
		ep := freshEpoch(t, d.m, 0, now)
		d.m.sessions[p.ID].Activate(ep, now)
	}
	epochs := upkeep() - record
	// At most MaxIssuedPerKind + SentSpared token records of each kind,
	// the last SentSpared of each on its sent list, and the held one
	// (§7.5, issuedRoom).
	for _, kind := range []string{TokStanding, TokReconnect} {
		var jtis []string
		for range MaxIssuedPerKind + SentSpared {
			if _, issued, err := d.m.mint(p, kind, 30*24*time.Hour, nil, now, nil); err != nil {
				t.Fatal(err)
			} else {
				d.m.st.Issued = append(d.m.st.Issued, issued...)
				jtis = append(jtis, issued[0].JTI)
			}
		}
		if kind == TokStanding {
			p.DepositJTI = jtis[0]
		}
		for _, j := range jtis[len(jtis)-SentSpared:] {
			p.Sent = append(p.Sent, SentToken{JTI: j, Kind: kind})
		}
	}
	tokens := upkeep() - record - epochs
	for i := range maxEpochRecords {
		id := make([]byte, suite.EpochIDSize)
		id[0], id[1] = byte(i), 0xEE
		// The flags an ordinary epoch carries, and the vault's own
		// rotation count when it signed.
		p.Epochs = append(p.Epochs, EpochMeta{ID: id, Superseded: now, EstAt: now, EstMsg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Signer: bytes.Repeat([]byte{9}, 32),
			Mine: true, GotFromPeer: true, OwnChain: 99})
	}
	d.m.slimEpochs(p)
	// Every epoch from before a resolve keeps its mark and its kept-line
	// cut-off while its keys are held (§3.4.1 "Epochs at a resolve"; the
	// slimming drops both with the keys): at most the current epoch's and
	// the MaxRetired retired ones'. The relay key on record keeps its
	// provenance.
	for i := range min(handshake.MaxRetired+1, len(p.Epochs)) {
		e := &p.Epochs[len(p.Epochs)-1-i]
		e.PreSplit, e.Cut = true, 1
	}
	p.KeptCuts = []KeptCut{{N: 1, Mailbox: relayauth.MailboxID(bytes.Repeat([]byte{1}, 32)), Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", At: now.Add(time.Nanosecond)}}
	p.RelayProv = &RelayProv{PK: bytes.Repeat([]byte{7}, 32), Signer: bytes.Repeat([]byte{8}, 32), IK: bytes.Repeat([]byte{9}, 32)}
	beforeLink := upkeep()
	// The contact's followed identity links its reservation holds (§7.5):
	// the newest, and reserveCompactLinks compact ones before it.
	for range reserveCompactLinks + 1 {
		if err := d.m.rotateIdentity(now); err != nil {
			t.Fatal(err)
		}
		p.Chain = append(p.Chain, d.m.st.Rotations[len(d.m.st.Rotations)-1])
	}
	compactChain(p)
	if got := len(p.Chain[0]) + 1; got != compactLinkSize {
		t.Fatalf("a compact link is %d bytes with its comma, counted %d", got, compactLinkSize)
	}
	withLink := upkeep()
	// And one link it was seen with (§7.5: the newest seen one fits too).
	if err := d.m.rotateIdentity(now); err != nil {
		t.Fatal(err)
	}
	p.Seen = append(p.Seen, d.m.st.Rotations[len(d.m.st.Rotations)-1])
	flat := upkeep()
	t.Logf("of which one seen link %d", flat-withLink)
	t.Logf("a contact's upkeep at the caps: %d bytes (flat %d): its record %d (%d when new), retired epochs %d, token records %d, epoch records %d, its links %d",
		flat, stateFlatUpkeep, record, base, epochs, tokens, beforeLink-record-epochs-tokens, flat-beforeLink)
	if flat != realisticUpkeep {
		t.Fatalf("%d bytes, not the %d measured: a record grew or shrank (the part past the flat amount %d is content)", flat, realisticUpkeep, stateFlatUpkeep)
	}
}

// A contact not heard from within 3 days may use the band only up to
// C − U/2; one heard from, up to C.
func TestStateQuietHalfBand(t *testing.T) {
	d, ps := capFix(t, 2, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) + 3*costRekey
	d.m.acctGrow(AcctOwn, "", costRekey) // a third of own work's account used
	quiet, heard := ps[0], ps[1]
	quiet.HeardAt = now.Add(-stateHeardWithin - time.Minute)
	heard.HeardAt = now.Add(-stateHeardWithin + time.Minute)
	if d.m.admit(quiet, owedRekey, costRekey, now) || quiet.Owed&owedRekey == 0 {
		t.Fatal("a quiet contact used more than half of own work's account")
	}
	if !d.m.admit(heard, owedRekey, costRekey, now) {
		t.Fatal("a contact heard from was refused within the account")
	}
}

// The write measures the standing upkeep (retired epochs, token records)
// it counts as the flat amount instead.
func TestStateResidueMeasured(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	for range 3 {
		d.m.sessions[ps[0].ID].Activate(freshEpoch(t, d.m, 0, now), now)
	}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if d.m.size.residue < 3*200 {
		t.Fatalf("residue measured %d bytes", d.m.size.residue)
	}
}

// At most MaxIssuedPerKind live token records a peer and kind, on every
// path: past it the oldest live one is denied (its record kept until the
// relay has the denial), never the newest; a denied record goes once the
// relay has it.
func TestStateIssuedCap(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	d.m.st.Issued = nil
	mint := func(i int) {
		_, issued, err := d.m.mint(p, TokStanding, time.Duration(30+i)*24*time.Hour, nil, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.m.st.Issued = append(d.m.st.Issued, issued...)
	}
	for i := range MaxIssuedPerKind {
		mint(i)
	}
	oldest := d.m.st.Issued[0].JTI
	mint(MaxIssuedPerKind) // the fifth
	live, deniedKept := 0, false
	for _, x := range d.m.st.Issued {
		if x.Denied {
			deniedKept = deniedKept || x.JTI == oldest
		} else {
			live++
		}
	}
	if live != MaxIssuedPerKind || !deniedKept {
		t.Fatalf("%d live, the oldest denied and kept %v", live, deniedKept)
	}
	d.m.st.Outbox = nil // the relay has the denial
	mint(MaxIssuedPerKind + 1)
	for _, x := range d.m.st.Issued {
		if x.JTI == oldest {
			t.Fatal("a confirmed denial's record was kept")
		}
	}
	for i := range 6 {
		mint(MaxIssuedPerKind + 2 + i)
		newest := d.m.st.Issued[len(d.m.st.Issued)-1]
		for _, x := range d.m.st.Issued {
			if x.Denied && x.Exp.After(newest.Exp) {
				t.Fatal("the newest re-mint was denied")
			}
		}
	}
}

// A denial the queue does not take marks its record, which is kept past
// its prune age until the queue takes it (§7.5).
func TestStateRevokeOwedKept(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	_, issued, err := d.m.mint(p, TokStanding, time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued[:0], issued...)
	d.m.opt.StateBand = 1 // own work full: the revocation is not taken
	d.m.acctGrow(AcctOwn, "", 10)
	d.m.denyJTI(issued[0].JTI, now)
	if !d.m.st.Issued[0].RevokeOwed {
		t.Fatal("no owed mark")
	}
	d.m.pruneIssued(now.Add(60 * 24 * time.Hour))
	if len(d.m.st.Issued) != 1 {
		t.Fatal("pruned before the relay has its denial")
	}
	d.m.opt.StateBand = 1 << 20
	d.m.retryOwedRevokes(now)
	if d.m.st.Issued[0].RevokeOwed {
		t.Fatal("not taken once there was room")
	}
}

// §7.5: the five fork scenarios with content full on both vaults: the
// evidence term still lets a copy show itself.
func TestStateEvidenceContentFull(t *testing.T) {
	r29ContentFull = true
	defer func() { r29ContentFull = false }()
	for _, tc := range []struct {
		name string
		fn   func(*testing.T)
	}{
		// The other three send notes before the fork, which a full vault
		// refuses as content: they never reach it.
		{"Restart", TestR29CopyInitiatorAfterLinkViaRekeyRestart},
		{"FinLinksSuspendNoEstablish", TestR29FinLinksSuspendNoEstablish},
	} {
		t.Run(tc.name, tc.fn)
	}
}

// The reservation's parts, measured (§7.5): a contact's rekey and
// reconnect answers as the answering vault stores them (record and queued
// hs.resp), with no rotation of the answering vault's and with one, and a
// contact's standing upkeep at its caps. Each within its constant.
func TestStateReserveMeasured(t *testing.T) {
	answer := func(t *testing.T, rotations int, purpose string) int {
		a, b, _ := sbPair(t, 0)
		pb := b.m.st.Connections[firstConn0(b.m)]
		for range rotations {
			a.m.mu.Lock()
			if err := a.m.rotateIdentity(a.m.now()); err != nil {
				a.m.mu.Unlock()
				t.Fatal(err)
			}
			a.m.mu.Unlock()
			a.m.mu.Lock()
			a.m.st.Outbox = nil // the contact has not followed yet: its telling not delivered
			a.m.mu.Unlock()
		}
		b.m.mu.Lock()
		b.m.dropRekey(pb.ID)
		if purpose == "rekey" {
			b.m.startRekey(pb, b.m.now())
		} else {
			b.m.startReconnect(pb, b.m.now())
		}
		b.m.mu.Unlock()
		a.m.mu.Lock()
		before := len(a.m.st.Awaiting)
		a.m.mu.Unlock()
		// The relay not reachable: the answer's hs.resp stays queued beside
		// its record, the moment that counts with content full.
		a.relay.mu.Lock()
		a.relay.failMailbox = map[string]error{b.m.st.Relay.Mailbox: errors.New("relay unreachable")}
		a.relay.mu.Unlock()
		pump(t, b, a)
		a.m.mu.Lock()
		defer a.m.mu.Unlock()
		n := 0
		for _, aw := range a.m.st.Awaiting {
			n += awaitingSize(aw)
			for _, e := range a.m.st.Outbox {
				if e.ID == aw.RespOutbox {
					n += a.m.outboxCost(len(e.Payload)) + 6*(len(e.Token)+len(e.RelayURL))
				}
			}
		}
		if len(a.m.st.Awaiting) <= before {
			t.Fatalf("%s: no answer stored", purpose)
		}
		queued := false
		for _, aw := range a.m.st.Awaiting {
			for _, e := range a.m.st.Outbox {
				queued = queued || e.ID == aw.RespOutbox && !e.Done
			}
		}
		if !queued {
			t.Fatalf("%s: its hs.resp is not queued", purpose)
		}
		return n
	}
	// A rotation's own cost in each answer is calculated from its measured
	// parts (a statement of 1,968 bytes and a link of 325): reservePerRot.
	for _, rot := range []int{0} {
		rk, rc := answer(t, rot, "rekey"), answer(t, rot, "reconnect")
		bound := reserveRekey + reserveReconnect + (rot+1)*reservePerRot
		t.Logf("with %d rotations: rekey answer %d, reconnect answer %d, together %d (reserved %d)", rot, rk, rc, rk+rc, bound)
		if rk+rc > bound {
			t.Fatalf("with %d rotations the answers take %d, more than reserved %d", rot, rk+rc, bound)
		}
	}
}

// The settling case (§7.5): content full to the last byte, the relay not
// reachable, a contact's rekey and then its reconnect: both answers taken
// in its reservation and queued, and every account within its bound.
func TestStateReserveHoldsBothAnswers(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pb := b.m.st.Connections[firstConn0(b.m)]
	a.m.mu.Lock()
	a.m.dirty = true
	_ = a.m.persist(context.Background(), false)
	a.m.opt.StateLimit = a.m.stateUsed() // content full to the last byte
	a.m.mu.Unlock()
	a.relay.mu.Lock()
	a.relay.failMailbox = map[string]error{b.m.st.Relay.Mailbox: errors.New("relay unreachable")}
	a.relay.mu.Unlock()
	for _, purpose := range []string{"rekey", "reconnect"} {
		b.m.mu.Lock()
		if purpose == "rekey" {
			b.m.startRekey(pb, b.m.now())
		} else {
			b.m.dropRekey(pb.ID)
			b.m.startReconnect(pb, b.m.now())
		}
		b.m.mu.Unlock()
		pump(t, b, a)
	}
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	queued := 0
	for _, aw := range a.m.st.Awaiting {
		for _, e := range a.m.st.Outbox {
			if e.ID == aw.RespOutbox && !e.Done {
				queued++
			}
		}
	}
	if queued != 2 {
		t.Fatalf("%d answers queued, want the rekey's and the reconnect's", queued)
	}
	a.m.dirty = true
	if err := a.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	for _, acct := range []Account{AcctOwn, AcctWithdraw, AcctCopies, AcctEvidence, AcctSpare, AcctAudit, AcctLinks, AcctRequests, AcctFeed} {
		if a.m.acctUsed(acct) > a.m.accountBound(acct) {
			t.Fatalf("%s at %d, past its bound %d", acct, a.m.acctUsed(acct), a.m.accountBound(acct))
		}
	}
	if a.m.stateUsed() > a.m.stateLimit() {
		t.Fatalf("content as counted at %d, past L %d", a.m.stateUsed(), a.m.stateLimit())
	}
}

// "Nobody can start" (§7.5): content full, three rotations the contact has
// not followed, a rekey answer of its open, the relay unreachable: its
// reconnect is the only way in. Its answer goes past the reservation into
// the spare term, so the pair comes together; a second contact in the same
// place meanwhile waits, and every account stays within its bound.
func TestStateSpareReconnectAnswer(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pb := b.m.st.Connections[firstConn0(b.m)]
	a.m.mu.Lock()
	for range 3 {
		if err := a.m.rotateIdentity(a.m.now()); err != nil {
			a.m.mu.Unlock()
			t.Fatal(err)
		}
	}
	a.m.st.Outbox = nil // the contact has not followed: the tellings not delivered
	// The contact's tokens have run out: the vault's own rekey and
	// reconnect can't be deposited, and are given up.
	for _, pa := range a.m.allPeers() {
		a.m.s5(pa, a.m.now())
		a.m.dropRekey(pa.ID)
		pa.Owed, pa.OwedAt = 0, time.Time{}
	}
	// Its upkeep at the caps (TestStateStandingFlat): its tokens and epoch
	// records leave no room in the flat amount.
	now := a.m.now()
	for _, pa := range a.m.st.Connections {
		for _, kind := range []string{TokStanding, TokReconnect} {
			for range MaxIssuedPerKind {
				if _, issued, err := a.m.mint(pa, kind, 30*24*time.Hour, nil, now, nil); err == nil {
					a.m.st.Issued = append(a.m.st.Issued, issued...)
				}
			}
		}
		for i := range maxEpochRecords {
			id := make([]byte, suite.EpochIDSize)
			id[0], id[1] = byte(i), 0xEE
			pa.Epochs = append(pa.Epochs, EpochMeta{ID: id, Superseded: now, EstAt: now, EstMsg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V",
				Signer: bytes.Repeat([]byte{9}, 32), Mine: true, GotFromPeer: true, OwnChain: 99})
		}
		// The newest MaxRetired+1 records keep a kept-line cut-off from
		// before a resolve, as the epochs whose keys are held do; kept
		// whole here as such epochs are (their keys are not made).
		for i := range min(handshake.MaxRetired+1, len(pa.Epochs)) {
			e := &pa.Epochs[len(pa.Epochs)-1-i]
			e.Superseded, e.PreSplit, e.Cut = time.Time{}, true, 1
		}
		pa.KeptCuts = []KeptCut{{N: 1, Mailbox: relayauth.MailboxID(bytes.Repeat([]byte{1}, 32)), Msg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", At: now.Add(time.Nanosecond)}}
		pa.RelayProv = &RelayProv{PK: bytes.Repeat([]byte{7}, 32), Signer: bytes.Repeat([]byte{8}, 32), IK: bytes.Repeat([]byte{9}, 32)}
		// Its identity links as the flat amount holds them: the newest, the
		// reserveCompactLinks compact ones before it, and its newest seen
		// link.
		for i := range reserveCompactLinks {
			pa.Chain = append(pa.Chain, a.m.st.Rotations[i%len(a.m.st.Rotations)])
		}
		compactChain(pa)
		pa.Chain = append(pa.Chain, a.m.st.Rotations[0])
		pa.Seen = append(pa.Seen, a.m.st.Rotations[1])
	}
	a.m.dirty = true
	_ = a.m.persist(context.Background(), false)
	a.m.opt.StateLimit = a.m.stateUsed() // content full to the last byte
	a.m.mu.Unlock()
	a.relay.mu.Lock()
	a.relay.failMailbox = map[string]error{b.m.st.Relay.Mailbox: errors.New("relay unreachable")}
	a.relay.mu.Unlock()
	b.m.mu.Lock()
	b.m.startRekey(pb, b.m.now())
	b.m.mu.Unlock()
	pump(t, b, a)
	b.m.mu.Lock()
	b.m.dropRekey(pb.ID)
	b.m.startReconnect(pb, b.m.now())
	b.m.mu.Unlock()
	pump(t, b, a)
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	var spare, rekey int
	for _, aw := range a.m.st.Awaiting {
		switch {
		case aw.Acct == AcctSpare && aw.Purpose == handshake.PurposeReconnect:
			spare++
		case aw.Purpose == handshake.PurposeRekey:
			rekey++
		}
	}
	if spare != 1 || rekey != 1 {
		t.Fatalf("spare reconnect answers %d, rekey answers %d: want 1 and 1", spare, rekey)
	}
	if a.m.takeSpare(&Peer{ID: "another"}, 1, a.m.now()) {
		t.Fatal("a second contact took the spare term while the first holds it")
	}
	a.m.dirty = true
	if err := a.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	for _, acct := range []Account{AcctOwn, AcctWithdraw, AcctCopies, AcctEvidence, AcctSpare, AcctAudit, AcctLinks, AcctRequests, AcctFeed} {
		if a.m.acctUsed(acct) > a.m.accountBound(acct) {
			t.Fatalf("%s at %d, past its bound %d", acct, a.m.acctUsed(acct), a.m.accountBound(acct))
		}
	}
	if a.m.stateUsed() > a.m.stateLimit() {
		t.Fatalf("content as counted at %d, past L %d", a.m.stateUsed(), a.m.stateLimit())
	}
}

// A device's record with its times set, and its token records at the
// caps, fit stateDeviceRecord (§7.5).
func TestStateDeviceRecord(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now().Add(time.Nanosecond)
	for _, p := range d.m.st.Devices {
		p.HeardAt, p.LastActiveAt, p.OwedAt, p.ConfirmAt, p.AccessRequestedAt = now, now, now, now, now
		p.Owed, p.Heard = owedReconnect|owedRekey|owedTokens|owedRefresh, true
		// With the held token and a full sent list (§7.5): the list's
		// entries are as long as the longest jti.
		jti := strings.Repeat("0", 26)
		p.DepositJTI = jti
		for range SentSpared {
			p.Sent = append(p.Sent, SentToken{JTI: jti, Kind: TokStanding}, SentToken{JTI: jti, Kind: TokReconnect})
		}
		raw, _ := json.Marshal(p)
		n := len(raw) + len(p.ID) + 4
		for _, kind := range []string{TokStanding, TokReconnect} {
			for range MaxIssuedPerKind + SentSpared {
				if _, issued, err := d.m.mint(p, kind, 30*24*time.Hour, nil, now, nil); err == nil {
					for _, it := range issued {
						b, _ := json.Marshal(it)
						n += len(b) + 1
					}
				}
			}
		}
		t.Logf("a device's record with its token records at the caps: %d bytes (term per device %d)", n, stateDeviceRecord)
		if n > stateDeviceRecord {
			t.Fatalf("%d bytes, more than %d", n, stateDeviceRecord)
		}
	}
	if len(d.m.st.Devices) == 0 {
		t.Fatal("no device")
	}
}

// The audit log's term (§7.5): bounded in bytes, its own oldest entries go
// first, and own work's account being full takes nothing from it.
func TestStateAuditTerm(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.m.opt.StateAudit = d.m.acctUsed(AcctAudit) + 4096
	d.m.opt.StateBand = d.m.acctUsed(AcctOwn) // own work full
	now := d.m.now()
	for i := range 200 {
		d.m.audit(now.Add(time.Duration(i)*time.Second), "test_event", fmt.Sprintf("peer%03d", i))
		if d.m.acctUsed(AcctAudit) > d.m.accountBound(AcctAudit) {
			t.Fatalf("entry %d: the log at %d, past its term %d", i, d.m.acctUsed(AcctAudit), d.m.accountBound(AcctAudit))
		}
	}
	last := d.m.st.Audit[len(d.m.st.Audit)-1]
	if last.PeerID != "peer199" {
		t.Fatalf("the newest entry is %q, want peer199", last.PeerID)
	}
	if first := d.m.st.Audit[0]; first.PeerID == "peer000" {
		t.Fatal("the oldest entry stayed past the term")
	}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if d.m.acctUsed(AcctAudit) > d.m.accountBound(AcctAudit) {
		t.Fatalf("measured, the log at %d, past its term %d", d.m.acctUsed(AcctAudit), d.m.accountBound(AcctAudit))
	}
}

// §6.6 "Epoch history" (0.101.3): at most maxEpochRecords a contact, the
// oldest superseded first, never one still named; a superseded record
// whose keys are gone is slim.
func TestStateEpochRecordsCapped(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	mk := func(i int, at time.Time) []byte {
		id := make([]byte, suite.EpochIDSize)
		id[0], id[1] = byte(i), 0xEF
		p.Epochs = append(p.Epochs, EpochMeta{ID: id, Superseded: at, EstAt: at, EstMsg: "01JB2Z6V9K3M4N5P6Q7R8S9T0V",
			Signer: bytes.Repeat([]byte{1}, 32), DemotedMsg: "x"})
		return id
	}
	named := mk(0, now.Add(-time.Hour)) // the oldest, but confirmed
	p.Confirmed = named
	for i := 1; i < maxEpochRecords+8; i++ {
		mk(i, now.Add(time.Duration(i)*time.Second))
	}
	d.m.slimEpochs(p)
	if len(p.Epochs) != maxEpochRecords {
		t.Fatalf("%d epoch records, want %d", len(p.Epochs), maxEpochRecords)
	}
	kept := map[byte]bool{}
	for _, e := range p.Epochs {
		if len(e.ID) != suite.EpochIDSize || e.ID[1] != 0xEF {
			continue // the connection's own current record
		}
		kept[e.ID[0]] = true
		if e.ID[0] != 0 && (e.Signer == nil || e.DemotedMsg != "") { // a named one stays whole; the signer always stays
			t.Fatalf("a superseded record without keys is not slim: %+v", e)
		}
	}
	if !kept[0] {
		t.Fatal("the confirmed epoch's record was dropped")
	}
	for i := 1; i <= 8+len(p.Epochs)-len(kept)-1; i++ {
		if kept[byte(i)] {
			t.Fatalf("record %d kept, an older one than the newest %d", i, maxEpochRecords-1)
		}
	}
}

// §7.5: a service's epoch history is content in its quarter at its own
// door: with content full, a new entry takes its room from the oldest, so
// content stays within L; the newest and the current stay.
func TestStateHistoryDoor(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p.PeerKind = "service"
	now := d.m.now()
	for i := range 10 {
		id := make([]byte, 32)
		id[0], id[1] = byte(i), 0xAB
		d.m.recordEpoch(p, id, 0, now.Add(time.Duration(i)*time.Minute))
	}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.m.opt.StateLimit = d.m.stateUsed() // content full
	n0 := len(p.History)
	for i := 10; i < 60; i++ {
		id := make([]byte, 32)
		id[0], id[1] = byte(i), 0xAB
		d.m.recordEpoch(p, id, 0, now.Add(time.Duration(i)*time.Minute))
		d.m.dirty = true
		if err := d.m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
		if d.m.stateUsed() > d.m.stateLimit() {
			t.Fatalf("entry %d: content at %d, past L %d", i, d.m.stateUsed(), d.m.stateLimit())
		}
	}
	if len(p.History) > n0+1 {
		t.Fatalf("the history grew from %d to %d entries with content full", n0, len(p.History))
	}
	if last := p.History[len(p.History)-1]; last.ID[0] != 59 {
		t.Fatalf("the newest entry is %d, want 59", last.ID[0])
	}
}
