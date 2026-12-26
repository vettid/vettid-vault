package vault

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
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
	d.m.opt.StateCeiling = d.m.stateTotal() + room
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
	d.m.opt.StateCeiling = d.m.stateTotal() + 10*costRekey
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
	d.m.opt.StateCeiling = d.m.stateTotal() + costReconnect // room for one only
	d.m.serveOwed(now)
	if ps[1].Owed != 0 || ps[0].Owed&owedRekey == 0 {
		t.Fatalf("owed after serving: reconnect's %d, rekey's %d", ps[1].Owed, ps[0].Owed)
	}
}

// Two gates (point 1): with the vault's own work holding the room up to C,
// new content is refused below the content limit.
func TestStateContentNeedsCeiling(t *testing.T) {
	d, ps := capFix(t, 1, 4096)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.opt.StateLimit = d.m.stateTotal() + 1<<20 // the content limit far off
	d.m.size.grown += 4096                        // upkeep first, up to C
	if ok, _ := d.m.stateRoom(ps[0].ID, 100); ok {
		t.Fatal("content admitted past C")
	}
	d.m.size.grown -= 4096
	if ok, _ := d.m.stateRoom(ps[0].ID, 100); !ok {
		t.Fatal("content refused within C and the limit")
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

// Where a message goes above C: a device's from memory, a contact's
// withdrawal stored within C + M and owed past it, anything else to a
// contact refused; within admitted work, stored.
func TestStateSendAboveCeiling(t *testing.T) {
	d, ps := capFix(t, 1, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	p := ps[0]
	queued := func() int { return len(d.m.st.Outbox) }
	n := queued()
	if d.m.sendTo(d.devPeer, "sync.event", []byte(`{}`), now) == "" || queued() != n {
		t.Fatal("a device's notice above C was not sent from memory")
	}
	if d.m.sendTo(p, "profile.update", []byte(`{}`), now) != "" || queued() != n {
		t.Fatal("a contact's fan-out above C was not refused")
	}
	if d.m.sendTo(p, "data.revoked", []byte(`{"grant_id":"g1"}`), now) == "" || queued() != n+1 {
		t.Fatal("a withdrawal within the margin was not stored")
	}
	d.m.size.grown += stateMustMargin
	if d.m.sendTo(p, "data.revoked", []byte(`{"grant_id":"g2"}`), now) != "" || queued() != n+1 {
		t.Fatal("a withdrawal past the margin was stored")
	}
	if p.Owed&owedWithdraw == 0 || len(p.OwedWithdrawals) != 1 || string(p.OwedWithdrawals[0].Body) != `{"grant_id":"g2"}` {
		t.Fatalf("not owed: %+v", p.OwedWithdrawals)
	}
	func() {
		defer d.m.admitted(p)()
		if d.m.sendTo(p, tokenIssuedType, []byte(`{}`), now) == "" {
			t.Fatal("admitted work refused")
		}
	}()
	d.m.size.grown -= stateMustMargin
	d.m.opt.StateCeiling = d.m.stateTotal() + 1<<20
	d.m.serveOwed(now)
	if p.Owed != 0 || len(p.OwedWithdrawals) != 0 {
		t.Fatal("the owed withdrawal was not served with room")
	}
	last := d.m.st.Outbox[len(d.m.st.Outbox)-1]
	if last.Type != "data.revoked" {
		t.Fatalf("served %q", last.Type)
	}
}

// The owed marks are stored with the peer and read back.
func TestStateOwedStored(t *testing.T) {
	p := &Peer{Owed: owedRekey | owedWithdraw, OwedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		OwedWithdrawals: []OwedWithdrawal{{Type: "location.stopped", Body: json.RawMessage(`{"share_id":"s1"}`)}}}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Peer
	if err := json.Unmarshal(raw, &q); err != nil || q.Owed != p.Owed || !q.OwedAt.Equal(p.OwedAt) || len(q.OwedWithdrawals) != 1 {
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

// Point 3: a contact's own rekey with no room here stores nothing; the
// current epoch carries messages both ways, and our own rekey is owed and
// served once there is room.
func TestStateContactRekeyOwed(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	pa := a.m.st.Connections[firstConn0(a.m)]
	pb := b.m.st.Connections[firstConn0(b.m)]
	a.m.mu.Lock()
	a.m.opt.StateCeiling = a.m.stateTotal() + 8<<10 // room for a message, not a handshake
	a.m.mu.Unlock()
	b.m.mu.Lock()
	b.m.startRekey(pb, b.m.now())
	b.m.mu.Unlock()
	pump(t, b, a)
	a.m.mu.Lock()
	owed, answered := pa.Owed&owedRekey != 0, len(a.m.st.Awaiting)
	a.m.mu.Unlock()
	if !owed || answered != 0 || sbAudits(a, "rekey_owed") != 1 {
		t.Fatalf("owed %v, %d answers stored, %d audited", owed, answered, sbAudits(a, "rekey_owed"))
	}
	if err := sbSendText(t, b, a, 1, 10, "to-a"); err != nil || deliveredTo(a) != 1 {
		t.Fatalf("b to a on the current epoch: %v, %d", err, deliveredTo(a))
	}
	if err := sbSendText(t, a, b, 1, 10, "to-b"); err != nil || deliveredTo(b) != 1 {
		t.Fatalf("a to b on the current epoch: %v, %d", err, deliveredTo(b))
	}
	a.m.mu.Lock()
	a.m.opt.StateCeiling = a.m.stateTotal() + 1<<20
	a.m.serveOwed(a.m.now())
	started := a.m.hasOutgoing(pa.ID, handshake.PurposeRekey)
	a.m.mu.Unlock()
	if !started || pa.Owed != 0 {
		t.Fatalf("with room: rekey started %v, owed %d", started, pa.Owed)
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
	a.m.opt.StateCeiling = a.m.stateTotal() + 8<<10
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
	a.m.opt.StateCeiling = a.m.stateTotal() + 1<<20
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

// The flat amount a contact's standing upkeep may hold (§7.5), at the
// caps: MaxRetired retired epochs and MaxIssuedPerKind token records of
// each kind, against the same contact with none.
func TestStateStandingFlat(t *testing.T) {
	d := newDevFixture(t)
	p := d.addSessionConn(t, 0)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	size := func() int {
		d.m.exportLive()
		raw, _ := json.Marshal(d.m.st)
		return len(raw)
	}
	base := size()
	now := d.m.now()
	for i := 0; i < handshake.MaxRetired+1; i++ {
		ep := freshEpoch(t, d.m, 0, now)
		d.m.sessions[p.ID].Activate(ep, now)
	}
	epochs := size() - base
	for _, kind := range []string{TokStanding, TokReconnect} {
		for range MaxIssuedPerKind {
			if _, issued, err := d.m.mint(p, kind, 30*24*time.Hour, nil, now, nil); err != nil {
				t.Fatal(err)
			} else {
				d.m.st.Issued = append(d.m.st.Issued, issued...)
			}
		}
	}
	flat := size() - base
	t.Logf("a contact's standing upkeep at the caps: %d bytes (bound %d): %d of retired epochs, %d of token records",
		flat, stateStandingCost, epochs, flat-epochs)
	if flat > stateStandingCost {
		t.Fatalf("%d bytes, more than the flat amount %d", flat, stateStandingCost)
	}
}

// A contact not heard from within 3 days may use the band only up to
// C − U/2; one heard from, up to C.
func TestStateQuietHalfBand(t *testing.T) {
	d, ps := capFix(t, 2, stateUpkeepBand/2+costRekey) // room for one rekey above the quiet line
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	quiet, heard := ps[0], ps[1]
	quiet.HeardAt = now.Add(-stateHeardWithin - time.Minute)
	heard.HeardAt = now.Add(-stateHeardWithin + time.Minute)
	d.m.size.grown += costRekey / 2 // the quiet line now short of a rekey
	if d.m.admit(quiet, owedRekey, costRekey, now) || quiet.Owed&owedRekey == 0 {
		t.Fatal("a quiet contact used the upper half of the band")
	}
	if !d.m.admit(heard, owedRekey, costRekey, now) {
		t.Fatal("a contact heard from was refused within C")
	}
}

// At most MaxIssuedPerKind records a peer and kind: the ended ones go
// first, then those denied once the relay confirmed the denial; never the
// newest, nor one not denied; with none to drop nothing is minted.
func TestStateIssuedCap(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	mine := func() []IssuedToken {
		var out []IssuedToken
		for _, x := range d.m.st.Issued {
			if x.PeerID == p.ID && x.Kind == TokStanding {
				out = append(out, x)
			}
		}
		return out
	}
	d.m.st.Issued = nil
	d.m.mintStrict = true // as a peer's own refresh
	defer func() { d.m.mintStrict = false }()
	mint := func(at time.Time) error {
		_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, at, nil)
		d.m.st.Issued = append(d.m.st.Issued, issued...)
		return err
	}
	for i := range MaxIssuedPerKind {
		if err := mint(now.Add(time.Duration(i) * time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mint(now); !errors.Is(err, errIssuedFull) {
		t.Fatalf("a fifth while all are open: %v", err)
	}
	// One denied, its denial still queued: not dropped.
	d.m.st.Issued[0].Denied = true
	d.m.queueRevoke("jti", d.m.st.Issued[0].JTI, now)
	if err := mint(now); !errors.Is(err, errIssuedFull) {
		t.Fatal("dropped one whose denial the relay has not confirmed")
	}
	// Confirmed (no longer queued): it goes, and the new one is kept.
	denied := d.m.st.Issued[0].JTI
	d.m.st.Outbox = nil
	if err := mint(now); err != nil {
		t.Fatal(err)
	}
	for _, x := range mine() {
		if x.JTI == denied {
			t.Fatal("the confirmed denial was not the one dropped")
		}
	}
	// An ended one goes before a denied one, and the newest never.
	rs := mine()
	d.m.st.Issued = nil
	for i, x := range rs {
		x.Denied = i == 1
		if i == 2 {
			x.Exp = now.Add(-time.Hour)
		}
		d.m.st.Issued = append(d.m.st.Issued, x)
	}
	ended := rs[2].JTI
	if err := mint(now); err != nil {
		t.Fatal(err)
	}
	for _, x := range mine() {
		if x.JTI == ended {
			t.Fatal("the ended record was not dropped first")
		}
	}
	if len(mine()) != MaxIssuedPerKind {
		t.Fatalf("%d records", len(mine()))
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

// The newest record is never dropped, even when it is the first one
// eligible (denied, its denial confirmed).
func TestStateIssuedCapKeepsNewest(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	d.m.st.Issued = nil
	for i := range MaxIssuedPerKind {
		_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		issued[0].Denied = true
		issued[0].Exp = now.Add(time.Duration(30-i) * 24 * time.Hour) // the first one minted ends last: the newest
		d.m.st.Issued = append(d.m.st.Issued, issued...)
	}
	newest := d.m.st.Issued[0].JTI
	d.m.mintStrict = true
	defer func() { d.m.mintStrict = false }()
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	for _, x := range d.m.st.Issued {
		if x.JTI == newest {
			return
		}
	}
	t.Fatal("the newest record was dropped")
}

// The state as counted: its measured bytes, a contact's standing upkeep
// replaced by the flat amount.
func TestStateUsedCountsTheFlatAmount(t *testing.T) {
	d, _ := capFix(t, 3, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	want := d.m.size.used - d.m.size.residue + 3*stateStandingCost
	if got := d.m.stateUsed(); got != want || got <= d.m.size.used {
		t.Fatalf("counted %d, want %d (measured %d, residue %d)", got, want, d.m.size.used, d.m.size.residue)
	}
}
