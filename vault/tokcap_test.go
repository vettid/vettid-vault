package vault

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// refreshUnder seals a device's relay.token.refresh, deposited under the
// standing token jti (its collect jti).
func (d *devFixture) refreshUnder(t *testing.T, jti string) Message {
	t.Helper()
	return d.sealUnder(t, jti, "relay.token.refresh")
}

// sealUnder seals a device's message of type typ, deposited under jti.
func (d *devFixture) sealUnder(t *testing.T, jti, typ string) Message {
	t.Helper()
	d.seq++
	id, _ := envelope.NewULID(time.Now())
	raw, err := d.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: time.Now(), Body: []byte(`{}`), Features: []string{handshake.CapConfirm}})
	if err != nil {
		t.Fatal(err)
	}
	return Message{MsgID: fmt.Sprintf("r%d", d.seq), Sender: relayauth.EncodeKey(d.devPeer.Relay.PK), JTI: jti, Payload: raw}
}

// The ordinary way to the fault (§7.5): a desktop refreshes hourly in its
// standing token's last three days. Its vault is locked for more than three
// hours meanwhile, so three refreshes, each deposited under the token T the
// desktop holds, are handled together after the unlock; the desktop has
// collected none of the answers. The cap must not revoke T: the desktop's
// next deposit under it would be refused token_revoked, and a desktop
// treats that as final until it is paired again.
func TestPiledUpDesktopRefreshesSpareTheHeldToken(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	p := d.devPeer
	p.Kind = KindDesktop
	now := d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(60 * time.Hour)}, // under 3 days left
	}
	d.m.st.Outbox = nil
	d.m.mu.Unlock()
	batch := []Message{d.refreshUnder(t, "held"), d.refreshUnder(t, "held"), d.refreshUnder(t, "held")}
	if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, batch); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	live, held := 0, false
	for _, x := range d.m.st.Issued {
		held = held || x.JTI == "held" && !x.Denied
		if x.PeerID == p.ID && x.Kind == TokStanding && !x.Denied {
			live++
		}
	}
	if !held {
		t.Fatal("the cap revoked the token the desktop still deposits under")
	}
	for _, e := range d.m.st.Outbox {
		if e != nil && e.Op == OpRevoke && e.Value == "held" {
			t.Fatal("a revocation of the held token is queued")
		}
	}
	if live > MaxIssuedPerKind {
		t.Fatalf("%d live records, more than %d", live, MaxIssuedPerKind)
	}
}

// A device's refresh near its token's end is bounded as a connection's
// (§7.2, §7.5): one an hour; the next within the hour is answered
// too_soon. One far from the end is not bounded.
func TestADevicesRefreshNearTheEndIsHourly(t *testing.T) {
	for _, near := range []bool{true, false} {
		d := newDevFixture(t)
		d.m.mu.Lock()
		p := d.devPeer
		p.Kind = KindDesktop
		now := d.m.now()
		left := 60 * time.Hour
		if !near {
			left = 20 * 24 * time.Hour
		}
		d.m.st.Issued = []IssuedToken{{JTI: "held", Kind: TokStanding, Sub: relayauth.EncodeKey(p.Relay.PK), PeerID: p.ID, Exp: now.Add(left)}}
		d.m.mu.Unlock()
		for range 2 {
			if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, "held")}); err != nil {
				t.Fatal(err)
			}
		}
		tooSoon := 0
		for _, r := range d.responses(t) {
			if r.Type == "relay.token.refresh" && r.Error != nil && r.Error.Code == "too_soon" {
				tooSoon++
			}
		}
		if want := map[bool]int{true: 1, false: 0}[near]; tooSoon != want {
			t.Fatalf("near the end %v: %d answered too_soon, want %d", near, tooSoon, want)
		}
	}
}

// The cap never revokes the standing token the peer last deposited under
// (§7.5): it takes the next oldest instead, never holding more than
// MaxIssuedPerKind; when nothing else can go, the peer's own refresh is
// refused (too_soon) rather than revoking it.
func TestTheCapSparesTheTokenLastDepositedUnder(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
		{JTI: "r1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(72 * time.Hour)},
		{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(96 * time.Hour)},
	}
	d.m.st.Outbox = nil
	d.m.noteDepositJTI(p, "held", now)
	if p.DepositJTI != "held" {
		t.Fatalf("deposit jti %q", p.DepositJTI)
	}
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	denied := map[string]bool{}
	live := 0
	for _, x := range d.m.st.Issued {
		if x.Denied {
			denied[x.JTI] = true
		} else {
			live++
		}
	}
	if denied["held"] || !denied["r1"] || live != MaxIssuedPerKind {
		t.Fatalf("denied %v, %d live; want r1 denied, the held one kept", denied, live)
	}
	// Nothing else can go: the held one, the newest handshake's and the
	// newest re-mint are all that is left besides an open handshake's.
	d.m.st.Outbox = nil
	d.m.st.Issued = d.m.st.Issued[:0]
	d.m.st.Issued = append(d.m.st.Issued,
		IssuedToken{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
		IssuedToken{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
		IssuedToken{JTI: "open", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(60 * time.Hour)},
		IssuedToken{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(96 * time.Hour)})
	d.m.st.Outgoing["og"] = &OutgoingHS{PeerID: p.ID, Issued: []IssuedToken{{JTI: "open"}}}
	defer delete(d.m.st.Outgoing, "og")
	d.m.mintStrict = true
	_, _, err = d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	d.m.mintStrict = false
	if err != errIssuedFull {
		t.Fatalf("a refresh with nothing that can go: %v, want refused", err)
	}
	for _, x := range d.m.st.Issued {
		if x.Denied {
			t.Fatalf("%s denied", x.JTI)
		}
	}
}

// A late deposit under an older token does not move the held one back
// (noteDepositJTI keeps the newer by §7.2's order: a later exp, then a
// later place in the registry); a jti not issued to the peer, or not a
// standing token, is not taken; one denied holds nothing.
func TestTheDepositJTIMovesOnlyForward(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "old", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour)},
		{JTI: "new", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
		{JTI: "other", Kind: TokStanding, Sub: sub, PeerID: "someone-else", Exp: now.Add(72 * time.Hour)},
		{JTI: "same-exp-later", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
		{JTI: "reconnect", Kind: TokReconnect, Sub: sub, PeerID: p.ID, Exp: now.Add(300 * 24 * time.Hour)},
	}
	for _, step := range []struct{ jti, want string }{
		{"new", "new"}, {"old", "new"}, {"other", "new"}, {"unknown", "new"}, {"reconnect", "new"},
		{"same-exp-later", "same-exp-later"}, // the same exp, a later place in the registry
		{"new", "same-exp-later"},
	} {
		d.m.noteDepositJTI(p, step.jti, now)
		if p.DepositJTI != step.want {
			t.Fatalf("after %s: %q, want %q", step.jti, p.DepositJTI, step.want)
		}
	}
}

// A record's expiry is the minted token's own (§7.5): a token minted a
// second after the batch began, past a second's boundary, is recorded with
// its exp, as the peer ranks it.
func TestTheRecordTakesTheTokensExp(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	later := now.Add(1500 * time.Millisecond)
	d.relay.mu.Lock()
	d.relay.now = func() time.Time { return later }
	d.relay.mu.Unlock()
	tok, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, err := relayauth.ParseToken(tok, pubOf(d.m.keys.relay))
	if err != nil {
		t.Fatal(err)
	}
	if !issued[0].Exp.Equal(c.Exp) {
		t.Fatalf("recorded %v, the token's exp %v", issued[0].Exp, c.Exp)
	}
}

// Hourly refreshes, each handled as it comes, whose answers the desktop
// has not collected (its collects fail): each mints a record, and the
// third would revoke the token the desktop still deposits under. The
// vault notes that token from the deposits themselves, and the cap
// spares it.
func TestHourlyRefreshesUncollectedSpareTheHeldToken(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	p := d.devPeer
	p.Kind = KindDesktop
	start := d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(24 * time.Hour), Handshake: true},
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(60 * time.Hour)},
	}
	d.m.st.Outbox = nil
	d.m.mu.Unlock()
	for i := range 4 {
		at := start.Add(time.Duration(i)*time.Hour + time.Duration(i)*time.Minute)
		d.m.mu.Lock()
		d.m.now = func() time.Time { return at }
		d.m.mu.Unlock()
		if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, "held")}); err != nil {
			t.Fatal(err)
		}
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	minted, held := 0, false
	for _, x := range d.m.st.Issued {
		held = held || x.JTI == "held" && !x.Denied
		if x.JTI != "held" && x.JTI != "pairing" {
			minted++
		}
	}
	if !held {
		t.Fatal("the cap revoked the token the desktop still deposits under")
	}
	if minted < 3 {
		t.Fatalf("setup: %d refreshes minted, want an hour apart each", minted)
	}
}

// The bound on a device's refresh by the token it came under (§7.2,
// 0.101.14): none with 3 days or more left; one an hour while more than an
// hour is left; one in 10 minutes in its last hour and after its end.
// Under a jti the vault does not know (or none), the token the vault knows
// the device holds judges.
func TestADevicesRefreshBoundByWhatIsLeft(t *testing.T) {
	for _, c := range []struct {
		name  string
		left  time.Duration
		jti   string
		gap   time.Duration // between the two refreshes
		later bool          // the second is answered
	}{
		{"far from the end", 20 * 24 * time.Hour, "held", 0, true},
		{"two hours left, within the hour", 2 * time.Hour, "held", 30 * time.Minute, false},
		{"two hours left, past the hour", 2 * time.Hour, "held", 61 * time.Minute, true},
		{"last hour, within 10 minutes", 50 * time.Minute, "held", 5 * time.Minute, false},
		{"last hour, past 10 minutes", 50 * time.Minute, "held", 11 * time.Minute, true},
		{"ended, within 10 minutes", -time.Hour, "held", 5 * time.Minute, false},
		{"unknown jti, the held one near the end", 60 * time.Hour, "unknown", 0, false},
		{"no jti, the held one far", 20 * 24 * time.Hour, "", 0, true},
	} {
		d := newDevFixture(t)
		d.m.mu.Lock()
		p := d.devPeer
		p.Kind = KindDesktop
		start := d.m.now()
		d.m.st.Issued = []IssuedToken{{JTI: "held", Kind: TokStanding, Sub: relayauth.EncodeKey(p.Relay.PK), PeerID: p.ID, Exp: start.Add(c.left)}}
		p.DepositJTI = "held" // known from earlier deposits
		d.m.mu.Unlock()
		for i := range 2 {
			at := start.Add(time.Duration(i) * c.gap)
			d.m.mu.Lock()
			d.m.now = func() time.Time { return at }
			d.m.mu.Unlock()
			if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, c.jti)}); err != nil {
				t.Fatal(err)
			}
		}
		tooSoon := 0
		for _, r := range d.responses(t) {
			if r.Type == "relay.token.refresh" && r.Error != nil && r.Error.Code == "too_soon" {
				tooSoon++
			}
		}
		if got := tooSoon == 0; got != c.later {
			t.Fatalf("%s: the second answered %v, want %v", c.name, got, c.later)
		}
	}
}

// The card's case, longer (§7.2, 0.101.14): five refreshes under the token
// the desktop holds, handled together after a lock, with 30 minutes left
// and again after its end. Each batch brings one fresh token, the rest are
// answered too_soon; the desktop collects one answer at a time and deposits
// under it in between, and no fresh token it took is dropped.
func TestPiledUpRefreshesNearAndPastTheEndBringOneTokenEach(t *testing.T) {
	for _, left := range []time.Duration{30 * time.Minute, -time.Hour} {
		d := newDevFixture(t)
		d.m.mu.Lock()
		p := d.devPeer
		p.Kind = KindDesktop
		start := d.m.now()
		sub := relayauth.EncodeKey(p.Relay.PK)
		d.m.st.Issued = []IssuedToken{
			{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(-24 * time.Hour), Handshake: true},
			{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(left)},
		}
		d.m.st.Outbox = nil
		d.m.mu.Unlock()
		var took []string
		answeredBefore := len(d.responses(t))
		for round := range 3 {
			at := start.Add(time.Duration(round) * 11 * time.Minute)
			d.m.mu.Lock()
			d.m.now = func() time.Time { return at }
			seen := map[string]bool{}
			for _, x := range d.m.st.Issued {
				seen[x.JTI] = true
			}
			d.m.mu.Unlock()
			batch := make([]Message, 5) // sent while the vault was locked, under the old token
			for i := range batch {
				batch[i] = d.refreshUnder(t, "held")
			}
			if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, batch); err != nil {
				t.Fatal(err)
			}
			d.m.mu.Lock()
			var minted []string
			for _, x := range d.m.st.Issued {
				if !seen[x.JTI] && x.PeerID == p.ID && x.Kind == TokStanding {
					minted = append(minted, x.JTI)
				}
			}
			d.m.mu.Unlock()
			answered := 0
			for _, r := range d.responses(t)[answeredBefore:] {
				if r.Type == "relay.token.refresh" && r.Error == nil {
					answered++
				}
			}
			answeredBefore = len(d.responses(t))
			if answered != 1 || len(minted) == 0 {
				t.Fatalf("left %v, round %d: %d refreshes answered with a token from one batch, want 1", left, round, answered)
			}
			// The desktop collects that answer (the newest token) and
			// deposits under it.
			newest := minted[len(minted)-1]
			took = append(took, newest)
			if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.sealUnder(t, newest, "vault.status")}); err != nil {
				t.Fatal(err)
			}
		}
		d.m.mu.Lock()
		denied := map[string]bool{}
		for _, x := range d.m.st.Issued {
			denied[x.JTI] = x.Denied
		}
		d.m.mu.Unlock()
		if denied[took[len(took)-1]] {
			t.Fatalf("left %v: the token the desktop holds was denied (%v)", left, denied)
		}
		d.m.mu.Lock()
		held := p.DepositJTI
		d.m.mu.Unlock()
		if held != took[len(took)-1] {
			t.Fatalf("left %v: held %q, want the last one taken %q", left, held, took[len(took)-1])
		}
	}
}

// A device's refresh near its token's end does not hold back rule U's
// answer to its update (ruleUDuplicate's hourly bound): their entries are
// apart.
func TestADevicesRefreshLeavesRuleUsBoundAlone(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	p := d.devPeer
	p.Kind = KindDesktop
	now := d.m.now()
	d.m.st.Issued = []IssuedToken{{JTI: "held", Kind: TokStanding, Sub: relayauth.EncodeKey(p.Relay.PK), PeerID: p.ID, Exp: now.Add(60 * time.Hour)}}
	d.m.mu.Unlock()
	if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, "held")}); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if _, ok := d.m.st.attach().Renewed[p.ID]; ok {
		t.Fatal("a device's refresh took rule U's entry")
	}
	if _, ok := d.m.st.attach().Renewed[deviceRenewKey(p.ID)]; !ok {
		t.Fatal("the refresh's own entry not set")
	}
}

// With all four records protected (the newest handshake's, an open
// handshake's, the newest re-mint and the one the peer holds), a path that
// must mint (here the vault's own re-mint, not a peer's refresh) goes over
// the cap, told by an audit, and drops none of them; a peer's refresh is
// refused instead. Once the open handshake has ended, the next mint brings
// the records back to the cap, still sparing the held one.
func TestAllFourProtectedOverTheCapIsToldAndEnds(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
		{JTI: "open", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(60 * time.Hour)},
		{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(96 * time.Hour)},
	}
	d.m.noteDepositJTI(p, "held", now)
	d.m.st.Outgoing["og"] = &OutgoingHS{PeerID: p.ID, Issued: []IssuedToken{{JTI: "open"}}}
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	live := 0
	for _, x := range d.m.st.Issued {
		if x.Denied {
			t.Fatalf("%s denied", x.JTI)
		}
		live++
	}
	told := false
	for _, a := range d.m.st.Audit {
		told = told || a.Event == "issued_over_cap" && a.PeerID == p.ID
	}
	if live != MaxIssuedPerKind+1 || !told {
		t.Fatalf("%d live, over-cap audit %v", live, told)
	}
	delete(d.m.st.Outgoing, "og") // the open handshake ended
	_, issued, err = d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	live = 0
	for _, x := range d.m.st.Issued {
		if x.JTI == "held" && x.Denied {
			t.Fatal("the held token was denied")
		}
		if !x.Denied {
			live++
		}
	}
	if live != MaxIssuedPerKind {
		t.Fatalf("%d live after the open handshake ended, want %d", live, MaxIssuedPerKind)
	}
}

// A recorded held token that was denied (or ended) holds nothing: a deposit
// under an older standing token of the peer replaces it.
func TestADeniedHeldTokenHoldsNothing(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "old", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour)},
		{JTI: "new", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour), Denied: true},
	}
	p.DepositJTI = "new"
	d.m.noteDepositJTI(p, "old", now)
	if p.DepositJTI != "old" {
		t.Fatalf("%q, want old", p.DepositJTI)
	}
}

// A relay client on another clock (more than a minute off) does not move
// the record: it keeps the batch's (§7.5's ranking is by the vault's own
// clock then).
func TestTheRecordKeepsTheBatchsExpForAnotherClock(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	d.relay.mu.Lock()
	d.relay.now = func() time.Time { return now.Add(2 * time.Hour) }
	d.relay.mu.Unlock()
	ttl := 30 * 24 * time.Hour
	_, issued, err := d.m.mint(p, TokStanding, ttl, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := now.UTC().Truncate(time.Second).Add(-tokenBackdate).Add(ttl); !issued[0].Exp.Equal(want) {
		t.Fatalf("recorded %v, want the batch's %v", issued[0].Exp, want)
	}
}
