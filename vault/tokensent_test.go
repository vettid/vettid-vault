package vault

import (
	"context"
	"errors"
	"fmt"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
)

// sentKinds counts p's sent tokens (Peer.Sent) by kind.
func sentKinds(p *Peer) (standing, reconnect int) {
	for _, s := range p.Sent {
		if s.Kind == TokReconnect {
			reconnect++
		} else {
			standing++
		}
	}
	return
}

// liveOf counts the live records of p's of kind.
func liveOf(m *Manager, p *Peer, kind string) int {
	n := 0
	for _, t := range m.st.Issued {
		if t.PeerID == p.ID && t.Kind == kind && !t.Denied {
			n++
		}
	}
	return n
}

// deniedSet is the registry's denied jtis.
func deniedSet(m *Manager) map[string]bool {
	out := map[string]bool{}
	for _, t := range m.st.Issued {
		if t.Denied {
			out[t.JTI] = true
		}
	}
	return out
}

// markSent puts jtis, in order, on p's sent list as the deposit of a
// message carrying them would (Tried). With m.mu held.
func markSent(m *Manager, p *Peer, jtis ...string) {
	for _, j := range jtis {
		m.tried(&OutboxEntry{PeerID: p.ID, Carries: []string{j}})
	}
}

// relay.token.issued's tokens join the peer's sent list only once a
// deposit of the message may have reached the relay, not when it is
// queued: an update ended before any deposit never reached the peer.
func TestSentTokensJoinWhenTheirDepositMayHaveReachedTheRelay(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	p := ps[0]
	d.m.mu.Lock()
	d.m.st.Outbox = nil
	d.m.issueTo(p, TokStanding, d.m.now())
	var carried []string
	for _, e := range d.m.st.Outbox {
		carried = append(carried, e.Carries...)
	}
	queued := len(p.Sent)
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	if len(carried) != 1 || queued != 0 {
		t.Fatalf("queued: carries %v, sent %v; want the jti carried and nothing sent yet", carried, p.Sent)
	}
	d.m.drainOutbox(context.Background())
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if len(p.Sent) != 1 || p.Sent[0].JTI != carried[0] || p.Sent[0].Kind != TokStanding {
		t.Fatalf("after the deposit: sent %v, want %s", p.Sent, carried[0])
	}
}

// Several relay-key rotations at once send a contact several updates; any
// of them may be the one it stands on until it deposits. The cap spares
// each, with the token it last deposited under, and goes over its count
// (audited) rather than revoke one.
func TestTheCapSparesEverySentTokenThePeerMayHold(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	exp := now.Add(30 * 24 * time.Hour)
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour)},
		{JTI: "u1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "u2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "u3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
	}
	d.m.noteDepositJTI(p, "held", now)
	markSent(d.m, p, "u1", "u2", "u3")
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	if den := deniedSet(d.m); len(den) != 0 {
		t.Fatalf("denied %v; every sent token and the held one must stay", den)
	}
	told := false
	for _, a := range d.m.st.Audit {
		told = told || a.Event == "issued_over_cap" && a.PeerID == p.ID
	}
	if !told {
		t.Fatal("over the count without its audit")
	}
}

// A deposit under a standing token releases the standing tokens sent that
// are older, by the held order: the peer ignores an update whose links it
// has all followed (rule U's duplicate), and takes from relay.token.issued
// only a later exp, so it cannot go back to one. That holds when an
// earlier update was tried again after a later one: its token, on an
// earlier key, is released by a deposit under the later one. A deposit
// under a token older than one sent releases not that one, and reconnect
// tokens are not released by a deposit, even one that ends sooner.
func TestADepositReleasesOnlyOlderStandingTokens(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	cur := d.m.issuingMailbox()
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "k0", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: "old-mailbox", Exp: now.Add(40 * 24 * time.Hour)},
		{JTI: "a", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: cur, Exp: now.Add(10 * 24 * time.Hour)},
		{JTI: "b", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: cur, Exp: now.Add(20 * 24 * time.Hour)},
		{JTI: "c", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: cur, Exp: now.Add(15 * 24 * time.Hour)},
		{JTI: "r", Kind: TokReconnect, Sub: sub, PeerID: p.ID, Iss: cur, Exp: now.Add(2 * 24 * time.Hour)},
	}
	// The update on the earlier key (k0) is tried again after a.
	markSent(d.m, p, "a", "r", "k0")
	d.m.noteDepositJTI(p, "a", now)
	if p.sentHolds("k0") || p.sentHolds("a") || !p.sentHolds("r") {
		t.Fatalf("after a deposit under a: %v; want k0 (an earlier mailbox, though a later exp) released, r kept", p.Sent)
	}
	// b sent; a deposit under c, newer than a but older than b, releases
	// c and keeps b.
	markSent(d.m, p, "c", "b")
	d.m.noteDepositJTI(p, "c", now)
	if !p.sentHolds("b") || p.sentHolds("c") {
		t.Fatalf("after a deposit under c: %v; want b kept, c released", p.Sent)
	}
	d.m.noteDepositJTI(p, "b", now)
	if p.sentHolds("b") || !p.sentHolds("r") {
		t.Fatalf("after a deposit under b: %v; want only r left", p.Sent)
	}
}

// The bound (§7.5): a peer that never deposits, sent token after token (rule
// U's answers, refreshes, handshakes' tokens), has at most SentSpared of each kind spared, and
// at most MaxIssuedPerKind+SentSpared live records of a kind; past that the
// oldest no longer spared is revoked by the next mint.
func TestSentSparedStaysBounded(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	d.m.st.Outbox = nil
	for i := range 20 {
		at := now.Add(time.Duration(i) * time.Hour)
		for _, kind := range []string{TokStanding, TokReconnect} {
			tok, issued, err := d.m.mint(p, kind, 30*24*time.Hour, nil, at, nil)
			if err != nil {
				t.Fatal(err)
			}
			d.m.st.Issued = append(d.m.st.Issued, issued...)
			c, ok := unverifiedClaims(tok)
			if !ok {
				t.Fatal("a minted token without claims")
			}
			markSent(d.m, p, c.Jti)
			// A handshake's token, activated now (noted at activation).
			_, hs, err := d.m.mint(p, kind, 30*24*time.Hour, nil, at, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, h := range hs {
				h.Handshake = true
				d.m.st.Issued = append(d.m.st.Issued, h)
				d.m.noteSent(p, h.JTI)
			}
		}
		st, rc := sentKinds(p)
		if st > SentSpared || rc > SentSpared {
			t.Fatalf("round %d: %d standing and %d reconnect spared, want at most %d", i, st, rc, SentSpared)
		}
		for _, kind := range []string{TokStanding, TokReconnect} {
			if n := liveOf(d.m, p, kind); n > MaxIssuedPerKind+SentSpared {
				t.Fatalf("round %d: %d live %s records, want at most %d", i, n, kind, MaxIssuedPerKind+SentSpared)
			}
		}
	}
}

// More than SentSpared in a burst: a peer that stands on the fourth-last
// one sent gets token_revoked at its next deposit (§8.6's round then brings
// it the newest); the last three stay.
func TestAPeerOnTheFourthLastSentTokenIsRevoked(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Outbox = nil
	d.m.st.Issued = nil
	for i, j := range []string{"s1", "s2", "s3", "s4"} {
		d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: j, Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(time.Duration(20+i) * 24 * time.Hour)})
	}
	markSent(d.m, p, "s1", "s2", "s3", "s4")
	if p.sentHolds("s1") {
		t.Fatalf("sent %v: the fourth-last is still spared", p.Sent)
	}
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	den := deniedSet(d.m)
	if !den["s1"] || den["s2"] || den["s3"] || den["s4"] {
		t.Fatalf("denied %v, want s1 only", den)
	}
}

// A removed peer loses every token at once, the spared ones too, and its
// sent list goes with it.
func TestARemovedPeerLosesItsSentTokensToo(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour)},
		{JTI: "u1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(30 * 24 * time.Hour)},
		{JTI: "r1", Kind: TokReconnect, Sub: sub, PeerID: p.ID, Exp: now.Add(90 * 24 * time.Hour)},
	}
	d.m.noteDepositJTI(p, "held", now)
	markSent(d.m, p, "u1", "r1")
	d.m.removePeer(p, "", now)
	den := deniedSet(d.m)
	for _, j := range []string{"held", "u1", "r1"} {
		if !den[j] {
			t.Fatalf("%s not denied at the removal (denied %v)", j, den)
		}
	}
	if d.m.peer(p.ID) != nil {
		t.Fatal("the peer is still there")
	}
}

// The sent list is stored before the deposit leaves: the message's entry,
// with the tokens it carries, is written first (nothing leaves before the
// write that commits it), and a crash right after the deposit, before the
// write that records it, marks the entry Tried at the next load, and its
// tokens join the list then.
func TestSentTokensSurviveACrashRightAfterTheDeposit(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	p := ps[0]
	d.m.mu.Lock()
	d.m.st.Outbox = nil
	d.m.issueTo(p, TokStanding, d.m.now())
	var jti string
	for _, e := range d.m.st.Outbox {
		if len(e.Carries) == 1 {
			jti = e.Carries[0]
		}
	}
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	if jti == "" {
		t.Fatal("setup: no entry carries the token")
	}
	failWrites(d, 1<<20)
	d.m.drainOutbox(context.Background())
	if n := d.depositsTo(p.Relay.Mailbox); n == 0 {
		t.Fatal("setup: nothing deposited")
	}
	d.m.Crash()
	d.opts.Store = d.store
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.peer(p.ID)
	if q == nil || !q.sentHolds(jti) {
		t.Fatalf("after the restart: sent %v, want %s", q.Sent, jti)
	}
}

// A copy sent from memory (the door full: a device's copy, never stored)
// has no stored entry to be marked by when tried, so the tokens it carries
// join the sent list at once.
func TestAMemoryCopysTokensJoinTheSentListAtOnce(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := d.devPeer, d.m.now()
	tok, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	d.m.volatile = append(d.m.volatile, &OutboxEntry{ID: "mem1", Op: OpDeposit, PeerID: p.ID})
	d.m.carry(p, "mem1", tok)
	c, _ := unverifiedClaims(tok)
	if !p.sentHolds(c.Jti) {
		t.Fatalf("sent %v, want %s", p.Sent, c.Jti)
	}
}

// An address update's tokens join the recipient's sent list once it is
// deposited: a contact's standing and reconnect tokens, a device's
// standing token.
func TestAnAddressUpdatesTokensJoinTheSentList(t *testing.T) {
	fx := newRotFx(t)
	oldPK := fx.relayPK()
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		p.Standing.Token = rkTok(t, rkKey(0x55), oldPK, fx.clk.Add(20*24*time.Hour), "st-c1")
		p.Standing.Exp = fx.clk.Add(20 * 24 * time.Hour)
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.flushThenDrain(context.Background()) })
	fx.do(func(m *Manager) {
		jti := func(tok string) string { c, _ := unverifiedClaims(tok); return c.Jti }
		for _, c := range []struct {
			id   string
			want []string
		}{
			{"c1", []string{jti(m.st.Relay.Recipients["c1"].Standing), jti(m.st.Relay.Recipients["c1"].Reconnect)}},
			{"dev1", []string{jti(m.st.Relay.Recipients["dev1"].Standing)}},
		} {
			p := m.peer(c.id)
			for _, w := range c.want {
				if w == "" || !p.sentHolds(w) {
					t.Fatalf("%s: sent %v, want %v", c.id, p.Sent, c.want)
				}
			}
		}
	})
}

// Only live records take one of the places (§7.5): the tokens of open
// handshakes (not in the registry before their activation, and never if
// they do not confirm), and denied or ended records, take none from the
// tokens the peer may hold.
func TestOpenHandshakesAndDeadRecordsTakeNoPlace(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	exp := now.Add(30 * 24 * time.Hour)
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "u1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "u2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "u3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "dead", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp, Denied: true},
		{JTI: "ended", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(-time.Minute)},
	}
	for i := range 3 {
		id := fmt.Sprintf("og%d", i)
		d.m.st.Outgoing[id] = &OutgoingHS{PeerID: p.ID, Issued: []IssuedToken{{JTI: "h" + id, Kind: TokStanding, PeerID: p.ID, Exp: exp}}}
		defer delete(d.m.st.Outgoing, id)
	}
	markSent(d.m, p, "u1", "u2", "u3")
	d.m.noteSent(p, "hog0", "hog1", "hog2", "dead", "ended")
	if sp := d.m.sparedSent(p, TokStanding, now); len(sp) != 3 || !sp["u1"] || !sp["u2"] || !sp["u3"] {
		t.Fatalf("spared %v, want u1 u2 u3: open handshakes and dead records take no place", sp)
	}
	if p.sentHolds("dead") || p.sentHolds("ended") {
		t.Fatalf("sent %v keeps a dead record", p.Sent)
	}
	// The handshakes never confirm: their tokens leave the list once they
	// are neither open nor in the registry.
	for i := range 3 {
		delete(d.m.st.Outgoing, fmt.Sprintf("og%d", i))
	}
	markSent(d.m, p, "u3")
	for _, s := range p.Sent {
		if s.JTI[0] == 'h' {
			t.Fatalf("sent %v keeps the token of a handshake that ended unconfirmed", p.Sent)
		}
	}
}

// The peer following the vault's current relay key (S2 at it) releases
// the tokens sent on earlier mailboxes, and only that: an update to the
// current key on its way is no proof, and the cap running meanwhile keeps
// the earlier mailbox's token the peer may still stand on. The release
// denies nothing itself.
func TestTheEarlierMailboxIsReleasedOnlyAtS2(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	cur := d.m.issuingMailbox()
	exp := now.Add(30 * 24 * time.Hour)
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "dep", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: "old-mailbox", Exp: now.Add(24 * time.Hour)},
		{JTI: "old", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: "old-mailbox", Exp: now.Add(48 * time.Hour)},
		{JTI: "n1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: cur, Exp: exp},
		{JTI: "n2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: cur, Exp: exp},
	}
	d.m.noteDepositJTI(p, "dep", now)
	markSent(d.m, p, "old", "n1", "n2")
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	if deniedSet(d.m)["old"] {
		t.Fatal("the earlier mailbox's token was denied before the peer followed the current key")
	}
	d.m.releaseEarlierSent(p)
	if p.sentHolds("old") || !p.sentHolds("n1") || !p.sentHolds("n2") {
		t.Fatalf("after S2: sent %v, want old released, n1 n2 kept", p.Sent)
	}
	if len(deniedSet(d.m)) != 0 {
		t.Fatalf("the release denied %v", deniedSet(d.m))
	}
}

// A handshake's tokens take their place in the order sent at their
// activation: the peer adopts carried tokens when its confirmed epoch
// reaches theirs, a later token-carrying handshake superseding an earlier
// one (adoptReached, supersedeCarried), so the order of activation is the
// order the peer takes them in, whichever was sent first.
func TestHandshakeTokensTakeTheirPlaceAtActivation(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	exp := now.Add(30 * 24 * time.Hour)
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "u1", Kind: TokReconnect, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "u2", Kind: TokReconnect, Sub: sub, PeerID: p.ID, Exp: exp},
	}
	markSent(d.m, p, "u1", "u2")
	// Sent A then B; B confirms and activates first, then A.
	for _, j := range []string{"hB", "hA"} {
		d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: j, Kind: TokReconnect, Sub: sub, PeerID: p.ID, Exp: exp, Handshake: true})
		d.m.noteSent(p, j)
	}
	sp := d.m.sparedSent(p, TokReconnect, now)
	if len(sp) != 3 || !sp["hA"] || !sp["hB"] || !sp["u2"] || sp["u1"] {
		t.Fatalf("spared %v, want hA hB u2 (u1 the oldest sent)", sp)
	}
	last := p.Sent[len(p.Sent)-1]
	if last.JTI != "hA" {
		t.Fatalf("sent %v, want hA last: it activated last", p.Sent)
	}
}

// A handshake's tokens join the sent list when the vault activates it, at
// the peer's confirmation: the order the peer adopts carried tokens in.
func TestAHandshakesTokensJoinTheSentListAtActivation(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	issued := []IssuedToken{
		{JTI: "hs-st", Kind: TokStanding, Sub: sub, Exp: now.Add(30 * 24 * time.Hour)},
		{JTI: "hs-rc", Kind: TokReconnect, Sub: sub, Exp: now.Add(90 * 24 * time.Hour)},
	}
	d.m.activate(p, freshEpoch(t, d.m, 7, now), handshake.PurposeReconnect, issued, "", 0, actOpts{}, now)
	if !p.sentHolds("hs-st") || !p.sentHolds("hs-rc") {
		t.Fatalf("after the activation: sent %v, want hs-st and hs-rc", p.Sent)
	}
}

// A refresh's answer brings the peer a token: it joins the sent list.
func TestARefreshAnswerJoinsTheSentList(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	p := d.devPeer
	p.Kind = KindDesktop
	sub := relayauth.EncodeKey(p.Relay.PK)
	start := d.m.now()
	d.m.st.Issued = []IssuedToken{{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(60 * time.Hour)}}
	d.m.st.Outbox = nil
	d.m.mu.Unlock()
	if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, "held")}); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	var minted string
	for _, x := range d.m.st.Issued {
		if x.JTI != "held" && x.Kind == TokStanding {
			minted = x.JTI
		}
	}
	if minted == "" || !p.sentHolds(minted) {
		t.Fatalf("minted %q, sent %v", minted, p.Sent)
	}
}

// An aged address update sealed again (ageCheck's restamp) records the
// tokens of the body it now carries, read from the payload the peer gets;
// when the seal fails, the entry keeps the tokens of the payload it still
// has.
func TestARemadeUpdateRecordsTheTokensItNowCarries(t *testing.T) {
	fx := newRotFx(t)
	oldPK := fx.relayPK()
	var mbox string
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		p.Standing.Token = rkTok(t, rkKey(0x55), oldPK, fx.clk.Add(20*24*time.Hour), "st-c1")
		p.Standing.Exp = fx.clk.Add(20 * 24 * time.Hour)
		mbox = p.Relay.Mailbox
	})
	// Held, not refused (a 429): the update stays queued whatever the
	// runner does meanwhile.
	fx.relay.mu.Lock()
	if fx.relay.failMailbox == nil {
		fx.relay.failMailbox = map[string]error{}
	}
	fx.relay.failMailbox[mbox] = &relayclient.Error{Status: 429}
	fx.relay.mu.Unlock()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	carried := func(m *Manager, e *OutboxEntry) []string {
		in, err := fx.conn.ep.Open(mustParse(t, e.Payload))
		if err != nil {
			t.Fatal(err)
		}
		u, err := peerwire.ParseAddressUpdate(in.Body)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, tok := range []string{u.Token, u.ReconnectToken} {
			c, _ := unverifiedClaims(tok)
			out = append(out, c.Jti)
		}
		return out
	}
	fx.do(func(m *Manager) {
		var e *OutboxEntry
		for _, x := range m.st.Outbox {
			if x.PeerID == "c1" && x.Type == peerwire.TypeRelayAddressUpdate && !x.Done {
				e = x
			}
		}
		if e == nil {
			t.Fatal("setup: no update queued to c1")
		}
		late := m.now().Add(RestampAfter + time.Hour)
		// The recipient's tokens are to be made again (as after its relay
		// key changed): the body made again carries new ones.
		m.st.Relay.Recipients["c1"].Standing = "not-a-token"
		// The seal fails: the old payload stays, and so do its tokens.
		before := slices.Clone(e.Carries)
		m.opt.Hooks.RestampFail = func(*OutboxEntry) error { return errors.New("seal") }
		m.ageCheck(e, late)
		m.opt.Hooks.RestampFail = nil
		if !slices.Equal(e.Carries, before) || !slices.Equal(e.Carries, carried(m, e)) {
			t.Fatalf("after a failed seal: carries %v, was %v, payload carries %v", e.Carries, before, carried(m, e))
		}
		// Sealed again: the entry names what the new payload carries.
		if !m.ageCheck(e, late) {
			t.Fatal("setup: the update was not sealed again")
		}
		if got := carried(m, e); !slices.Equal(e.Carries, got) || slices.Equal(got, before) {
			t.Fatalf("carries %v, the payload carries %v (before %v)", e.Carries, got, before)
		}
	})
}

// S2 at the vault's current key, reached the way the vault reaches it
// (s2AdvanceTo), releases the tokens sent on earlier mailboxes.
func TestS2AtTheCurrentKeyReleasesEarlierMailboxes(t *testing.T) {
	fx := newRotFx(t)
	oldPK := fx.relayPK()
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		p.Standing.Token = rkTok(t, rkKey(0x55), oldPK, fx.clk.Add(20*24*time.Hour), "st-c1")
		p.Standing.Exp = fx.clk.Add(20 * 24 * time.Hour)
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		p := m.st.Connections["c1"]
		now := m.now()
		m.st.Issued = append(m.st.Issued, IssuedToken{JTI: "earlier", Kind: TokStanding, PeerID: p.ID, Iss: "an-earlier-mailbox", Exp: now.Add(24 * time.Hour)})
		m.noteSent(p, "earlier")
		if !p.sentHolds("earlier") {
			t.Fatal("setup: not on the sent list")
		}
		if !m.s2AdvanceTo(p, m.ownRelaySub(), now) {
			t.Fatal("setup: S2 did not move to the current key")
		}
		if p.sentHolds("earlier") {
			t.Fatalf("sent %v keeps the earlier mailbox's token after S2", p.Sent)
		}
		if deniedSet(m)["earlier"] {
			t.Fatal("the release denied it")
		}
		// Released: a later note of it (its message tried again) does not
		// list it again.
		m.noteSent(p, "earlier")
		if p.sentHolds("earlier") {
			t.Fatalf("sent %v: the earlier mailbox's token came back after S2", p.Sent)
		}
	})
}

// A new device's standing token, sent in the message of its activation,
// joins its sent list.
func TestANewDevicesStandingTokenJoinsTheSentList(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	ep := freshEpoch(t, d.m, 9, now)
	p := &Peer{ID: "desk9", Kind: KindDesktop, State: PeerActive, Relay: d.devPeer.Relay}
	d.m.activate(p, ep, handshake.PurposeDesktop, nil, "", 0, actOpts{}, now)
	var minted string
	for _, x := range d.m.st.Issued {
		if x.PeerID == p.ID && x.Kind == TokStanding {
			minted = x.JTI
		}
	}
	if minted == "" || !p.sentHolds(minted) {
		t.Fatalf("minted %q, sent %v", minted, p.Sent)
	}
}

// A restart after an unclean end notes the tokens of deposits not yet
// Tried (a crash may have come between the deposit and its write), not
// those of deposits already Tried: those were noted then, and noting
// them again would move them behind tokens sent later.
func TestARestartKeepsTheOrderOfTokensAlreadyNoted(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	p := ps[0]
	d.m.mu.Lock()
	d.m.st.Outbox = nil
	d.m.issueTo(p, TokStanding, d.m.now())
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	d.relay.mu.Lock()
	d.relay.failMailbox = map[string]error{p.Relay.Mailbox: &relayclient.Error{Status: 503}}
	d.relay.mu.Unlock()
	d.m.drainOutbox(context.Background()) // Tried: it may have reached the relay
	d.m.mu.Lock()
	first := ""
	if len(p.Sent) == 1 {
		first = p.Sent[0].JTI
	}
	tok, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, d.m.now(), nil)
	if err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	d.m.noteSentTok(p, tok) // sent after it (a refresh's answer)
	later := p.Sent[len(p.Sent)-1].JTI
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	if first == "" || later == first {
		t.Fatalf("setup: first %q, later %q", first, later)
	}
	d.m.Crash()
	m, _, err := d.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	q := m.peer(p.ID)
	if n := len(q.Sent); n != 2 || q.Sent[n-1].JTI != later {
		t.Fatalf("after the restart: sent %v, want %s last", q.Sent, later)
	}
}

// An update already Tried and made again puts the tokens it now carries on
// the list at once: a load after a crash notes only entries not yet Tried.
func TestATriedUpdateMadeAgainListsItsTokensAtOnce(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{{JTI: "fresh", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(30 * 24 * time.Hour)}}
	e := &OutboxEntry{PeerID: p.ID, Tried: true}
	d.m.remadeCarries(e, []string{"fresh"}, true)
	if !p.sentHolds("fresh") {
		t.Fatalf("sent %v, want fresh at once", p.Sent)
	}
}

// A deposit refused replay_detected may have reached the relay: the tokens
// it carries join the list.
func TestAReplayDetectedDepositListsItsTokens(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	p := ps[0]
	d.m.mu.Lock()
	d.m.st.Outbox = nil
	d.m.issueTo(p, TokStanding, d.m.now())
	var jti string
	for _, e := range d.m.st.Outbox {
		if len(e.Carries) == 1 {
			jti = e.Carries[0]
		}
	}
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	d.relay.mu.Lock()
	d.relay.failMailbox = map[string]error{p.Relay.Mailbox: &relayclient.Error{Status: 409, Code: CodeReplayDetected}}
	d.relay.mu.Unlock()
	d.m.drainOutbox(context.Background())
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if jti == "" || !p.sentHolds(jti) {
		t.Fatalf("sent %v, want %q", p.Sent, jti)
	}
}

// Only live records are spared as sent: one whose exp has passed is not.
func TestAnEndedSentTokenIsNotSpared(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "ends", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(time.Hour)},
		{JTI: "lives", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
	}
	markSent(d.m, p, "ends", "lives")
	sp := d.m.sparedSent(p, TokStanding, now.Add(2*time.Hour))
	if sp["ends"] || !sp["lives"] {
		t.Fatalf("spared %v two hours on, want lives only", sp)
	}
}

// A deposit releases by the held order, where the later place is the newer
// of two with the same exp (not the cap's, where the earlier is).
func TestADepositReleasesByTheHeldOrder(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	exp := now.Add(30 * 24 * time.Hour)
	d.m.st.Issued = []IssuedToken{
		{JTI: "first", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
		{JTI: "second", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: exp},
	}
	markSent(d.m, p, "first", "second")
	d.m.noteDepositJTI(p, "second", now)
	if p.sentHolds("first") {
		t.Fatalf("sent %v: the earlier place of the same exp is older by the held order", p.Sent)
	}
}

// Two earlier mailboxes are ranked by the age of their keys, not by exp: a
// late deposit under a token of the oldest key, ending later, neither moves
// the held token back nor releases the one of the newer earlier key the
// peer stands on, and the cap keeps it.
func TestEarlierMailboxesRankByTheirKeysAge(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Relay.Seq = 3
	d.m.st.Relay.Old = []OldRelayKey{{Mailbox: "mb-k1", Seq: 1}, {Mailbox: "mb-k2", Seq: 2}}
	defer func() { d.m.st.Relay.Old, d.m.st.Relay.Seq = nil, 0 }()
	d.m.st.Outbox = nil
	d.m.st.Issued = []IssuedToken{
		{JTI: "k1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: "mb-k1", Exp: now.Add(40 * 24 * time.Hour)},
		{JTI: "k2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Iss: "mb-k2", Exp: now.Add(20 * 24 * time.Hour)},
	}
	markSent(d.m, p, "k2")
	d.m.noteDepositJTI(p, "k2", now)
	d.m.noteDepositJTI(p, "k1", now) // late, under the older key's token
	if p.DepositJTI != "k2" {
		t.Fatalf("held %q, want k2: k1's key is older", p.DepositJTI)
	}
	for range 4 {
		_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.m.st.Issued = append(d.m.st.Issued, issued...)
	}
	if deniedSet(d.m)["k2"] {
		t.Fatal("the cap denied k2, the token the peer stands on")
	}
}

// A message's retry keeps a listed token's place: it does not push out one
// sent later; and one released is not listed again by a retry.
func TestARetryKeepsTheListsOrder(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	for i, j := range []string{"a", "b", "c", "d"} {
		d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: j, Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(time.Duration(10+i) * 24 * time.Hour)})
	}
	d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: "e", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(20 * 24 * time.Hour)})
	markSent(d.m, p, "b", "c", "d")
	markSent(d.m, p, "b") // a retry of b's message
	markSent(d.m, p, "e") // sent after: b, the first sent, gives way
	if sp := d.m.sparedSent(p, TokStanding, now); sp["b"] || !sp["c"] || !sp["d"] || !sp["e"] {
		t.Fatalf("spared %v, want c d e: a retry does not move b to the end", sp)
	}
	markSent(d.m, p, "b", "c")      // b back for the rest of the test
	d.m.noteDepositJTI(p, "c", now) // releases b
	markSent(d.m, p, "b")           // b's message tried once more
	if p.sentHolds("b") {
		t.Fatalf("sent %v: a released token came back", p.Sent)
	}
	markSent(d.m, p, "a") // older than the held one: released already
	if p.sentHolds("a") {
		t.Fatalf("sent %v lists a token older than the held one", p.Sent)
	}
}

// At load no time is known: ended records are not judged, and none is
// trimmed; the next note with a time trims by what is live then.
func TestALoadTrimsNothing(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "live1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(10 * 24 * time.Hour)},
		{JTI: "live2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(11 * 24 * time.Hour)},
		{JTI: "live3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(12 * 24 * time.Hour)},
		{JTI: "ended", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(-time.Hour)},
	}
	markSent(d.m, p, "live1", "live2", "live3")
	d.m.st.noteSentTo(p, []string{"ended"}, time.Time{}) // at load
	if !p.sentHolds("live1") {
		t.Fatalf("sent %v: a load pushed out a live token", p.Sent)
	}
	markSent(d.m, p, "live3")
	if p.sentHolds("ended") || !p.sentHolds("live1") {
		t.Fatalf("sent %v after the next note, want the ended one gone, live1 kept", p.Sent)
	}
}

// A state from before the list: queued messages without Carries put
// nothing on it, and the cap acts as it did; the next update's tokens are
// listed.
func TestAStateFromBeforeTheListActsAsBefore(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "o1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(10 * 24 * time.Hour)},
		{JTI: "o2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(11 * 24 * time.Hour)},
		{JTI: "o3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(12 * 24 * time.Hour)},
		{JTI: "o4", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(13 * 24 * time.Hour)},
	}
	d.m.tried(&OutboxEntry{PeerID: p.ID}) // queued before: no Carries
	if len(p.Sent) != 0 {
		t.Fatalf("sent %v from an entry without Carries", p.Sent)
	}
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	if !deniedSet(d.m)["o1"] {
		t.Fatalf("denied %v, want the oldest, o1, as before", deniedSet(d.m))
	}
}

// Records added without the cap (a rotation's mints, a handshake's at
// activation, a pending key's at its second write) can take a peer past 7;
// the next mint through the cap brings it back to at most 7.
func TestTheNextMintBringsThePeerBackToTheBound(t *testing.T) {
	d, ps := capFix(t, 1, 1<<20)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p, now := ps[0], d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Outbox = nil
	d.m.st.Issued = nil
	for i := range 10 {
		j := fmt.Sprintf("x%d", i)
		d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: j, Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(time.Duration(10+i) * 24 * time.Hour), Handshake: i%3 == 0})
		d.m.noteSent(p, j)
	}
	d.m.noteDepositJTI(p, "x0", now)
	if n := liveOf(d.m, p, TokStanding); n != 10 {
		t.Fatalf("setup: %d live", n)
	}
	_, issued, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.m.st.Issued = append(d.m.st.Issued, issued...)
	if n := liveOf(d.m, p, TokStanding); n > MaxIssuedPerKind+SentSpared {
		t.Fatalf("%d live after a mint through the cap, want at most %d", n, MaxIssuedPerKind+SentSpared)
	}
}

// refreshFix is a desktop or agent whose pairing record ends in 24 hours
// and whose held token T ends in 50, refreshing hourly under T.
func refreshFix(t *testing.T, kind string) (*devFixture, *Peer, time.Time) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	p := d.devPeer
	p.Kind = kind
	start := d.m.now()
	sub := relayauth.EncodeKey(p.Relay.PK)
	d.m.st.Issued = []IssuedToken{
		{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(24 * time.Hour), Handshake: true},
		{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: start.Add(50 * time.Hour)},
	}
	d.m.st.Outbox = nil
	d.m.noteDepositJTI(p, "held", start)
	d.m.mu.Unlock()
	return d, p, start
}

// refreshAt sends the device's refresh under jti at at, and reports how
// many standing tokens were minted for it.
func refreshAt(t *testing.T, d *devFixture, p *Peer, jti string, at time.Time) int {
	t.Helper()
	d.m.mu.Lock()
	d.m.now = func() time.Time { return at }
	before := map[string]bool{}
	for _, x := range d.m.st.Issued {
		before[x.JTI] = true
	}
	d.m.mu.Unlock()
	if err := d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{d.refreshUnder(t, jti)}); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	n := 0
	for _, x := range d.m.st.Issued {
		if !before[x.JTI] && x.PeerID == p.ID && x.Kind == TokStanding {
			n++
		}
	}
	return n
}

// A desktop or an agent whose every refresh answer is lost still gets one
// every hour until its held token ends, as before the list: the oldest
// listed answer goes (its own refresh only), never the held token or the
// newest answer.
func TestALostAnswerDeviceGetsOneEveryHour(t *testing.T) {
	for _, kind := range []string{KindDesktop, KindAgent} {
		t.Run(kind, func(t *testing.T) {
			d, p, start := refreshFix(t, kind)
			answered := 0
			// Past the held token's end (50 hours): every answer lost, it
			// still gets one each hour, and never reaches the end without.
			for i := 1; i < 60; i++ {
				answered += min(1, refreshAt(t, d, p, "held", start.Add(time.Duration(i)*(time.Hour+time.Minute))))
			}
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			if deniedSet(d.m)["held"] {
				t.Fatal("the held token was denied")
			}
			if answered != 59 {
				t.Fatalf("%d of 59 hourly refreshes answered, want each", answered)
			}
		})
	}
}

// Answers lost at random: whenever one arrives the desktop deposits under
// it, and the vault keeps answering hourly; the token it stands on is never
// denied.
func TestRandomlyLostAnswersNeverDenyTheHeldToken(t *testing.T) {
	d, p, start := refreshFix(t, KindDesktop)
	r := rand.New(rand.NewPCG(7, 9))
	holding := "held"
	for i := 1; i < 60; i++ {
		at := start.Add(time.Duration(i) * (time.Hour + time.Minute))
		if refreshAt(t, d, p, holding, at) == 0 {
			continue
		}
		if r.IntN(3) == 0 { // this answer arrives: the desktop takes it
			d.m.mu.Lock()
			for k := len(d.m.st.Issued) - 1; k >= 0; k-- {
				if x := d.m.st.Issued[k]; x.PeerID == p.ID && x.Kind == TokStanding && !x.Handshake {
					holding = x.JTI
					break
				}
			}
			d.m.noteDepositJTI(p, holding, at)
			d.m.mu.Unlock()
		}
		d.m.mu.Lock()
		if deniedSet(d.m)[holding] {
			d.m.mu.Unlock()
			t.Fatalf("hour %d: the token the desktop stands on (%s) was denied", i, holding)
		}
		d.m.mu.Unlock()
	}
}

// The answer dropped may still be in the desktop's mailbox: it is denied,
// the newest answer stays live, and a deposit under the newest (where its
// §8.6 round goes on to) is taken and becomes the held token.
func TestADroppedAnswerLeavesTheNewestLive(t *testing.T) {
	d, p, start := refreshFix(t, KindDesktop)
	for i := 1; i < 6; i++ {
		refreshAt(t, d, p, "held", start.Add(time.Duration(i)*(time.Hour+time.Minute)))
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	den := deniedSet(d.m)
	newest := ""
	for k := len(d.m.st.Issued) - 1; k >= 0; k-- {
		if x := d.m.st.Issued[k]; x.PeerID == p.ID && x.Kind == TokStanding && !x.Handshake && !x.Denied {
			newest = x.JTI
			break
		}
	}
	if len(den) == 0 || newest == "" || den[newest] || den["held"] {
		t.Fatalf("denied %v, newest %q: want an older answer dropped, the newest and the held live", den, newest)
	}
	d.m.noteDepositJTI(p, newest, d.m.now())
	if p.DepositJTI != newest {
		t.Fatalf("held %q after a deposit under the newest %q", p.DepositJTI, newest)
	}
}

// A contact, and a phone, in the same position are unchanged: their own
// refresh with nothing else to drop is refused, and no listed token goes.
func TestTheDropIsOnlyForADesktopsOrAgentsRefresh(t *testing.T) {
	for _, kind := range []string{KindConnection, KindApp} {
		t.Run(kind, func(t *testing.T) {
			d, ps := capFix(t, 1, 1<<20)
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			p, now := ps[0], d.m.now()
			p.Kind = kind
			sub := relayauth.EncodeKey(p.Relay.PK)
			d.m.st.Outbox = nil
			d.m.st.Issued = []IssuedToken{
				{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
				{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
				{JTI: "r1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(30 * 24 * time.Hour)},
				{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(31 * 24 * time.Hour)},
			}
			d.m.noteDepositJTI(p, "held", now)
			markSent(d.m, p, "r1", "r2")
			d.m.mintStrict = true
			_, _, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
			d.m.mintStrict = false
			if err != errIssuedFull || len(deniedSet(d.m)) != 0 {
				t.Fatalf("err %v, denied %v: want refused, none denied", err, deniedSet(d.m))
			}
		})
	}
}

// The app's unlock token joins its sent list (not the pseudo peer of an
// enrollment's).
func TestAnUnlockTokenJoinsTheSentList(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.devPeer
	tok := d.m.unlockTokens(&UnlockKey{IK: p.IK}, "", d.m.now())
	c, ok := unverifiedClaims(tok)
	if tok == "" || !ok || !p.sentHolds(c.Jti) {
		t.Fatalf("unlock token %q, sent %v", c.Jti, p.Sent)
	}
}

// connection.approved brings the contact its standing and reconnect
// tokens: both join the sent list.
func TestApprovedTokensJoinTheSentList(t *testing.T) {
	f := newR29Fx(t) // connected by the members' connection.approve
	for s, d := range f.d[:2] {
		d.m.mu.Lock()
		for _, p := range d.m.st.Connections {
			kinds := map[string]bool{}
			for _, x := range p.Sent {
				kinds[x.Kind] = true
			}
			if !kinds[TokStanding] || !kinds[TokReconnect] {
				d.m.mu.Unlock()
				t.Fatalf("side %d: sent %v, want its standing and reconnect tokens", s, p.Sent)
			}
		}
		d.m.mu.Unlock()
	}
}

// The newest listed answer is never dropped by a desktop's own refresh,
// even where a newer re-mint not yet sent is the newest record.
func TestTheNewestListedAnswerIsNeverDropped(t *testing.T) {
	for _, c := range []struct {
		name   string
		unsent bool // a newest re-mint not yet sent: four protected, no room can be made
	}{{"room", false}, {"no room", true}} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			p, now := d.devPeer, d.m.now()
			p.Kind = KindDesktop
			sub := relayauth.EncodeKey(p.Relay.PK)
			d.m.st.Outbox = nil
			d.m.st.Issued = []IssuedToken{
				{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
				{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
				{JTI: "r1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(20 * 24 * time.Hour)},
				{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(21 * 24 * time.Hour)},
				{JTI: "r3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(22 * 24 * time.Hour)},
			}
			if c.unsent {
				d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: "unsent", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(23 * 24 * time.Hour)})
			}
			d.m.noteDepositJTI(p, "held", now)
			markSent(d.m, p, "r1", "r2", "r3")
			d.m.mintStrict = true
			_, _, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
			d.m.mintStrict = false
			den := deniedSet(d.m)
			if den["r3"] || den["held"] || den["pairing"] || den["unsent"] {
				t.Fatalf("denied %v (err %v): never the newest listed, the held, the newest handshake's or the newest re-mint", den, err)
			}
			if c.unsent {
				// The pairing, the held, r3 and the unsent re-mint are all
				// protected: nothing can bring it under the cap, so nothing
				// is denied and the refresh is not answered.
				if !errors.Is(err, errIssuedFull) || len(den) != 0 {
					t.Fatalf("err %v, denied %v: want refused with nothing denied", err, den)
				}
				return
			}
			if err != nil {
				t.Fatalf("the refresh was not answered: %v", err)
			}
			if !den["r1"] || !den["r2"] {
				t.Fatalf("denied %v, want r1 and r2", den)
			}
		})
	}
}

// A deposit tried again lists nothing again (§7.5): its token was listed at
// its first try, and a retry after three newer tokens were sent does not
// bring it back ahead of them.
func TestARetryDoesNotListItsTokenAgain(t *testing.T) {
	for _, fail := range []error{
		&relayclient.Error{Status: 503},                           // may have stored it
		&relayclient.Error{Status: 409, Code: CodeReplayDetected}, // an earlier copy reached it
	} {
		name := RelayCode(fail)
		if name == "" {
			name = "503"
		}
		t.Run(name, func(t *testing.T) { retryListsOnce(t, fail) })
	}
}

func retryListsOnce(t *testing.T, fail error) {
	d, ps := capFix(t, 1, 1<<20)
	p := ps[0]
	d.relay.mu.Lock()
	if d.relay.failMailbox == nil {
		d.relay.failMailbox = map[string]error{}
	}
	d.relay.failMailbox[p.Relay.Mailbox] = fail
	d.relay.mu.Unlock()
	d.m.mu.Lock()
	d.m.st.Outbox = nil
	d.m.issueTo(p, TokStanding, d.m.now())
	var a string
	for _, e := range d.m.st.Outbox {
		a = e.Carries[0]
	}
	if err := d.m.persist(context.Background(), false); err != nil {
		d.m.mu.Unlock()
		t.Fatal(err)
	}
	d.m.mu.Unlock()
	d.m.drainOutbox(context.Background()) // the first try: a is listed
	d.m.mu.Lock()
	now := d.m.now()
	if !d.m.sparedSent(p, TokStanding, now)[a] {
		d.m.mu.Unlock()
		t.Fatalf("sent %v: the first try did not list %s", p.Sent, a)
	}
	sub := relayauth.EncodeKey(p.Relay.PK)
	for i, j := range []string{"b", "c", "d"} {
		d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: j, Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(time.Duration(40+i) * 24 * time.Hour)})
	}
	markSent(d.m, p, "b", "c", "d")
	for _, e := range d.m.st.Outbox {
		e.NotBefore = time.Time{} // due again at once
	}
	d.m.mu.Unlock()
	d.m.drainOutbox(context.Background()) // the retry
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if sp := d.m.sparedSent(p, TokStanding, d.m.now()); sp[a] || !sp["b"] || !sp["c"] || !sp["d"] {
		t.Fatalf("spared %v, want b c d: a retry brought %s back", sp, a)
	}
}

// An address update made again mints the recipient's standing token again
// when the cap denied its record (§7.5): a resend never carries a token the
// peer would be refused under. A live record is carried as it is.
func TestAResentUpdateNeverCarriesADeniedToken(t *testing.T) {
	for _, denied := range []bool{true, false} {
		d := newDevFixture(t)
		d.m.mu.Lock()
		p, now := d.devPeer, d.m.now()
		p.Kind = KindDesktop
		tok := rkTok(t, rkKey(0x55), p.Relay.PK, now.Add(20*24*time.Hour), "carried")
		d.m.st.Issued = []IssuedToken{{JTI: "carried", Kind: TokStanding, Sub: relayauth.EncodeKey(p.Relay.PK),
			PeerID: p.ID, Exp: now.Add(20 * 24 * time.Hour), Denied: denied}}
		rec := &RelayRecipient{Standing: tok}
		d.m.recipientTokens(p, rec, now)
		c, _ := unverifiedClaims(rec.Standing)
		d.m.mu.Unlock()
		if denied && (rec.Standing == tok || c.Jti == "carried") {
			t.Fatalf("denied record: the update still carries %s", c.Jti)
		}
		if !denied && rec.Standing != tok {
			t.Fatalf("live record: the token was minted again (%s)", c.Jti)
		}
	}
}

// A desktop's own refresh does not drop the standing token an address
// update still out carries (§7.5, §3.4.1): a copy of it may be waiting in
// the desktop's mailbox. With it protected too, nothing makes room here.
func TestTheDropSparesTheTokenAnUpdateCarries(t *testing.T) {
	for _, ended := range []bool{false, true} {
		d := newDevFixture(t)
		d.m.mu.Lock()
		p, now := d.devPeer, d.m.now()
		p.Kind = KindDesktop
		sub := relayauth.EncodeKey(p.Relay.PK)
		d.m.st.Outbox = nil
		d.m.st.Issued = []IssuedToken{
			{JTI: "pairing", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(24 * time.Hour), Handshake: true},
			{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)},
			{JTI: "r1", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(20 * 24 * time.Hour)},
			{JTI: "r2", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(21 * 24 * time.Hour)},
			{JTI: "r3", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(22 * 24 * time.Hour)},
		}
		d.m.noteDepositJTI(p, "held", now)
		markSent(d.m, p, "r1", "r2", "r3")
		if d.m.st.Relay.Recipients == nil {
			d.m.st.Relay.Recipients = map[string]*RelayRecipient{}
		}
		d.m.st.Relay.Recipients[p.ID] = &RelayRecipient{Standing: rkTok(t, rkKey(0x55), p.Relay.PK, now.Add(20*24*time.Hour), "r1"), Ended: ended}
		d.m.mintStrict = true
		_, _, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
		d.m.mintStrict = false
		den := deniedSet(d.m)
		d.m.mu.Unlock()
		if !ended && (den["r1"] || len(den) != 0 || !errors.Is(err, errIssuedFull)) {
			t.Fatalf("update out: denied %v, err %v; want r1 kept and nothing denied", den, err)
		}
		if ended && (!den["r1"] || err != nil) {
			t.Fatalf("update ended: denied %v, err %v; want r1 dropped and the refresh answered", den, err)
		}
	}
}

// An address update to a device sent from memory (the copies' account
// full, §7.5) lists its token at once: nothing of it is stored to be
// marked later, and the update is not in the outbox.
func TestAnUpdateSentFromMemoryListsItsToken(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		m.opt.StateLimit = 1  // past the limit
		m.opt.StateCopies = 1 // and the copies' term full: a device's update goes from memory
	})
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		rec := m.st.Relay.Recipients["dev1"]
		if rec == nil {
			t.Fatal("setup: no recipient record for dev1")
		}
		for _, e := range m.st.Outbox {
			if e.PeerID == "dev1" && e.Type == peerwire.TypeRelayAddressUpdate {
				t.Fatal("setup: dev1's update was stored, not sent from memory")
			}
		}
		c, _ := unverifiedClaims(rec.Standing)
		if !m.st.Devices["dev1"].sentHolds(c.Jti) {
			t.Fatalf("sent %v, want the update's %s listed at once", m.st.Devices["dev1"].Sent, c.Jti)
		}
	})
}

// A held address update sealed later (sealHeld) is made again, and its entry
// names the tokens its new payload carries; a seal that can't happen (a
// demoted epoch) leaves the entry's tokens as they were, with its payload.
func TestAHeldUpdateSealedLaterNamesItsTokens(t *testing.T) {
	for _, demoted := range []bool{false, true} {
		fx := newRotFx(t)
		oldPK := fx.relayPK()
		var mbox string
		fx.do(func(m *Manager) {
			p := m.st.Connections["c1"]
			p.Standing.Token = rkTok(t, rkKey(0x55), oldPK, fx.clk.Add(20*24*time.Hour), "st-c1")
			p.Standing.Exp = fx.clk.Add(20 * 24 * time.Hour)
			mbox = p.Relay.Mailbox
		})
		fx.relay.mu.Lock()
		if fx.relay.failMailbox == nil {
			fx.relay.failMailbox = map[string]error{}
		}
		fx.relay.failMailbox[mbox] = &relayclient.Error{Status: 429} // held, not refused
		fx.relay.mu.Unlock()
		if err := fx.credRotate(); err != nil {
			t.Fatal(err)
		}
		fx.do(func(m *Manager) {
			p := m.st.Connections["c1"]
			var e *OutboxEntry
			for _, x := range m.st.Outbox {
				if x.PeerID == "c1" && x.Type == peerwire.TypeRelayAddressUpdate && !x.Done {
					e = x
				}
			}
			if e == nil {
				t.Fatal("setup: no update queued to c1")
			}
			// Held, as after a demotion: the plaintext kept, no payload.
			in, err := fx.conn.ep.Open(mustParse(t, e.Payload))
			if err != nil {
				t.Fatal(err)
			}
			in.Seq, in.Features = 0, nil // as reholdOpened holds it
			held, err := in.Marshal(envelope.ModeSealed)
			if err != nil {
				t.Fatal(err)
			}
			before := slices.Clone(e.Carries)
			e.Held, e.Payload = held, nil
			m.st.Relay.Recipients["c1"].Standing = "not-a-token" // made again: new tokens
			if demoted {
				id := m.sessions["c1"].Current().ID()
				if meta := p.epochMeta(id[:]); meta != nil {
					meta.Demoted = true
				} else {
					p.Epochs = append(p.Epochs, EpochMeta{ID: slices.Clone(id[:]), Demoted: true})
				}
			}
			m.sealHeld(p)
			if demoted {
				if e.Held == nil || !slices.Equal(e.Carries, before) {
					t.Fatalf("demoted: held %v, carries %v, was %v; want both unchanged", e.Held != nil, e.Carries, before)
				}
				return
			}
			if e.Held != nil {
				t.Fatal("setup: not sealed")
			}
			out, err := fx.conn.ep.Open(mustParse(t, e.Payload))
			if err != nil {
				t.Fatal(err)
			}
			u, err := peerwire.ParseAddressUpdate(out.Body)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, tok := range []string{u.Token, u.ReconnectToken} {
				c, _ := unverifiedClaims(tok)
				got = append(got, c.Jti)
			}
			if !slices.Equal(e.Carries, got) || slices.Equal(got, before) {
				t.Fatalf("carries %v, the new payload carries %v (before %v)", e.Carries, got, before)
			}
		})
	}
}

// The guards of a desktop's own refresh drop (§7.5), one case each: the
// newest handshake's token, an open handshake's and the newest re-mint are
// never dropped even when listed; the oldest droppable goes first; and no
// other mint drops a listed token.
func TestTheRefreshDropsGuards(t *testing.T) {
	type rec struct {
		jti       string
		days      int
		handshake bool
	}
	for _, c := range []struct {
		name    string
		recs    []rec
		listed  []string
		open    string // a token of an open handshake
		strict  bool
		denied  []string // exactly these
		refused bool
	}{
		{name: "newest handshake's", recs: []rec{{"pairing", 1, true}, {"x", 5, true}, {"y1", 20, false}, {"y2", 21, false}},
			listed: []string{"x", "y1", "y2"}, strict: true, denied: []string{"pairing", "y1"}},
		{name: "open handshake's", recs: []rec{{"pairing", 1, true}, {"x", 5, false}, {"y1", 20, false}, {"y2", 21, false}},
			listed: []string{"x", "y1", "y2"}, open: "x", strict: true, refused: true},
		{name: "newest re-mint", recs: []rec{{"pairing", 1, true}, {"x", 30, false}, {"y1", 20, false}, {"y2", 21, false}},
			listed: []string{"x", "y1", "y2"}, strict: true, refused: true},
		{name: "oldest first", recs: []rec{{"y1", 20, false}, {"y2", 21, false}, {"y3", 22, false}},
			listed: []string{"y1", "y2", "y3"}, strict: true, denied: []string{"y1"}},
		{name: "not on other mints", recs: []rec{{"pairing", 1, true}, {"y1", 20, false}, {"y2", 21, false}, {"y3", 22, false}},
			listed: []string{"y1", "y2", "y3"}, strict: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			p, now := d.devPeer, d.m.now()
			p.Kind = KindDesktop
			sub := relayauth.EncodeKey(p.Relay.PK)
			d.m.st.Outbox, d.m.st.Outgoing, d.m.st.Awaiting = nil, nil, nil
			d.m.st.Issued = []IssuedToken{{JTI: "held", Kind: TokStanding, Sub: sub, PeerID: p.ID, Exp: now.Add(48 * time.Hour)}}
			for _, r := range c.recs {
				d.m.st.Issued = append(d.m.st.Issued, IssuedToken{JTI: r.jti, Kind: TokStanding, Sub: sub, PeerID: p.ID,
					Exp: now.Add(time.Duration(r.days) * 24 * time.Hour), Handshake: r.handshake})
			}
			d.m.noteDepositJTI(p, "held", now)
			markSent(d.m, p, c.listed...)
			if c.open != "" {
				d.m.st.Outgoing = map[string]*OutgoingHS{"og": {Issued: []IssuedToken{{JTI: c.open, Kind: TokStanding, PeerID: p.ID}}}}
			}
			d.m.mintStrict = c.strict
			_, _, err := d.m.mint(p, TokStanding, 30*24*time.Hour, nil, now, nil)
			d.m.mintStrict = false
			den := deniedSet(d.m)
			if c.refused != errors.Is(err, errIssuedFull) || (!c.refused && err != nil) {
				t.Fatalf("err %v, want refused %v", err, c.refused)
			}
			want := map[string]bool{}
			for _, j := range c.denied {
				want[j] = true
			}
			if len(den) != len(want) {
				t.Fatalf("denied %v, want %v", den, c.denied)
			}
			for j := range want {
				if !den[j] {
					t.Fatalf("denied %v, want %v", den, c.denied)
				}
			}
		})
	}
}
