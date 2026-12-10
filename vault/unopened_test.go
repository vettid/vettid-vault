package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// rf2 is ikl (the vault is P, the fixture's peer Q) with an epoch the vault
// never held, under which Q's deposits cannot be opened.
type rf2 struct {
	*ikl
	foreign *handshake.Epoch
	seq     int
}

func newRF2(t *testing.T, kind string) *rf2 {
	t.Helper()
	return &rf2{ikl: newIKL(t, kind), foreign: newIKL(t, "").cur}
}

// mbCollector reports the vault mailbox each message came from.
type mbCollector struct {
	fakeCollector
	mb map[string]string
}

func (c *mbCollector) mailboxOf(id string) string { return c.mb[id] }

// drop delivers a session-mode deposit of Q's that the vault cannot open,
// on the standing token it issued to Q, deposited at dep and collected from
// mailbox mb ("" for the vault's current one). It returns its msg_id.
func (f *rf2) drop(dep time.Time, mb string) string {
	f.t.Helper()
	return f.dropOn(dep, mb, f.stJTI)
}

func (f *rf2) dropOn(dep time.Time, mb, jti string) string {
	f.t.Helper()
	f.seq++
	id := fmt.Sprintf("dep-%04d", f.seq)
	in, _ := envelope.NewULID(f.now())
	raw, err := f.foreign.Seal(&envelope.Inner{ID: in, Type: "message.deliver", TS: f.now(), Body: []byte(`{}`)})
	if err != nil {
		f.t.Fatal(err)
	}
	c := &mbCollector{mb: map[string]string{id: mb}}
	_ = f.d.m.ProcessBatch(context.Background(), c, []Message{{MsgID: id, DepositedAt: dep.UTC().Format(time.RFC3339Nano),
		Sender: relayauth.EncodeKey(f.n.addr.PK), JTI: jti, Payload: raw}})
	return id
}

// evidence is Q sending under its current epoch (a message that sets the
// received flag).
func (f *rf2) evidence() {
	f.t.Helper()
	f.off += time.Second
	f.sendUnder(f.cur, "x.test", f.now())
}

type rf2Notice struct {
	mailbox string
	ids     []string
}

// notices takes the vault's relay.deposit.unopened deposits to Q, opened
// under Q's current epoch.
func (f *rf2) notices() []rf2Notice {
	f.t.Helper()
	var kr handshake.Keyring
	kr.Activate(f.cur, f.now())
	var out []rf2Notice
	for {
		var got *envelope.Inner
		raw := f.takeFor(func(env *envelope.Envelope) bool {
			in, _, err := kr.Open(env, f.now())
			if err == nil && in.Type == unopenedType {
				got = in
				return true
			}
			return false
		})
		if raw == nil {
			return out
		}
		o, err := strictjson.ParseObject(got.Body)
		if err != nil {
			f.t.Fatal(err)
		}
		mb, err := o.String("mailbox")
		if err != nil {
			f.t.Fatal(err)
		}
		arr, err := o.Array("msg_ids")
		if err != nil {
			f.t.Fatal(err)
		}
		n := rf2Notice{mailbox: mb}
		for _, a := range arr {
			n.ids = append(n.ids, string(a[1:len(a)-1]))
		}
		out = append(out, n)
	}
}

func (f *rf2) unopened() Unopened {
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	if f.p.Unopened == nil {
		return Unopened{}
	}
	return *f.p.Unopened
}

func msgIDsOf(l []UnopenedID) []string {
	var out []string
	for _, o := range l {
		out = append(out, o.MsgID)
	}
	return out
}

// A deposit the vault drops unknown_kid on the standing token it issued to
// the peer is owed; once the peer has sent under the current epoch after
// that drop, the vault tells it, once, with the mailbox it came from.
func TestUnopenedOwedThenTold(t *testing.T) {
	f := newRF2(t, "")
	mb := f.d.m.st.Relay.Mailbox
	dep := f.now().Add(-time.Hour)
	id := f.drop(dep, "")
	if rf1Audits(f.d.m, "unknown_kid") != 1 {
		t.Fatal("not dropped unknown_kid")
	}
	u := f.unopened()
	if !slices.Equal(msgIDsOf(u.Owed), []string{id}) || u.Owed[0].Mailbox != mb || !u.Owed[0].At.Equal(dep.UTC()) {
		t.Fatalf("not owed: %+v", u.Owed)
	}
	if n := f.notices(); len(n) != 0 {
		t.Fatal("told before any evidence that the peer sends under the current epoch")
	}
	f.evidence()
	n := f.notices()
	if len(n) != 1 || n[0].mailbox != mb || !slices.Equal(n[0].ids, []string{id}) {
		t.Fatalf("notices: %+v", n)
	}
	u = f.unopened()
	if len(u.Owed) != 0 || !slices.Equal(msgIDsOf(u.Told), []string{id}) || len(u.Window) != 1 || rf1Audits(f.d.m, "unopened_told") != 1 {
		t.Fatalf("after the notice: %+v", u)
	}
	f.evidence()
	if len(f.notices()) != 0 {
		t.Fatal("told twice")
	}
}

// A drop after the evidence makes the epoch ineligible again until the
// peer sends under it after that drop.
func TestUnopenedEvidenceMustFollowTheNewestDrop(t *testing.T) {
	f := newRF2(t, "")
	f.evidence()
	a := f.drop(f.now(), "")
	if len(f.notices()) != 0 {
		t.Fatal("told on evidence older than the drop")
	}
	f.evidence()
	if n := f.notices(); len(n) != 1 || !slices.Equal(n[0].ids, []string{a}) {
		t.Fatalf("first: %+v", n)
	}
	b := f.drop(f.now(), "")
	if len(f.notices()) != 0 {
		t.Fatal("told on evidence older than the second drop")
	}
	f.evidence()
	if n := f.notices(); len(n) != 1 || !slices.Equal(n[0].ids, []string{b}) {
		t.Fatalf("second: %+v", n)
	}
}

// Nothing is owed for a deposit on another token, toward a service, or
// while the connection is suspended; the same deposit is owed once.
func TestUnopenedOnlyWhatIsOwed(t *testing.T) {
	t.Run("other token", func(t *testing.T) {
		f := newRF2(t, "")
		f.dropOn(f.now(), "", f.jtiOf(f.mint(), f.n.addr.PK)) // a jti the vault never issued
		if u := f.unopened(); len(u.Owed) != 0 {
			t.Fatalf("owed: %+v", u.Owed)
		}
	})
	t.Run("service", func(t *testing.T) {
		f := newRF2(t, "service")
		f.drop(f.now(), "")
		if u := f.unopened(); len(u.Owed) != 0 {
			t.Fatalf("owed toward a service: %+v", u.Owed)
		}
	})
	t.Run("suspended", func(t *testing.T) {
		f := newRF2(t, "")
		f.d.m.mu.Lock()
		f.p.Fork = &ForkSuspension{}
		f.d.m.mu.Unlock()
		f.drop(f.now(), "")
		if u := f.unopened(); len(u.Owed) != 0 {
			t.Fatalf("owed while suspended: %+v", u.Owed)
		}
	})
	t.Run("once", func(t *testing.T) {
		f := newRF2(t, "")
		id := f.drop(f.now(), "")
		f.d.m.mu.Lock()
		m := f.d.m
		m.msgID, m.msgJTI, m.relayAt = id, f.stJTI, f.now()
		m.oweUnopened(f.p, f.n.addr.PK, f.now())
		m.msgID, m.msgJTI = "", ""
		f.d.m.mu.Unlock()
		if u := f.unopened(); len(u.Owed) != 1 {
			t.Fatalf("owed %d times", len(u.Owed))
		}
	})
}

// At most 64 ids in a notice, one mailbox per notice, oldest first.
func TestUnopenedNoticeSize(t *testing.T) {
	f := newRF2(t, "")
	var want []string
	for i := 0; i < UnopenedNoticeIDs+1; i++ {
		want = append(want, f.drop(f.now(), ""))
	}
	other := f.drop(f.now(), "mb-old")
	f.evidence()
	n := f.notices()
	if len(n) != 3 {
		t.Fatalf("%d notices", len(n))
	}
	slices.SortFunc(n, func(a, b rf2Notice) int { return len(b.ids) - len(a.ids) })
	if !slices.Equal(n[0].ids, want[:UnopenedNoticeIDs]) || n[0].mailbox != f.d.m.st.Relay.Mailbox {
		t.Fatalf("first notice: %d ids", len(n[0].ids))
	}
	got := []string{n[1].ids[0], n[2].ids[0]}
	slices.Sort(got)
	if len(n[1].ids) != 1 || len(n[2].ids) != 1 || !slices.Equal(got, []string{want[UnopenedNoticeIDs], other}) {
		t.Fatalf("the rest: %+v %+v", n[1], n[2])
	}
}

// At most 8 notices admitted in any 24 hours; a slot that frees lets the
// next one go at housekeeping.
func TestUnopenedWindow(t *testing.T) {
	f := newRF2(t, "")
	for i := 0; i < UnopenedPerWindow; i++ {
		f.drop(f.now(), "")
		f.evidence()
		if len(f.notices()) != 1 {
			t.Fatalf("notice %d not sent", i+1)
		}
	}
	last := f.drop(f.now(), "")
	f.evidence()
	if len(f.notices()) != 0 {
		t.Fatal("a ninth notice in 24 hours")
	}
	f.off += UnopenedWindow
	f.housekeep(true)
	f.d.m.mu.Lock()
	f.d.m.flushThenDrain(context.Background())
	f.d.m.mu.Unlock()
	if n := f.notices(); len(n) != 1 || !slices.Equal(n[0].ids, []string{last}) {
		t.Fatalf("after the window: %+v", n)
	}
}

// Not told while the vault's own reconnect is open or the connection is
// stale; told when that ends (at housekeeping).
func TestUnopenedWaitsForReconnectAndStale(t *testing.T) {
	f := newRF2(t, "")
	f.drop(f.now(), "")
	f.d.m.mu.Lock()
	f.p.State = PeerStale
	f.d.m.mu.Unlock()
	f.evidence()
	if len(f.notices()) != 0 || len(f.unopened().Window) != 0 {
		t.Fatal("told, or a slot spent, while stale")
	}
	f.d.m.mu.Lock()
	f.p.State = PeerActive
	f.d.m.mu.Unlock()
	f.housekeep(true)
	f.d.m.mu.Lock()
	f.d.m.flushThenDrain(context.Background())
	f.d.m.mu.Unlock()
	if len(f.notices()) != 1 {
		t.Fatal("not told once active again")
	}
}

// A queued notice whose epoch is no longer current at its first deposit is
// dropped unsent: its ids go back to owed and its slot is not refunded.
func TestUnopenedNoticeDroppedAtAKeyChange(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	f.evidence()
	f.notices() // the first notice, told
	f.d.m.mu.Lock()
	f.p.Unopened.Told = nil
	f.p.Unopened.Drops++ // ineligible until queued below
	f.p.Unopened.Owed = []UnopenedID{{Mailbox: f.d.m.st.Relay.Mailbox, MsgID: id, At: f.now(), Drop: f.p.Unopened.Drops}}
	f.d.m.mu.Unlock()
	// Q reconnects; the notice is queued after the vault's hs.resp and
	// before Q's hs.fin, so that the epoch changes before its first deposit.
	f.off += time.Hour
	ini := f.initiate(f.p.LastEpochID, f.now(), nil)
	f.deliver(ini.Envelope(), "")
	res := f.respOf(ini)
	f.d.m.mu.Lock()
	if !f.d.m.queueUnopened(f.p, f.now()) {
		t.Fatal("not queued")
	}
	f.d.m.mu.Unlock()
	f.deliver(res.Fin, f.stJTI)
	f.dropConfirm(res.Epoch)
	if len(f.notices()) != 0 {
		t.Fatal("a notice deposited under an epoch no longer current")
	}
	u := f.unopened()
	if !slices.Equal(msgIDsOf(u.Owed), []string{id}) || len(u.Told) != 0 || len(u.Window) != 2 || rf1Audits(f.d.m, "unopened_unsent") != 1 {
		t.Fatalf("after the drop: %+v", u)
	}
	f.evidence()
	if n := f.notices(); len(n) != 1 || !slices.Equal(n[0].ids, []string{id}) {
		t.Fatalf("not told under the new epoch: %+v", n)
	}
}

// Owed ids end 58 days after their deposited_at, untold; told ids after
// 16 days; at most 2,000 owed, the oldest dropped.
func TestUnopenedBounds(t *testing.T) {
	f := newRF2(t, "")
	old := f.drop(f.now().Add(-UnopenedOwedFor+time.Minute), "")
	fresh := f.drop(f.now(), "")
	f.off += 2 * time.Minute
	f.housekeep(true)
	if u := f.unopened(); !slices.Equal(msgIDsOf(u.Owed), []string{fresh}) || rf1Audits(f.d.m, "unopened_untold") != 1 {
		t.Fatalf("owed: %v", msgIDsOf(u.Owed))
	}
	f.evidence()
	f.notices()
	f.off += UnopenedToldFor
	f.housekeep(true)
	if u := f.unopened(); len(u.Told) != 0 || len(u.Window) != 0 {
		t.Fatalf("told kept: %+v", u)
	}
	_ = old
	f.d.m.mu.Lock()
	u := f.p.Unopened
	u.Drops++ // after the evidence: not told meanwhile
	for i := 0; i < UnopenedOwedMax; i++ {
		u.Owed = append(u.Owed, UnopenedID{Mailbox: "mb", MsgID: fmt.Sprintf("x-%d", i), At: f.now(), Drop: u.Drops})
	}
	f.d.m.mu.Unlock()
	last := f.drop(f.now(), "")
	if u := f.unopened(); len(u.Owed) != UnopenedOwedMax || u.Owed[0].MsgID != "x-1" || u.Owed[len(u.Owed)-1].MsgID != last {
		t.Fatalf("cap: %d, first %s", len(u.Owed), u.Owed[0].MsgID)
	}
}

// Not queued while the vault's own reconnect with the peer is pending: no
// slot is spent, the ids stay owed.
func TestUnopenedWaitsForOwnReconnect(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	f.d.m.mu.Lock()
	f.p.Pending = &PendingEpoch{ID: []byte("a pending one..."), Purpose: handshake.PurposeReconnect}
	f.d.m.judgeUnopened(f.p, f.now())
	f.p.Unopened.Evid, f.p.Unopened.EvidDrops = f.d.m.currentEpochID(f.p), f.p.Unopened.Drops // eligible
	f.d.m.judgeUnopened(f.p, f.now())
	u := *f.p.Unopened
	f.d.m.mu.Unlock()
	if len(u.Window) != 0 || !slices.Equal(msgIDsOf(u.Owed), []string{id}) {
		t.Fatalf("queued during the vault's own reconnect: %+v", u)
	}
}

// An id already told is not owed again (a redelivery past the relay
// msg_id dedupe).
func TestUnopenedToldNotOwedAgain(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	f.evidence()
	f.notices()
	f.d.m.mu.Lock()
	m := f.d.m
	m.msgID, m.msgJTI, m.relayAt = id, f.stJTI, f.now()
	m.oweUnopened(f.p, f.n.addr.PK, f.now())
	m.msgID, m.msgJTI = "", ""
	u := *f.p.Unopened
	f.d.m.mu.Unlock()
	if len(u.Owed) != 0 {
		t.Fatal("a told id was owed again")
	}
}

// A notice already tried (it may have reached the relay) is not sealed
// again at a key change: its bytes stay as they are.
func TestUnopenedNoticeNotResealed(t *testing.T) {
	f := newRF2(t, "")
	f.drop(f.now(), "")
	m := f.d.m
	m.mu.Lock()
	f.p.Unopened.Evid, f.p.Unopened.EvidDrops = m.currentEpochID(f.p), f.p.Unopened.Drops
	f.p.Unopened.Drops++ // not judged by the batches below
	f.p.Unopened.Owed[0].Drop = f.p.Unopened.Drops
	if !m.queueUnopened(f.p, f.now()) {
		t.Fatal("not queued")
	}
	var e *OutboxEntry
	for _, x := range m.st.Outbox {
		if x.Unopened != nil {
			e = x
		}
	}
	e.Tried = true
	before := append([]byte(nil), e.Payload...)
	m.resealAtKeyChange(f.p, m.sessions[f.p.ID])
	m.mu.Unlock()
	if e.Held != nil || !bytes.Equal(e.Payload, before) {
		t.Fatal("a queued notice was held or sealed again at a key change")
	}
}

// A deposit whose collect sender §3.4.1 Table A refuses (not the peer's
// current relay key, nor an earlier one before its cut-off) is not owed;
// one from an earlier key before its cut-off is.
func TestUnopenedTableAOnTheSender(t *testing.T) {
	for _, c := range []struct {
		name string
		cut  time.Duration // the cut-off, from the deposit
		owed bool
	}{
		{"earlier key after its cut-off", -time.Hour, false},
		{"earlier key before its cut-off", time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newRF2(t, "")
			earlier := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x7e}, 32)).Public().(ed25519.PublicKey)
			f.d.m.mu.Lock()
			f.d.m.opt.RelayKeyRotation = true
			f.p.EarlierRelays = append(f.p.EarlierRelays, EarlierRelay{Relay: PeerRelay{PK: earlier},
				CutAt: f.now().Add(c.cut), CutMailbox: "another mailbox"})
			// A standing token the vault issued to the earlier key (it stays
			// earlier while one can deposit).
			f.d.m.st.Issued = append(f.d.m.st.Issued, IssuedToken{JTI: "st-earlier", Kind: TokStanding,
				Sub: relayauth.EncodeKey(earlier), PeerID: f.p.ID, Exp: f.now().Add(24 * time.Hour)})
			f.d.m.mu.Unlock()
			in, _ := envelope.NewULID(f.now())
			raw, err := f.foreign.Seal(&envelope.Inner{ID: in, Type: "message.deliver", TS: f.now(), Body: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			_ = f.d.m.ProcessBatch(context.Background(), &mbCollector{mb: map[string]string{}}, []Message{{MsgID: "dep-earlier",
				DepositedAt: f.now().UTC().Format(time.RFC3339Nano), Sender: relayauth.EncodeKey(earlier), JTI: "st-earlier", Payload: raw}})
			if u := f.unopened(); (len(u.Owed) == 1) != c.owed {
				var ev []string
				for _, a := range f.d.m.st.Audit {
					ev = append(ev, a.Event)
				}
				t.Fatalf("owed: %v told %v, want owed %v; audits %v; unopened %+v", msgIDsOf(u.Owed), msgIDsOf(u.Told), c.owed, ev, f.p.Unopened)
			}
		})
	}
}

// The check before a notice's first deposit drops it while the vault's own
// reconnect with the peer is open or pending (not only at a key change):
// its ids go back to owed.
func TestUnopenedUnsentDuringOwnReconnect(t *testing.T) {
	f := newRF2(t, "")
	id := f.drop(f.now(), "")
	f.d.m.mu.Lock()
	defer f.d.m.mu.Unlock()
	f.p.Unopened.Evid, f.p.Unopened.EvidDrops = f.d.m.currentEpochID(f.p), f.p.Unopened.Drops // eligible
	if !f.d.m.queueUnopened(f.p, f.now()) {
		t.Fatal("setup: not queued")
	}
	var e *OutboxEntry
	for _, o := range f.d.m.st.Outbox {
		if !o.Done && o.PeerID == f.p.ID && o.Unopened != nil {
			e = o
		}
	}
	if e == nil {
		t.Fatal("setup: no queued notice")
	}
	f.p.Pending = &PendingEpoch{ID: []byte("a pending one..."), Purpose: handshake.PurposeReconnect}
	if !f.d.m.unopenedUnsent(f.p, e, f.now()) || !e.Done {
		t.Fatal("deposited while the vault's own reconnect was pending")
	}
	if !slices.Equal(msgIDsOf(f.p.Unopened.Owed), []string{id}) {
		t.Fatalf("ids not owed again: %v", msgIDsOf(f.p.Unopened.Owed))
	}
}
