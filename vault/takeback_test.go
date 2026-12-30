package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// tbSink stands in for the grants and location features (§8.4): data.revoked
// and location.stopped are withdrawals that match what it holds; ids in
// known match nothing but are known (no mark); data.shared stores a grant
// unless a mark took it back first.
type tbSink struct {
	held, known map[string]bool
	stored      map[string]int
	taken       int
}

func newTBSink() *tbSink {
	return &tbSink{held: map[string]bool{}, known: map[string]bool{}, stored: map[string]int{}}
}
func (*tbSink) Name() string { return "tbsink" }
func (*tbSink) Types() []TypeSpec {
	return []TypeSpec{{Type: "data.revoked", From: []string{KindConnection}}, {Type: "location.stopped", From: []string{KindConnection}},
		{Type: "data.shared", From: []string{KindConnection}}}
}
func (*tbSink) Load(json.RawMessage) error     { return nil }
func (*tbSink) Save() (json.RawMessage, error) { return json.RawMessage(`{}`), nil }
func tbID(body []byte) string {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return ""
	}
	id, _ := o.String("id")
	return id
}
func (r *tbSink) Withdraws(_ *Session, typ string, body []byte) (string, bool, bool) {
	if typ != "data.revoked" && typ != "location.stopped" {
		return "", false, false
	}
	id := tbID(body)
	if r.held[id] {
		return "", true, true
	}
	if r.known[id] {
		return "", true, false
	}
	return id, true, false
}
func (r *tbSink) Handle(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	id := tbID(in.Body)
	switch in.Type {
	case "data.shared":
		if s.TakenBack("data.revoked", id) {
			r.taken++
			return nil, nil
		}
		r.stored[id]++
	default:
		delete(r.held, id)
	}
	return nil, nil
}

func tbFixture(t *testing.T) (*devFixture, *tdev, *tbSink) {
	t.Helper()
	d := newDevFixture(t)
	td := d.asConnection(t, "c1", 0x7a)
	rs := newTBSink()
	d.m.mu.Lock()
	d.m.addFeature(rs)
	d.m.mu.Unlock()
	return d, td, rs
}

func (d *devFixture) tbSend(t *testing.T, td *tdev, typ, id string) {
	t.Helper()
	d.m.mu.Lock()
	delete(d.m.buckets, td.peer.ID) // the rate is not what these test
	d.m.mu.Unlock()
	if err := d.batch([]Message{d.connMsg(t, td, typ, `{"id":"`+id+`"}`)}); err != nil {
		t.Fatal(err)
	}
}

func (d *devFixture) tbMarks(id string) []TakenBackMark {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	return append([]TakenBackMark(nil), d.m.st.Connections[id].TakenBack...)
}

func (d *devFixture) tbAudits(event string) int {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	n := 0
	for _, a := range d.m.st.Audit {
		if a.Event == event {
			n++
		}
	}
	return n
}

// VAULT-MESSAGING §8.4 (0.101.10): a take-back of an id the vault does not
// know leaves a mark, and what it names arrives already taken back: not
// stored, audited drop.taken_back once; a later copy of it is not stored
// either (the mark stays), and is not audited again. Another id is stored.
func TestTakeBackBeforeItsTarget(t *testing.T) {
	d, td, rs := tbFixture(t)
	d.tbSend(t, td, "data.revoked", tbU("g1"))
	if ks := d.tbMarks("c1"); len(ks) != 1 || ks[0].Type != "data.revoked" || ks[0].Ref != tbU("g1") || ks[0].Used {
		t.Fatalf("marks: %+v", ks)
	}
	d.tbSend(t, td, "data.shared", tbU("g1"))
	d.tbSend(t, td, "data.shared", tbU("g1")) // another copy (a new inner id)
	d.tbSend(t, td, "data.shared", tbU("g2"))
	if rs.stored[tbU("g1")] != 0 || rs.taken != 2 || rs.stored[tbU("g2")] != 1 {
		t.Fatalf("stored %v, taken %d", rs.stored, rs.taken)
	}
	if n := d.tbAudits("taken_back"); n != 1 {
		t.Fatalf("drop.taken_back audited %d times, want once", n)
	}
	if ks := d.tbMarks("c1"); len(ks) != 1 || !ks[0].Used {
		t.Fatalf("the mark after it worked: %+v", ks)
	}
}

// §8.4: no mark for an id the vault knows (open or ended), nor for one that
// matches (it is a withdrawal that works); the same unknown id twice is
// one mark.
func TestTakeBackKnownLeavesNoMark(t *testing.T) {
	d, td, rs := tbFixture(t)
	rs.held[tbU("live")], rs.known[tbU("ended")] = true, true
	d.tbSend(t, td, "data.revoked", tbU("live"))
	d.tbSend(t, td, "data.revoked", tbU("ended"))
	if ks := d.tbMarks("c1"); len(ks) != 0 {
		t.Fatalf("marks for known ids: %+v", ks)
	}
	d.tbSend(t, td, "data.revoked", tbU("new"))
	d.tbSend(t, td, "data.revoked", tbU("new"))
	d.tbSend(t, td, "data.revoked", "not-a-ulid") // leaves no mark
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("the same take-back twice: %+v", ks)
	}
}

// §8.4: at most 32 marks a contact for each type; a 33rd drops that type's
// oldest, audited drop.taken_back_mark (thinned); another type's marks stay.
func TestTakeBackMarksPerType(t *testing.T) {
	d, td, rs := tbFixture(t)
	d.tbSend(t, td, "data.revoked", tbU("grant"))
	for i := 0; i < 40; i++ {
		d.tbSend(t, td, "location.stopped", tbU(fmt.Sprintf("s%02d", i)))
	}
	ks := d.tbMarks("c1")
	n, grant := 0, false
	for _, k := range ks {
		switch k.Type {
		case "location.stopped":
			n++
		case "data.revoked":
			grant = k.Ref == tbU("grant")
		}
	}
	if n != TakenBackMax || !grant {
		t.Fatalf("%d location marks (want %d), grant's mark kept %v", n, TakenBackMax, grant)
	}
	if ks[len(ks)-1].Ref != tbU("s39") {
		t.Fatalf("newest last: %+v", ks[len(ks)-1])
	}
	for _, k := range ks {
		if k.Ref == tbU("s07") {
			t.Fatal("an oldest mark kept past the bound")
		}
	}
	// 8 drops, audited thinned: the 1st, 4th and 8th.
	if a := d.tbAudits("taken_back_mark"); a != 3 {
		t.Fatalf("drop.taken_back_mark audited %d times, want 3 of 8 (thinned)", a)
	}
	d.tbSend(t, td, "data.shared", tbU("grant"))
	if rs.stored[tbU("grant")] != 0 {
		t.Fatal("the grant's mark lost to location traffic")
	}
}

// §8.4: a mark lives as long as what it names can still come alive, with
// the 13 minutes' margin: 16 days 13 min; a challenge 24 h 13 min; an
// offer 14 min 30 s. Past it, nothing is
// taken back, and the next mark prunes it.
func TestTakeBackMarkLives(t *testing.T) {
	for typ, want := range map[string]time.Duration{"data.revoked": 16*24*time.Hour + 13*time.Minute, "location.stopped": 16*24*time.Hour + 13*time.Minute,
		"intro.closed": 16*24*time.Hour + 13*time.Minute, "connection.authenticate.withdraw": 24*time.Hour + 13*time.Minute,
		"call.end": 14*time.Minute + 30*time.Second} {
		if got := TakenBackFor(typ); got != want {
			t.Errorf("%s lives %v, want %v", typ, got, want)
		}
	}
	d, _, _ := tbFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	h := managerHost{d.m}
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	d.m.markTakenBack(p, "call.end", tbU("call1"), t0)
	d.m.markTakenBack(p, "data.revoked", tbU("g1"), t0)
	if !h.TakenBack("c1", "call.end", tbU("call1"), t0.Add(14*time.Minute+29*time.Second)) {
		t.Error("an offer's mark gone before 14 min 30 s")
	}
	if h.TakenBack("c1", "call.end", tbU("call1"), t0.Add(14*time.Minute+30*time.Second)) {
		t.Error("an offer's mark past 14 min 30 s")
	}
	g := 16*24*time.Hour + 13*time.Minute
	if !h.TakenBack("c1", "data.revoked", tbU("g1"), t0.Add(g-time.Second)) || h.TakenBack("c1", "data.revoked", tbU("g1"), t0.Add(g)) {
		t.Error("a grant's mark does not live 16 days 13 min")
	}
	if h.TakenBack("c1", "location.stopped", tbU("g1"), t0) {
		t.Error("a mark of one type took back another's")
	}
	d.m.markTakenBack(p, "data.revoked", tbU("g2"), t0.Add(15*time.Minute))
	if len(p.TakenBack) != 2 {
		t.Fatalf("the offer's mark not pruned: %+v", p.TakenBack)
	}
}

// §8.4: the marks are in the vault's state: they hold across a lock.
func TestTakeBackMarkAcrossALock(t *testing.T) {
	d, td, _ := tbFixture(t)
	d.tbSend(t, td, "data.revoked", tbU("g1"))
	d.m.mu.Lock()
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
	if !(managerHost{m}).TakenBack("c1", "data.revoked", tbU("g1"), m.now()) {
		t.Fatalf("the mark lost at a lock: %+v", m.st.Connections["c1"].TakenBack)
	}
}

// §8.4, §7.5 "keep": a mark is admitted as a keep request's mark is: past
// the quarter and the limit in the reserves while they have room; past the
// reserves none is left.
func TestTakeBackMarkRoom(t *testing.T) {
	d, td, _ := tbFixture(t)
	d.m.mu.Lock()
	d.m.opt.StateLimit = 1 << 20
	d.m.size = stateSize{used: 1<<20 + 1, conn: map[string]int{"c1": (1 << 20) / 4}}
	d.m.mu.Unlock()
	d.tbSend(t, td, "data.revoked", tbU("in-reserve"))
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("past the limit, within the reserves: %+v", ks)
	}
	d.m.mu.Lock()
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
	d.m.mu.Unlock()
	d.tbSend(t, td, "data.revoked", tbU("past-reserve"))
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("past the reserves a mark was left: %+v", ks)
	}
	// With the type's 32 held, a new mark replaces the oldest and grows
	// nothing: it is left even past the reserves.
	d.m.mu.Lock()
	p := d.m.st.Connections["c1"]
	for i := len(p.TakenBack); i < TakenBackMax; i++ {
		p.TakenBack = append(p.TakenBack, TakenBackMark{Type: "data.revoked", Ref: tbU(fmt.Sprintf("full%02d", i)), At: d.m.now()})
	}
	// The sends before may have counted the state again: past the reserves
	// once more, so the replacing mark has no room.
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
	d.m.mu.Unlock()
	d.tbSend(t, td, "data.revoked", tbU("replaces"))
	ks := d.tbMarks("c1")
	if len(ks) != TakenBackMax || ks[len(ks)-1].Ref != tbU("replaces") || ks[0].Ref == tbU("in-reserve") {
		t.Fatalf("a mark replacing the oldest was not left past the reserves: %d, newest %+v", len(ks), ks[len(ks)-1])
	}
}

// §8.4: marks past their life go in the vault's regular cleanup, not only
// when their contact leaves another.
func TestTakeBackMarksPrunedInCleanup(t *testing.T) {
	d, _, _ := tbFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	at := d.m.now().Add(-TakenBackFor("call.end") - time.Second)
	p.TakenBack = []TakenBackMark{{Type: "call.end", Ref: tbU("old"), At: at}, {Type: "data.revoked", Ref: tbU("young"), At: at}}
	d.m.dirty = false
	d.m.pruneTakenBackAll(d.m.now())
	if len(p.TakenBack) != 1 || p.TakenBack[0].Ref != tbU("young") || !d.m.dirty {
		t.Fatalf("after the cleanup: %+v (written %v)", p.TakenBack, d.m.dirty)
	}
}

// §8.4: the vault's regular cleanup (every batch) drops marks past their
// life and keeps the others.
func TestTakeBackMarksDroppedByHousekeeping(t *testing.T) {
	d, _, _ := tbFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	now := d.m.now()
	p.TakenBack = []TakenBackMark{
		{Type: "call.end", Ref: tbU("hk-old"), At: now.Add(-TakenBackFor("call.end") - time.Second)},
		{Type: "data.revoked", Ref: tbU("hk-old2"), At: now.Add(-TakenBackFor("data.revoked") - time.Second)},
		{Type: "data.revoked", Ref: tbU("hk-young"), At: now.Add(-TakenBackFor("call.end") - time.Second)},
	}
	d.m.housekeeping(now)
	if len(p.TakenBack) != 1 || p.TakenBack[0].Ref != tbU("hk-young") {
		t.Fatalf("after housekeeping: %+v", p.TakenBack)
	}
}

// tbU is a distinct ULID for a test's name for an id (every id a take-back
// names is a ULID).
func tbU(name string) string {
	if tbIDs == nil {
		tbIDs = map[string]string{}
	}
	if id, ok := tbIDs[name]; ok {
		return id
	}
	id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", len(tbIDs))
	tbIDs[name] = id
	return id
}

var tbIDs map[string]string

// §8.4: a new mark, and a mark's first use (its Used flag, audited once),
// are written with the batch; a later use writes nothing.
func TestTakeBackMarkWritten(t *testing.T) {
	d, _, _ := tbFixture(t)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	h := managerHost{d.m}
	now := d.m.now()
	d.m.dirty = false
	d.m.markTakenBack(p, "data.revoked", tbU("w1"), now)
	if !d.m.dirty {
		t.Fatal("a new mark not written")
	}
	d.m.dirty = false
	if !h.TakenBack("c1", "data.revoked", tbU("w1"), now) || !d.m.dirty || !p.TakenBack[0].Used {
		t.Fatal("a mark's first use not written")
	}
	d.m.dirty = false
	if !h.TakenBack("c1", "data.revoked", tbU("w1"), now) || d.m.dirty {
		t.Fatal("a later use wrote the state")
	}
}
