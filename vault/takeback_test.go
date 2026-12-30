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
	d.tbSend(t, td, "data.revoked", "g1")
	if ks := d.tbMarks("c1"); len(ks) != 1 || ks[0].Type != "data.revoked" || ks[0].Ref != "g1" || ks[0].Used {
		t.Fatalf("marks: %+v", ks)
	}
	d.tbSend(t, td, "data.shared", "g1")
	d.tbSend(t, td, "data.shared", "g1") // another copy (a new inner id)
	d.tbSend(t, td, "data.shared", "g2")
	if rs.stored["g1"] != 0 || rs.taken != 2 || rs.stored["g2"] != 1 {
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
	rs.held["live"], rs.known["ended"] = true, true
	d.tbSend(t, td, "data.revoked", "live")
	d.tbSend(t, td, "data.revoked", "ended")
	if ks := d.tbMarks("c1"); len(ks) != 0 {
		t.Fatalf("marks for known ids: %+v", ks)
	}
	d.tbSend(t, td, "data.revoked", "new")
	d.tbSend(t, td, "data.revoked", "new")
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("the same take-back twice: %+v", ks)
	}
}

// §8.4: at most 32 marks a contact for each type; a 33rd drops that type's
// oldest, audited drop.taken_back_mark; another type's marks stay.
func TestTakeBackMarksPerType(t *testing.T) {
	d, td, rs := tbFixture(t)
	d.tbSend(t, td, "data.revoked", "grant")
	for i := 0; i < 40; i++ {
		d.tbSend(t, td, "location.stopped", fmt.Sprintf("s%02d", i))
	}
	ks := d.tbMarks("c1")
	n, grant := 0, false
	for _, k := range ks {
		switch k.Type {
		case "location.stopped":
			n++
		case "data.revoked":
			grant = k.Ref == "grant"
		}
	}
	if n != TakenBackMax || !grant {
		t.Fatalf("%d location marks (want %d), grant's mark kept %v", n, TakenBackMax, grant)
	}
	if ks[len(ks)-1].Ref != "s39" {
		t.Fatalf("newest last: %+v", ks[len(ks)-1])
	}
	for _, k := range ks {
		if k.Ref == "s07" {
			t.Fatal("an oldest mark kept past the bound")
		}
	}
	if a := d.tbAudits("taken_back_mark"); a != 40-TakenBackMax {
		t.Fatalf("drop.taken_back_mark audited %d times, want %d", a, 40-TakenBackMax)
	}
	d.tbSend(t, td, "data.shared", "grant")
	if rs.stored["grant"] != 0 {
		t.Fatal("the grant's mark lost to location traffic")
	}
}

// §8.4: a mark lives as long as what it names can still come alive: 16
// days; a challenge 24 h 13 min; an offer 14 min 30 s. Past it, nothing is
// taken back, and the next mark prunes it.
func TestTakeBackMarkLives(t *testing.T) {
	for typ, want := range map[string]time.Duration{"data.revoked": 16 * 24 * time.Hour, "location.stopped": 16 * 24 * time.Hour,
		"intro.closed": 16 * 24 * time.Hour, "connection.authenticate.withdraw": 24*time.Hour + 13*time.Minute,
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
	d.m.markTakenBack(p, "call.end", "call1", t0)
	d.m.markTakenBack(p, "data.revoked", "g1", t0)
	if !h.TakenBack("c1", "call.end", "call1", t0.Add(14*time.Minute+29*time.Second)) {
		t.Error("an offer's mark gone before 14 min 30 s")
	}
	if h.TakenBack("c1", "call.end", "call1", t0.Add(14*time.Minute+30*time.Second)) {
		t.Error("an offer's mark past 14 min 30 s")
	}
	if !h.TakenBack("c1", "data.revoked", "g1", t0.Add(16*24*time.Hour-time.Second)) || h.TakenBack("c1", "data.revoked", "g1", t0.Add(16*24*time.Hour)) {
		t.Error("a grant's mark does not live 16 days")
	}
	if h.TakenBack("c1", "location.stopped", "g1", t0) {
		t.Error("a mark of one type took back another's")
	}
	d.m.markTakenBack(p, "data.revoked", "g2", t0.Add(15*time.Minute))
	if len(p.TakenBack) != 2 {
		t.Fatalf("the offer's mark not pruned: %+v", p.TakenBack)
	}
}

// §8.4: the marks are in the vault's state: they hold across a lock.
func TestTakeBackMarkAcrossALock(t *testing.T) {
	d, td, _ := tbFixture(t)
	d.tbSend(t, td, "data.revoked", "g1")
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
	if !(managerHost{m}).TakenBack("c1", "data.revoked", "g1", m.now()) {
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
	d.tbSend(t, td, "data.revoked", "in-reserve")
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("past the limit, within the reserves: %+v", ks)
	}
	d.m.mu.Lock()
	d.m.size = stateSize{used: 1<<20 + stateAllReserve + 1, conn: map[string]int{"c1": (1<<20)/4 + stateConnReserve + 1}}
	d.m.mu.Unlock()
	d.tbSend(t, td, "data.revoked", "past-reserve")
	if ks := d.tbMarks("c1"); len(ks) != 1 {
		t.Fatalf("past the reserves a mark was left: %+v", ks)
	}
}
