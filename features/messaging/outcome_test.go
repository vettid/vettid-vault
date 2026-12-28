package messaging

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING 0.101.4 §8.3 "Each message's outcome" (card GC #33615):
// the messaging side.

var t0 = time.Date(2027, 1, 4, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

func outFixture(t *testing.T) (*Feature, *featuretest.Host) {
	t.Helper()
	h := featuretest.NewHost()
	h.AddConnection("c1")
	f := New()
	return f, h
}

func sessAt(h *featuretest.Host, now time.Time) *vault.Session {
	return vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "c1", Kind: vault.KindConnection}, now, nil)
}

func addOut(f *Feature, id string, at time.Time) *Message {
	m := &Message{ID: id, Dir: DirOut, Text: "hi", SentAt: at}
	f.convs["c1"] = append(f.convs["c1"], m)
	f.byID = nil // built again at the next lookup
	return m
}

// events counts the sync.events of kind sent so far, and forgets them.
func events(h *featuretest.Host, kind string) int {
	n := 0
	for _, s := range h.Sent {
		if s.Type == "sync.event" && strings.Contains(string(s.Body), `"kind":"`+kind+`"`) {
			n++
		}
	}
	h.Sent = nil
	return n
}

func feedItems(h *featuretest.Host) int {
	n := 0
	for _, a := range h.Activities {
		if a.Kind == vault.NoticeUnconfirmed && a.Feed {
			n++
		}
	}
	h.Activities = nil
	return n
}

func shown(f *Feature, h *featuretest.Host, id string, now time.Time) string {
	return f.outcomeOf(sessAt(h, now), "c1", f.find("c1", id))
}

// The computed case: a message without a receipt shows not_confirmed once
// its deadline (sent_at + 16 days) is before confirmed_through, which a
// complete collect moves; the move is written, and told, only when it
// newly covers a message (E2: an empty poll every 25 seconds writes
// nothing).
func TestOutcomeComputedOnlyWhenCovered(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	now := t0.Add(15 * day)
	if f.OutcomeConfirm(sessAt(h, now), now, nil) || shown(f, h, "m1", now) != "" {
		t.Fatal("covered before its deadline")
	}
	now = t0.Add(17 * day)
	if !f.OutcomeConfirm(sessAt(h, now), now, nil) {
		t.Fatal("a collect after the deadline did not move confirmed_through")
	}
	if got := shown(f, h, "m1", now); got != vault.OutcomeNotConfirmed {
		t.Fatalf("shown %q", got)
	}
	if events(h, "conversation.changed") != 1 || feedItems(h) != 1 {
		t.Fatal("not told once")
	}
	for i := 1; i <= 10; i++ {
		later := now.Add(time.Duration(i) * 25 * time.Second)
		if f.OutcomeConfirm(sessAt(h, later), later, nil) {
			t.Fatalf("poll %d wrote", i)
		}
	}
	if events(h, "conversation.changed") != 0 || feedItems(h) != 0 {
		t.Fatal("an empty poll told the devices or the feed")
	}
}

// A confirmed_through later than now counts as now (after a clock jump
// back): a new message is not shown not_confirmed at once.
func TestOutcomeConfirmedThroughLaterThanNowIsNow(t *testing.T) {
	f, h := outFixture(t)
	f.confirmed["c1"] = t0.Add(60 * day)
	addOut(f, "m1", t0.Add(-1*day))
	if got := shown(f, h, "m1", t0); got != "" {
		t.Fatalf("a new message shown %q", got)
	}
}

// A later 201 moves the deadline: the message shows as sent again, with a
// conversation.changed. The deadline is stored only when the 201 came more
// than an hour after sent_at.
func TestOutcomeLater201MovesTheDeadline(t *testing.T) {
	f, h := outFixture(t)
	m := addOut(f, "m1", t0)
	f.OutcomeTried(sessAt(h, t0.Add(time.Minute)), "c1", "m1", true)
	if !m.Tried || !m.Deadline.IsZero() {
		t.Fatalf("a 201 within the hour: tried %v, deadline %v", m.Tried, m.Deadline)
	}
	now := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if shown(f, h, "m1", now) != vault.OutcomeNotConfirmed {
		t.Fatal("not computed")
	}
	events(h, "")
	if !f.OutcomeTried(sessAt(h, now), "c1", "m1", true) {
		t.Fatal("a 201 after the deadline changed nothing")
	}
	if got := shown(f, h, "m1", now); got != "" {
		t.Fatalf("after a later 201, shown %q", got)
	}
	if !m.Deadline.Equal(now.Add(vault.ConfirmWindow)) || events(h, "conversation.changed") != 1 {
		t.Fatalf("deadline %v, or no event", m.Deadline)
	}
	// A 5xx (not accepted) sets the fact only.
	if f.OutcomeTried(sessAt(h, now.Add(day)), "c1", "m1", false) {
		t.Fatal("a 5xx after the fact changed something")
	}
}

// A receipt acts only when it changes something (E3): none or an outcome
// to delivered or read, delivered to read. A repeat sends no event.
func TestOutcomeReceiptOnlyOnChange(t *testing.T) {
	const u1, u2 = "01JB2Z6V9K3M4N5P6Q7R8S9T0A", "01JB2Z6V9K3M4N5P6Q7R8S9T0B"
	f, h := outFixture(t)
	m := addOut(f, u1, t0)
	addOut(f, u2, t0)
	rc := func(id, kind string) []byte {
		return []byte(`{"message_id":"` + id + `","receipt":"` + kind + `","at":"2027-01-04T12:00:00.000Z"}`)
	}
	s := sessAt(h, t0)
	steps := []struct {
		id, kind string
		want     bool
	}{
		{u1, "delivered", true}, {u1, "delivered", false}, {u1, "read", true}, {u1, "read", false}, {u1, "delivered", false},
	}
	for i, st := range steps {
		if got := f.OutcomeReceipt(s, "c1", rc(st.id, st.kind)); got != st.want {
			t.Fatalf("step %d: changed %v", i, got)
		}
		if n := events(h, "message.receipt"); (n == 1) != st.want {
			t.Fatalf("step %d: %d events", i, n)
		}
	}
	if !m.Delivered || !m.Read {
		t.Fatal("not read")
	}
	// A first read, its delivered receipt lost, over a stored outcome.
	m2 := f.find("c1", u2)
	f.OutcomeEnded(s, "c1", u2, vault.OutcomeNotConfirmed)
	if !f.OutcomeReceipt(s, "c1", rc(u2, "read")) || !m2.Delivered || !m2.Read || m2.Outcome != "" {
		t.Fatalf("a first read: %+v", m2)
	}
	// The normal path after the early one changes nothing more.
	h.Sent = nil
	if err := f.receipt(vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "c1", Kind: vault.KindConnection}, t0, nil), rc(u2, "read")); err != nil {
		t.Fatal(err)
	}
	if len(h.Sent) != 0 {
		t.Fatal("the normal path after the early one told the devices again")
	}
}

// A stored outcome is final until a receipt; ending it again changes
// nothing.
func TestOutcomeStoredFinal(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	s := sessAt(h, t0)
	if !f.OutcomeEnded(s, "c1", "m1", vault.OutcomeNotDelivered) || events(h, "conversation.changed") != 1 {
		t.Fatal("not stored, or not told")
	}
	if f.OutcomeEnded(s, "c1", "m1", vault.OutcomeNotConfirmed) || events(h, "conversation.changed") != 0 {
		t.Fatal("a second end changed it")
	}
	now := t0.Add(20 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if got := shown(f, h, "m1", now); got != vault.OutcomeNotDelivered {
		t.Fatalf("shown %q", got)
	}
	if feedItems(h) != 0 {
		t.Fatal("a stored outcome was told again by the computed case")
	}
}

// A connection without a record: its open messages show not_confirmed; a
// stored outcome stays.
func TestOutcomeConnectionGone(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	addOut(f, "m2", t0)
	f.OutcomeEnded(sessAt(h, t0), "c1", "m2", vault.OutcomeNotDelivered)
	delete(h.Conns, "c1")
	if shown(f, h, "m1", t0) != vault.OutcomeNotConfirmed || shown(f, h, "m2", t0) != vault.OutcomeNotDelivered {
		t.Fatal("wrong outcomes once the record is gone")
	}
	if f.OutcomeConfirm(sessAt(h, t0.Add(30*day)), t0.Add(30*day), nil) || feedItems(h) != 0 {
		t.Fatal("an ended connection was told by the computed case")
	}
}

// The feed: at most one computed item per connection a day; each newly
// covered message counts in it.
func TestOutcomeFeedOncePerDay(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	addOut(f, "m2", t0.Add(2*time.Hour))
	addOut(f, "m3", t0.Add(3*day))
	now := t0.Add(16*day + time.Hour)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if feedItems(h) != 1 {
		t.Fatal("m1 not told")
	}
	now = t0.Add(16*day + 3*time.Hour)
	if !f.OutcomeConfirm(sessAt(h, now), now, nil) || feedItems(h) != 0 {
		t.Fatal("m2 told within the day, or not covered")
	}
	now = t0.Add(19*day + time.Hour)
	if !f.OutcomeConfirm(sessAt(h, now), now, nil) || feedItems(h) != 1 {
		t.Fatal("m3 not told a day later")
	}
}

// 1,000 messages past their deadline: one conversation.changed for the
// connection, not one per message.
func TestOutcomeThousandOneEvent(t *testing.T) {
	f, h := outFixture(t)
	for i := range 1000 {
		addOut(f, "m"+itoa3(i), t0.Add(time.Duration(i)*time.Second))
	}
	now := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if n := events(h, "conversation.changed"); n != 1 {
		t.Fatalf("%d events", n)
	}
	for _, m := range f.convs["c1"] {
		if f.outcomeOf(sessAt(h, now), "c1", m) != vault.OutcomeNotConfirmed {
			t.Fatal("one not shown not_confirmed")
		}
	}
}

func itoa3(i int) string {
	return string([]byte{byte('0' + i/100%10), byte('0' + i/10%10), byte('0' + i%10)}) + string(rune('a'+i/1000))
}

// A state from before 0.101.4: the fact is set on every outgoing message
// without a receipt; confirmed_through starts at the first use, so older
// messages make no feed item; the next save is in the new form and reads
// back the same.
func TestOutcomeUpgrade(t *testing.T) {
	f, h := outFixture(t)
	old := `{"c1":[{"id":"m1","dir":"out","text":"a","sent_at":"2026-10-01T12:00:00Z"},` +
		`{"id":"m2","dir":"out","text":"b","sent_at":"2026-10-01T12:00:00Z","delivered":true},` +
		`{"id":"m3","dir":"in","text":"c","sent_at":"2026-10-01T12:00:00Z"}]}`
	if err := f.Load(json.RawMessage(old)); err != nil {
		t.Fatal(err)
	}
	if !f.find("c1", "m1").Tried || f.find("c1", "m2").Tried || f.find("c1", "m3").Tried {
		t.Fatal("the fact at the upgrade")
	}
	now := t0
	if f.OutcomeConfirm(sessAt(h, now), now, nil) || feedItems(h) != 0 {
		t.Fatal("the upgrade told older messages")
	}
	if !f.confirmed["c1"].Equal(now) {
		t.Fatalf("confirmed_through %v", f.confirmed["c1"])
	}
	if got := shown(f, h, "m1", now.Add(time.Second)); got != vault.OutcomeNotConfirmed {
		t.Fatalf("an older message shown %q", got)
	}
	raw, err := f.Save()
	if err != nil || !strings.HasPrefix(string(raw), `{"v":2,`) {
		t.Fatalf("saved %s", raw)
	}
	g := New()
	if err := g.Load(raw); err != nil || g.upgrade || !g.confirmed["c1"].Equal(now) || !g.find("c1", "m1").Tried {
		t.Fatal("did not read back")
	}
}

// Agents do not see outcome; a photo has none (its own state, §10.5.1).
func TestOutcomeNotForAgentsNorPhotos(t *testing.T) {
	f, h := outFixture(t)
	m := addOut(f, "01JB2Z6V9K3M4N5P6Q7R8S9T0A", t0)
	m.Outcome = vault.OutcomeNotDelivered
	ag := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "ag1", Kind: vault.KindAgent}, t0, nil)
	if strings.Contains(string(f.render(ag, "c1", m, viewAgent, nil)), "outcome") {
		t.Fatal("an agent saw an outcome")
	}
	if !strings.Contains(string(f.render(sessAt(h, t0), "c1", m, viewApp, nil)), `"outcome":"not_delivered"`) {
		t.Fatal("the app did not")
	}
	p := addOut(f, "p1", t0)
	p.AttID = "att1"
	if f.OutcomeEnded(sessAt(h, t0), "c1", "p1", vault.OutcomeNotDelivered) || f.OutcomeTried(sessAt(h, t0), "c1", "p1", true) {
		t.Fatal("a photo got an outcome")
	}
}

// The upgrade's start survives a write before the first use: loaded from
// a state before 0.101.4, saved, loaded again, then used: older messages
// still make no feed item.
func TestOutcomeUpgradeSurvivesEarlyWrite(t *testing.T) {
	f, h := outFixture(t)
	old := `{"c1":[{"id":"m1","dir":"out","text":"a","sent_at":"2026-10-01T12:00:00Z"}]}`
	if err := f.Load(json.RawMessage(old)); err != nil {
		t.Fatal(err)
	}
	raw, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	g := New()
	if err := g.Load(raw); err != nil || !g.upgrade {
		t.Fatalf("the upgrade was not kept: %s", raw)
	}
	if g.OutcomeConfirm(sessAt(h, t0), t0, nil) || feedItems(h) != 0 {
		t.Fatal("older messages told after an early write")
	}
}

// 1,000 messages covered at once make one feed activity, counted, and
// each is marked told for its deadline; a later 201 clears that.
func TestOutcomeThousandOneNotice(t *testing.T) {
	f, h := outFixture(t)
	for i := range 1000 {
		addOut(f, "m"+itoa3(i), t0.Add(time.Duration(i)*time.Second))
	}
	now := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if len(h.Activities) != 1 || h.Activities[0].Count != 1000 {
		t.Fatalf("%d activities (count %d)", len(h.Activities), h.Activities[0].Count)
	}
	if _, told, _ := f.OutcomeFact("c1", "m000a"); !told {
		t.Fatal("not marked told")
	}
	f.OutcomeTried(sessAt(h, now), "c1", "m000a", true)
	if _, told, _ := f.OutcomeFact("c1", "m000a"); told {
		t.Fatal("still told after its deadline moved")
	}
}

// The cache of the next deadline: a connection with nothing open, then a
// message sent through the handler, is still covered later.
func TestOutcomeNextCacheAfterSend(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "done", t0.Add(-20*day)).Delivered = true // the chat exists, nothing in it open
	f.OutcomeConfirm(sessAt(h, t0), t0, nil)
	if f.next["c1"] != farFuture {
		t.Fatalf("setup: next %v", f.next["c1"])
	}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0C", Type: "message.send", TS: t0, Body: []byte(`{"connection_id":"c1","text":"hi"}`)}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, t0, in)
	if _, err := f.Handle(context.Background(), s, in); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(17 * day)
	if !f.OutcomeConfirm(sessAt(h, now), now, nil) {
		t.Fatal("the sent message was not covered")
	}
}

// Told at its late deposit (the vault stores not_confirmed then, and its
// feed item is the deposit's), then its deadline passes: the computed case
// tells it no second time, since the message knows its stored outcome.
func TestOutcomeLateDepositToldOnce(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	f.OutcomeTried(sessAt(h, t0.Add(3*day)), "c1", "m1", true) // the late deposit's 201
	f.OutcomeEnded(sessAt(h, t0.Add(3*day)), "c1", "m1", vault.OutcomeNotConfirmed)
	now := t0.Add(30 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	if n := feedItems(h); n != 0 {
		t.Fatalf("%d computed items after the late deposit's own", n)
	}
	if got := shown(f, h, "m1", now); got != vault.OutcomeNotConfirmed {
		t.Fatalf("shown %q", got)
	}
}

// A message covered, then a later 201 that moves its deadline past where
// confirmed_through stands, is covered and told again once that passes
// (the cached next deadline is found again).
func TestOutcomeMovedDeadlineCoveredAgain(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	now := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, now), now, nil)
	feedItems(h)
	f.OutcomeTried(sessAt(h, now), "c1", "m1", true) // deadline now + 16 days
	later := now.Add(17 * day)
	if !f.OutcomeConfirm(sessAt(h, later), later, nil) || feedItems(h) != 1 {
		t.Fatal("the moved deadline was not covered again")
	}
}

// A confirmed_through left in the future (a clock that jumped forward and
// back) is brought back to now, so a message sent since is told when its
// deadline passes.
func TestOutcomeClockBroughtBack(t *testing.T) {
	f, h := outFixture(t)
	f.confirmed["c1"] = t0.Add(30 * day)
	addOut(f, "m1", t0)
	f.OutcomeConfirm(sessAt(h, t0), t0, nil)
	later := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, later), later, nil)
	if feedItems(h) != 1 {
		t.Fatal("a message sent after the jump was not told")
	}
}

// A connection whose message is still held is skipped.
func TestOutcomeHeldSkipped(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	now := t0.Add(17 * day)
	if f.OutcomeConfirm(sessAt(h, now), now, map[string]bool{"c1": true}) {
		t.Fatal("a held connection was judged")
	}
	if !f.OutcomeConfirm(sessAt(h, now), now, nil) {
		t.Fatal("not judged once nothing is held")
	}
}

// A message with a receipt counts as told: a real end of a copy of it
// gives no notice.
func TestOutcomeReceiptCountsAsTold(t *testing.T) {
	f, h := outFixture(t)
	m := addOut(f, "m1", t0)
	m.Delivered = true
	if _, told, _ := f.OutcomeFact("c1", "m1"); !told {
		t.Fatal("a delivered message not told")
	}
	_ = h
}

// The clock jumps ahead, a collect covers and tells a message, the clock
// comes back: the cached next deadline goes too, the message shows as
// sent again, and once its real deadline passes it is covered without a
// second notice (covered and told are two questions).
func TestOutcomeClockJumpBackNext(t *testing.T) {
	f, h := outFixture(t)
	addOut(f, "m1", t0)
	ahead := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, ahead), ahead, nil)
	if feedItems(h) != 1 {
		t.Fatal("not told at the jump")
	}
	f.OutcomeConfirm(sessAt(h, t0.Add(day)), t0.Add(day), nil) // back
	if got := shown(f, h, "m1", t0.Add(day)); got != "" {
		t.Fatalf("shown %q after the clock came back", got)
	}
	later := t0.Add(19 * day) // a day past the daily limit's window
	f.OutcomeConfirm(sessAt(h, later), later, nil)
	if got := shown(f, h, "m1", later); got != vault.OutcomeNotConfirmed {
		t.Fatalf("shown %q past its real deadline", got)
	}
	if feedItems(h) != 0 {
		t.Fatal("told a second time")
	}
}

// The time of the connection's last feed item comes back with the clock,
// as confirmed_through does: a message covered after a clock that jumped
// forward and back is told, not held for a day that has not come.
func TestOutcomeToldTimeBroughtBack(t *testing.T) {
	f, h := outFixture(t)
	f.told["c1"] = t0.Add(30 * day) // told while the clock was ahead
	addOut(f, "m1", t0)
	later := t0.Add(17 * day)
	f.OutcomeConfirm(sessAt(h, later), later, nil)
	if feedItems(h) != 1 {
		t.Fatal("a message covered after the clock came back was not told")
	}
}

// §8.3 "A message refused for room": the sender stores refused for its own
// text message without a receipt, while a copy is open or within
// vault.RefusedLate of its deadline; a repeat stores nothing; a later
// delivered receipt wins; a photo and a received message are left alone.
func TestOutcomeRefused(t *testing.T) {
	now := time.Now().UTC()
	f, h := New(), &keptHost{}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{}, now, nil)
	old := now.Add(-vault.ConfirmWindow - vault.RefusedLate - time.Hour)
	f.convs["c1"] = []*Message{
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R01", Dir: DirOut, SentAt: now},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R02", Dir: DirOut, SentAt: now, Delivered: true},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R03", Dir: DirOut, SentAt: old},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R04", Dir: DirOut, SentAt: now, AttID: "a1"},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R05", Dir: DirIn, SentAt: now},
	}
	ms := f.convs["c1"]
	if !f.OutcomeRefused(s, "c1", ms[0].ID, false) || ms[0].Outcome != vault.OutcomeRefused {
		t.Fatal("an open text message did not store refused")
	}
	if f.OutcomeRefused(s, "c1", ms[0].ID, true) {
		t.Fatal("a repeat stored again")
	}
	if f.OutcomeRefused(s, "c1", ms[1].ID, true) || ms[1].Outcome != "" {
		t.Fatal("a delivered message took refused")
	}
	if f.OutcomeRefused(s, "c1", ms[2].ID, false) {
		t.Fatal("a message long past its deadline, with no copy open, took refused")
	}
	if !f.OutcomeRefused(s, "c1", ms[2].ID, true) {
		t.Fatal("a late message with a copy still open did not take refused")
	}
	if f.OutcomeRefused(s, "c1", ms[3].ID, true) || f.OutcomeRefused(s, "c1", ms[4].ID, true) {
		t.Fatal("a photo or a received message took refused")
	}
	ms[1].Delivered, ms[1].Outcome = false, vault.OutcomeNotDelivered
	if f.OutcomeRefused(s, "c1", ms[1].ID, true) || ms[1].Outcome != vault.OutcomeNotDelivered {
		t.Fatal("refused replaced a stored not_delivered")
	}
	ms[1].Outcome = vault.OutcomeNotConfirmed
	if !f.OutcomeRefused(s, "c1", ms[1].ID, true) || ms[1].Outcome != vault.OutcomeRefused {
		t.Fatal("refused did not replace a stored not_confirmed")
	}
	f.applyReceipt(s, "c1", &Receipt{MessageID: ms[0].ID, Kind: "delivered", At: now})
	if !ms[0].Delivered || ms[0].Outcome != "" {
		t.Fatal("a later delivered receipt does not win over refused")
	}
	if r, err := ParseReceipt(receiptJSON(ms[0].ID, "refused", now)); err != nil || r.Kind != "refused" {
		t.Fatal("a refused receipt does not parse")
	}
}

// A connection's confirmed_through and told time count in its part (§7.5,
// 0.101.4), also with no conversation, and go when it is removed.
func TestOutcomeBytesInTheConnectionsPart(t *testing.T) {
	f := New()
	at := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	f.convs["c1"] = []*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8S0D01", Dir: DirOut, SentAt: at}}
	f.confirmed["c1"], f.told["c1"] = at, at
	f.confirmed["c2"] = at
	if _, err := f.Save(); err != nil {
		t.Fatal(err)
	}
	conv, _ := json.Marshal(f.convs["c1"])
	entry := len(`"c1"`) + len(`"2026-12-27T10:00:00Z"`) + 2
	sizes := f.ConnSizes()
	if want := len(`"c1"`) + len(conv) + 1 + 2*entry; sizes["c1"] != want {
		t.Fatalf("c1's part %d, want %d (its conversation, confirmed_through and told)", sizes["c1"], want)
	}
	if sizes["c2"] != entry {
		t.Fatalf("c2's part %d, want %d (confirmed_through alone)", sizes["c2"], entry)
	}
	f.ConnectionRemoved(nil, "c1")
	if _, ok := f.confirmed["c1"]; ok {
		t.Fatal("a removed connection's confirmed_through stays")
	}
	if _, ok := f.told["c1"]; ok {
		t.Fatal("a removed connection's told time stays")
	}
	if len(f.convs["c1"]) != 1 {
		t.Fatal("removal deleted the conversation")
	}
}

// The told time is stored: it survives Save and Load (0.101.4 §8.3).
func TestOutcomeToldSaved(t *testing.T) {
	f := New()
	at := time.Date(2026, 12, 27, 11, 0, 0, 0, time.UTC)
	f.told["c1"], f.confirmed["c1"] = at, at
	raw, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	if !g.told["c1"].Equal(at) || !g.confirmed["c1"].Equal(at) {
		t.Fatalf("after a reload: told %v, confirmed %v", g.told["c1"], g.confirmed["c1"])
	}
}

// What a sent text message gains after its admission stays within
// vault.OutcomeMessageBytes, which the gate counts at admission; a
// connection's confirmed_through and told time, stored to the millisecond,
// within vault.OutcomeConnectionBytes (§7.5, 0.101.4 §8.3).
func TestOutcomeBytesBound(t *testing.T) {
	at := time.Date(2026, 12, 27, 10, 11, 12, 123456789, time.UTC)
	sent := at.Truncate(time.Millisecond)
	m := &Message{ID: "01JB2Z6V9K3M4N5P6Q7R8S0D01", Dir: DirOut, Text: "x", SentAt: sent}
	before, _ := json.Marshal(m)
	m.Tried = true
	m.Deadline = sent.Add(3 * time.Hour).Add(vault.ConfirmWindow)
	m.Told = m.Deadline
	m.Outcome = vault.OutcomeNotConfirmed // the longest outcome
	after, _ := json.Marshal(m)
	if grow := len(after) - len(before); grow > vault.OutcomeMessageBytes {
		t.Fatalf("a sent text gains %d bytes, past OutcomeMessageBytes %d", grow, vault.OutcomeMessageBytes)
	}
	f, h := New(), &keptHost{}
	conn := "01JB2Z6V9K3M4N5P6Q7R8SCCC1"
	f.convs[conn] = []*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8S0D02", Dir: DirOut, Text: "x", SentAt: sent}}
	if _, err := f.Save(); err != nil {
		t.Fatal(err)
	}
	base := f.ConnSizes()[conn]
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{}, at, nil)
	f.confirmed[conn] = s.Now().UTC().Truncate(time.Millisecond)
	f.told[conn] = s.Now().UTC().Truncate(time.Millisecond)
	if _, err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if grow := f.ConnSizes()[conn] - base; grow > vault.OutcomeConnectionBytes {
		t.Fatalf("a connection's outcome times take %d bytes, past OutcomeConnectionBytes %d", grow, vault.OutcomeConnectionBytes)
	}
}

// OutcomeConfirm stores confirmed_through and the told time to the
// millisecond (§7.5's bound on a connection's outcome bytes).
func TestOutcomeTimesToTheMillisecond(t *testing.T) {
	f := New()
	at := time.Date(2026, 12, 27, 10, 11, 12, 123456789, time.UTC)
	h := &keptHost{}
	h.Conns = map[string]vault.PeerInfo{"c1": {ID: "c1"}}
	f.convs["c1"] = []*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8S0M01", Dir: DirOut, Text: "x", SentAt: at.Add(-40 * 24 * time.Hour).Truncate(time.Millisecond)}}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{}, at, nil)
	f.OutcomeConfirm(s, at.Add(-time.Second), nil) // a through before now, with nanoseconds
	for name, m := range map[string]map[string]time.Time{"confirmed_through": f.confirmed, "told": f.told} {
		if v, ok := m["c1"]; !ok || v.Nanosecond()%int(time.Millisecond) != 0 {
			t.Fatalf("%s %v (set %v): not to the millisecond", name, v, ok)
		}
	}
}

// A conversation's stored size plus what it can still gain never rises as
// its sent texts' outcomes and its outcome times are stored (§7.5: they
// are counted before they are stored), and an incoming message or a photo
// gains nothing.
func TestConnGrowthCountsWhatTextsCanGain(t *testing.T) {
	at := time.Date(2026, 12, 27, 10, 11, 12, 123456789, time.UTC)
	sent := at.Truncate(time.Millisecond)
	conn := "01JB2Z6V9K3M4N5P6Q7R8SCCC2"
	f := New()
	texts := []*Message{
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0G01", Dir: DirOut, Text: "x", SentAt: sent},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0G02", Dir: DirOut, Text: "y", SentAt: sent},
	}
	f.convs[conn] = append([]*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8S0G00", Dir: DirIn, Text: "in", SentAt: sent}}, texts...)
	total := func() int {
		if _, err := f.Save(); err != nil {
			t.Fatal(err)
		}
		return f.ConnSizes()[conn] + f.ConnGrowth()[conn]
	}
	start := total()
	if g := f.ConnGrowth()[conn]; g != 2*vault.OutcomeMessageBytes+vault.OutcomeConnectionBytes {
		t.Fatalf("growth %d with two fresh texts, want %d", g, 2*vault.OutcomeMessageBytes+vault.OutcomeConnectionBytes)
	}
	steps := []func(){
		func() { texts[0].Tried = true },
		func() { texts[0].Deadline = sent.Add(3 * time.Hour).Add(vault.ConfirmWindow) },
		func() { texts[0].Told = texts[0].Deadline },
		func() { texts[0].Outcome = vault.OutcomeNotConfirmed },
		func() { texts[1].Outcome = vault.OutcomeRefused },
		func() { f.confirmed[conn] = sent.Add(time.Hour) },
		func() { f.told[conn] = sent.Add(2 * time.Hour) },
	}
	for i, step := range steps {
		step()
		if n := total(); n > start {
			t.Fatalf("step %d: stored plus still to gain %d, past the %d counted before", i, n, start)
		}
	}
}

// A delivered or read sent text gains no outcome: it reports no growth.
func TestConnGrowthNoneForADeliveredText(t *testing.T) {
	sent := time.Date(2026, 12, 27, 10, 11, 12, 0, time.UTC)
	conn := "01JB2Z6V9K3M4N5P6Q7R8SCCC3"
	f := New()
	f.convs[conn] = []*Message{
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0H01", Dir: DirOut, Text: "x", SentAt: sent, Delivered: true},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0H02", Dir: DirOut, Text: "y", SentAt: sent, Read: true},
	}
	if _, err := f.Save(); err != nil {
		t.Fatal(err)
	}
	if g := f.ConnGrowth()[conn]; g != 0 {
		t.Fatalf("growth %d for texts delivered and read", g)
	}
}

// A copy accepted after the message's receipt adds no outcome fields:
// neither tried nor a deadline, so a received text gains no bytes.
func TestOutcomeNothingAfterTheReceipt(t *testing.T) {
	for _, rcpt := range []string{"delivered", "read"} {
		f, h := outFixture(t)
		m := addOut(f, "m1", t0)
		m.Delivered, m.Read = rcpt == "delivered", rcpt == "read"
		before := outcomeBytes(m)
		now := t0.Add(2 * day)
		if f.OutcomeWaiting("c1", "m1") || f.OutcomeTried(sessAt(h, now), "c1", "m1", true) {
			t.Fatalf("%s: a late copy changed the message", rcpt)
		}
		if m.Tried || !m.Deadline.IsZero() || outcomeBytes(m) != before {
			t.Fatalf("%s: tried %v, deadline %v, bytes %d (was %d)", rcpt, m.Tried, m.Deadline, outcomeBytes(m), before)
		}
	}
}

// §7.5: a send the vault's door refuses for room is answered limit, as at
// the quarter, for the app and a desktop alike (an agent sends no
// message.send), and nothing of it is stored; another refusal stays
// connection_unavailable.
func TestSendRefusedForRoomIsALimit(t *testing.T) {
	for _, kind := range []string{vault.KindApp, vault.KindDesktop} {
		f, h := outFixture(t)
		h.FullConns["c1"] = true
		r := featuretest.Call(f, h, t0, kind, "message.send", `{"connection_id":"c1","text":"hi"}`)
		if r.Code != "limit" || !strings.Contains(string(r.Body), `"storage"`) {
			t.Fatalf("%s: answered %q %s, want limit storage", kind, r.Code, r.Body)
		}
		if len(f.convs["c1"]) != 0 || len(h.Sent) != 0 {
			t.Fatalf("%s: stored %d, sent %d", kind, len(f.convs["c1"]), len(h.Sent))
		}
		h.FullConns["c1"], h.DownConns["c1"] = false, true
		if r := featuretest.Call(f, h, t0, kind, "message.send", `{"connection_id":"c1","text":"hi"}`); r.Code != "connection_unavailable" {
			t.Fatalf("%s: another refusal answered %q", kind, r.Code)
		}
	}
}

// §3.4.2 RK14 step 2 (0.101.8): a receipt's id is not kept past §8.2's 16
// days, because a copy of a refused receipt that comes again after them
// (sealed again, the same inner id, a fresh ts) changes nothing: the real
// feature, asked again for the same message 17 days on, stores, tells and
// sends nothing.
func TestOutcomeRefusedReplayedPastTheWindow(t *testing.T) {
	now := time.Now().UTC()
	f, h := New(), &keptHost{}
	f.convs["c1"] = []*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8S0R11", Dir: DirOut, SentAt: now}}
	m := f.convs["c1"][0]
	if !f.OutcomeRefused(vault.NewSession(context.Background(), h, vault.PeerInfo{}, now, nil), "c1", m.ID, false) {
		t.Fatal("setup: refused not stored")
	}
	h.Reset()
	later := now.Add(17 * 24 * time.Hour)
	if f.OutcomeRefused(vault.NewSession(context.Background(), h, vault.PeerInfo{}, later, nil), "c1", m.ID, true) {
		t.Fatal("the replay stored refused again")
	}
	if m.Outcome != vault.OutcomeRefused || len(h.Sent) != 0 || len(h.Activities) != 0 {
		t.Fatalf("the replay changed something: outcome %q, %d sent, %d activities", m.Outcome, len(h.Sent), len(h.Activities))
	}
}
