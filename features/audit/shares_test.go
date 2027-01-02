package audit

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

var floodKinds = []string{"drop.rate_limited", "drop.stale_or_future", "drop.unknown_kid", "drop.full"}

// flood has sender (a connection, or "" for one that can't be told) send
// refused messages of every kind, 90 a minute, from start for d.
func flood(f *Feature, h *featuretest.Host, conn string, start time.Time, d time.Duration) {
	for t := time.Duration(0); t < d; t += 40 * time.Second {
		for _, k := range floodKinds {
			rec(f, h, start.Add(t), vault.Activity{Kind: k, ConnectionID: conn, Audit: true})
		}
	}
}

func countDrops(f *Feature) (bySender map[string]int, held map[string]int, all int) {
	bySender, held = map[string]int{}, map[string]int{}
	for _, e := range f.Entries() {
		if len(e.Kind) < 5 || e.Kind[:5] != "drop." {
			continue
		}
		all++
		key := senderKey(e.ConnectionID, e.DeviceID)
		bySender[key]++
		if e.Kind == heldKind {
			held[key]++
		}
	}
	return
}

// checkChain walks the log from its first entry: each entry's prev is the
// one before's hash, and each hash is its own (§10.9).
func checkChain(t *testing.T, es []Entry) {
	t.Helper()
	for i := range es {
		if got := Hash(es[i].Prev, &es[i]); !bytes.Equal(got, es[i].Hash) {
			t.Fatalf("entry %d: its hash doesn't match", es[i].Seq)
		}
		if i > 0 && !bytes.Equal(es[i].Prev, es[i-1].Hash) {
			t.Fatalf("entry %d: prev isn't the hash of %d", es[i].Seq, es[i-1].Seq)
		}
	}
}

// One contact floods for three days: it keeps its first 200 drop rows and a
// line a day; the member's own entries, another contact's drop rows and the
// chain from an anchor taken before the flood all stay.
func TestShareOneSenderFlood(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "vault.unlocked", DeviceID: "app1", Audit: true})
	anchor := f.Entries()[0]
	flood(f, h, "c1", t0.Add(time.Minute), 72*time.Hour)
	rec(f, h, t0.Add(73*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c2", Audit: true})
	rec(f, h, t0.Add(73*time.Hour), vault.Activity{Kind: "vault.locked", DeviceID: "app1", Audit: true})
	by, held, _ := countDrops(f)
	if n := by["c:c1"] - held["c:c1"]; n != SenderDrops {
		t.Fatalf("c1 keeps %d counted drop rows, want %d", n, SenderDrops)
	}
	// Held from its first hour (Oct 2, 12:00 UTC) to Oct 5, 12:01: a line for
	// each of its four held kinds on each of four UTC days.
	if want := 4 * len(floodKinds); held["c:c1"] != want {
		t.Fatalf("c1 has %d daily lines over four UTC days, want %d", held["c:c1"], want)
	}
	if by["c:c2"] != 1 {
		t.Fatalf("c2's drop row: %d, want it written", by["c:c2"])
	}
	es := f.Entries()
	if es[0].Seq != anchor.Seq || es[len(es)-1].Kind != "vault.locked" {
		t.Fatal("the member's own entries didn't stay")
	}
	checkChain(t, es)
}

// Fifty contacts flood at once: all drop rows together stay within a
// quarter of the log, with one shared line a day once it is full.
func TestShareQuarter(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := 0; i < 50; i++ {
		flood(f, h, fmt.Sprintf("c%02d", i), t0.Add(time.Duration(i)*time.Second), 2*time.Hour)
	}
	rec(f, h, t0.Add(3*time.Hour), vault.Activity{Kind: "vault.locked", DeviceID: "app1", Audit: true})
	by, _, all := countDrops(f)
	if all-by[""] > AllDrops {
		t.Fatalf("%d drop rows besides the shared line, want at most %d", all-by[""], AllDrops)
	}
	if by[""] != 1 {
		t.Fatalf("%d shared lines after one day, want 1", by[""])
	}
	flood(f, h, "c99", t0.Add(25*time.Hour), time.Hour)
	if by2, _, _ := countDrops(f); by2[""] != 2 {
		t.Fatalf("%d shared lines after two days, want 2", by2[""])
	}
	checkChain(t, f.Entries())
}

// A restart while a sender is held writes no second line that day: the
// bookkeeping is built from the stored rows.
func TestShareRestartWhileHeld(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	flood(f, h, "c1", t0, 2*time.Hour)
	_, held, _ := countDrops(f)
	raw, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	flood(g, h, "c1", t0.Add(3*time.Hour), time.Hour)
	if _, held2, _ := countDrops(g); held2["c:c1"] != held["c:c1"] {
		t.Fatalf("daily lines %d before the restart, %d after, the same day", held["c:c1"], held2["c:c1"])
	}
	flood(g, h, "c1", t0.Add(25*time.Hour), time.Hour)
	if _, held3, _ := countDrops(g); held3["c:c1"] != held["c:c1"]+len(floodKinds) {
		t.Fatalf("daily lines %d the next day, want %d (one per held kind)", held3["c:c1"], held["c:c1"]+len(floodKinds))
	}
}

// A log already over the bounds when the release arrives loses nothing; a
// held sender's new rows are held until its rows fall below its share.
func TestShareOverBoundsAtRelease(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := 0; i < SenderDrops+100; i++ { // written before the bounds existed
		e := &Entry{ID: fmt.Sprintf("e%d", i), Seq: uint64(i + 1), At: t0.Add(time.Duration(i) * time.Second), Kind: "drop.rate_limited", ConnectionID: "c1"}
		prev := f.st.Head
		if len(prev) == 0 {
			prev = make([]byte, 32)
		}
		e.Prev = prev
		e.Hash = Hash(prev, e)
		f.st.Seq, f.st.Head = e.Seq, e.Hash
		f.st.Entries = append(f.st.Entries, e)
	}
	raw, _ := f.Save()
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	rec(g, h, t0.Add(2*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	rec(g, h, t0.Add(2*time.Hour+time.Second), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	by, held, _ := countDrops(g)
	if by["c:c1"] != SenderDrops+100+1 || held["c:c1"] != 1 {
		t.Fatalf("c1: %d rows, %d daily lines; want the %d old ones kept and one daily line", by["c:c1"], held["c:c1"], SenderDrops+100)
	}
	checkChain(t, g.Entries())
}

// A held sender's share frees up row by row as its rows leave the front:
// with the log full and the sender held, one more entry cuts its oldest
// row, and its next refused message is written.
func TestShareFreesAtTheFront(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	flood(f, h, "c1", t0, 2*time.Hour) // c1's rows are the log's first
	at := t0.Add(3 * time.Hour)
	for k := len(f.Entries()); k < MaxEntries; k++ {
		rec(f, h, at, vault.Activity{Kind: "item.viewed", DeviceID: "app1", Audit: true})
	}
	n := len(f.Entries())
	rec(f, h, at, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	if len(f.Entries()) != n || f.Entries()[n-1].Kind != "item.viewed" {
		t.Fatal("c1 held, with its line for the day already written: want nothing new")
	}
	rec(f, h, at, vault.Activity{Kind: "item.viewed", DeviceID: "app1", Audit: true}) // cuts c1's oldest row
	rec(f, h, at, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	es := f.Entries()
	if last := es[len(es)-1]; last.Kind != "drop.rate_limited" || last.ConnectionID != "c1" {
		t.Fatalf("one of c1's rows left the front, yet its next row is %q: want it written", last.Kind)
	}
	checkChain(t, es)
}

// After every append, the counts a Save and Load would rebuild equal the
// live ones: a random mix of senders (connections, devices, rows with both,
// the unknown sender), kinds and times over several UTC days, with the
// front of a full log being cut, so the daily lines are known by their
// marks, not guessed.
func TestShareReplayMatchesLive(t *testing.T) {
	for seed := uint64(1); seed <= 3; seed++ {
		r := rand.New(rand.NewPCG(seed, 11))
		f, h := New(), featuretest.NewHost()
		at := t0.Add(10 * time.Hour) // Oct 2, 22:00 UTC: days turn soon
		for i := 0; i < 40000; i++ {
			at = at.Add(time.Duration(r.IntN(8)) * time.Second)
			a := vault.Activity{Kind: floodKinds[r.IntN(len(floodKinds))], Audit: true}
			switch r.IntN(9) {
			case 0:
				a.ConnectionID = fmt.Sprintf("c%d", r.IntN(3))
			case 1:
				a.DeviceID = fmt.Sprintf("d%d", r.IntN(2))
			case 2:
				a.ConnectionID, a.DeviceID = "c9", "d9"
			case 3: // the unknown sender
			case 4:
				a.ConnectionID = fmt.Sprintf("x%d", r.IntN(40))
			default:
				a = vault.Activity{Kind: "item.viewed", DeviceID: "app1", Audit: true}
			}
			rec(f, h, at, a)
			if i%997 != 0 && i < 39990 {
				continue
			}
			raw, err := f.Save()
			if err != nil {
				t.Fatal(err)
			}
			g := New()
			if err := g.Load(raw); err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(f.sh.bySender, f.sh.lines, f.sh.all, f.sh.heldDay, f.sh.fullDay) != fmt.Sprint(g.sh.bySender, g.sh.lines, g.sh.all, g.sh.heldDay, g.sh.fullDay) {
				t.Fatalf("seed %d, step %d: live %v %d %v %q, rebuilt %v %d %v %q", seed, i,
					f.sh.bySender, f.sh.all, f.sh.heldDay, f.sh.fullDay, g.sh.bySender, g.sh.all, g.sh.heldDay, g.sh.fullDay)
			}
		}
		if len(f.Entries()) < MaxEntries {
			t.Fatalf("seed %d: the log never filled (%d entries): no cut was tried", seed, len(f.Entries()))
		}
		checkChain(t, f.Entries())
	}
}

// sendSpread has conn send n refused messages of one kind, one every 61 s
// (inside the hourly bound), from at; it returns the time after the last.
func sendSpread(f *Feature, h *featuretest.Host, conn, dev, kind string, n int, at time.Time) time.Time {
	for i := 0; i < n; i++ {
		rec(f, h, at, vault.Activity{Kind: kind, ConnectionID: conn, DeviceID: dev, Audit: true})
		at = at.Add(61 * time.Second)
	}
	return at
}

func lastEntry(f *Feature) Entry { es := f.Entries(); return es[len(es)-1] }

// Exactly 200 rows are kept for a sender; the 201st is held with one line
// naming the held kind, and the 202nd the same day leaves nothing.
func TestShareExactlyTwoHundred(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops, t0)
	if by, held, _ := countDrops(f); by["c:c1"] != SenderDrops || held["c:c1"] != 0 {
		t.Fatalf("after 200: %d rows, %d lines", by["c:c1"], held["c:c1"])
	}
	rec(f, h, at, vault.Activity{Kind: "drop.stale_or_future", ConnectionID: "c1", Audit: true})
	if e := lastEntry(f); e.Kind != heldKind || e.Ref != "drop.stale_or_future" || e.ConnectionID != "c1" {
		t.Fatalf("the 201st: %+v, want a daily line for c1 naming drop.stale_or_future", e)
	}
	n := len(f.Entries())
	rec(f, h, at.Add(time.Minute), vault.Activity{Kind: "drop.stale_or_future", ConnectionID: "c1", Audit: true})
	if len(f.Entries()) != n {
		t.Fatal("a second line for the same kind the same day")
	}
	rec(f, h, at.Add(2*time.Minute), vault.Activity{Kind: "drop.peer_key", ConnectionID: "c1", Audit: true})
	if e := lastEntry(f); e.Kind != heldKind || e.Ref != "drop.peer_key" {
		t.Fatalf("another held kind: %+v, want its own line", e)
	}
	if got := f.sh.bySender["c:c1"]; got != SenderDrops {
		t.Fatalf("c1 counts %d, want %d: daily lines are outside its share", got, SenderDrops)
	}
}

// Exactly 2,500 rows for all senders together; the 2,501st gives one shared
// line with no sender, outside the quarter; a held sender's line before the
// quarter filled counts in it.
func TestShareExactlyTheQuarter(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := t0
	// c00 is held first: its line is inside the quarter.
	at = sendSpread(f, h, "c00", "", "drop.rate_limited", SenderDrops+1, at)
	if f.sh.all != SenderDrops+1 {
		t.Fatalf("all %d, want %d (c00's line counts in the quarter)", f.sh.all, SenderDrops+1)
	}
	for i := 1; f.sh.all < AllDrops; i++ {
		n := min(SenderDrops, AllDrops-f.sh.all)
		at = sendSpread(f, h, fmt.Sprintf("c%02d", i), "", "drop.rate_limited", n, at)
	}
	if f.sh.all != AllDrops {
		t.Fatalf("all %d, want exactly %d", f.sh.all, AllDrops)
	}
	rec(f, h, at, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c99", Audit: true})
	if e := lastEntry(f); e.Kind != heldKind || e.ConnectionID != "" || e.DeviceID != "" || e.Ref != "drop.rate_limited" {
		t.Fatalf("the 2,501st: %+v, want one shared line naming the held kind", e)
	}
	if f.sh.all != AllDrops {
		t.Fatalf("all %d after the shared line, want %d: it is outside the quarter", f.sh.all, AllDrops)
	}
	n := len(f.Entries())
	rec(f, h, at.Add(time.Minute), vault.Activity{Kind: "drop.peer_key", ConnectionID: "c98", Audit: true})
	if len(f.Entries()) != n {
		t.Fatal("a second shared line the same day")
	}
}

// A row with both a connection and a device counts for the connection.
func TestShareRowWithBothIDs(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	sendSpread(f, h, "c1", "d1", "drop.rate_limited", 3, t0)
	if f.sh.bySender["c:c1"] != 3 || f.sh.bySender["d:d1"] != 0 {
		t.Fatalf("counts %v, want c1's", f.sh.bySender)
	}
}

// A clock that steps back over midnight writes no second line; the next
// day after the last line's writes one.
func TestShareClockBack(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops+1, t0) // the line, on Oct 2
	n := len(f.Entries())
	rec(f, h, t0.Add(-24*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	rec(f, h, at.Add(time.Minute), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	if len(f.Entries()) != n {
		t.Fatal("a line after the clock stepped back, or twice the same day")
	}
	rec(f, h, t0.Add(24*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	if e := lastEntry(f); e.Kind != heldKind {
		t.Fatalf("the next day: %q, want a line", e.Kind)
	}
}

// The marks of lines that left the front go with them.
func TestShareLinesTrimmedAfterCuts(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops+1, t0)
	if len(f.st.Lines) != 1 {
		t.Fatalf("%d marks, want 1", len(f.st.Lines))
	}
	for k := 0; k < MaxEntries; k++ { // everything before, the line included, leaves the front
		rec(f, h, at, vault.Activity{Kind: "item.viewed", DeviceID: "app1", Audit: true})
	}
	if len(f.st.Lines) != 0 {
		t.Fatalf("%d marks kept after their lines left the front", len(f.st.Lines))
	}
}

// A log from before the shares, over the quarter: nothing is taken out, new
// drop rows are held, with one shared line.
func TestShareOldLogOverTheQuarter(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := 0; i < AllDrops+300; i++ {
		e := &Entry{ID: fmt.Sprintf("e%d", i), Seq: uint64(i + 1), At: t0.Add(time.Duration(i) * time.Second), Kind: "drop.rate_limited", ConnectionID: fmt.Sprintf("o%d", i%40)}
		prev := f.st.Head
		if len(prev) == 0 {
			prev = make([]byte, 32)
		}
		e.Prev, e.Hash = prev, Hash(prev, e)
		f.st.Seq, f.st.Head = e.Seq, e.Hash
		f.st.Entries = append(f.st.Entries, e)
	}
	raw, _ := f.Save()
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	rec(g, h, t0.Add(3*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "new", Audit: true})
	rec(g, h, t0.Add(3*time.Hour+time.Second), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "new2", Audit: true})
	es := g.Entries()
	if len(es) != AllDrops+300+1 || es[len(es)-1].Kind != heldKind || es[len(es)-1].ConnectionID != "" {
		t.Fatalf("%d entries, last %q: want the old ones kept and one shared line", len(es), es[len(es)-1].Kind)
	}
	checkChain(t, es)
}

// Entries past their retention leave before a new one is judged: a sender
// held by rows that have expired gets its new row written.
func TestShareExpiredLeaveFirst(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops, t0)
	later := t0.Add(Retention + time.Hour)
	rec(f, h, later, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	if e := lastEntry(f); e.Kind != "drop.rate_limited" {
		t.Fatalf("after its rows expired, c1's row is %q: want it written", e.Kind)
	}
}

// A null entry in the stored log is a load error, not a crash.
func TestShareNullEntryRefused(t *testing.T) {
	if err := New().Load([]byte(`{"seq":1,"entries":[null]}`)); err == nil {
		t.Fatal("a null entry loaded")
	}
}

// One sender alone can't fill the quarter (§10.9): with 20 held kinds
// over 700 days (inside the retention) it gets a line per kind only until it has 400 drop
// entries, then one a day: about 1,130 places at most.
func TestShareOneSenderOverTwoYears(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops, t0)
	kinds := make([]string, 20)
	for i := range kinds {
		kinds[i] = fmt.Sprintf("drop.kind%02d", i)
	}
	for d := 0; d < 700; d++ { // within the retention, so nothing leaves the front
		for _, k := range kinds {
			rec(f, h, at.Add(time.Duration(d)*24*time.Hour), vault.Activity{Kind: k, ConnectionID: "c1", Audit: true})
		}
	}
	by, _, all := countDrops(f)
	if by["c:c1"] > 400+731 {
		t.Fatalf("c1 has %d drop entries, want at most about %d", by["c:c1"], 400+731)
	}
	if all >= AllDrops {
		t.Fatalf("one sender filled the quarter (%d)", all)
	}
	if by["c:c1"] < 400+680 {
		t.Fatalf("c1 has %d drop entries: the daily line for all kinds went missing", by["c:c1"])
	}
}

// A clock set back across midnight writes no second line for the day, even
// after another sender's entry; a jump far ahead and back doesn't silence
// the lines until that date (§10.9).
func TestShareClockBackAcrossMidnight(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops+1, t0) // a line on Oct 2
	dayStart := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	back := dayStart.Add(-time.Minute) // Oct 1, 23:59
	rec(f, h, back, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c2", Audit: true})
	n := len(f.Entries())
	rec(f, h, back, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	if len(f.Entries()) != n {
		t.Fatal("a second line after the clock went back across midnight")
	}
	far := at.Add(30 * 24 * time.Hour)
	rec(f, h, far, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true}) // a line far ahead
	n = len(f.Entries())
	rec(f, h, t0.Add(24*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true}) // set back: Oct 3
	if len(f.Entries()) != n+1 || lastEntry(f).Kind != heldKind {
		t.Fatal("after a jump ahead and back, no line the next day")
	}
}

// The full line, with the clock set back across midnight, isn't written
// twice for the day.
func TestShareFullLineClockBack(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := t0
	for i := 0; f.sh.all < AllDrops; i++ {
		at = sendSpread(f, h, fmt.Sprintf("c%02d", i), "", "drop.rate_limited", min(SenderDrops, AllDrops-f.sh.all), at)
	}
	rec(f, h, at, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c99", Audit: true}) // the full line
	day := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, time.UTC)
	n := len(f.Entries())
	rec(f, h, day.Add(-time.Minute), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c98", Audit: true})
	if len(f.Entries()) != n {
		t.Fatal("a second full line after the clock went back across midnight")
	}
	rec(f, h, day.Add(48*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c98", Audit: true})
	if len(f.Entries()) != n+1 {
		t.Fatal("no full line two days later")
	}
}

// Finished hourly windows are evicted.
func TestShareWindowsEvicted(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := 0; i < 50; i++ {
		rec(f, h, t0, vault.Activity{Kind: "drop.rate_limited", ConnectionID: fmt.Sprintf("c%02d", i), Audit: true})
	}
	rec(f, h, t0.Add(2*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c99", Audit: true})
	if n := len(f.drops); n > 1 {
		t.Fatalf("%d windows kept after two hours, want only the new one", n)
	}
}

// Yesterday's day is kept: a line late on one day, another sender's entry
// after midnight, and the clock set back before midnight write no second
// line for that day.
func TestShareYesterdayKept(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	late := time.Date(2026, 10, 1, 23, 50, 0, 0, time.UTC)
	start := late.Add(-SenderDrops * 61 * time.Second)
	sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops, start)
	rec(f, h, late, vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true}) // the line, Oct 1
	rec(f, h, late.Add(20*time.Minute), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c2", Audit: true})
	n := len(f.Entries())
	rec(f, h, late.Add(5*time.Minute), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true}) // set back: Oct 1
	if len(f.Entries()) != n {
		t.Fatal("a second line for Oct 1 after the clock went back")
	}
}

// After a jump ahead and back, several refused messages the same day give
// one line, not one each: the day stored is the new one.
func TestShareOneLineAfterJumpAndBack(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	at := sendSpread(f, h, "c1", "", "drop.rate_limited", SenderDrops+1, t0)
	rec(f, h, at.Add(30*24*time.Hour), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	n := len(f.Entries())
	next := t0.Add(24 * time.Hour)
	for i := 0; i < 5; i++ {
		rec(f, h, next.Add(time.Duration(i)*time.Minute), vault.Activity{Kind: "drop.rate_limited", ConnectionID: "c1", Audit: true})
	}
	if got := len(f.Entries()) - n; got != 1 {
		t.Fatalf("%d lines the day after the clock came back, want 1", got)
	}
}

// At exactly 400 the line is stored under the key it was judged by, even
// when the append cuts one of the sender's own lines at the front: one line
// a day, not one per message.
func TestShareAtFourHundred(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	put := func(e *Entry, line bool) {
		e.Seq = f.st.Seq + 1
		e.ID = fmt.Sprintf("e%d", e.Seq)
		prev := f.st.Head
		if len(prev) == 0 {
			prev = make([]byte, 32)
		}
		e.Prev, e.Hash = prev, Hash(prev, e)
		f.st.Seq, f.st.Head = e.Seq, e.Hash
		f.st.Entries = append(f.st.Entries, e)
		if line {
			f.st.Lines = append(f.st.Lines, LineMark{Seq: e.Seq})
		}
	}
	at := t0
	for i := 0; i < SenderDrops; i++ { // c1's 200 lines at the front, from earlier days
		put(&Entry{At: at.Add(time.Duration(i) * time.Minute), Kind: heldKind, ConnectionID: "c1", Ref: fmt.Sprintf("drop.k%03d", i)}, true)
	}
	at = at.Add(24 * time.Hour)
	for i := 0; i < SenderDrops; i++ { // then its 200 rows
		put(&Entry{At: at.Add(time.Duration(i) * time.Minute), Kind: "drop.rate_limited", ConnectionID: "c1"}, false)
	}
	for len(f.st.Entries) < MaxEntries {
		put(&Entry{At: at.Add(5 * time.Hour), Kind: "item.viewed", DeviceID: "app1"}, false)
	}
	raw, _ := f.Save()
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	if g.sh.bySender["c:c1"] != SenderDrops || g.sh.lines["c:c1"] != SenderDrops {
		t.Fatalf("setup: c1 at %d rows and %d lines", g.sh.bySender["c:c1"], g.sh.lines["c:c1"])
	}
	d1 := at.Add(48 * time.Hour)
	for i := 0; i < 30; i++ { // each append cuts one of c1's lines at the front
		rec(g, h, d1.Add(time.Duration(i)*time.Second), vault.Activity{Kind: fmt.Sprintf("drop.x%02d", i), ConnectionID: "c1", Audit: true})
	}
	got := 0
	for _, e := range g.Entries() {
		if e.Kind == heldKind && e.ConnectionID == "c1" && !e.At.Before(d1) {
			got++
		}
	}
	if got != 1 {
		t.Fatalf("%d lines for c1 that day at the 400, want 1", got)
	}
}
