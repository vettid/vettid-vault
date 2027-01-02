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
	// Held from its first hour (Oct 2, 12:00 UTC) to Oct 5, 12:01: a line on
	// each of four UTC days.
	if held["c:c1"] != 4 {
		t.Fatalf("c1 has %d daily lines over four UTC days, want 4", held["c:c1"])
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
	if _, held3, _ := countDrops(g); held3["c:c1"] != held["c:c1"]+1 {
		t.Fatalf("daily lines %d the next day, want %d", held3["c:c1"], held["c:c1"]+1)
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
			if fmt.Sprint(f.sh.bySender, f.sh.all, f.sh.heldDay, f.sh.fullDay) != fmt.Sprint(g.sh.bySender, g.sh.all, g.sh.heldDay, g.sh.fullDay) {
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
