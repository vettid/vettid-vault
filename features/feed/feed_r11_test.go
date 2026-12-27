package feed

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

func r11size(f *Feature) int { b, _ := json.Marshal(f.st); return len(b) }

func r11act(r *rand.Rand, big bool) vault.Activity {
	kinds := []string{"message.received", "connection.request", "call.missed", "approval.pending", "identity.rotate_conflict", "identity.rotate_resolve_refused", "storage.full", "message.not_delivered"}
	a := vault.Activity{Kind: kinds[r.Intn(len(kinds))], Feed: true, Priority: []string{"", "low", "normal", "high", "urgent"}[r.Intn(5)]}
	if r.Intn(5) > 0 {
		a.ConnectionID = ulidFor(r.Intn(40))
	}
	a.Ref = strings.Repeat("R", 1+r.Intn(64))
	if big {
		a.Name = strings.Repeat("<", r.Intn(129))
		if r.Intn(4) == 0 {
			a.Ref = strings.Repeat("<", r.Intn(200))
		}
		if r.Intn(4) == 0 {
			a.Kind += strings.Repeat("k", r.Intn(64))
		}
		a.DeviceID = ulidFor(r.Intn(9))
	}
	switch r.Intn(5) {
	case 0:
		a.AskBatch = true
	case 1:
		a.Batch = time.Hour
	case 2:
		a.Batch, a.BatchWhileActive = time.Hour, true
	case 3:
		a.Key = strings.Repeat("K", 1+r.Intn(134)%3)
		a.Replace = "identity.rotate_conflict identity.rotate_resolve_refused"
	}
	return a
}

// Random operations (adds, guide syncs, updates, deletes, saves and reloads):
// a save never leaves the part past its term, the newest item is never
// dropped at a save, an add drops the least needed first, batches never
// outlive their items and guide versions stay bounded.
func TestFeedRandomStaysInTerm(t *testing.T) {
	worstOver, under, underMax, saveDrops, addDrops := 0, 0, 0, 0, 0
	for seed := range 4 { // 25 seeds of 1,500 steps pass too; this many keep the race run short
		r := rand.New(rand.NewSource(int64(seed)))
		f, h := New(), featuretest.NewHost()
		now := t0
		for step := range 600 {
			h.Reset()
			now = now.Add(time.Duration(r.Intn(60)) * time.Second)
			before := map[string]*Item{}
			for _, it := range f.st.Items {
				c := *it
				before[it.ID] = &c
			}
			newest := ""
			op := r.Intn(20)
			switch {
			case op < 9:
				rec(f, h, now, r11act(r, true))
			case op < 13:
				n := []int{1, 1, 3, 64}[r.Intn(4)]
				b := bigGuides(fmt.Sprintf("s%dx", r.Intn(400)), n, []string{"low", "urgent"}[r.Intn(2)])
				b = strings.ReplaceAll(b, `"version":1`, fmt.Sprintf(`"version":%d`, 1+r.Intn(5)))
				if !featuretest.Call(f, h, now, "app", "guide.sync", b).OK() {
					t.Fatal("sync")
				}
			case op < 17 && len(f.st.Items) > 0:
				id := f.st.Items[r.Intn(len(f.st.Items))].ID
				featuretest.Call(f, h, now, "app", "feed.update", `{"item_id":"`+id+`","status":"`+[]string{"active", "read", "archived"}[r.Intn(3)]+`","priority":"`+[]string{"low", "normal", "high", "urgent"}[r.Intn(4)]+`"}`)
			case op < 18 && len(f.st.Items) > 0:
				featuretest.Call(f, h, now, "app", "feed.delete", `{"item_id":"`+f.st.Items[r.Intn(len(f.st.Items))].ID+`"}`)
			case op == 18:
				if len(f.st.Items) > 0 {
					newest = f.st.Items[len(f.st.Items)-1].ID
				}
				n := len(f.st.Items)
				out, err := f.Save()
				if err != nil || len(out) > vault.FeedTerm-feedSlack {
					t.Fatalf("seed %d step %d saved %d %v", seed, step, len(out), err)
				}
				if len(f.st.Items) < n {
					saveDrops++
				}
				if newest != "" && f.find(newest) == nil {
					t.Fatal("newest dropped at save")
				}
				if r.Intn(3) == 0 {
					g := New()
					if err := g.Load(out); err != nil {
						t.Fatal(err)
					}
					f = g
				}
			}
			real := r11size(f)
			if real > vault.FeedTerm && real-vault.FeedTerm > worstOver {
				worstOver = real - vault.FeedTerm
			}
			if f.measured >= 0 && real > f.measured+f.grown {
				under++
				underMax = max(underMax, real-f.measured-f.grown)
			}
			// what was dropped, against what stayed
			gone := 0
			minKept := 9
			for i, it := range f.st.Items {
				if i < len(f.st.Items)-1 && before[it.ID] != nil {
					minKept = min(minKept, dropRank(before[it.ID]))
				}
			}
			for id, it := range before {
				if f.find(id) == nil {
					gone++
					if dropRank(it) > 2 && op < 13 && minKept < dropRank(it) && len(before) < 900 {
						t.Fatalf("seed %d step %d: rank %d dropped, rank %d kept", seed, step, dropRank(it), minKept)
					}
				}
			}
			if gone > 0 && op < 13 {
				addDrops++
			}
			for k, b := range f.st.Batches {
				if it := f.find(b.ItemID); it == nil {
					t.Fatalf("batch %s without item", k)
				}
			}
			if len(f.st.Guides) > MaxGuideIDs {
				t.Fatal("guides")
			}
		}
	}
	t.Logf("worst over the term between saves %d; estimate below the real size %d times, by at most %d; saves that dropped %d; adds that dropped %d", worstOver, under, underMax, saveDrops, addDrops)
}

// §10.4.1: an ask's batch (its 10-minute window, no window of its own)
// goes on past another item of another connection.
func TestAskBatchGoesOnPastAnotherItem(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	ask := vault.Activity{Kind: "grant.request", ConnectionID: "c1", Ref: "r", Feed: true, Priority: "high", AskBatch: true}
	rec(f, h, t0, ask)
	rec(f, h, t0.Add(time.Minute), vault.Activity{Kind: "connection.added", ConnectionID: "c2", Feed: true})
	rec(f, h, t0.Add(2*time.Minute), ask)
	if its := f.Items(); len(its) != 2 || its[0].Count != 2 {
		t.Fatalf("%+v", its)
	}
	rec(f, h, t0.Add(11*time.Minute), vault.Activity{Kind: "connection.added", ConnectionID: "c3", Feed: true})
	if _, open := f.st.Batches["c1"]; open {
		t.Fatal("the ask's batch is kept past its 10 minutes")
	}
	rec(f, h, t0.Add(12*time.Minute), ask) // past the ask's 10 minutes: a new item
	if its := f.Items(); len(its) != 4 {
		t.Fatalf("after the window: %d items", len(its))
	}
}

// An older part with more guide versions than kept: Save bounds them
// first, below the term as well, and drops no item for them.
func TestFeedSaveBoundsGuideVersions(t *testing.T) {
	for _, n := range []int{300, 20000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			f, h := New(), featuretest.NewHost()
			rec(f, h, t0, vault.Activity{Kind: "connection.fork_suspected", ConnectionID: ulidFor(1), Feed: true, Priority: "urgent"})
			for i := range 300 {
				rec(f, h, t0.Add(time.Second*time.Duration(i)), vault.Activity{Kind: "message.received", ConnectionID: ulidFor(i), Ref: ulidFor(i), Feed: true})
			}
			for i := range n {
				f.st.Guides[fmt.Sprintf("%064d", i)] = 1
			}
			raw := mustJSON(t, f.st)
			if over := len(raw) > vault.FeedTerm; over != (n == 20000) {
				t.Fatalf("setup: %d bytes, over the term %v", len(raw), over)
			}
			g := New()
			if err := g.Load(raw); err != nil {
				t.Fatal(err)
			}
			out, err := g.Save()
			if err != nil || len(out) > vault.FeedTerm-feedSlack {
				t.Fatalf("saved %d bytes, %v", len(out), err)
			}
			if len(g.st.Guides) > MaxGuideIDs {
				t.Fatalf("%d guide versions saved", len(g.st.Guides))
			}
			if len(g.st.Items) != 301 || g.st.Items[0].Priority != "urgent" {
				t.Fatalf("%d items kept: versions alone pushed items out", len(g.st.Items))
			}
		})
	}
}

// Save bounds the open batches as it bounds the guide versions: one whose
// item was deleted is not saved.
func TestFeedSaveDropsDeadBatches(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "message.not_delivered", ConnectionID: "c1", Ref: "m", Feed: true, Batch: time.Hour})
	if len(f.st.Batches) != 1 {
		t.Fatal("setup: no batch")
	}
	f.st.Items[0].Status = StatusDeleted
	raw, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Batches map[string]json.RawMessage `json:"batches"`
	}
	if err := json.Unmarshal(raw, &st); err != nil || len(st.Batches) != 0 {
		t.Fatalf("saved batches %d (%v): a batch of a deleted item was saved", len(st.Batches), err)
	}
}
