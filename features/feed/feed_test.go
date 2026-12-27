package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

var t0 = time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)

func rec(f *Feature, h *featuretest.Host, at time.Time, a vault.Activity) {
	f.RecordActivity(vault.NewSession(context.Background(), h, vault.PeerInfo{}, at, nil), a)
}

type listed struct {
	Items []struct {
		ID     string `json:"item_id"`
		Seq    uint64 `json:"seq"`
		Kind   string `json:"kind"`
		Status string `json:"status"`
		Title  string `json:"title"`
	} `json:"items"`
	Seq uint64 `json:"seq"`
}

func list(t *testing.T, f *Feature, h *featuretest.Host, body string) listed {
	t.Helper()
	r := featuretest.Call(f, h, t0, "app", "feed.list", body)
	var l listed
	if !r.OK() || json.Unmarshal(r.Body, &l) != nil {
		t.Fatalf("feed.list %s: %q", body, r.Code)
	}
	return l
}

func TestItemsAndSync(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "connection.request", Ref: "p1", Feed: true})
	rec(f, h, t0, vault.Activity{Kind: "audit.only", Audit: true})
	rec(f, h, t0.Add(time.Second), vault.Activity{Kind: "credential.password_failed", Feed: true, Priority: "high"})
	if ev := h.SentOfType("feed.event"); len(ev) != 2 || ev[0].To != "devices" {
		t.Fatalf("feed.event: %+v", ev)
	}
	l := list(t, f, h, `{}`)
	if len(l.Items) != 2 || l.Items[0].Kind != "credential.password_failed" || l.Seq != 2 {
		t.Fatalf("list: %+v", l)
	}
	first := l.Items[1].ID
	h.Reset()
	r := featuretest.Call(f, h, t0, "desktop", "feed.update", `{"item_id":"`+first+`","status":"read"}`)
	if !r.OK() || !strings.Contains(string(r.Body), `"read"`) {
		t.Fatalf("update: %q %s", r.Code, r.Body)
	}
	if ev := h.SentOfType("sync.event"); len(ev) != 1 || ev[0].To != "devices-except:dev-desktop" || !strings.Contains(string(ev[0].Body), "feed.updated") {
		t.Fatal("sync.event feed.updated")
	}
	if l := list(t, f, h, `{"status":"read"}`); len(l.Items) != 1 || l.Items[0].ID != first {
		t.Fatal("status filter")
	}
	if r := featuretest.Call(f, h, t0, "app", "feed.delete", `{"item_id":"`+first+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if r := featuretest.Call(f, h, t0, "app", "feed.get", `{"item_id":"`+first+`"}`); r.Code != "not_found" {
		t.Fatal("deleted item readable")
	}
	// Catch-up after seq 2 sees the update and the tombstone.
	l = list(t, f, h, `{"after_seq":2}`)
	if len(l.Items) != 1 || l.Items[0].Status != "deleted" || l.Seq != 4 {
		t.Fatalf("catch-up: %+v", l)
	}
	g := New()
	featuretest.RoundTrip(t, f, g)
	if len(g.Items()) != 2 {
		t.Fatal("round trip")
	}
}

func TestGuides(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	body := `{"guides":[{"guide_id":"welcome","version":1,"title":"Welcome","message":"Hi"},{"guide_id":"pin","version":2,"title":"PIN","message":"..","priority":"high"}]}`
	r := featuretest.Call(f, h, t0, "app", "guide.sync", body)
	if !r.OK() || string(r.Body) != `{"created":2,"updated":0}` {
		t.Fatalf("sync: %s", r.Body)
	}
	// Idempotent.
	if r := featuretest.Call(f, h, t0, "desktop", "guide.sync", body); string(r.Body) != `{"created":0,"updated":0}` {
		t.Fatalf("repeat: %s", r.Body)
	}
	r = featuretest.Call(f, h, t0, "app", "guide.sync", `{"guides":[{"guide_id":"welcome","version":2,"title":"Welcome!","message":"Hi"}]}`)
	if string(r.Body) != `{"created":0,"updated":1}` {
		t.Fatalf("update: %s", r.Body)
	}
	if l := list(t, f, h, `{}`); len(l.Items) != 3 || l.Items[0].Title != "Welcome!" {
		t.Fatalf("items: %+v", l)
	}
}

func TestAuthorizationAndBadBodies(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for _, typ := range []string{"feed.list", "feed.update", "guide.sync"} {
		if r := featuretest.Call(f, h, t0, "agent", typ, `{}`); r.Code != "forbidden" {
			t.Fatalf("agent may send %s", typ)
		}
	}
	for _, c := range []struct{ typ, body string }{
		{"feed.list", `{"status":"deleted"}`},
		{"feed.list", `{"limit":0}`},
		{"feed.update", `{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V"}`},
		{"feed.update", `{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","status":"deleted"}`},
		{"feed.update", `{"item_id":"x","status":"read"}`},
		{"guide.sync", `{"guides":[{"guide_id":"A","version":1,"title":"t","message":""}]}`},
		{"guide.sync", `{"guides":[{"guide_id":"a","version":0,"title":"t","message":""}]}`},
		{"guide.sync", `{"guides":[{"guide_id":"a","version":1,"title":"","message":""}]}`},
		{"guide.sync", `{"guides":[{"guide_id":"a","version":1,"title":"t","message":""},{"guide_id":"a","version":2,"title":"t","message":""}]}`},
	} {
		if r := featuretest.Call(f, h, t0, "app", c.typ, c.body); r.Code != "bad_request" {
			t.Errorf("%s %s: %q", c.typ, c.body, r.Code)
		}
	}
	if r := featuretest.Call(f, h, t0, "app", "feed.update", `{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","status":"read"}`); r.Code != "not_found" {
		t.Error("unknown item")
	}
}

func TestRetention(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "a", Feed: true})
	rec(f, h, t0.Add(31*24*time.Hour), vault.Activity{Kind: "b", Feed: true})
	if it := f.Items(); len(it) != 1 || it[0].Kind != "b" {
		t.Fatal("default 30-day retention")
	}
	for i := 0; i < MaxItems+3; i++ {
		rec(f, h, t0.Add(31*24*time.Hour), vault.Activity{Kind: "c", Feed: true})
	}
	if n := len(f.Items()); n != MaxItems {
		t.Fatalf("cap: %d", n)
	}
}

func FuzzParseList(f *testing.F) {
	f.Add([]byte(`{"status":"active","after_seq":3,"limit":5}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := ParseList(b); err == nil && (q.Limit < 1 || q.Limit > MaxLimit) {
			t.Fatal("bad limit accepted")
		}
	})
}

func FuzzParseUpdate(f *testing.F) {
	f.Add([]byte(`{"item_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","status":"archived","priority":"low"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if u, err := ParseUpdate(b); err == nil && u.Status == StatusDeleted {
			t.Fatal("delete through update")
		}
	})
}

func FuzzParseGuides(f *testing.F) {
	f.Add([]byte(`{"guides":[{"guide_id":"a","version":1,"title":"t","message":"m","priority":"urgent"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		gs, err := ParseGuides(b)
		if err != nil {
			return
		}
		if len(gs) > MaxGuides {
			t.Fatal("too many guides")
		}
		for _, g := range gs {
			if g.Version < 1 || g.Title == "" || !priorities[g.Priority] {
				t.Fatal("invalid guide accepted")
			}
		}
	})
}

// A batched kind (card GC #6875's not-delivered notice): items of one kind
// for one connection within the window form one item with a count; another
// kind, another connection, or the window's end starts a new one; asks keep
// their own batch.
func TestKindBatch(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	nd := func(at time.Time, kind, conn string) {
		rec(f, h, at, vault.Activity{Kind: kind, ConnectionID: conn, Ref: "m", Feed: true, Batch: time.Hour})
	}
	nd(t0, "message.not_delivered", "c1")
	nd(t0.Add(20*time.Minute), "message.not_delivered", "c1")
	nd(t0.Add(30*time.Minute), "message.not_delivered", "c1")
	nd(t0.Add(30*time.Minute), "message.delivery_unconfirmed", "c1")
	nd(t0.Add(30*time.Minute), "message.not_delivered", "c2")
	rec(f, h, t0.Add(31*time.Minute), vault.Activity{Kind: "grant.request", ConnectionID: "c1", Feed: true, AskBatch: true})
	nd(t0.Add(61*time.Minute), "message.not_delivered", "c1")
	its := f.Items()
	if len(its) != 5 {
		t.Fatalf("%d items", len(its))
	}
	if its[0].Kind != "message.not_delivered" || its[0].Count != 3 {
		t.Fatalf("the first batch: %+v", its[0])
	}
	for _, it := range its[1:] {
		if it.Count > 1 {
			t.Fatalf("%+v batched", it)
		}
	}
	g := New()
	featuretest.RoundTrip(t, f, g)
	if len(g.Items()) != 5 {
		t.Fatal("round trip")
	}
	// The window survives a reload: 40 minutes into the last batch (past an
	// ask's 10) still counts into it.
	rec(g, h, t0.Add(101*time.Minute), vault.Activity{Kind: "message.not_delivered", ConnectionID: "c1", Ref: "m", Feed: true, Batch: time.Hour})
	if its := g.Items(); len(its) != 5 || its[4].Count != 2 {
		t.Fatalf("after a reload: %d items, last %+v", len(its), its[len(its)-1])
	}
}

// A not-delivered item carries the connection's name, in the item and its
// wire form, for a connection that may be gone when it is shown.
func TestItemName(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "message.not_delivered", ConnectionID: "c1", Name: "Alex", Ref: "m", Feed: true, Batch: time.Hour})
	if its := f.Items(); len(its) != 1 || its[0].Name != "Alex" {
		t.Fatalf("%+v", f.Items())
	}
	it := f.Items()[0]
	if !strings.Contains(string(ItemJSON(&it)), `"connection_name":"Alex"`) {
		t.Fatalf("wire form: %s", ItemJSON(&it))
	}
}

// Missed calls merge (VAULT-MESSAGING §10.10, C2 V5): BatchWhileActive
// merges into the connection's item while it is still active and within
// the window, the item taking the latest ref; once the member read it, the
// next makes a new item.
func TestBatchWhileActive(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	missed := func(at time.Time, ref string) {
		rec(f, h, at, vault.Activity{Kind: "call.missed", ConnectionID: "c1", Ref: ref, Feed: true, Priority: "high",
			Batch: 24 * time.Hour, BatchWhileActive: true})
	}
	missed(t0, "call1")
	missed(t0.Add(time.Hour), "call2")
	its := f.Items()
	if len(its) != 1 || its[0].Count != 2 || its[0].Ref != "call2" {
		t.Fatalf("merged: %+v", its)
	}
	if r := featuretest.Call(f, h, t0.Add(2*time.Hour), "app", "feed.update", `{"item_id":"`+its[0].ID+`","status":"read"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	missed(t0.Add(3*time.Hour), "call3")
	if its := f.Items(); len(its) != 2 || its[1].Ref != "call3" || its[1].Count > 1 || its[0].Ref != "call2" {
		t.Fatalf("after the read: %+v", its)
	}
	g := New()
	featuretest.RoundTrip(t, f, g) // the batch survives a save and a load
	recG := func(at time.Time, ref string) {
		rec(g, h, at, vault.Activity{Kind: "call.missed", ConnectionID: "c1", Ref: ref, Feed: true, Priority: "high",
			Batch: 24 * time.Hour, BatchWhileActive: true})
	}
	recG(t0.Add(4*time.Hour), "call4")
	if its := g.Items(); len(its) != 2 || its[1].Count != 2 || its[1].Ref != "call4" {
		t.Fatalf("the new batch after a load: %+v", its)
	}
	// 24 hours from its first, the item no longer merges.
	recG(t0.Add(3*time.Hour+24*time.Hour), "call5")
	if its := g.Items(); len(its) != 3 || its[2].Ref != "call5" {
		t.Fatalf("after 24 hours: %+v", its)
	}
	// Archived or deleted ends a batch too.
	for i, st := range []string{"archived", "deleted"} {
		its := g.Items()
		last := its[len(its)-1]
		at := t0.Add(28*time.Hour + time.Duration(i)*time.Hour)
		if st == "deleted" {
			featuretest.Call(g, h, at, "app", "feed.delete", `{"item_id":"`+last.ID+`"}`)
		} else {
			featuretest.Call(g, h, at, "app", "feed.update", `{"item_id":"`+last.ID+`","status":"`+st+`"}`)
		}
		n := len(g.Items())
		recG(at.Add(time.Minute), "after-"+st)
		if its := g.Items(); len(its) <= n-1 || its[len(its)-1].Ref != "after-"+st || its[len(its)-1].Count > 1 {
			t.Fatalf("after %s: %+v", st, its)
		}
	}
}

// An ask batch keeps its first ref (only a missed-call batch takes the
// latest); an item read and set active again doesn't merge again.
func TestBatchRefAndReactivated(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "grant.request", ConnectionID: "c1", Ref: "first", Feed: true, AskBatch: true})
	rec(f, h, t0.Add(time.Minute), vault.Activity{Kind: "grant.request", ConnectionID: "c1", Ref: "second", Feed: true, AskBatch: true})
	if its := f.Items(); len(its) != 1 || its[0].Ref != "first" || its[0].Count != 2 {
		t.Fatalf("ask batch: %+v", its)
	}
	g, h2 := New(), featuretest.NewHost()
	missed := func(at time.Time, ref string) {
		rec(g, h2, at, vault.Activity{Kind: "call.missed", ConnectionID: "c1", Ref: ref, Feed: true, Batch: 24 * time.Hour, BatchWhileActive: true})
	}
	missed(t0, "a")
	id := g.Items()[0].ID
	featuretest.Call(g, h2, t0.Add(time.Minute), "app", "feed.update", `{"item_id":"`+id+`","status":"read"}`)
	featuretest.Call(g, h2, t0.Add(2*time.Minute), "app", "feed.update", `{"item_id":"`+id+`","status":"active"}`)
	missed(t0.Add(3*time.Minute), "b")
	if its := g.Items(); len(its) != 2 || its[1].Ref != "b" {
		t.Fatalf("after read and active again: %+v", its)
	}
}

// A refused resolve's item replaces the conflict's in place (0.100.5 §3.4
// "Order"), matched by the conflict's ref (its two candidates), at any time
// precision: one item, the same id, active again, the refusal's time, a
// new seq, last in the list. A later refusal replaces it again, and a relay
// fork's item replaces it (rule C "Relay links"). Another connection's
// item, a deleted one, or another conflict's (another ref) is not replaced.
func TestReplaceInPlace(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	tc := t0.Add(123456789 * time.Nanosecond)            // a conflict's time, not on a millisecond
	key := func(ref string) string { return "X:" + ref } // the conflict's old_ik and candidates
	conflict := func(conn, ref string, at time.Time) {
		rec(f, h, at, vault.Activity{Kind: "identity.rotate_conflict", ConnectionID: conn, Ref: ref, Key: key(ref), Feed: true, Priority: "high"})
	}
	refuse := func(conn, ref string, at time.Time) {
		rec(f, h, at, vault.Activity{Kind: "identity.rotate_resolve_refused", ConnectionID: conn, Ref: ref, Feed: true, Priority: "high",
			Replace: "identity.rotate_conflict", Key: key(ref)})
	}
	conflict("c1", "A/B", tc)
	conflict("c2", "A/B", tc)
	conflict("c1", "C/D", tc) // a second conflict of c1 in the same tick
	f.st.Items[0].Status = StatusRead
	id, seq := f.st.Items[0].ID, f.st.Items[0].Seq
	refuse("c1", "A/B", tc.Add(time.Microsecond))
	refuse("c1", "A/B", tc.Add(time.Minute))
	its := f.Items()
	last := its[len(its)-1]
	if len(its) != 3 || last.ID != id || last.Kind != "identity.rotate_resolve_refused" || last.Status != StatusActive ||
		!last.At.Equal(tc.Add(time.Minute).Truncate(time.Millisecond)) || last.Seq <= seq+1 {
		t.Fatalf("not replaced in place: %+v", its)
	}
	if its[0].ConnectionID != "c2" || its[0].Kind != "identity.rotate_conflict" || its[1].Ref != "C/D" || its[1].Kind != "identity.rotate_conflict" {
		t.Fatalf("another connection's or another conflict's item replaced: %+v", its)
	}
	// The latest of two items it may replace: a plain refusal item after the
	// conflict's (c2), then a replacing one takes the refusal's.
	rec(f, h, tc.Add(2*time.Minute), vault.Activity{Kind: "identity.rotate_resolve_refused", ConnectionID: "c2", Ref: "A/B", Key: key("A/B"), Feed: true, Priority: "high"})
	latest := f.Items()[3].ID
	refuse("c2", "A/B", tc.Add(3*time.Minute))
	its = f.Items()
	if len(its) != 4 || its[3].ID != latest || its[0].Kind != "identity.rotate_conflict" {
		t.Fatalf("not the latest replaced: %+v", its)
	}
	// A relay fork's item replaces the refusal's.
	rec(f, h, tc.Add(4*time.Minute), vault.Activity{Kind: "connection.fork_suspected", ConnectionID: "c1", Ref: "relay", Feed: true, Priority: "high",
		Replace: "identity.rotate_conflict identity.rotate_resolve_refused", Key: key("A/B")})
	its = f.Items()
	if len(its) != 4 || its[3].ID != id || its[3].Kind != "connection.fork_suspected" || its[3].Ref != "relay" {
		t.Fatalf("the relay fork did not replace the refusal: %+v", its)
	}
	// Deleted: a refusal adds an item.
	f.st.Items[1].Status = StatusDeleted // c1's C/D conflict
	refuse("c1", "C/D", tc.Add(5*time.Minute))
	if its := f.Items(); len(its) != 5 || its[4].Ref != "C/D" {
		t.Fatalf("a deleted item replaced: %d items", len(its))
	}
	// The same pair at another old_ik (a dishonest peer): its own key. With
	// its item deleted, its refusal adds an item; the older conflict's item,
	// with the same ref, is left as it was.
	g := New()
	rec(g, h, tc, vault.Activity{Kind: "identity.rotate_conflict", ConnectionID: "c1", Ref: "A/B", Key: "X:A/B", Feed: true, Priority: "high"})
	rec(g, h, tc, vault.Activity{Kind: "identity.rotate_conflict", ConnectionID: "c1", Ref: "A/B", Key: "Y:A/B", Feed: true, Priority: "high"})
	g.st.Items[0].Status = StatusRead
	g.st.Items[1].Status = StatusDeleted
	old := *g.st.Items[0]
	rec(g, h, tc.Add(time.Minute), vault.Activity{Kind: "identity.rotate_resolve_refused", ConnectionID: "c1", Ref: "A/B", Key: "Y:A/B", Feed: true,
		Priority: "high", Replace: "identity.rotate_conflict"})
	its = g.Items()
	if len(its) != 3 || its[0] != old || its[2].Kind != "identity.rotate_resolve_refused" || its[2].Key != "Y:A/B" {
		t.Fatalf("another conflict's item with the same pair taken: %+v", its)
	}
}

// Replace without a Key replaces nothing: a new item is added, even beside
// an unkeyed item of the same kind and connection.
func TestReplaceNeedsAKey(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "identity.rotate_conflict", ConnectionID: "c1", Ref: "A/B", Feed: true})
	rec(f, h, t0.Add(time.Minute), vault.Activity{Kind: "identity.rotate_resolve_refused", ConnectionID: "c1", Ref: "A/B", Feed: true,
		Replace: "identity.rotate_conflict"})
	if its := f.Items(); len(its) != 2 || its[0].Kind != "identity.rotate_conflict" {
		t.Fatalf("replaced without a key: %+v", its)
	}
}

// bigGuides is a guide.sync of n guides from id prefix p, each with the
// longest title and message, of characters the encoder escapes (six
// bytes each as stored).
func bigGuides(p string, n int, prio string) string {
	var gs []string
	for i := range n {
		gs = append(gs, `{"guide_id":"`+p+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)+`","version":1,"title":"`+strings.Repeat("<", MaxGuideTitle)+
			`","message":"`+strings.Repeat("<", MaxGuideMessage)+`","priority":"`+prio+`"}`)
	}
	return `{"guides":[` + strings.Join(gs, ",") + `]}`
}

func itoa(i int) string { return strconv.Itoa(i) }

// The feed's part, as stored, stays within its term (§7.5), whatever its
// items: a feed of the largest guides is pruned by size, the newest kept,
// and its guide versions stay bounded.
func TestFeedFitsItsTermWithLargestGuides(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for round := range 40 {
		r := featuretest.Call(f, h, t0.Add(time.Duration(round)*time.Minute), "app", "guide.sync", bigGuides(string(rune('a'+round%26))+itoa(round), MaxGuides, "normal"))
		if !r.OK() {
			t.Fatalf("guide.sync: %q", r.Code)
		}
		if n := f.size(); n > vault.FeedTerm {
			t.Fatalf("round %d: the feed is %d bytes, over its term %d", round, n, vault.FeedTerm)
		}
		if len(f.st.Guides) > MaxGuideIDs {
			t.Fatalf("round %d: %d guide versions kept", round, len(f.st.Guides))
		}
	}
	its := f.Items()
	if len(its) == 0 || its[len(its)-1].Ref != "n39063" {
		t.Fatalf("the newest guide is not kept: %d items", len(its))
	}
	if one, _ := json.Marshal(its[len(its)-1]); len(one) < 25000 {
		t.Fatalf("setup: the largest guide is only %d bytes as stored", len(one))
	}
}

// The largest item another kind can make (a name of 128 bytes of escaped
// characters, a match key of three keys, ids): a full feed of them fits.
func TestFeedFitsItsTermWithLargestItems(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	name := strings.Repeat("<", 128)
	key := strings.Repeat("A", 3*44+2)
	for i := range MaxItems + 50 {
		rec(f, h, t0.Add(time.Duration(i)*time.Second), vault.Activity{Kind: "identity.rotate_conflict", ConnectionID: strings.Repeat("C", 26), Name: name,
			DeviceID: strings.Repeat("D", 26), Ref: strings.Repeat("R", 64), Key: key, Feed: true, Priority: "high"})
		if n := f.size(); n > vault.FeedTerm {
			t.Fatalf("item %d: the feed is %d bytes, over its term", i, n)
		}
	}
	if len(f.Items()) == 0 {
		t.Fatal("nothing kept")
	}
}

// Dropped for size, an urgent item not yet read goes after the guides,
// read items and ordinary ones, however old it is.
func TestFeedSizeKeepsUrgentUnread(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "connection.fork_suspected", ConnectionID: "c1", Ref: "relay_revoked", Feed: true, Priority: "urgent"})
	urgent := f.Items()[0].ID
	for round := range 40 {
		featuretest.Call(f, h, t0.Add(time.Duration(round+1)*time.Minute), "app", "guide.sync", bigGuides("g"+itoa(round), MaxGuides, "urgent"))
	}
	if f.find(urgent) == nil {
		t.Fatal("the urgent unread item went before guides")
	}
	if n := f.size(); n > vault.FeedTerm {
		t.Fatalf("the feed is %d bytes", n)
	}
}

// Open batches never outnumber the items: one whose item the size prune
// dropped goes with it.
func TestFeedBatchesGoWithTheirItems(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := range 20 {
		rec(f, h, t0, vault.Activity{Kind: "message.not_delivered", ConnectionID: "c" + itoa(i), Ref: "m", Feed: true, Batch: time.Hour})
	}
	for _, it := range f.st.Items {
		it.Status = StatusRead // read: dropped for size before the guides
	}
	for round := range 40 {
		// One guide a call, so that a size prune is the call's last step.
		for g := range MaxGuides {
			featuretest.Call(f, h, t0.Add(time.Duration(round+1)*time.Second), "app", "guide.sync", bigGuides("b"+itoa(round)+"x"+itoa(g)+"y", 1, "normal"))
			for k, b := range f.st.Batches {
				if f.find(b.ItemID) == nil {
					t.Fatalf("round %d: batch %s outlived its item", round, k)
				}
			}
		}
	}
	if len(f.st.Batches) > len(f.st.Items) {
		t.Fatalf("%d batches, %d items", len(f.st.Batches), len(f.st.Items))
	}
}

// A feed loaded over its term (a state from before the bound) is saved
// within it, and brought within it at the next item, also in a feature
// that had measured a small feed before.
func TestFeedLoadedOverItsTerm(t *testing.T) {
	big, h := New(), featuretest.NewHost()
	for round := range 40 {
		featuretest.Call(big, h, t0.Add(time.Duration(round)*time.Second), "app", "guide.sync", bigGuides("l"+itoa(round), MaxGuides, "normal"))
	}
	var items []*Item
	for range 3 {
		items = append(items, big.st.Items...)
	}
	for i, it := range items {
		c := *it
		c.ID = it.ID + itoa(i)
		items[i] = &c
	}
	big.st.Items = items
	raw, err := json.Marshal(big.st) // as a state from before the bound was stored
	if err != nil || len(raw) <= vault.FeedTerm {
		t.Fatalf("setup: %d bytes, %v", len(raw), err)
	}
	f := New()
	rec(f, h, t0, vault.Activity{Kind: "connection.added", ConnectionID: "c1", Feed: true}) // measured, small
	if err := f.Load(raw); err != nil {
		t.Fatal(err)
	}
	if out, _ := f.Save(); len(out) > vault.FeedTerm {
		t.Fatalf("saved at %d bytes after the load", len(out))
	}
	if err := f.Load(raw); err != nil {
		t.Fatal(err)
	}
	rec(f, h, t0.Add(time.Minute), vault.Activity{Kind: "connection.added", ConnectionID: "c2", Feed: true})
	if n := len(mustJSON(t, f.st)); n > vault.FeedTerm {
		t.Fatalf("still %d bytes after the next item", n)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// padded is an item of about 100 KB as stored (its match key), of the
// given kind, status and priority, at minute i.
func padded(i int, kind, status, prio string) *Item {
	return &Item{ID: ulidFor(i), Seq: uint64(i + 1), Kind: kind, At: t0.Add(time.Duration(i) * time.Minute), Status: status,
		Priority: prio, ConnectionID: "c", Ref: "r" + itoa(i), Key: strings.Repeat("K", 100000)}
}

// keptIdx is the minutes of the items left.
func keptIdx(f *Feature) []int {
	var out []int
	for _, it := range f.st.Items {
		out = append(out, int(it.At.Sub(t0)/time.Minute))
	}
	return out
}

// §7.5's order of dropping for size, at Save: deleted, then read or
// archived, then guides, then other active items, high or urgent active
// items last; the oldest first within each; never the newest. Each item is
// about 100 KB, so 8 fit below the low-water mark and 9 do not.
func TestFeedDropOrder(t *testing.T) {
	t.Run("deleted, read, archived, then the oldest guides", func(t *testing.T) {
		f := New()
		kinds := []struct{ kind, status, prio string }{
			{"x", StatusActive, "urgent"}, {"x", StatusActive, "normal"}, {"guide", StatusActive, "urgent"}, {"x", StatusRead, "normal"},
			{"x", StatusDeleted, "normal"}, {"x", StatusActive, "high"}, {"x", StatusActive, "normal"}, {"guide", StatusActive, "low"},
			{"x", StatusRead, "urgent"}, {"x", StatusDeleted, "urgent"}, {"x", StatusActive, "normal"}, {"guide", StatusActive, "normal"},
			{"x", StatusArchived, "high"}, {"x", StatusActive, "normal"}, {"guide", StatusActive, "low"},
		}
		for i, k := range kinds {
			f.st.Items = append(f.st.Items, padded(i, k.kind, k.status, k.prio))
		}
		out, err := f.Save()
		if err != nil || len(out) > vault.FeedTerm-feedSlack-feedLowWater {
			t.Fatalf("saved %d bytes (%v), past the low-water mark", len(out), err)
		}
		// Dropped: deleted 4 and 9; read 3 and 8, archived 12; then the
		// oldest guides 2 and 7. Guide 11 stays, and so does the newest
		// (14, a guide too).
		if got, want := fmt.Sprint(keptIdx(f)), fmt.Sprint([]int{0, 1, 5, 6, 10, 11, 13, 14}); got != want {
			t.Fatalf("kept %s, want %s", got, want)
		}
	})
	t.Run("ordinary before high or urgent", func(t *testing.T) {
		f := New()
		for i := range 12 {
			prio := "normal"
			if i%2 == 1 {
				prio = []string{"high", "urgent"}[i%4/2]
			}
			f.st.Items = append(f.st.Items, padded(i, "x", StatusActive, prio))
		}
		if _, err := f.Save(); err != nil {
			t.Fatal(err)
		}
		if got, want := fmt.Sprint(keptIdx(f)), fmt.Sprint([]int{1, 3, 5, 7, 8, 9, 10, 11}); got != want {
			t.Fatalf("kept %s, want %s", got, want)
		}
	})
}

// A change that adds no item (archiving every item) is caught at Save:
// the part stays within its term.
func TestFeedFitsAfterUpdates(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	for i := 0; len(mustJSON(t, f.st)) < vault.FeedTerm-feedSlack-200; i++ {
		f.st.Items = append(f.st.Items, &Item{ID: ulidFor(i), Seq: uint64(i + 1), Kind: "x", At: t0, Status: StatusActive, Priority: "low",
			Ref: "r", Key: strings.Repeat("K", 900)})
	}
	f.st.Seq = uint64(len(f.st.Items))
	for _, it := range f.st.Items {
		r := featuretest.Call(f, h, t0, "app", "feed.update", `{"item_id":"`+it.ID+`","status":"archived","priority":"urgent"}`)
		if !r.OK() {
			t.Fatalf("feed.update: %q", r.Code)
		}
	}
	if n := len(mustJSON(t, f.st)); n <= vault.FeedTerm {
		t.Fatalf("setup: the updates left the feed at %d bytes, within its term", n)
	}
	if out, _ := f.Save(); len(out) > vault.FeedTerm {
		t.Fatalf("saved %d bytes after the updates", len(out))
	}
}

// Past MaxGuideIDs, the guide versions of guides no longer in the feed go
// first, in id order; those still shown are kept.
func TestFeedGuideVersionsKept(t *testing.T) {
	f := New()
	for i := range MaxGuideIDs + 44 {
		f.st.Guides["g"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)] = 1
	}
	for i := MaxGuideIDs; i < MaxGuideIDs+44; i++ { // the 44 newest ids are shown
		f.st.Items = append(f.st.Items, &Item{ID: ulidFor(i), Kind: "guide", Status: StatusActive, Ref: "g" + itoa(i)})
	}
	f.pruneGuides()
	if len(f.st.Guides) != MaxGuideIDs {
		t.Fatalf("%d guide versions kept", len(f.st.Guides))
	}
	for i := range MaxGuideIDs + 44 {
		id := "g" + strings.Repeat("0", 3-len(itoa(i))) + itoa(i)
		_, kept := f.st.Guides[id]
		if want := i >= 44; kept != want {
			t.Fatalf("guide %s kept %v, want %v", id, kept, want)
		}
	}
}

// The newest item is never dropped for size, even when it is the least
// needed: a guide added to a feed of urgent items stays, older urgent
// items go instead.
func TestFeedNewestStaysForSize(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	name := strings.Repeat("<", 128)
	for i := 0; f.size() < vault.FeedTerm-feedSlack-2048; i++ {
		rec(f, h, t0.Add(time.Duration(i)*time.Millisecond), vault.Activity{Kind: "connection.fork_suspected", ConnectionID: ulidFor(i), Name: name,
			Ref: strings.Repeat("R", 64), Key: strings.Repeat("K", 400), Feed: true, Priority: "urgent"})
	}
	featuretest.Call(f, h, t0.Add(time.Hour), "app", "guide.sync", bigGuides("new", 1, "low"))
	its := f.Items()
	if last := its[len(its)-1]; last.Kind != "guide" {
		t.Fatalf("the newest item, a guide, was dropped for size (last is %s)", last.Kind)
	}
	if n := f.size(); n > vault.FeedTerm {
		t.Fatalf("the feed is %d bytes", n)
	}
}

func ulidFor(i int) string { return "01J" + strings.Repeat("0", 23-len(itoa(i))) + itoa(i) }

// A connection.stale item carries its reason (§3.4.2 RK14 relay_moved) in
// the item and its wire form; a plain one has none on the wire.
func TestItemReason(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "connection.stale", ConnectionID: "c1", Ref: "c1", Reason: "relay_moved", Feed: true})
	rec(f, h, t0.Add(time.Minute), vault.Activity{Kind: "connection.stale", ConnectionID: "c2", Ref: "c2", Feed: true})
	its := f.Items()
	if len(its) != 2 || its[0].Reason != "relay_moved" || its[1].Reason != "" {
		t.Fatalf("%+v", its)
	}
	if w := string(ItemJSON(&its[0])); !strings.Contains(w, `"reason":"relay_moved"`) {
		t.Fatalf("wire form: %s", w)
	}
	if w := string(ItemJSON(&its[1])); strings.Contains(w, `"reason"`) {
		t.Fatalf("a plain stale's wire form has a reason: %s", w)
	}
}

// A stale item's reason survives Save and Load.
func TestItemReasonSaved(t *testing.T) {
	f, h := New(), featuretest.NewHost()
	rec(f, h, t0, vault.Activity{Kind: "connection.stale", ConnectionID: "c1", Ref: "c1", Reason: "relay_moved", Feed: true})
	raw, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	g := New()
	if err := g.Load(raw); err != nil {
		t.Fatal(err)
	}
	if its := g.Items(); len(its) != 1 || its[0].Reason != "relay_moved" {
		t.Fatalf("%+v", its)
	}
}
