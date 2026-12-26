package feed

import (
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
)

// (0.101.3) One activity can stand for several messages: a new batched
// item takes its count, and a later one in the batch adds its own.
func TestBatchedCount(t *testing.T) {
	f := New()
	h := featuretest.NewHost()
	at := time.Date(2027, 1, 4, 12, 0, 0, 0, time.UTC)
	a := vault.Activity{Kind: vault.NoticeUnconfirmed, ConnectionID: "c1", Ref: "m1", Feed: true, Batch: time.Hour, Count: 5}
	rec(f, h, at, a)
	a.Count, a.Ref = 3, "m2"
	rec(f, h, at.Add(time.Minute), a)
	a.Count = 0
	rec(f, h, at.Add(2*time.Minute), a)
	if len(f.st.Items) != 1 || f.st.Items[0].Count != 9 {
		t.Fatalf("%d items, count %d", len(f.st.Items), f.st.Items[0].Count)
	}
}
