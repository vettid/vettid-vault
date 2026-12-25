package location

import (
	"testing"
	"time"

	ft "github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §7.5 keep requests: location.history.delete reaches only
// points recorded by its own ts, so a copy run again later (its mark gone)
// leaves a point recorded between the two runs.
func TestHistoryDeleteReplayKeepsNewer(t *testing.T) {
	f, h := setup()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.d.Log = []LogPoint{{At: t0}, {At: t0.Add(time.Minute)}}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "location.history.delete", TS: t0.Add(2 * time.Minute),
		Body: []byte(`{"to":"` + envelope.FormatTS(t0.Add(48*time.Hour)) + `"}`)}
	if r := ft.CallInner(f, h, t0.Add(3*time.Minute), "app", in); r.Code != "" {
		t.Fatalf("first run: %s", r.Code)
	}
	if len(f.d.Log) != 0 {
		t.Fatalf("first run left %d points", len(f.d.Log))
	}
	f.d.Log = append(f.d.Log, LogPoint{At: t0.Add(10 * time.Minute)})
	if r := ft.CallInner(f, h, t0.Add(20*time.Minute), "app", in); r.Code != "" {
		t.Fatalf("the replay: %s", r.Code)
	}
	if len(f.d.Log) != 1 {
		t.Fatalf("the replay deleted a point recorded after the request: %d left", len(f.d.Log))
	}
}
