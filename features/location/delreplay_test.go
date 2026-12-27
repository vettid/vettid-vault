package location

import (
	"testing"
	"time"

	ft "github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §7.5 keep requests: location.history.delete reaches only
// samples up to through, the newest sample's time as the vault listed it,
// so a copy run again later leaves a sample recorded after it; without
// through it is refused.
func TestHistoryDeleteThrough(t *testing.T) {
	f, h := setup()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.d.Log = []LogPoint{{At: t0}, {At: t0.Add(time.Minute)}}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "location.history.delete", TS: t0,
		Body: []byte(`{"through":"` + envelope.FormatTS(t0.Add(time.Minute)) + `"}`)}
	if r := ft.CallInner(f, h, t0.Add(3*time.Minute), "app", in); r.Code != "" {
		t.Fatalf("first run: %s", r.Code)
	}
	if len(f.d.Log) != 0 {
		t.Fatalf("first run left %d samples", len(f.d.Log))
	}
	f.d.Log = append(f.d.Log, LogPoint{At: t0.Add(10 * time.Minute)})
	if r := ft.CallInner(f, h, t0.Add(20*time.Minute), "app", in); r.Code != "" {
		t.Fatalf("the replay: %s", r.Code)
	}
	if len(f.d.Log) != 1 {
		t.Fatalf("the replay deleted a sample recorded after through: %d left", len(f.d.Log))
	}
	bad := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0W", Type: "location.history.delete", TS: t0, Body: []byte(`{}`)}
	if r := ft.CallInner(f, h, t0.Add(30*time.Minute), "app", bad); r.Code != "bad_request" {
		t.Fatalf("without through: %q, want bad_request", r.Code)
	}
}
