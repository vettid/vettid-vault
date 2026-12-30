package location

import (
	"testing"
	"time"

	ft "github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §8.4 (0.101.10): a location share whose location.stopped
// came first (its mark left) is not stored, ends no other share of that
// contact's, and a later copy of it is not stored either.
func TestTakeBackShareBeforeItStarts(t *testing.T) {
	f, h := setup()
	exp := envelope.FormatTS(t0.Add(time.Hour))
	live, dead := "01JB2Z6V9K3M4N5P6Q7R8S9T0V", "01JB2Z6V9K3M4N5P6Q7R8S9T0W"
	ft.Call(f, h, t0, "connection:c1", "location.shared", `{"share_id":"`+live+`","mode":"continuous","precision":"exact","interval_seconds":30,"history":true,"expires_at":"`+exp+`"}`)
	h.MarkTakenBack("c1", "location.stopped", dead, t0)
	for i := 0; i < 2; i++ {
		ft.Call(f, h, t0.Add(time.Second), "connection:c1", "location.shared", `{"share_id":"`+dead+`","mode":"once","precision":"exact","history":false,"expires_at":"`+exp+`"}`)
	}
	if f.d.In[dead] != nil {
		t.Fatal("a share stopped before it arrived was stored")
	}
	if f.d.In[live] == nil {
		t.Fatal("a share stopped before it arrived ended the contact's running share")
	}
	n := 0
	for _, a := range h.Activities {
		if a.Kind == "drop.taken_back" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("drop.taken_back %d times, want once", n)
	}
}

// §8.4: a location.stopped for an id the vault knows leaves no mark: the
// member's own share, running (a match) or ended by the member first (both
// stopping at once); an incoming share ended. An unknown id names itself.
func TestTakeBackStopOfAKnownShareLeavesNoMark(t *testing.T) {
	f, h := setup()
	id := start(t, f, h, t0, `{"connection_id":"c1","mode":"continuous","precision":"approximate","interval_seconds":30,"duration_seconds":600}`)
	body := []byte(`{"share_id":"` + id + `"}`)
	if ref, is, match := f.Withdraws(wdSessionAt("c1", t0), "location.stopped", body); !is || !match || ref != "" {
		t.Fatalf("running: %q %v %v", ref, is, match)
	}
	if r := ft.Call(f, h, t0, "app", "location.share.stop", `{"share_id":"`+id+`"}`); !r.OK() {
		t.Fatal(r.Code)
	}
	if ref, _, match := f.Withdraws(wdSessionAt("c1", t0), "location.stopped", body); match || ref != "" {
		t.Fatalf("the member's own share, ended: %q %v", ref, match)
	}
	in := "01JB2Z6V9K3M4N5P6Q7R8S9T0X"
	exp := envelope.FormatTS(t0.Add(time.Hour))
	ft.Call(f, h, t0, "connection:c1", "location.shared", `{"share_id":"`+in+`","mode":"once","precision":"exact","history":false,"expires_at":"`+exp+`"}`)
	ft.Call(f, h, t0, "app", "location.share.stop", `{"share_id":"`+in+`"}`)
	if ref, _, match := f.Withdraws(wdSessionAt("c1", t0), "location.stopped", []byte(`{"share_id":"`+in+`"}`)); match || ref != "" {
		t.Fatalf("an incoming share, ended: %q %v", ref, match)
	}
	unknown := "01JB2Z6V9K3M4N5P6Q7R8S9T0Y"
	if ref, _, _ := f.Withdraws(wdSessionAt("c1", t0), "location.stopped", []byte(`{"share_id":"`+unknown+`"}`)); ref != unknown {
		t.Fatalf("unknown: %q", ref)
	}
}

// §8.4: each way the member's own share ends keeps its id known until the
// share's end: a one-time share once its sample is sent, a share replaced
// by a new one to the same contact, one the receiver stopped.
func TestTakeBackOwnShareEndsKeepItKnown(t *testing.T) {
	known := func(f *Feature, id string) bool {
		ref, _, match := f.Withdraws(wdSessionAt("c1", t0.Add(time.Minute)), "location.stopped", []byte(`{"share_id":"`+id+`"}`))
		return ref == "" && !match
	}
	f, h := setup()
	once := start(t, f, h, t0, `{"connection_id":"c1","mode":"once"}`)
	ft.Call(f, h, t0, "app", "location.update", sample(t0))
	if f.d.Out[once] != nil || !known(f, once) {
		t.Error("a one-time share, its sample sent: not known as ended")
	}
	f, h = setup()
	old := start(t, f, h, t0, `{"connection_id":"c1","mode":"continuous","interval_seconds":30,"duration_seconds":600}`)
	start(t, f, h, t0, `{"connection_id":"c1","mode":"continuous","interval_seconds":30,"duration_seconds":600}`)
	if f.d.Out[old] != nil || !known(f, old) {
		t.Error("a replaced share: not known as ended")
	}
	f, h = setup()
	st := start(t, f, h, t0, `{"connection_id":"c1","mode":"continuous","interval_seconds":30,"duration_seconds":600}`)
	ft.Call(f, h, t0, "connection:c1", "location.stopped", `{"share_id":"`+st+`"}`)
	if f.d.Out[st] != nil || !known(f, st) {
		t.Error("a share the receiver stopped: not known as ended")
	}
	// Known only until the share's end.
	if ref, _, _ := f.Withdraws(wdSessionAt("c1", t0.Add(11*time.Minute)), "location.stopped", []byte(`{"share_id":"`+st+`"}`)); ref != st {
		t.Errorf("past the share's end it is still known: %q", ref)
	}
}
