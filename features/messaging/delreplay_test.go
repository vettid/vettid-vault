package messaging

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §7.5 keep requests: a whole-conversation delete reaches
// only what was there by its own ts. A message that arrives between its
// two runs (the second a copy whose mark is gone) stays, and so does one
// that arrives between the request's ts and its first run.
func TestDeleteConversationReplayKeepsNewer(t *testing.T) {
	f := New()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.convs["c1"] = []*Message{
		{ID: "old", Dir: DirIn, SentAt: t0, Recv: t0},
		{ID: "after-ts", Dir: DirIn, SentAt: t0.Add(2 * time.Minute), Recv: t0.Add(2 * time.Minute)}, // in before the request ran
	}
	h := &featuretest.Host{}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: t0.Add(time.Minute), Body: []byte(`{"connection_id":"c1"}`)}
	run := func(now time.Time) {
		t.Helper()
		s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, now, in)
		if _, err := f.Handle(context.Background(), s, in); err != nil {
			t.Fatal(err)
		}
	}
	run(t0.Add(3 * time.Minute))
	if ms := f.convs["c1"]; len(ms) != 1 || ms[0].ID != "after-ts" {
		t.Fatalf("first run left %v", ids(f.convs["c1"]))
	}
	f.convs["c1"] = append(f.convs["c1"], &Message{ID: "between", Dir: DirIn, SentAt: t0.Add(10 * time.Minute), Recv: t0.Add(10 * time.Minute)})
	run(t0.Add(20 * time.Minute)) // the copy, run again
	if got := ids(f.convs["c1"]); len(got) != 2 || got[0] != "after-ts" || got[1] != "between" {
		t.Fatalf("the replay deleted newer messages: left %v", got)
	}
}

func ids(ms []*Message) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}

// The bound is when the vault stored a message, not the peer's sent_at: a
// message with a sent_at far ahead, stored before the delete, goes; one
// sent before the delete's ts but stored after it stays.
func TestDeleteConversationBoundByStoredTime(t *testing.T) {
	f := New()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.convs["c1"] = []*Message{
		{ID: "future", Dir: DirIn, SentAt: t0.Add(1000 * time.Hour), Recv: t0},
		{ID: "late", Dir: DirIn, SentAt: t0, Recv: t0.Add(5 * time.Minute)},
		{ID: "mine", Dir: DirOut, SentAt: t0},
	}
	h := &featuretest.Host{}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: t0.Add(time.Minute), Body: []byte(`{"connection_id":"c1"}`)}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, t0.Add(10*time.Minute), in)
	if _, err := f.Handle(context.Background(), s, in); err != nil {
		t.Fatal(err)
	}
	if got := ids(f.convs["c1"]); len(got) != 1 || got[0] != "late" {
		t.Fatalf("left %v, want [late]", got)
	}
}
