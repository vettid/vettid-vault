package messaging

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// VAULT-MESSAGING §7.5 keep requests: a whole-conversation delete names
// through, the newest message the member saw, and deletes up to it in the
// vault's own order. A message that arrives between two runs (the second
// a copy whose mark is gone) stays, whatever its sent_at; through gone:
// nothing is deleted, not_found.
func TestDeleteConversationThrough(t *testing.T) {
	f := New()
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f.convs["c1"] = []*Message{
		{ID: "old", Dir: DirIn, SentAt: t0},
		{ID: "seen", Dir: DirIn, SentAt: t0.Add(1000 * time.Hour)}, // a sent_at far ahead
		{ID: "unseen", Dir: DirIn, SentAt: t0},                     // in after the member looked
	}
	h := &featuretest.Host{}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: t0, Body: []byte(`{"connection_id":"c1","through":"seen"}`)}
	run := func() error {
		s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, t0.Add(time.Hour), in)
		_, err := f.Handle(context.Background(), s, in)
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if got := ids(f.convs["c1"]); len(got) != 1 || got[0] != "unseen" {
		t.Fatalf("first run left %v, want [unseen]", got)
	}
	f.convs["c1"] = append(f.convs["c1"], &Message{ID: "between", Dir: DirIn, SentAt: t0.Add(-time.Hour)})
	var he *vault.HandlerError
	if err := run(); !errors.As(err, &he) || he.Code != "not_found" {
		t.Fatalf("the copy run again: %v, want not_found", err)
	}
	if got := ids(f.convs["c1"]); len(got) != 2 {
		t.Fatalf("the copy deleted something: left %v", got)
	}
	bad := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0W", Type: "message.delete", TS: t0, Body: []byte(`{"connection_id":"c1"}`)}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, t0, bad)
	if _, err := f.Handle(context.Background(), s, bad); err == nil {
		t.Fatal("a whole-conversation delete without through ran")
	}
}

func ids(ms []*Message) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.ID)
	}
	return out
}
