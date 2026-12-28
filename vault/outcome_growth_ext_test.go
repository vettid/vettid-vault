package vault_test

import (
	"encoding/json"
	"testing"
)

// The outcome bytes a sent text can still gain stay counted across writes
// and a restart: texts sent while their outcomes are open, then all
// refused, push neither the measured state past the limit nor the
// contact's share past what was measured before.
func TestOutcomeBytesStayCountedAcrossWrites(t *testing.T) {
	x := newExt(t)
	u0, _, _ := x.OwnUsed(0)
	x.OwnLimit(0, u0+8<<20)
	var ids []string
	for i := range 300 {
		var r struct {
			MessageID string `json:"message_id"`
		}
		b := x.Request(t, 0, "message.send", `{"connection_id":"`+x.Conn(0)+`","text":"x"}`)
		if json.Unmarshal(b, &r) != nil || r.MessageID == "" {
			t.Fatalf("send: %s", b)
		}
		ids = append(ids, r.MessageID)
		if i%100 == 99 {
			x.Tick(0) // several writes
		}
	}
	x.Tick(0)
	x.OwnDropKeep(0)
	x.Tick(0)
	x.Restart(0)
	u1, _, _ := x.OwnUsed(0)
	c1 := x.OwnContactUsed(0)
	lim := u1 + 4000
	x.OwnLimit(0, lim) // at the limit: this much room left
	for _, id := range ids {
		x.OwnRefuse(0, id)
	}
	x.Tick(0)
	x.Restart(0) // (a restart sets the default limit again)
	u2, _, _ := x.OwnUsed(0)
	c2 := x.OwnContactUsed(0)
	if u2 > u1 || u2 > lim {
		t.Fatalf("the refusals took %d bytes the measure had not counted (limit %d, used %d)", u2-u1, lim, u2)
	}
	if c2 > c1 {
		t.Fatalf("the contact's share grew %d bytes past what was counted", c2-c1)
	}
}

// The contact's quarter check counts what its sent texts can still gain:
// with the quarter set inside that growth, the contact is past it.
func TestQuarterCountsOutcomeGrowth(t *testing.T) {
	x := newExt(t)
	for range 20 {
		x.Request(t, 0, "message.send", `{"connection_id":"`+x.Conn(0)+`","text":"x"}`)
	}
	x.Tick(0)
	past, growth := x.OwnQuarterCountsGrowth(0)
	if growth < 20*50 {
		t.Fatalf("setup: growth %d for 20 fresh texts", growth)
	}
	if !past {
		t.Fatal("the quarter check left out what the texts can still gain")
	}
}
