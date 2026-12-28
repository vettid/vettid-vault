package vault_test

import (
	"strings"
	"testing"
)

// fill sends side 0's texts until the contact's share of content is far
// larger than the rest of the vault, so that the whole limit keeps room
// when the quarter is set close.
func (x *extPair) fill(t *testing.T) {
	t.Helper()
	for i := range 160 {
		x.send(t, strings.Repeat("f", 3900))
		if i%40 == 39 {
			x.Tick(0)
		}
	}
	x.Tick(0)
}

// listed counts side 0's messages in the conversation, as message.list
// gives them.
func (x *extPair) listed(t *testing.T) int {
	t.Helper()
	code, b := x.RequestCode(t, 0, "message.list", `{"connection_id":"`+x.Conn(0)+`"}`)
	if code != "" {
		t.Fatalf("message.list: %s", code)
	}
	return strings.Count(string(b), `"message_id"`)
}

// §7.5: a member's send the door refuses for room (the contact's share of
// content 2,000 bytes below its quarter, its part below it too, so that
// ConnectionRoom lets it through) answers limit storage, as ConnectionRoom
// does, and leaves nothing queued or stored.
func TestDoorRefusalAnswersLimit(t *testing.T) {
	x := newExt(t)
	x.fill(t)
	x.OwnDoorRoom(0, 2000)
	n0 := x.listed(t)
	q0, _ := x.OwnState(0)
	code, b := x.RequestCode(t, 0, "message.send", `{"connection_id":"`+x.Conn(0)+`","text":"`+strings.Repeat("x", 4096)+`"}`)
	if code != "limit" || !strings.Contains(string(b), `"storage"`) {
		t.Fatalf("answered %q %s, want limit storage", code, b)
	}
	if q1, _ := x.OwnState(0); q1 != q0 || x.listed(t) != n0 {
		t.Fatalf("queued %d (was %d), listed %d (was %d)", q1, q0, x.listed(t), n0)
	}
}

// An approved send (a desktop's message.send held for the app) goes
// through the same door: refused for room, the desktop is answered limit
// storage and nothing is queued or stored.
func TestDoorRefusalAnswersLimitForAnApprovedSend(t *testing.T) {
	x := newExt(t)
	x.fill(t)
	aid, req := x.HeldDesktopSend(t, 0, strings.Repeat("y", 4096))
	x.OwnDoorRoom(0, 2000)
	n0 := x.listed(t)
	q0, _ := x.OwnState(0)
	if code, b := x.RequestCode(t, 0, "approval.decide", `{"approval_id":"`+aid+`","approve":true}`); code != "" {
		t.Fatalf("decide: %s %s", code, b)
	}
	if got := x.DesktopAnswer(0, req); got != "limit" {
		t.Fatalf("the desktop was answered %q, want limit", got)
	}
	if q1, _ := x.OwnState(0); q1 != q0 || x.listed(t) != n0 {
		t.Fatalf("queued %d (was %d), listed %d (was %d)", q1, q0, x.listed(t), n0)
	}
}
