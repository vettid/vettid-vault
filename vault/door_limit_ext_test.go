package vault_test

import (
	"strings"
	"testing"
)

// fill sends side 0's texts, delivered, so that the contact's part is far
// larger than the rest of the vault: the whole limit keeps room when the
// quarter is set close.
func (x *extPair) fill(t *testing.T) {
	t.Helper()
	for i := range 160 {
		x.send(t, strings.Repeat("f", 3900))
		if i%40 == 39 {
			x.Tick(0)
		}
	}
	x.Tick(0)
	x.Settle()
	x.Tick(0)
}

func (x *extPair) sends(n int, text string) []string {
	var b []string
	for range n {
		b = append(b, `{"connection_id":"`+x.Conn(0)+`","text":"`+text+`"}`)
	}
	return b
}

// §7.5: ConnectionRoom asks what was stored at the last write and what the
// contact sent since; the member's own sends of one batch are not in it.
// The sends of the batch that reaches the quarter are taken, and every
// later one is refused limit.
func TestTheBatchThatReachesTheQuarterIsTaken(t *testing.T) {
	x := newExt(t)
	x.fill(t)
	x.OwnPartRoom(0, 1)
	text := strings.Repeat("y", 4000)
	for i, c := range x.AppBatch(t, 0, "message.send", x.sends(10, text)...) {
		if c != "" {
			t.Fatalf("send %d of the batch that reaches the quarter answered %q", i, c)
		}
	}
	x.Tick(0)
	if over := x.OwnPartOver(0); over <= 0 {
		t.Fatalf("the part is %d bytes from its quarter, want past it", over)
	}
	if c := x.AppBatch(t, 0, "message.send", x.sends(1, text)...); c[0] != "limit" {
		t.Fatalf("a send after the write answered %q, want limit", c[0])
	}
}

// §7.5: many of the member's sends in one batch near the whole limit:
// one is taken, the rest are held back (they come again after the write),
// and what is stored after the write is not past the limit. In a vault
// this small the app's own part, which the gate charges for each send,
// reaches its quarter first; the whole limit binds first within a batch
// only in a vault more than three quarters full.
func TestSendsOfOneBatchStayInTheWholeLimit(t *testing.T) {
	x := newExt(t)
	x.Tick(0)
	u0, _, _ := x.OwnUsed(0)
	lim := u0 + 20000 // past the contact's reservation, which the limit counts
	x.OwnLimit(0, lim)
	codes := x.AppBatch(t, 0, "message.send", x.sends(30, strings.Repeat("z", 500))...)
	taken, refused, held := 0, 0, 0
	for _, c := range codes {
		switch c {
		case "":
			taken++
		case "limit":
			refused++
		case "none":
			held++ // held back on the estimate: it comes again after the write
		default:
			t.Fatalf("answered %q", c)
		}
	}
	if taken == 0 || refused+held == 0 {
		t.Fatalf("taken %d, refused %d, held %d: the setup does not reach the whole limit", taken, refused, held)
	}
	t.Logf("taken %d, refused %d, held back %d", taken, refused, held)
	x.Tick(0)
	x.Restart(0)
	x.OwnLimit(0, lim) // (a restart sets the default limit again)
	if u, _, _ := x.OwnUsed(0); u > lim {
		t.Fatalf("stored %d past the whole limit %d (taken %d, refused %d, held %d)", u-lim, lim, taken, refused, held)
	}
}
