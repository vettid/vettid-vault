package location

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

func wdSession(conn string) *vault.Session { return wdSessionAt(conn, time.Now()) }

// wdSessionAt is wdSession at now.
func wdSessionAt(conn string, now time.Time) *vault.Session {
	return vault.NewSession(context.Background(), nil, vault.PeerInfo{ID: conn, Kind: vault.KindConnection}, now, &envelope.Inner{ID: "w"})
}

// VAULT-MESSAGING §7.5: location.stopped matches a share with the sender,
// incoming or outgoing; not another's, not one ended.
func TestWithdrawsMatcher(t *testing.T) {
	f := New()
	in, out := "01JB2Z6V9K3M4N5P6Q7R8S9SA1", "01JB2Z6V9K3M4N5P6Q7R8S9SB1"
	f.d.In[in] = &Incoming{ID: in, Conn: "c1"}
	f.d.Out[out] = &Outgoing{ID: out, Conn: "c1"}
	for _, c := range []struct {
		conn, id string
		want     bool
	}{{"c1", in, true}, {"c1", out, true}, {"c2", in, false}, {"c2", out, false}} {
		_, is, got := f.Withdraws(wdSession(c.conn), "location.stopped", []byte(`{"share_id":"`+c.id+`"}`))
		if !is || got != c.want {
			t.Errorf("%s from %s: %v %v, want %v", c.id, c.conn, is, got, c.want)
		}
	}
	delete(f.d.In, in)
	if _, _, got := f.Withdraws(wdSession("c1"), "location.stopped", []byte(`{"share_id":"`+in+`"}`)); got {
		t.Error("an ended share matched")
	}
}
