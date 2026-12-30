package grants

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

func wdSession(conn string) *vault.Session {
	return vault.NewSession(context.Background(), nil, vault.PeerInfo{ID: conn, Kind: vault.KindConnection}, time.Now(), &envelope.Inner{ID: "w"})
}

// VAULT-MESSAGING §7.5: data.revoked matches a grant with the sender not
// yet revoked, given or received; not another's, not one revoked.
func TestWithdrawsMatcher(t *testing.T) {
	f := New(nil)
	id, id2 := "01JB2Z6V9K3M4N5P6Q7R8S9GR1", "01JB2Z6V9K3M4N5P6Q7R8S9GR2"
	f.d.Received["c1|"+id] = &Grant{ID: id, Conn: "c1", State: StateActive}
	f.d.Given[id2] = &Grant{ID: id2, Conn: "c1", State: StateActive}
	for _, c := range []struct {
		conn, id string
		want     bool
	}{{"c1", id, true}, {"c1", id2, true}, {"c2", id, false}, {"c2", id2, false}, {"c1", "01JB2Z6V9K3M4N5P6Q7R8S9GR9", false}} {
		_, is, got := f.Withdraws(wdSession(c.conn), "data.revoked", []byte(`{"grant_id":"`+c.id+`"}`))
		if !is || got != c.want {
			t.Errorf("%s from %s: %v %v, want %v", c.id, c.conn, is, got, c.want)
		}
	}
	f.d.Received["c1|"+id].State = StateRevoked
	if _, _, got := f.Withdraws(wdSession("c1"), "data.revoked", []byte(`{"grant_id":"`+id+`"}`)); got {
		t.Error("a revoked grant matched")
	}
	if _, is, _ := f.Withdraws(wdSession("c1"), "data.shared", []byte(`{}`)); is {
		t.Error("another type claimed")
	}
}
