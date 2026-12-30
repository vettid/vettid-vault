package intro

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

// VAULT-MESSAGING §7.5: intro.closed matches an introduction from the
// sender not yet closed; not another's, not one closed.
func TestWithdrawsMatcher(t *testing.T) {
	f := New()
	id := "01JB2Z6V9K3M4N5P6Q7R8S9NT1"
	f.d.Received[id] = &Received{ID: id, Conn: "c1", State: "offered"}
	if _, is, got := f.Withdraws(wdSession("c1"), "intro.closed", []byte(`{"intro_id":"`+id+`"}`)); !is || !got {
		t.Errorf("an open introduction: %v %v", is, got)
	}
	if _, _, got := f.Withdraws(wdSession("c2"), "intro.closed", []byte(`{"intro_id":"`+id+`"}`)); got {
		t.Error("another introducer's matched")
	}
	f.d.Received[id].State = StateClosed
	if _, _, got := f.Withdraws(wdSession("c1"), "intro.closed", []byte(`{"intro_id":"`+id+`"}`)); got {
		t.Error("a closed introduction matched")
	}
}
