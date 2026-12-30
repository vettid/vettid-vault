package connauth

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

// VAULT-MESSAGING §7.5: a withdrawal matches an open challenge from the
// sender; not another's, not one decided (a held answer to one: the
// vault's TestHeld* with its stand-in, since it needs the vault).
func TestWithdrawsMatcher(t *testing.T) {
	f := New(nil)
	id := "01JB2Z6V9K3M4N5P6Q7R8S9CA1"
	f.d.In[id] = &Challenge{ID: id, Conn: "c1"}
	body := []byte(`{"request_id":"` + id + `"}`)
	if _, is, got := f.Withdraws(wdSession("c1"), "connection.authenticate.withdraw", body); !is || !got {
		t.Errorf("an open challenge: %v %v", is, got)
	}
	if _, _, got := f.Withdraws(wdSession("c2"), "connection.authenticate.withdraw", body); got {
		t.Error("another's challenge matched")
	}
	delete(f.d.In, id)
	if _, _, got := f.Withdraws(wdSession("c1"), "connection.authenticate.withdraw", body); got {
		t.Error("a decided challenge matched")
	}
}
