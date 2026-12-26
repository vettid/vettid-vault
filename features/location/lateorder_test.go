package location

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// §7.5 (card GC #34225): a location.stopped owed while the sender had no
// room arrives after it shared its location again. It names the old share
// by its own id, so the new one stays.
func TestLateStopAfterReshare(t *testing.T) {
	f := New()
	h := featuretest.NewHost()
	h.AddConnection("c1")
	old, fresh := "01JB2Z6V9K3M4N5P6Q7R8S9SA1", "01JB2Z6V9K3M4N5P6Q7R8S9SA2"
	f.d.In[fresh] = &Incoming{ID: fresh, Conn: "c1", Started: time.Now(), Expires: time.Now().Add(time.Hour)}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "location.stopped", TS: time.Now(), Body: []byte(`{"share_id":"` + old + `"}`)}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "c1", Kind: vault.KindConnection}, time.Now(), in)
	_, _ = f.Handle(context.Background(), s, in)
	if f.d.In[fresh] == nil {
		t.Fatal("the late stop of the old share ended the new one")
	}
}
