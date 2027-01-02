package vault

import (
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
)

// A known contact's unreadable envelope is audited under that contact, so
// it counts in the contact's own share of History (§10.9), not the shared
// one of senders that can't be told.
func TestBadEnvelopeNamesAKnownSender(t *testing.T) {
	f := newR29Fx(t)
	p := f.p(0)
	f.process(0, Message{MsgID: "01JBADENV0000000000000000A", DepositedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Sender: relayauth.EncodeKey(p.Relay.PK), Payload: []byte("not an envelope")})
	for _, a := range f.d[0].m.st.Audit {
		if a.Event == "bad_envelope" {
			if a.PeerID != p.ID {
				t.Fatalf("bad_envelope audited for %q, want the contact %q", a.PeerID, p.ID)
			}
			return
		}
	}
	t.Fatal("no bad_envelope audited")
}
