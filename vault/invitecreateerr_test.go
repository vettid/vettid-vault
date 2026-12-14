package vault

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// claimRefusing is a relay whose claim uploads fail with err.
type claimRefusing struct {
	Relay
	err error
}

func (r claimRefusing) PutClaim(context.Context, []byte, time.Duration) (string, time.Time, error) {
	return "", time.Time{}, r.err
}

// connection.invite.create answers ttl_not_allowed only for a TTL the vault refuses (§6.4); a relay that refuses or
// does not answer the claim upload is relay_error, whatever its status or wait.
func TestInviteCreateRelayFailureIsRelayError(t *testing.T) {
	for _, c := range []struct {
		name     string
		putErr   error
		claimTTL int64 // the relay's claim TTL in seconds; 0 leaves the fixture's
		want     string
	}{
		{"ttl above the relay's claim ttl", nil, 300, "ttl_not_allowed"},
		{"429 with retry_after", &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 3600}, 0, "relay_error"},
		{"503", &relayclient.Error{Status: 503, Code: "unavailable"}, 0, "relay_error"},
		{"400 refused", &relayclient.Error{Status: 400, Code: "bad_request"}, 0, "relay_error"},
		{"transport", errors.New("dial tcp: connection refused"), 0, "relay_error"},
		{"deadline", context.DeadlineExceeded, 0, "relay_error"},
		{"handler error kept", NewError("busy", ""), 0, "busy"},
		{"none", nil, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			if c.putErr != nil {
				d.m.relay = claimRefusing{d.m.relay, c.putErr}
			}
			if c.claimTTL > 0 {
				d.m.limits.ClaimTTLSeconds = c.claimTTL
			}
			invites := len(d.m.st.Invites)
			app := d.self()
			id := d.sendAs(app, "connection.invite.create", `{"ttl_seconds":600}`)
			r := find(d.inbox(app)[app.peer.ID], reply(id))
			if r == nil {
				t.Fatal("no answer")
			}
			if got := errCode(r); got != c.want {
				t.Fatalf("code %q, want %q", got, c.want)
			}
			if made := len(d.m.st.Invites) - invites; c.want != "" && made != 0 || c.want == "" && made != 1 {
				t.Fatalf("%d invitations made", made)
			}
		})
	}
}
