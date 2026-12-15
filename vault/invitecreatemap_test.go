package vault

import (
	"errors"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"
)

// mintRefusing is a relay whose open-token minting fails. It hands back a real token with its error, so only the
// vault's check of the error stops the create (an empty token would also be refused when the bundle is built).
type mintRefusing struct {
	Relay
	err error
}

func (r mintRefusing) MintOpenToken(ttl time.Duration, jti string) (string, error) {
	tok, _ := r.Relay.MintOpenToken(ttl, jti)
	return tok, r.err
}

// connection.invite.create's error mapping (§6.4): ttl_not_allowed for a TTL outside §6.4's set or above the relay's
// open-token lifetime; relay_error for a failure of the open token's minting or the claim's upload, with an empty
// message and no data (an empty body). A failed create keeps no invitation and no issued token.
func TestInviteCreateErrorMapping(t *testing.T) {
	for _, c := range []struct {
		name    string
		ttl     string
		relay   func(Relay) Relay
		openMax int64 // the relay's open-token lifetime in seconds; 0 leaves the fixture's
		want    string
	}{
		{"601 s, not in §6.4's set", "601", nil, 0, "ttl_not_allowed"},
		{"3599 s, not in §6.4's set", "3599", nil, 0, "ttl_not_allowed"},
		{"above the relay's open-token lifetime", "600", nil, 300, "ttl_not_allowed"},
		{"the open token not minted", "600", func(r Relay) Relay { return mintRefusing{r, errors.New("mint failed")} }, 0, "relay_error"},
		{"the claim refused", "600", func(r Relay) Relay {
			return claimRefusing{r, &relayclient.Error{Status: 400, Code: "bad_request"}}
		}, 0, "relay_error"},
		{"a control", "600", nil, 0, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDevFixture(t)
			if c.relay != nil {
				d.m.relay = c.relay(d.m.relay)
			}
			if c.openMax > 0 {
				d.m.limits.OpenTokenMaxLifetimeSeconds = c.openMax
			}
			invites, issued := len(d.m.st.Invites), len(d.m.st.Issued)
			app := d.self()
			id := d.sendAs(app, "connection.invite.create", `{"ttl_seconds":`+c.ttl+`}`)
			r := find(d.inbox(app)[app.peer.ID], reply(id))
			if r == nil {
				t.Fatal("no answer")
			}
			if got := errCode(r); got != c.want {
				t.Fatalf("code %q, want %q", got, c.want)
			}
			if c.want == "" {
				if len(d.m.st.Invites) != invites+1 || len(d.m.st.Issued) != issued+1 {
					t.Fatalf("the control made %d invitations and %d tokens", len(d.m.st.Invites)-invites, len(d.m.st.Issued)-issued)
				}
				return
			}
			if r.Error.Message != "" || (len(r.Body) != 0 && string(r.Body) != "{}") {
				t.Fatalf("%s carries a message %q or a body %s", c.want, r.Error.Message, r.Body)
			}
			if len(d.m.st.Invites) != invites || len(d.m.st.Issued) != issued {
				t.Fatalf("a failed create kept %d invitations and %d issued tokens", len(d.m.st.Invites)-invites, len(d.m.st.Issued)-issued)
			}
		})
	}
}
