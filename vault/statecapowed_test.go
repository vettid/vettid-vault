package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// §7.5 (round 6, A3): a revocation the queue does not take is owed, on
// its token's record (an open token, recorded nowhere, gets one) or in
// owed_subs, and queued at housekeeping once there is room.
func TestStateRevocationOwed(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(0)
	m.mu.Lock()
	defer m.mu.Unlock()
	revokes := func() map[string]bool {
		out := map[string]bool{}
		for _, e := range m.st.Outbox {
			if e.Op == OpRevoke && !e.Done {
				out[e.Kind+":"+e.Value] = true
			}
		}
		return out
	}
	m.opt.StateBand = m.acctUsed(AcctOwn) // own work full
	m.queueRevoke("jti", "open-jti-1", f.clk)
	m.queueRevoke("sub", "sub-key-1", f.clk)
	if len(revokes()) != 0 {
		t.Fatalf("queued with own work full: %v", revokes())
	}
	owedJTI := false
	for _, it := range m.st.Issued {
		if it.JTI == "open-jti-1" && it.RevokeOwed && it.Denied {
			owedJTI = true
		}
	}
	if !owedJTI || len(m.st.OwedSubs) != 1 || m.st.OwedSubs[0] != "sub-key-1" {
		t.Fatalf("not owed: jti %v, subs %v", owedJTI, m.st.OwedSubs)
	}
	m.retryOwedRevokes(f.clk) // still full: still owed
	if len(revokes()) != 0 || len(m.st.OwedSubs) != 1 {
		t.Fatal("queued, or forgotten, while own work is full")
	}
	m.opt.StateBand = 0 // room again
	m.retryOwedRevokes(f.clk)
	if got := revokes(); !got["jti:open-jti-1"] || !got["sub:sub-key-1"] {
		t.Fatalf("not queued once there is room: %v", got)
	}
	for _, it := range m.st.Issued {
		if it.JTI == "open-jti-1" && it.RevokeOwed {
			t.Fatal("still owed once queued")
		}
	}
	if len(m.st.OwedSubs) != 0 {
		t.Fatalf("subs still owed: %v", m.st.OwedSubs)
	}
}

// fillRequests fills d's requests' term (§7.5), as counted.
func fillRequests(d *devFixture) {
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if d.m.acct.grown == nil {
		d.m.acct.grown, d.m.acct.contactGrown = map[Account]int{}, map[string]int{}
	}
	d.m.acct.grown[AcctRequests] += d.m.accountBound(AcctRequests) - d.m.acctUsed(AcctRequests)
}

// A request, a first contact's answer and an approval that find no room
// in the requests' term are refused and leave nothing behind: no outgoing
// record, no answer awaiting (the member told), no approval (round 6, A3).
func TestStateRequestsFullRefused(t *testing.T) {
	t.Run("accept", func(t *testing.T) {
		// From no room to room for the record but not its hs.init: a
		// refused request keeps nothing.
		refused, accepted := 0, 0
		for leave := 0; leave <= 160<<10 && accepted == 0; leave += 2048 {
			a, b := newVaultPair(t)
			_, link := a.linkFor(t, time.Hour)
			fillRequests(b)
			b.m.mu.Lock()
			b.m.acct.grown[AcctRequests] -= leave
			b.m.mu.Unlock()
			r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`)
			if r.Status == envelope.StatusOK {
				accepted++
				continue
			}
			refused++
			if len(b.m.st.Outgoing) != 0 {
				t.Fatalf("%d bytes left: an outgoing record kept without its hs.init", leave)
			}
		}
		if refused == 0 || accepted == 0 {
			t.Fatalf("refused %d, accepted %d: the room never crossed the request's size", refused, accepted)
		}
	})
	t.Run("first contact", func(t *testing.T) {
		a, b := newVaultPair(t)
		_, link := a.linkFor(t, time.Hour)
		if r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`); r.Status != envelope.StatusOK {
			t.Fatalf("accept: %+v", r)
		}
		fillRequests(a)
		pump(t, b, a) // hs.init
		if len(a.m.st.Awaiting) != 0 {
			t.Fatal("an answer awaits that was never queued")
		}
		told := false
		for _, ev := range a.m.st.Audit {
			told = told || ev.Event == "connection_refused_storage"
		}
		if !told {
			t.Fatal("the refusal not audited")
		}
	})
	t.Run("approve", func(t *testing.T) {
		a, b := newVaultPair(t)
		_, link := a.linkFor(t, time.Hour)
		if r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`); r.Status != envelope.StatusOK {
			t.Fatalf("accept: %+v", r)
		}
		pump(t, b, a)
		pump(t, a, b)
		pump(t, b, a)
		aPend := event(a.appInbox(), "connection.request.pending")
		if aPend == nil {
			t.Fatal("setup: no pending request")
		}
		pid := bodyStr(t, aPend, "pending_id")
		fillRequests(a)
		if r, _ := a.request(t, "connection.approve", `{"pending_id":"`+pid+`"}`); r.Status == envelope.StatusOK {
			t.Fatalf("approved with the requests' term full: %s", r.Body)
		}
		a.m.mu.Lock()
		defer a.m.mu.Unlock()
		for _, rq := range a.m.st.Requests {
			if rq.Approved {
				t.Fatal("marked approved without its connection.approved")
			}
		}
	})
}

// §7.5 (round 6, A6): the unlock's trim compares content with L, not the
// whole state: with content under L and the other terms making the state
// larger than L, nothing is dropped.
func TestStateTrimAtUnlockContentOnly(t *testing.T) {
	d := newDevFixture(t)
	d.addDevice(t, "desk1", KindDesktop, 0x81)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	now := d.m.now()
	for i := range 50 {
		d.m.st.SeenInner[fmt.Sprintf("p|mark%03d", i)] = now
	}
	d.m.st.Responses["p|r1"] = CachedResponse{Expires: now.Add(time.Hour), Inner: []byte("answer")}
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if other := d.m.size.used - d.m.stateUsed(); other < 2048 {
		t.Fatalf("setup: the other terms hold %d bytes", other)
	}
	d.m.opt.StateLimit = d.m.stateUsed() + 1024 // content under L, the state over it
	if d.m.size.used <= d.m.stateLimit() {
		t.Fatal("setup: the state is within L")
	}
	d.m.stateTrimAtUnlock()
	if len(d.m.st.SeenInner) < 50 || len(d.m.st.Responses) != 1 {
		t.Fatalf("dropped with content under L: %d marks, %d answers", len(d.m.st.SeenInner), len(d.m.st.Responses))
	}
}

// §7.5 (round 6, A4): a link's door measures before a final no: counts
// since the last write that overstate content do not suspend a contact.
func TestStateLinkDoorMeasuresFirst(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(1)
	p.Seen = []json.RawMessage{json.RawMessage(`{"seen":1}`), json.RawMessage(`{"seen":2}`)}
	m.opt.StateLimit = m.acctUsed(AcctContent) + 64<<10
	if m.acct.grown == nil {
		m.acct.grown, m.acct.contactGrown = map[Account]int{}, map[string]int{}
	}
	m.acct.grown[AcctContent] += 1 << 30 // an estimate far past L
	m.acct.grown[AcctLinks] += 1 << 30   // and past the link term
	if !m.seenRoom(p) {
		t.Fatal("refused on the estimate alone")
	}
	if m.acct.grown[AcctContent] >= 1<<30 {
		t.Fatal("not measured before the answer")
	}
}
