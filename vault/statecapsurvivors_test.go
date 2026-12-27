package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// retrierFake counts housekeeping's calls to RetryWithdrawals.
type retrierFake struct{ calls int }

func (r *retrierFake) Name() string                   { return "retrierfake" }
func (r *retrierFake) Types() []TypeSpec              { return nil }
func (r *retrierFake) Load(json.RawMessage) error     { return nil }
func (r *retrierFake) Save() (json.RawMessage, error) { return nil, nil }
func (r *retrierFake) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, nil
}
func (r *retrierFake) RetryWithdrawals(*Session) { r.calls++ }

// §7.5: housekeeping serves what is owed: revocations the
// queue did not take, the features' withdrawals, and the end of removal
// notices past their 14 days.
func TestStateHousekeepingServesOwed(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(0)
	r := &retrierFake{}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.features = append(m.features, r)
	m.opt.StateBand = m.acctUsed(AcctOwn) // own work full
	m.queueRevoke("jti", "owed-jti", f.clk)
	notice := &OutboxEntry{ID: "removal-1", Op: OpDeposit, PeerID: "gone", RemovedIK: []byte{1}, Created: f.clk.Add(-removalNoticeLife - time.Hour)}
	m.st.Outbox = append(m.st.Outbox, notice)
	m.opt.StateBand = 0 // room again
	m.housekeeping(f.clk)
	queued := false
	for _, e := range m.st.Outbox {
		queued = queued || e.Op == OpRevoke && e.Value == "owed-jti" && !e.Done
	}
	if !queued {
		t.Fatal("an owed revocation not queued at housekeeping")
	}
	if r.calls == 0 {
		t.Fatal("the features' withdrawals not retried at housekeeping")
	}
	if !notice.Done {
		t.Fatal("a removal notice past its 14 days not ended at housekeeping")
	}
}

// The door's quarter: a contact's content past a quarter of L is refused,
// whatever room L has.
func TestStateDoorQuarter(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(1)
	if m.acct.grown == nil {
		m.acct.grown, m.acct.contactGrown = map[Account]int{}, map[string]int{}
	}
	m.acct.contactGrown[p.ID] += m.stateLimit()/4 - m.acctContact(p.ID) - 1000 // 1,000 bytes short of its quarter
	if !m.take(AcctContent, p.ID, 500) {
		t.Fatal("refused within the quarter")
	}
	if m.take(AcctContent, p.ID, 1000) {
		t.Fatal("taken past the quarter")
	}
}

// startRekey asks own work's door: a contact not heard from in 3 days
// may use only half of own work, so with more than half used its rekey is
// owed and nothing is stored (§7.5).
func TestStateRekeyAtTheDoor(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(0)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(0)
	p.HeardAt = f.clk.Add(-4 * 24 * time.Hour)            // silent
	m.opt.StateBand = m.acctUsed(AcctOwn)*3/2 + costRekey // room for it, but past the silent half
	m.startRekey(p, f.clk)
	if m.hasOutgoing(p.ID, handshake.PurposeRekey) {
		t.Fatal("a silent contact's rekey stored past half of own work")
	}
	if p.Owed&owedRekey == 0 {
		t.Fatal("the rekey not owed")
	}
}

// An owed rekey mark goes at the activation of a new epoch, what it was
// owed for, also while own work is full and housekeeping cannot serve it.
func TestStateOwedClearedAtActivation(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.do(1, func(m *Manager, p *Peer) {
		m.opt.StateBand = m.acctUsed(AcctOwn) // Q's own work full: the mark is not served
		p.Owed |= owedRekey
	})
	f.rekey(0)
	f.settle()
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	if !bytes.Equal(f.cur(0), f.cur(1)) {
		t.Fatal("setup: the rekey did not complete")
	}
	if f.p(1).Owed&owedRekey != 0 {
		t.Fatal("the owed rekey mark stayed after the new epoch")
	}
}

// §7.2 at the cap: past MaxIssuedPerKind the oldest live
// record is denied, never one §6.3.1 protects: an open handshake's, the
// newest handshake's, the newest re-mint.
func TestStateIssuedCapProtects(t *testing.T) {
	type rec struct {
		jti  string
		hs   bool
		open bool
	}
	cases := []struct {
		name      string
		recs      []rec // oldest first
		protected string
		denied    string
	}{
		{"open handshake", []rec{{"a", false, true}, {"b", false, false}, {"c", false, false}, {"d", true, false}}, "a", "b"},
		{"newest handshake", []rec{{"x", true, false}, {"y", false, false}, {"z", false, false}, {"w", false, false}}, "x", "y"},
		{"newest re-mint", []rec{{"r", false, false}, {"h1", true, false}, {"h2", true, false}, {"h3", true, false}}, "r", "h1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newR29Fx(t)
			m := f.m(0)
			m.mu.Lock()
			defer m.mu.Unlock()
			p := f.p(0)
			var kept []IssuedToken
			for _, it := range m.st.Issued {
				if it.PeerID != p.ID || it.Kind != TokStanding {
					kept = append(kept, it)
				}
			}
			m.st.Issued = kept
			aw := &AwaitingHS{ID: "aw-open", PeerID: p.ID}
			for i, r := range c.recs {
				it := IssuedToken{JTI: r.jti, Kind: TokStanding, PeerID: p.ID, Exp: f.clk.Add(time.Duration(i+1) * time.Hour), Handshake: r.hs}
				m.st.Issued = append(m.st.Issued, it)
				if r.open {
					aw.Issued = append(aw.Issued, it)
				}
			}
			m.st.Awaiting[aw.ID] = aw
			m.issuedRoom(p, TokStanding, nil, f.clk)
			denied := map[string]bool{}
			for _, it := range m.st.Issued {
				denied[it.JTI] = it.Denied
			}
			if denied[c.protected] || !denied[c.denied] {
				t.Fatalf("denied %v: want %s kept, %s denied", denied, c.protected, c.denied)
			}
		})
	}
}

// A link to keep as seen (rule C) that finds no room at the write pauses
// the contact for storage: what could later show a second successor is
// never dropped silently.
func TestStateSeenLinkNoRoomPauses(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rotate(0)
	f.settle() // Q follows P's new ik
	q := f.m(1)
	pk := f.d[0].m.keys.ik
	_, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	r, err := handshake.NewRotation(pk, newPriv, f.d[0].m.keys.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	p := f.p(1)
	if len(p.Chain) == 0 {
		t.Fatal("setup: no link followed")
	}
	p.Seen = []json.RawMessage{p.Chain[len(p.Chain)-1]} // one seen link held: a new one moves it
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.opt.StateLimit, q.opt.StateLinks = q.acctUsed(AcctContent), 1 // no room
	q.rotationConflict(p, r, f.clk)
	if p.Fork != nil {
		t.Fatal("paused before the write: the seen door is asked at the write")
	}
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if fk := p.Fork; fk == nil || fk.Reason != "storage" {
		t.Fatalf("not paused for the seen link: %+v", fk)
	}
	if len(p.Seen) != 1 || len(p.seenHeld) != 0 {
		t.Fatalf("seen %d, held %d: the link with no room is not kept", len(p.Seen), len(p.seenHeld))
	}
}

// One rekey answer per line: an older hs.init (by its inner time) never
// replaces the answer to a later one of its line.
func TestStateOlderRekeyInitDoesNotReplace(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	f.rekey(0)
	older, olderJTI := f.peekKind(0, 1, kHSInit)
	f.lose(0, 1, kHSInit)
	f.advance(time.Second)
	f.do(0, func(m *Manager, p *Peer) { // P gives the first rekey up
		for _, id := range sortedKeys(m.st.Outgoing) {
			if og := m.st.Outgoing[id]; og.PeerID == p.ID && og.Purpose == handshake.PurposeRekey {
				m.abandonOutgoing(id, f.clk)
			}
		}
	})
	f.rekey(0)
	if f.deliver(0, 1, kHSInit) != 1 {
		t.Fatal("setup: no later hs.init")
	}
	q := f.m(1)
	answer := func() (string, time.Time) {
		q.mu.Lock()
		defer q.mu.Unlock()
		for id, aw := range q.st.Awaiting {
			if aw.PeerID == f.p(1).ID && aw.Purpose == handshake.PurposeRekey {
				return id, aw.InitTS
			}
		}
		return "", time.Time{}
	}
	id, ts := answer()
	if id == "" {
		t.Fatal("setup: the later hs.init not answered")
	}
	replay(t, f, 1, older, olderJTI)
	if id2, ts2 := answer(); id2 != id || !ts2.Equal(ts) {
		t.Fatalf("the older hs.init replaced the later one's answer: %s %v -> %s %v", id, ts, id2, ts2)
	}
}
