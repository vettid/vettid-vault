package vault

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// §7.5: a contact's replay marks (each answered hs.init's, kept 16 days
// and 5 minutes) are in its reservation up to reserveMarks; past it they
// are content, at content's door, so that a contact rekeying over and
// over never grows content without end (round 6, A1): its answer is
// refused once neither the reservation nor its quarter holds it.
func TestStateRekeyMarksBounded(t *testing.T) {
	f := newR29Fx(t)
	f.longTokens()
	checkEveryWrite(t)
	q := f.m(1)
	q.mu.Lock()
	q.opt.StateLimit = q.acctUsed(AcctContent) + 200<<10 // a quarter past the reservation, so marks reach content
	q.mu.Unlock()
	refused, marks := false, 0
	for i := 0; i < 800 && !refused; i++ {
		f.advance(time.Minute)
		f.rekey(0)
		if f.deliver(0, 1, kHSInit) == 0 {
			t.Fatalf("rekey %d: no hs.init", i)
		}
		f.settle() // the answer, hs.fin and the confirmation
		q.mu.Lock()
		for _, ev := range auditEvents(q) {
			if ev == "rekey_not_taken" {
				refused = true
			}
		}
		marks = 0
		for k := range q.st.SeenInit {
			if strings.HasPrefix(k, f.p(1).ID+"|") {
				marks++
			}
		}
		q.mu.Unlock()
	}
	if !refused {
		t.Fatalf("800 rekeys, %d marks kept, none refused", marks)
	}
	q.mu.Lock()
	id := f.p(1).ID
	r, an := q.acct.measured.reserved[id], q.acct.measured.answers[id]
	past := r > q.reserveFor(f.p(1), r-an)
	q.mu.Unlock()
	if !past {
		t.Fatalf("the contact's %d reserved bytes stayed within its reservation: its marks never reached content", r)
	}
	t.Logf("refused after %d marks", marks)
}

// A replay mark's size as stored is within reserveMarkMax.
func TestStateMarkSize(t *testing.T) {
	f := newR29Fx(t)
	q := f.m(1)
	q.mu.Lock()
	defer q.mu.Unlock()
	var th1 [32]byte
	for i := range th1 {
		th1[i] = 0xff
	}
	now := time.Date(2026, 12, 26, 23, 59, 59, 999999999, time.FixedZone("", -11*3600-30*60))
	if n := q.markSize(AcctContent, f.p(1).ID, th1, now); n > reserveMarkMax {
		t.Fatalf("a mark takes %d bytes, more than reserveMarkMax %d", n, reserveMarkMax)
	} else {
		t.Logf("a mark takes %d bytes", n)
	}
}

// §7.5 (round 6, A2): completing a handshake is never refused for room.
// With the initiator's own work full once its hs.init is out, its hs.fin
// still goes (in the room of the outgoing record it replaces), and both
// sides reach the new epoch, through the real dispatch.
func TestStateFinWithOwnWorkFull(t *testing.T) {
	for _, purpose := range []string{"reconnect", "rekey"} {
		t.Run(purpose, func(t *testing.T) {
			f := newR29Fx(t)
			f.longTokens()
			checkEveryWrite(t)
			before := append([]byte(nil), f.cur(0)...)
			f.do(0, func(m *Manager, p *Peer) {
				if purpose == "reconnect" {
					m.startReconnect(p, f.clk)
				} else {
					m.startRekey(p, f.clk)
				}
			})
			if f.deliver(0, 1, kHSInit) == 0 {
				t.Fatal("setup: no hs.init")
			}
			f.do(0, func(m *Manager, p *Peer) { m.opt.StateBand = m.acctUsed(AcctOwn) }) // U full
			if f.deliver(1, 0, kHSResp) == 0 {
				t.Fatal("setup: no hs.resp")
			}
			if f.deliver(0, 1, kHSFin) == 0 {
				t.Fatalf("no hs.fin with own work full; audits %v", auditEvents(f.m(0)))
			}
			f.settle()
			if bytes.Equal(f.cur(0), before) || !bytes.Equal(f.cur(0), f.cur(1)) {
				t.Fatalf("the %s did not complete: epochs %x / %x (before %x)", purpose, f.cur(0), f.cur(1), before)
			}
		})
	}
}

// hs.fin's door: the record it replaces is credited in the same write, so
// what own work counts moves by the hs.fin less the record.
func TestStateFinTakesTheRecordsRoom(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(0)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(0)
	m.opt.StateBand = m.acctUsed(AcctOwn) // full
	before := m.acctUsed(AcctOwn)
	fin := &OutboxEntry{Op: OpDeposit, PeerID: p.ID, RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Payload: make([]byte, 600),
		Handshake: true, Acct: AcctOwn}
	const record = 5000
	m.finInRecordRoom(fin, AcctOwn, "", record, f.clk)
	n := m.outboxCost(len(fin.Payload)) + 6*(len(fin.Token)+len(fin.RelayURL))
	if got := m.acctUsed(AcctOwn); got != before-record+n {
		t.Fatalf("own work counts %d, want %d (before %d, record %d, hs.fin %d)", got, before-record+n, before, record, n)
	}
	if len(m.st.Outbox) == 0 || m.st.Outbox[len(m.st.Outbox)-1] != fin {
		t.Fatal("hs.fin not queued with own work full")
	}
}

// The responder's hs.confirm is in the contact's reservation: one that
// finds no room is not queued and its time is not set, so it is tried
// again; once there is room it goes.
func TestStateConfirmNotTakenTriedAgain(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(1)
	at := p.ConfirmAt
	m.opt.StateLimit = m.acctUsed(AcctContent) // content full
	if m.acct.reservedGrown == nil {
		m.acct.reservedGrown = map[string]int{}
	}
	m.acct.reservedGrown[p.ID] = contactReservation // its reservation full
	m.queueConfirm(p, f.clk.Add(time.Hour))
	if m.confirmQueued(p) || !p.ConfirmAt.Equal(at) {
		t.Fatalf("hs.confirm queued (%v) or its time set (%v) without room", m.confirmQueued(p), p.ConfirmAt)
	}
	m.acct.reservedGrown[p.ID] = 0
	m.queueConfirm(p, f.clk.Add(2*time.Hour))
	if !m.confirmQueued(p) || !p.ConfirmAt.Equal(f.clk.Add(2*time.Hour)) {
		t.Fatalf("hs.confirm not queued with room: queued %v, time %v", m.confirmQueued(p), p.ConfirmAt)
	}
}

// An hs.confirm as stored is within reserveConfirm.
func TestStateConfirmSize(t *testing.T) {
	f := newR29Fx(t)
	m := f.m(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	p := f.p(1)
	m.queueConfirm(p, f.clk)
	for _, e := range m.st.Outbox {
		if e.PeerID == p.ID && e.Confirm {
			n := m.outboxCost(len(e.Payload)+len(e.Held)) + 6*(len(e.Token)+len(e.RelayURL))
			if n > reserveConfirm {
				t.Fatalf("an hs.confirm takes %d bytes, more than reserveConfirm %d", n, reserveConfirm)
			}
			t.Logf("an hs.confirm takes %d bytes", n)
			return
		}
	}
	t.Fatal("no hs.confirm queued")
}
