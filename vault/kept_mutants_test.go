package vault

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// keptOnly is p's record holding id alone, processed at at.
func keptOnly(p *Peer, id string, at time.Time) {
	p.DedupeKept = map[string]*KeptID{id: keptPast(at, keptRest)}
	p.TellDedupe = nil
}

// A settled collect that began within an id's 16 days and 5 minutes keeps
// it, up to the very end of them; one that began a second after drops it.
func TestKeptSettledWithinSixteenDaysAndFiveMinutes(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Old = nil
		m.st.Relay.Anchor = m.now() // no age drop
		t0 := keptAt(m.now())
		m.st.Relay.Collect.LastMsgID = ulidAt(t, t0.Add(time.Hour))
		for _, tc := range []struct {
			settled time.Time
			kept    bool
		}{
			{t0.Add(DedupeRetention + time.Second), true},
			{t0.Add(SeenInnerRetention), true},
			{t0.Add(SeenInnerRetention + time.Second), false},
		} {
			keptOnly(p, "x", t0)
			m.st.Relay.Collect.Settled = tc.settled
			m.keptTicks(tc.settled.Add(time.Hour))
			if got := m.keptDup(p, "x", tc.settled); got != tc.kept {
				t.Fatalf("a settled collect %v after the id: kept %v, want %v", tc.settled.Sub(t0), got, tc.kept)
			}
		}
	})
}

// A lone collector's settled collect starts when Step asked the relay,
// not when the relay answered.
func TestKeptLoneCollectStartsAtItsRequest(t *testing.T) {
	fx, _ := keepFx(t)
	var mb, id string
	fx.do(func(m *Manager) {
		m.st.Relay.Old = nil
		m.st.Relay.Collect = MailboxCollect{}
		m.dropCollector()
		mb, id = m.st.Relay.Mailbox, ulidAt(t, m.now())
	})
	fx.w.put(mb, id, fx.clk, []byte("x"))
	start := fx.clk
	fx.w.mu.Lock()
	fx.w.onCollect = func(string) {
		fx.w.mu.Lock()
		fx.w.onCollect = nil
		fx.w.mu.Unlock()
		fx.setClk(start.Add(time.Hour)) // the answer comes an hour later
	}
	fx.w.mu.Unlock()
	if n := fx.step(); n != 1 {
		t.Fatalf("setup: collected %d", n)
	}
	fx.do(func(m *Manager) {
		r := &m.st.Relay.Collect
		if r.LastMsgID != id {
			t.Fatalf("setup: last_msg_id %q", r.LastMsgID)
		}
		if !r.Settled.Equal(start.UTC()) {
			t.Fatalf("settled %v, the request went at %v", r.Settled, start)
		}
	})
}

// With rotation off, a full drain without a message given long ago shows
// it gone, so the mailbox's collect can settle.
func TestKeptDrainShowsGoneWithRotationOff(t *testing.T) {
	fx, _ := keepFx(t)
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		m.limits.VisibilityTimeoutSeconds = 30
		bound, ok := m.leaseBound()
		if !ok {
			t.Fatal("setup: no lease bound")
		}
		r := &m.st.Relay.Collect
		*r = MailboxCollect{}
		open := ulidAt(t, m.now().Add(-time.Second))
		m.noteGiven(m.st.Relay.Mailbox, []string{open}) // given, never processed
		id := ulidAt(t, m.now())
		msgs := []Message{{MsgID: id}}
		m.noteCollected(fakeLone{}, msgs, []bool{true})
		later := m.now().Add(bound + time.Minute)
		m.loneStart = later
		m.noteBatchDrained(fakeLone{}, msgs, later)
		if len(r.Unprocessed) != 0 || r.LastMsgID != id {
			t.Fatalf("the message gone was not dropped: %+v", r)
		}
		if !r.Settled.Equal(later.UTC()) {
			t.Fatalf("not settled: %+v", r)
		}
	})
}

// A connection's telling holds an id by the last_msg_id it told for its
// mailbox, not by the current mailbox's.
func TestKeptTellHoldJudgedByItsOwnLastMsgID(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Old = nil
		m.st.Relay.Anchor = m.now()
		t0 := keptAt(m.now())
		old := oldMailbox(m, "")
		lastOld(m).Collect.Told = true
		msgID := ulidAt(t, t0)
		keptOnly(p, "x", t0)
		p.DedupeKept["x"].In = []KeptIn{{Mailbox: old, MsgID: msgID}}
		later := t0.Add(SeenInnerRetention + time.Hour)
		p.TellDedupe = []TellHold{{Mailbox: old, LastMsgID: ulidAt(t, t0.Add(-time.Hour)), Settled: later, Telling: "t"}}
		m.st.Relay.Collect.Settled, m.st.Relay.Collect.LastMsgID = later, ulidAt(t, later) // past x's msg_id
		m.keptTicks(later)
		k := p.DedupeKept["x"]
		if k == nil || len(k.In) != 1 {
			t.Fatalf("an id above the told last_msg_id was not kept: %+v", k)
		}
	})
}

// An earlier release's record of what an old mailbox processed above its
// last_msg_id is read into the connection's record under that mailbox.
func TestKeptReadsAnOldMailboxesAbove(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Old = nil
		old := oldMailbox(m, "")
		msgID := ulidAt(t, m.now())
		at := m.now().Add(-time.Hour)
		lastOld(m).Collect.Above = map[string]string{msgID: c + "|x"}
		m.st.SeenInner[c+"|x"] = at
		delete(p.DedupeKept, "x")
		m.keptTicks(m.now())
		k := p.DedupeKept["x"]
		if k == nil || !k.At.Equal(keptAt(at)) || len(k.In) != 1 || k.In[0] != (KeptIn{Mailbox: old, MsgID: msgID}) {
			t.Fatalf("not read under the old mailbox: %+v", k)
		}
		if lastOld(m).Collect.Above != nil {
			t.Fatal("the old record was not cleared")
		}
	})
}

// An old mailbox whose telling is queued no longer keeps ids by its own
// record: only the connection's telling for it does, and once that has
// ended nothing of that mailbox keeps them.
func TestKeptToldOldMailboxJudgedOnlyByItsTelling(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.st.Relay.Old = nil
		t0 := keptAt(m.now())
		m.st.Relay.Anchor = t0
		oldMailbox(m, "")
		lastOld(m).Anchor = t0
		lastOld(m).Collect.Told = true // its record has no settled collect
		keptOnly(p, "x", t0)
		later := t0.Add(SeenInnerRetention + time.Hour)
		m.st.Relay.Collect.Settled, m.st.Relay.Collect.LastMsgID = later, ulidAt(t, later)
		m.keptTicks(later)
		if m.keptDup(p, "x", later) {
			t.Fatal("kept by a told mailbox whose telling has ended")
		}
	})
}

// An old mailbox's age drop follows its own anchor, not the current
// mailbox's: with none it keeps an id 78 days, with one for no age.
func TestKeptOldMailboxAgeByItsOwnAnchor(t *testing.T) {
	for _, oldAnchored := range []bool{false, true} {
		fx, c := keepFx(t)
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.st.Relay.Old = nil
			t0 := keptAt(m.now())
			oldMailbox(m, "") // no settled collect: keeps x but for age
			if oldAnchored {
				lastOld(m).Anchor = t0
				m.st.Relay.Anchor = time.Time{}
			} else {
				m.st.Relay.Anchor = t0
			}
			keptOnly(p, "x", t0)
			later := t0.Add(SeenInnerRetention + time.Hour)
			m.st.Relay.Collect.Settled, m.st.Relay.Collect.LastMsgID = later, ulidAt(t, later) // the current one keeps nothing
			m.keptTicks(t0.Add(KeptNoAnchor - time.Second))
			if !m.keptDup(p, "x", m.now()) {
				t.Fatalf("old anchored %v: dropped before 78 days", oldAnchored)
			}
			m.keptTicks(t0.Add(KeptNoAnchor))
			if got := m.keptDup(p, "x", m.now()); got != oldAnchored {
				t.Fatalf("old anchored %v: kept %v at 78 days", oldAnchored, got)
			}
		})
	}
}

// A copy dropped (of a type kept as the mailboxes keep it) is recorded with when it was dropped and under its
// msg_id (the highest of its mailbox); one of an id not yet recorded is
// kept from when §8.2 saw it.
func TestKeptCopyRecordedUnderItsMsgID(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		calls := 0
		reg := m.registry["message.deliver"]
		defer func() { m.registry["message.deliver"] = reg }()
		m.registry["message.deliver"] = &typeEntry{spec: TypeSpec{Type: "message.deliver", From: []string{KindConnection}},
			handler: HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { calls++; return nil, nil })}
		p := m.peer(c)
		mb := m.st.Relay.Mailbox
		r := &m.st.Relay.Collect
		*r = MailboxCollect{}
		body := []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)
		at := m.now()
		in := &envelope.Inner{ID: ulidAt(t, at), Type: "message.deliver", TS: at, Body: body}
		m1, m2 := ulidAt(t, at.Add(-2*time.Hour)), ulidAt(t, at.Add(-time.Hour))
		m.msgID, m.msgMailbox = m1, mb
		m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at)
		r.LastMsgID = m1
		at2 := at.Add(1500 * time.Millisecond)
		m.msgID = m2 // the copy, above last_msg_id
		m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at2)
		if calls != 1 {
			t.Fatalf("setup: run %d times", calls)
		}
		k := p.DedupeKept[in.ID]
		if k == nil || !k.Copy.Equal(keptAt(at2)) || len(k.In) != 1 || k.In[0] != (KeptIn{Mailbox: mb, MsgID: m2}) {
			t.Fatalf("the copy was not recorded: %+v", k)
		}
		// A copy of an id §8.2 saw before the record held it.
		seen := at.Add(-3 * 24 * time.Hour)
		y := &envelope.Inner{ID: ulidAt(t, seen), Type: "message.deliver", TS: at2, Body: body}
		m.st.SeenInner[c+"|"+y.ID] = seen
		delete(p.DedupeKept, y.ID)
		at3 := at2.Add(1500 * time.Millisecond)
		m.msgID = ulidAt(t, at)
		m.dispatch(context.Background(), p, y, m.sessions[c].Current(), nil, nil, at3)
		m.msgID, m.msgMailbox = "", ""
		if k := p.DedupeKept[y.ID]; calls != 1 || k == nil || !k.At.Equal(keptAt(seen)) || !k.Copy.Equal(keptAt(at3)) {
			t.Fatalf("run %d, recorded %+v", calls, k)
		}
	})
}

// Rule U's parse-time refusal leaves nothing (§7.5: it comes before the
// bucket and the door): no mark, no kept id, however many copies come,
// and their audit rows are thinned (the 1st, then the 4th, 8th ...).
func TestKeptRuleURefusalLeavesNothing(t *testing.T) {
	d, _, p, k := rkConnU(t)
	k1 := rkKey(0x61)
	var o map[string]any
	_ = json.Unmarshal([]byte(rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1)))), &o)
	o["relay_links"].([]any)[0].(map[string]any)["sig_old"] = base64.StdEncoding.EncodeToString([]byte("short"))
	body, _ := json.Marshal(o)
	sink := sinkOf(d)
	d.withLock(func(m *Manager) {
		now := m.now()
		audits := func() int {
			n := 0
			for _, a := range sink.got {
				if a.Kind == "drop.peer_key" && a.Ref == "relay_unlinked" {
					n++
				}
			}
			return n
		}
		a0, marks := audits(), len(m.st.SeenInner)
		for i := range 20 {
			in := &envelope.Inner{ID: ulidAt(t, now.Add(time.Duration(i)*time.Millisecond)), Type: peerwire.TypeRelayAddressUpdate, TS: now, Body: body}
			if !m.updateParseRefuses(p, in, now) {
				t.Fatal("setup: not refused at parse time")
			}
		}
		if len(p.DedupeKept) != 0 || len(m.st.SeenInner) != marks {
			t.Fatalf("20 refused updates left %d kept ids, %d marks", len(p.DedupeKept), len(m.st.SeenInner)-marks)
		}
		if n := audits() - a0; n != 4 { // the 1st, 4th, 8th and 16th
			t.Fatalf("20 refused updates audited %d times, want 4", n)
		}
	})
}

// A held entry already tried whose plaintext waits to be sealed again ends
// once the ts it keeps is past 16 days.
func TestKeptHeldPlaintextEndsByItsTS(t *testing.T) {
	fx, c, _ := heldFx(t)
	e := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) { e.Tried = true })
	fx.drain()
	fx.do(func(m *Manager) {
		if !e.RelayHeld || !e.Tried {
			t.Fatal("setup: not held")
		}
		in := openEntry(t, m, c, e)
		ts := in.TS
		m.reholdOpened(e, in, false, false, m.now())
		if e.Held == nil || len(e.Payload) != 0 || !e.RelayHeld {
			t.Fatal("setup: not held as plaintext")
		}
		m.heldTried(ts.Add(envelope.MaxDurableAge))
		if e.Done {
			t.Fatal("ended at 16 days, not past them")
		}
		m.heldTried(ts.Add(envelope.MaxDurableAge + time.Second))
		if !e.Done || !auditedIn(m, "undelivered_window") {
			t.Fatal("not ended past 16 days")
		}
	})
}

// A copy dropped is recorded whatever happens to its answer: one whose
// kept answer the copy's bucket cannot pay for (rate_limited) still has
// its copy time and msg_id written.
func TestKeptCopyRecordedWhenItsAnswerIsRateLimited(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		reg := m.registry["message.deliver"]
		defer func() { m.registry["message.deliver"] = reg }()
		m.registry["message.deliver"] = &typeEntry{spec: TypeSpec{Type: "message.deliver", From: []string{KindConnection}},
			handler: HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { return nil, nil })}
		p := m.peer(c)
		mb := m.st.Relay.Mailbox
		r := &m.st.Relay.Collect
		*r = MailboxCollect{}
		body := []byte(`{"message_id":"m-2","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)
		at := m.now()
		in := &envelope.Inner{ID: ulidAt(t, at), Type: "message.deliver", TS: at, Body: body}
		m1, m2 := ulidAt(t, at.Add(-2*time.Hour)), ulidAt(t, at.Add(-time.Hour))
		m.msgID, m.msgMailbox = m1, mb
		m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at)
		r.LastMsgID = m1
		m.st.Responses[c+"|"+in.ID] = CachedResponse{Inner: []byte("x"), Expires: at.Add(time.Hour)} // an answer kept for it
		b := m.rateBucket(c, at)
		b.msg, b.rcpt, b.upk = 0, 0, 0 // nothing left to pay for the answer again
		at2 := at                      // in the same instant: the bucket has not refilled
		m.msgID = m2
		audits := len(m.st.Audit)
		m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, at2)
		m.msgID, m.msgMailbox = "", ""
		limited := false
		for _, a := range m.st.Audit[audits:] {
			limited = limited || a.Event == "rate_limited"
		}
		if !limited {
			t.Fatal("setup: the copy's answer was not rate-limited")
		}
		k := p.DedupeKept[in.ID]
		if k == nil || !k.Copy.Equal(keptAt(at2)) || len(k.In) != 1 || k.In[0] != (KeptIn{Mailbox: mb, MsgID: m2}) {
			t.Fatalf("a copy whose answer was rate-limited was not recorded: %+v", k)
		}
	})
}
