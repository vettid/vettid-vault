package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// rf1Rekey has the vault start its own rekey to the fixture's connection
// and deposit it; it returns the rekey, its relay 201 recorded. A reconnect
// token is held, so that a reconnect could start.
func (f *ikl) rf1Rekey() *OutgoingHS {
	f.t.Helper()
	m := f.d.m
	m.mu.Lock()
	f.p.Reconnect = HeldToken{Token: f.mintReconnect(), Exp: f.now().Add(300 * 24 * time.Hour)}
	m.startRekey(f.p, f.now())
	m.flushThenDrain(context.Background())
	m.mu.Unlock()
	ogs := f.outgoingFor(handshake.PurposeRekey)
	if len(ogs) != 1 || !ogs[0].Accepted.Equal(f.now().UTC()) {
		f.t.Fatalf("setup: %d rekeys, the 201 not recorded", len(ogs))
	}
	return ogs[0]
}

func (f *ikl) housekeep(drained bool) {
	f.t.Helper()
	m := f.d.m
	m.mu.Lock()
	m.drainedOnce, m.unlockDrain = drained, drained
	m.housekeeping(f.now())
	m.judgeRekeyFallbacks(f.now()) // as at a batch's end
	m.mu.Unlock()
}

// 0.100.4 §6.3.1 "The rekey fallback": an own rekey with no hs.resp 48
// hours after the relay's 201 is abandoned, and the vault reconnects
// naming its current epoch; judged only after the first short collect
// since the unlock; at most once per current epoch, and no rekey under it.
func TestRekeyFallbackAfter48Hours(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	cur := append([]byte(nil), f.p.LastEpochID...)
	f.off += RekeyFallbackAfter - time.Minute
	f.housekeep(true)
	if len(f.outgoingFor(handshake.PurposeRekey)) != 1 || len(f.outgoingFor(handshake.PurposeReconnect)) != 0 {
		t.Fatal("the fallback came before 48 hours")
	}
	f.off += 2 * time.Minute
	f.housekeep(false)
	if len(f.outgoingFor(handshake.PurposeRekey)) != 1 || len(f.outgoingFor(handshake.PurposeReconnect)) != 0 {
		t.Fatal("the fallback was judged before the first short collect")
	}
	f.housekeep(true)
	rc := f.outgoingFor(handshake.PurposeReconnect)
	if len(f.outgoingFor(handshake.PurposeRekey)) != 0 || len(rc) != 1 || !bytes.Equal(rc[0].Named, cur) {
		t.Fatalf("no fallback reconnect naming the current epoch: %d", len(rc))
	}
	if f.p.Fallback == nil || !bytes.Equal(f.p.Fallback.Epoch, cur) || f.p.Fallback.Deferred || rf1Audits(f.d.m, "rekey_fallback") != 1 {
		t.Fatalf("the fallback is not recorded: %+v", f.p.Fallback)
	}
	m := f.d.m
	m.mu.Lock()
	m.abandonOutgoing(rc[0].ID, f.now()) // so that only the record holds a rekey back
	m.startRekey(f.p, f.now())
	m.rekeyFallback(f.p, fallbackUnanswered, f.now())
	pt, _ := json.Marshal(f.p)
	m.mu.Unlock()
	if len(f.outgoingFor(handshake.PurposeRekey)) != 0 {
		t.Fatal("a rekey started under the epoch the fallback was for")
	}
	if len(f.outgoingFor(handshake.PurposeReconnect)) != 0 {
		t.Fatal("a second fallback for the same epoch")
	}
	var back Peer
	if err := json.Unmarshal(pt, &back); err != nil || back.Fallback == nil || !bytes.Equal(back.Fallback.Epoch, cur) {
		t.Fatalf("the record is not kept in the state: %v", err)
	}
}

// The record ends when another epoch becomes the one a reconnect would
// name; an hs.init the relay has not accepted is not judged.
func TestRekeyFallbackRecordEndsAndUnacceptedNotJudged(t *testing.T) {
	f := newIKL(t, "")
	og := f.rf1Rekey()
	og.Accepted = time.Time{}
	f.off += RekeyFallbackAfter + time.Hour
	f.housekeep(true)
	if len(f.outgoingFor(handshake.PurposeReconnect)) != 0 {
		t.Fatal("a rekey not accepted by the relay was judged")
	}
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	f.p.Fallback = &RekeyFallback{Epoch: []byte("an older epoch..")}
	m.tickFallback(f.p, f.now())
	if f.p.Fallback != nil {
		t.Fatal("the record outlived its epoch")
	}
}

// A fallback a hold keeps back (here, between persons, an answer of the
// vault's awaiting hs.fin) is deferred with its ctx, starts no rekey, and
// starts when the hold ends.
func TestRekeyFallbackDeferred(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	m := f.d.m
	m.mu.Lock()
	m.st.Awaiting["held"] = &AwaitingHS{ID: "held", PeerID: f.p.ID, Purpose: handshake.PurposeReconnect, Created: f.now()}
	m.mu.Unlock()
	f.off += RekeyFallbackAfter + time.Minute
	f.housekeep(true)
	if f.p.Fallback == nil || !f.p.Fallback.Deferred || len(f.outgoingFor(handshake.PurposeReconnect)) != 0 || f.p.State != PeerActive {
		t.Fatalf("not deferred: %+v", f.p.Fallback)
	}
	m.mu.Lock()
	m.startRekey(f.p, f.now())
	delete(m.st.Awaiting, "held")
	m.mu.Unlock()
	if len(f.outgoingFor(handshake.PurposeRekey)) != 0 {
		t.Fatal("a rekey started while the fallback was deferred")
	}
	f.housekeep(true)
	if len(f.outgoingFor(handshake.PurposeReconnect)) != 1 || f.p.Fallback.Deferred {
		t.Fatal("the deferred fallback did not start when the hold ended")
	}
	if refs := rf1AuditRefs(m, "rekey_fallback"); len(refs) != 1 || refs[0] != "unanswered" {
		t.Fatalf("the deferred fallback's audit: %v", refs) // its trigger, carried through the deferral
	}
}

// "At once, on proof of a split": a message from the peer under a later
// epoch the vault began and abandoned while pending starts the reconnect
// at once and abandons the vault's own rekey; hs.fin, a pending epoch, or
// an epoch demoted from the start do not.
func TestRekeyFallbackOnProofOfSplit(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  string
		set  func(f *ikl, e *EpochMeta)
		want bool
	}{
		{"message", "x.test", nil, true},
		{"rekey hs.init", handshake.TypeInit, nil, true},
		{"hs.fin", handshake.TypeFin, nil, false},
		{"pending", "x.test", func(f *ikl, e *EpochMeta) { f.p.Pending = &PendingEpoch{ID: []byte("a pending one...")} }, false},
		{"demoted", "x.test", func(f *ikl, e *EpochMeta) { e.Demoted = true }, false},
		{"not mine", "x.test", func(f *ikl, e *EpochMeta) { e.Mine = false }, false},
		{"earlier", "x.test", func(f *ikl, e *EpochMeta) {
			n := len(f.p.Epochs)
			f.p.Epochs[n-1], f.p.Epochs[n-2] = f.p.Epochs[n-2], f.p.Epochs[n-1] // E before the current epoch
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIKL(t, "")
			f.rf1Rekey()
			m := f.d.m
			m.mu.Lock()
			// f.cur plays E: the vault began it and abandoned it while
			// pending, after the current epoch e0.
			eid := f.cur.ID()
			e0 := []byte("the current one.")
			var eps []EpochMeta
			for _, x := range f.p.Epochs {
				if !bytes.Equal(x.ID, eid[:]) {
					eps = append(eps, x)
				}
			}
			eps = append(eps, EpochMeta{ID: e0}, EpochMeta{ID: append([]byte(nil), eid[:]...), Mine: true, Abandoned: true})
			f.p.Epochs = eps
			e := &f.p.Epochs[len(eps)-1]
			f.p.LastEpochID, f.p.Confirmed = e0, e0
			if c.set != nil {
				c.set(f, e)
			}
			if c.typ == handshake.TypeInit {
				m.mu.Unlock()
				ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
					Purpose: handshake.PurposeRekey, Identity: f.n.ik, StaticKEM: f.n.kem.Public(), Relay: f.n.addr,
					ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderRelayKey: f.vaultPK(), Current: f.cur,
					Policy: policyFor(KindConnection), Now: f.now(),
				})
				if err != nil {
					t.Fatal(err)
				}
				f.deliver(ini.Envelope(), f.stJTI) // through dispatch and handleRekeyInit
				m.mu.Lock()
				c.typ = ""
			}
			if c.typ != "" {
				in := testInner(`{}`)
				in.Type = c.typ
				m.splitProof(f.p, f.cur, in, f.now())
			}
			started := rf1Audits(m, "rekey_fallback") == 1
			m.mu.Unlock()
			// Started: audited, and the vault's own rekey abandoned (in this
			// fixture the peer's rekey can cross the reconnect it starts).
			got := started && len(f.outgoingFor(handshake.PurposeRekey)) == 0
			if got != c.want {
				t.Fatalf("fallback %v, want %v", got, c.want)
			}
		})
	}
}

func rf1Audits(m *Manager, event string) int {
	n := 0
	for _, a := range m.st.Audit {
		if a.Event == event {
			n++
		}
	}
	return n
}

// The 48 hours run from the first 201: a redeposit of the hs.init does not
// move them.
func TestRekeyFallbackCountsFromTheFirst201(t *testing.T) {
	f := newIKL(t, "")
	og := f.rf1Rekey()
	first := og.Accepted
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	m.initAccepted(&OutboxEntry{ID: og.InitOutbox, Handshake: true}, first.Add(time.Hour))
	if !og.Accepted.Equal(first) {
		t.Fatal("a redeposit moved the 201")
	}
}

// With no reconnect token, the fallback is deferred, not stale, while the
// carried tokens wait (§6.3.1 "No reconnect while carried tokens wait"
// does not judge "no reconnect token"); outside that wait the missing
// token makes the connection stale ("The reconnect bound").
func TestRekeyFallbackNoTokenInTheCarriedWait(t *testing.T) {
	for _, wait := range []bool{true, false} {
		f := newIKL(t, "")
		m := f.d.m
		m.mu.Lock()
		f.p.Reconnect = HeldToken{}
		if wait {
			cur := f.p.epochMeta(f.p.LastEpochID)
			cur.Mine = false
			f.p.Confirmed = []byte("an earlier one..")
			f.p.Carried = []CarriedTokens{{Epoch: append([]byte(nil), f.p.LastEpochID...),
				Standing: HeldToken{Token: "t", Exp: f.now().Add(24 * time.Hour)}, Since: f.now()}}
			if !m.carriedWait(f.p, f.now()) {
				m.mu.Unlock()
				t.Fatal("setup: no carried-tokens wait")
			}
		} else {
			f.p.Carried = nil
			if m.carriedWait(f.p, f.now()) {
				m.mu.Unlock()
				t.Fatal("setup: still a carried-tokens wait")
			}
		}
		m.rekeyFallback(f.p, fallbackUnanswered, f.now())
		deferred, state := f.p.Fallback != nil && f.p.Fallback.Deferred, f.p.State
		m.mu.Unlock()
		if wait && (!deferred || state != PeerActive) {
			t.Fatalf("in the carried-tokens wait: deferred %v, state %v", deferred, state)
		}
		if !wait && (deferred || state != PeerStale) {
			t.Fatalf("outside the wait: deferred %v, state %v", deferred, state)
		}
	}
}

// The fallback's try that expires unanswered is followed by the next,
// naming the same epoch, under "The reconnect bound": the third failed try
// makes the connection stale (no stuck connection with rekeys blocked).
func TestRekeyFallbackRetriesUnderTheReconnectBound(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	f.off += RekeyFallbackAfter + time.Minute
	f.housekeep(true)
	cur := append([]byte(nil), f.p.LastEpochID...)
	tries := 0
	for i := 0; i < ReconnectTries+1 && f.p.State == PeerActive; i++ {
		rc := f.outgoingFor(handshake.PurposeReconnect)
		if len(rc) != 1 || !bytes.Equal(rc[0].Named, cur) {
			t.Fatalf("try %d: %d reconnects", i+1, len(rc))
		}
		tries++
		f.off += HandshakeTTL + time.Hour
		f.housekeep(true)
	}
	if f.p.State != PeerStale || tries != ReconnectTries || f.p.RC == nil || f.p.RC.Tries != ReconnectTries {
		t.Fatalf("after %d tries the connection is %v", tries, f.p.State)
	}
	if refs := rf1AuditRefs(f.d.m, "rekey_fallback"); len(refs) != 1 || refs[0] != "unanswered" {
		t.Fatalf("audited at each retry, or without its trigger: %v", refs)
	}
}

// A replaced line's rekey, kept as fork evidence, is not judged at 48 hours.
func TestRekeyFallbackSkipsAReplacedRekey(t *testing.T) {
	f := newIKL(t, "")
	og := f.rf1Rekey()
	f.d.m.mu.Lock()
	og.Replaced = true
	f.d.m.mu.Unlock()
	f.off += RekeyFallbackAfter + time.Minute
	f.housekeep(true)
	if f.p.Fallback != nil || len(f.outgoingFor(handshake.PurposeReconnect)) != 0 {
		t.Fatal("a replaced line's rekey started a fallback")
	}
}

// A suspension cancels a deferred fallback only: the per-epoch record
// stands while its epoch is current.
func TestRekeyFallbackRecordOutlivesASuspension(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		f := newIKL(t, "")
		m := f.d.m
		m.mu.Lock()
		f.p.Fallback = &RekeyFallback{Epoch: append([]byte(nil), f.p.LastEpochID...), Deferred: deferred}
		f.p.Conflict = &RotationConflict{OldIK: f.ik0()}
		m.tickFallback(f.p, f.now())
		kept := f.p.Fallback != nil
		m.mu.Unlock()
		if kept == deferred {
			t.Fatalf("deferred %v: the record kept %v at a suspension", deferred, kept)
		}
	}
}

// A lock of 16 days or more: the handshake lifetime, judged at the batch's
// start, does not end the accepted rekey before the fallback is judged at
// its end; no new rekey opens under the same epoch, and the first short
// collect brings the fallback.
func TestRekeyFallbackAfterALongLock(t *testing.T) {
	f := newIKL(t, "")
	og := f.rf1Rekey()
	cur := append([]byte(nil), f.p.LastEpochID...)
	f.off += 17 * 24 * time.Hour
	f.housekeep(false) // the unlock's first batch, before any short collect
	rk := f.connOutgoing(handshake.PurposeRekey)
	if len(rk) != 1 || rk[0].ID != og.ID || len(f.connOutgoing(handshake.PurposeReconnect)) != 0 {
		t.Fatalf("the accepted rekey was ended by its lifetime, or replaced: %d rekeys", len(rk))
	}
	f.housekeep(true)
	rc := f.connOutgoing(handshake.PurposeReconnect)
	if len(f.connOutgoing(handshake.PurposeRekey)) != 0 || len(rc) != 1 || !bytes.Equal(rc[0].Named, cur) {
		t.Fatalf("no fallback after the long lock: %d reconnects", len(rc))
	}
}

// connOutgoing is outgoingFor limited to the fixture's connection (the
// fixture's own device rekeys too after a long lock).
func (f *ikl) connOutgoing(purpose handshake.Purpose) []*OutgoingHS {
	var out []*OutgoingHS
	for _, og := range f.outgoingFor(purpose) {
		if og.PeerID == f.p.ID {
			out = append(out, og)
		}
	}
	return out
}

// rf1Split makes f.cur the epoch E the vault began and abandoned while
// pending, after the current epoch (as TestRekeyFallbackOnProofOfSplit).
func (f *ikl) rf1Split() {
	f.t.Helper()
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	eid := f.cur.ID()
	e0 := []byte("the current one.")
	var eps []EpochMeta
	for _, x := range f.p.Epochs {
		if !bytes.Equal(x.ID, eid[:]) {
			eps = append(eps, x)
		}
	}
	f.p.Epochs = append(eps, EpochMeta{ID: e0}, EpochMeta{ID: append([]byte(nil), eid[:]...), Mine: true, Abandoned: true})
	f.p.LastEpochID, f.p.Confirmed = e0, e0
}

// The split's trigger runs only once the message has passed every check:
// an identity.rotate under E that Table B refuses (a rolled-back ik) starts
// no fallback and abandons no rekey; one that is followed does.
func TestRekeyFallbackSplitAfterTableB(t *testing.T) {
	for _, c := range []string{"followed", "dropped at a resolution", "rejected ik", "unknown ik", "bad rotation", "stale", "duplicate", "rate limited"} {
		t.Run(c, func(t *testing.T) {
			f := newIKL(t, "")
			f.rf1Rekey()
			f.rf1Split()
			links := []*handshake.Rotation{f.r1}
			switch c {
			case "dropped at a resolution": // the exact link a resolve dropped: rotation_rejected
				f.d.m.mu.Lock()
				f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik0(), NewIK: f.ik1()})
				f.d.m.mu.Unlock()
			case "rejected ik": // Table B: drop.peer_key rejected_ik (a link from a rejected key)
				kx := rcKey(t, 0x33)
				f.d.m.mu.Lock()
				f.p.Rejected = append(f.p.Rejected, RejectedSuccessor{OldIK: f.ik0(), NewIK: kx.ik.Public().(ed25519.PublicKey)})
				f.d.m.mu.Unlock()
				links = []*handshake.Rotation{rcLink(t, kx, rcKey(t, 0x34))}
			case "unknown ik": // Table B: drop.peer_key unknown_ik
				links = []*handshake.Rotation{rcLink(t, rcKey(t, 0x31), rcKey(t, 0x32))}
			case "bad rotation": // a chain that does not resolve: bad_rotation
				links = []*handshake.Rotation{f.r1, rcLink(t, rcKey(t, 0x35), rcKey(t, 0x36))}
			}
			f.off += time.Minute
			id, _ := envelope.NewULID(f.now())
			ts := f.now()
			// Returned before Table B ran (the identity handler never saw it):
			// no proof of a split, even with links that would be followed.
			switch c {
			case "stale":
				ts = ts.Add(-30 * 24 * time.Hour)
			case "duplicate":
				f.d.m.mu.Lock()
				f.d.m.st.SeenInner[f.p.ID+"|"+id] = f.now()
				f.d.m.mu.Unlock()
			case "rate limited":
				f.d.m.mu.Lock()
				f.d.m.buckets = map[string]*peerBucket{f.p.ID: {at: f.now()}} // empty
				f.d.m.mu.Unlock()
			}
			var raws []json.RawMessage
			for _, l := range links {
				raws = append(raws, l.Marshal())
			}
			arr, _ := json.Marshal(raws)
			body := strictjson.NewBuilder().Raw("rotation", links[len(links)-1].Marshal()).Raw("rotations", arr).Bytes()
			raw, err := f.cur.Seal(&envelope.Inner{ID: id, Type: "identity.rotate", TS: ts, Body: body})
			if err != nil {
				t.Fatal(err)
			}
			f.deliver(raw, f.stJTI)
			f.d.m.mu.Lock()
			started := rf1Audits(f.d.m, "rekey_fallback") == 1
			followed := len(f.p.Chain) == 1
			f.d.m.mu.Unlock()
			if c != "followed" && (started || followed || len(f.connOutgoing(handshake.PurposeRekey)) != 1) {
				t.Fatalf("a refused identity.rotate (followed %v) started the fallback (%v) or abandoned the rekey", followed, started)
			}
			if c == "followed" && (!started || !followed) {
				t.Fatalf("a followed identity.rotate under E: fallback %v, followed %v", started, followed)
			}
		})
	}
}

// pollFake is a long-poll collector whose collects all started at start
// and were short or not.
type pollFake struct {
	fakeCollector
	start time.Time
	short bool
}

func (c *pollFake) lastCollect() (time.Time, bool) { return c.start, c.short }

// rf1Drain is the RF1 fixture with its rekey age old (its 201 that long
// ago) and the vault unlocked u ago, its drain not yet complete.
func (f *ikl) rf1Drain(age, u time.Duration) *Manager {
	f.t.Helper()
	f.rf1Rekey()
	f.off += age
	m := f.d.m
	m.mu.Lock()
	m.openedAt = f.now().Add(-u)
	m.drainedOnce, m.unlockDrain, m.drainPoints, m.drainOwed = false, false, nil, nil
	m.mu.Unlock()
	return m
}

func (f *ikl) rf1Batch(m *Manager, c Collector, msgs ...Message) bool {
	f.t.Helper()
	m.mu.Lock()
	m.collector, m.collectorMailbox = c, m.st.Relay.Mailbox // the vault's live collector
	m.mu.Unlock()
	if err := m.ProcessBatch(context.Background(), c, msgs); err != nil {
		f.t.Fatal(err)
	}
	return len(f.connOutgoing(handshake.PurposeRekey)) == 0 && len(f.connOutgoing(handshake.PurposeReconnect)) == 1
}

// The rekey fallback is judged only once the unlock's drain is complete
// (0.100.6 §12.2): a stream's timer batch, an hs.resp
// perhaps still queued, is no drain point; nor is a short collect started
// within 180 s of the unlock; a mailbox that is always full keeps the drain
// open; a short collect after 180 s completes it.
func TestRekeyFallbackWaitsForTheUnlocksDrain(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	if f.rf1Batch(m, &pollFake{start: time.Time{}, short: false}) { // a stream's batch, however short
		t.Fatal("judged at a stream's timer batch")
	}
	if f.rf1Batch(m, &pollFake{start: m.openedAt.Add(DrainPointAfter - time.Second), short: true}) {
		t.Fatal("judged at a short collect started within 180 s of the unlock")
	}
	for range 3 {
		if f.rf1Batch(m, &pollFake{start: f.now(), short: false}) {
			t.Fatal("judged while the mailbox is always full")
		}
	}
	if !f.rf1Batch(m, &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}) {
		t.Fatal("not judged at the drain")
	}
}

// With several mailboxes, an hs.resp deposited just before the unlock and
// still held (collected, not yet given to a batch) keeps the drain open
// even once every mailbox reached its drain point; the batch that
// processes it completes the drain, and the fallback is judged after it.
func TestRekeyFallbackDrainWaitsForHeldMessages(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	u := m.openedAt
	a := &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true, to: f.now(), drained: true}
	b := &collectPart{mailbox: "old", c: &fakeCollector{}, to: f.now(), drained: true}
	resp := Message{MsgID: "held-resp", DepositedAt: u.Add(-time.Second).Format(time.RFC3339Nano)}
	c := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: f.now,
		held: []heldMsg{{msg: resp, at: u.Add(-time.Second), part: a}}}
	if f.rf1Batch(m, c) {
		t.Fatal("judged while an hs.resp deposited before the unlock was still held")
	}
	c.held = nil
	if !f.rf1Batch(m, c, resp) {
		t.Fatal("not judged after the batch that processed it")
	}
}

// A collected message deposited by t and left for redelivery (not a rule-T
// deferral) keeps the drain open until it is processed.
func TestRekeyFallbackDrainWaitsForUnprocessed(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	m.mu.Lock()
	m.drainNote(Message{MsgID: "left", DepositedAt: m.openedAt.Format(time.RFC3339Nano)}, "", false)
	m.drainNote(Message{MsgID: "later", DepositedAt: m.openedAt.Add(90*time.Second + time.Second).Format(time.RFC3339Nano)}, "", false)
	m.drainNote(Message{MsgID: "at-t", DepositedAt: m.openedAt.Add(90 * time.Second).Format(time.RFC3339Nano)}, "", false)
	m.mu.Unlock()
	short := &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}
	if f.rf1Batch(m, short) {
		t.Fatal("judged while a message deposited by t was unprocessed")
	}
	m.mu.Lock()
	m.drainNote(Message{MsgID: "left"}, "", true)
	if !m.drainOwed["at-t"] || m.drainOwed["later"] {
		t.Fatal("t is not the unlock plus 90 s")
	}
	m.drainNote(Message{MsgID: "at-t"}, "", true)
	m.mu.Unlock()
	if !f.rf1Batch(m, short) {
		t.Fatal("not judged once it was processed (one deposited after t does not count)")
	}
}

// A rekey 47 hours old when the drain completes is not abandoned then, and
// is in a later batch once its 48 hours have run.
func TestRekeyFallbackAfterTheDrainInALaterBatch(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter-time.Hour, 10*time.Minute)
	if f.rf1Batch(m, &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}) {
		t.Fatal("a 47-hour rekey was abandoned at the drain")
	}
	f.off += 2 * time.Hour
	m.mu.Lock()
	m.drainOwed = map[string]bool{"x": true} // whatever happens later, the drain stays complete
	m.mu.Unlock()
	if !f.rf1Batch(m, &pollFake{start: f.now(), short: false}) { // a full batch: the drain stays complete
		t.Fatal("not judged in a later batch")
	}
}

// A split abandons the vault's own rekeys but keeps a replaced line's,
// which is fork evidence.
func TestRekeyFallbackSplitKeepsAReplacedRekey(t *testing.T) {
	f := newIKL(t, "")
	og := f.rf1Rekey()
	f.rf1Split()
	m := f.d.m
	m.mu.Lock()
	og.Replaced = true
	in := testInner(`{}`)
	in.Type = "x.test"
	m.splitProof(f.p, f.cur, in, f.now())
	_, kept := m.st.Outgoing[og.ID]
	started := rf1Audits(m, "rekey_fallback") == 1
	m.mu.Unlock()
	if !kept || !started {
		t.Fatalf("the replaced rekey kept %v, fallback %v", kept, started)
	}
	if refs := rf1AuditRefs(m, "rekey_fallback"); len(refs) != 1 || refs[0] != "abandoned_epoch" {
		t.Fatalf("the split's audit: %v", refs)
	}
}

// The 48 hours run from the relay's answer, read when the deposit returns,
// not from the drain's start.
func TestRekeyFallbackTimesTheRelaysAnswer(t *testing.T) {
	f := newIKL(t, "")
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	f.p.Reconnect = HeldToken{Token: f.mintReconnect(), Exp: f.now().Add(300 * 24 * time.Hour)}
	m.startRekey(f.p, f.now())
	var og *OutgoingHS
	for _, x := range m.st.Outgoing {
		if x.PeerID == f.p.ID && x.Purpose == handshake.PurposeRekey {
			og = x
		}
	}
	var e *OutboxEntry
	for _, x := range m.st.Outbox {
		if x.ID == og.InitOutbox {
			e = x
		}
	}
	if err := m.deposit(context.Background(), e, f.now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !og.Accepted.Equal(f.now().UTC()) {
		t.Fatalf("the 201 timed at %v, not %v", og.Accepted, f.now().UTC())
	}
}

func rf1AuditRefs(m *Manager, event string) []string {
	var out []string
	for _, a := range m.st.Audit {
		if a.Event == event {
			out = append(out, a.Ref)
		}
	}
	return out
}

// An hs.resp to the rekey that comes in the batch that is past the 48
// hours is processed first: the rekey goes on, no fallback.
func TestRekeyFallbackAnswerInTheSameBatchComesFirst(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	var kr handshake.Keyring
	kr.Activate(f.cur, f.now())
	var in *envelope.Inner
	raw := f.takeFor(func(env *envelope.Envelope) bool {
		x, _, err := kr.Open(env, f.now())
		if err == nil && x.Type == handshake.TypeInit {
			in = x
			return true
		}
		return false
	})
	if raw == nil {
		t.Fatal("no rekey hs.init")
	}
	f.off += RekeyFallbackAfter + time.Minute
	pi, err := handshake.AcceptRekey(raw, in, f.cur, f.now())
	if err != nil {
		t.Fatal(err)
	}
	_, renv, err := pi.Respond(handshake.ResponderConfig{Identity: f.n.ik, Token: f.mint(), ReconnectToken: f.mintReconnect(),
		Policy: policyFor(KindConnection), CollectSender: f.vaultPK(), RecordRelayKey: f.vaultPK(),
		KnownInitiatorIK: f.d.m.keys.ik.Public().(ed25519.PublicKey), Now: f.now()})
	if err != nil {
		t.Fatal(err)
	}
	f.deliver(renv, f.stJTI) // one message: a short batch, past the 48 hours
	f.d.m.mu.Lock()
	audited := rf1Audits(f.d.m, "rekey_fallback")
	f.d.m.mu.Unlock()
	if audited != 0 || len(f.connOutgoing(handshake.PurposeReconnect)) != 0 {
		t.Fatal("the fallback was judged before the batch's hs.resp")
	}
	f.d.m.mu.Lock()
	pending := f.p.Pending != nil && f.p.Pending.Purpose == handshake.PurposeRekey
	f.d.m.mu.Unlock()
	if !pending {
		t.Fatal("the hs.resp was not processed: no pending epoch")
	}
}

// A rekey to a device never falls back: only the vault's own rekey to a
// peer vault does.
func TestRekeyFallbackNotForDevices(t *testing.T) {
	f := newIKL(t, "")
	m := f.d.m
	m.mu.Lock()
	for _, d := range m.st.Devices {
		m.startRekey(d, f.now())
	}
	var og *OutgoingHS
	for _, x := range m.st.Outgoing {
		if x.Purpose == handshake.PurposeRekey && x.PeerID != f.p.ID {
			og = x
		}
	}
	if og == nil {
		m.mu.Unlock()
		t.Fatal("setup: no rekey to the fixture's device")
	}
	og.Accepted = f.now().UTC()
	dev := m.peer(og.PeerID)
	m.mu.Unlock()
	f.off += RekeyFallbackAfter + time.Minute
	f.housekeep(true)
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.st.Outgoing[og.ID]; !ok || dev.Fallback != nil || rf1Audits(m, "rekey_fallback") != 0 {
		t.Fatal("a device's rekey fell back")
	}
}

// With the current epoch demoted, the fallback is recorded for the newest
// usable epoch, the one its reconnect names.
func TestRekeyFallbackDemotedCtx(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	usable := append([]byte(nil), f.p.Epochs[0].ID...)
	cur := f.cur.ID()
	if !bytes.Equal(f.p.Epochs[len(f.p.Epochs)-1].ID, cur[:]) {
		t.Fatal("setup: the last epoch is not the current one")
	}
	f.p.Epochs[len(f.p.Epochs)-1].Demoted = true
	m.rekeyFallback(f.p, fallbackUnanswered, f.now())
	if f.p.Fallback == nil || !bytes.Equal(f.p.Fallback.Epoch, usable) {
		t.Fatalf("the fallback under a demoted epoch: %+v", f.p.Fallback)
	}
}

// With the current epoch rejected at a resolve, the fallback names the
// newest epoch neither demoted nor rejected; one unseated at a resolve
// may still be named (0.100.3, as restartAfterDemotion).
func TestRekeyFallbackRejectedCtx(t *testing.T) {
	for _, c := range []struct {
		name    string
		mark    func(e *EpochMeta)
		skipped bool
	}{
		{"rejected", func(e *EpochMeta) { e.Rejected = true }, true},
		{"unseated", func(e *EpochMeta) { e.Unseated = true }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newIKL(t, "")
			f.rf1Rekey()
			m := f.d.m
			m.mu.Lock()
			defer m.mu.Unlock()
			older := append([]byte(nil), f.p.Epochs[0].ID...)
			last := &f.p.Epochs[len(f.p.Epochs)-1]
			cur := f.cur.ID()
			if !bytes.Equal(last.ID, cur[:]) || bytes.Equal(older, cur[:]) {
				t.Fatal("setup: not two epochs, the last current")
			}
			c.mark(last)
			want := cur[:]
			if c.skipped {
				want = older
			}
			if got := m.fallbackCtx(f.p); !bytes.Equal(got, want) {
				t.Fatalf("the fallback's ctx under a %s epoch: %x, want %x", c.name, got, want)
			}
		})
	}
}

// A relay.address.update whose identity links do not resolve
// (bad_rotation) counts as refused, so the split's trigger skips it.
func TestRK5BadRotationCountsAsRefused(t *testing.T) {
	f := newFixture(t)
	m := f.m
	kem := m.keys.kem.Public()
	rot := func(a, b ed25519.PrivateKey) *handshake.Rotation {
		r, err := handshake.NewRotation(a, b, kem)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ik0, ik1, ik2, ik3, ikX := rkKey(0x90), rkKey(0x91), rkKey(0x92), rkKey(0x93), rkKey(0x94)
	p := rkPeer(m, "c-break", rkKey(0x60))
	p.IK = rkPub(ik1)
	p.Chain = []json.RawMessage{rot(ik0, ik1).Marshal()}
	n := m.rotationRefusals
	if m.rk5(&Session{m: m, peer: p, now: testNow()}, []*handshake.Rotation{rot(ik1, ik2), rot(ikX, ik3)}) {
		t.Fatal("a chain that does not resolve was let through")
	}
	if m.rotationRefusals != n+1 {
		t.Fatal("bad_rotation in an update did not count as a refusal")
	}
}

// A relay.address.update records that its identity statement passed
// Table B (RK5) when it is followed and when it is a duplicate, so that
// the split's trigger may judge it; a refused one does not.
func TestRekeyFallbackUpdatePassesTableB(t *testing.T) {
	d, td, _, k := rkConnU(t)
	k1, kx := rkKey(0x61), rkKey(0x69)
	passed := func() bool {
		d.m.mu.Lock()
		defer d.m.mu.Unlock()
		return d.m.idPassed
	}
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))))
	if !passed() {
		t.Fatal("a followed update did not pass")
	}
	d.inbox(td)
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))))
	if !passed() {
		t.Fatal("a duplicate update did not pass")
	}
	sendCFrom(d, td, rkPub(k1), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, kx, rkLink(t, k, kx))))
	if passed() {
		t.Fatal("a refused update passed")
	}
}

// A second trigger on a deferred fallback keeps the first cause: the
// record's and the audit's ref stay "unanswered".
func TestRekeyFallbackKeepsTheFirstCause(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	m := f.d.m
	m.mu.Lock()
	defer m.mu.Unlock()
	ctx := m.fallbackCtx(f.p)
	f.p.Fallback = &RekeyFallback{Epoch: append([]byte(nil), ctx...), Why: fallbackUnanswered, Deferred: true}
	m.rekeyFallback(f.p, fallbackSplit, f.now())
	if f.p.Fallback == nil || f.p.Fallback.Why != fallbackUnanswered {
		t.Fatalf("the first cause was replaced: %+v", f.p.Fallback)
	}
	if refs := rf1AuditRefs(m, "rekey_fallback"); len(refs) > 1 || len(refs) == 1 && refs[0] != fallbackUnanswered {
		t.Fatalf("audited %v", refs)
	}
}

// pollNext is a pollFake that collects nothing.
type pollNext struct{ pollFake }

func (c *pollNext) Next(context.Context) ([]Message, error) { return nil, nil }

// A mailbox's drain point in a collector of several mailboxes: a short
// collect started 180 s after the unlock or later, not one started before.
func TestMultiCollectorDrainPoint(t *testing.T) {
	u := testNow()
	early := &pollNext{pollFake{start: u.Add(DrainPointAfter - time.Second), short: true}}
	late := &pollNext{pollFake{start: u.Add(DrainPointAfter), short: true}}
	full := &pollNext{pollFake{start: u.Add(DrainPointAfter), short: false}}
	c := &multiCollector{parts: []*collectPart{{mailbox: "a", c: early, main: true}, {mailbox: "b", c: late}, {mailbox: "c", c: full}},
		from: map[string]*collectPart{}, now: func() time.Time { return u.Add(time.Hour) }, drainAfter: u.Add(DrainPointAfter),
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	set, _ := c.drainState(u)
	if set["a"] || !set["b"] || set["c"] || len(set) != 3 {
		t.Fatalf("drain points: %v", set)
	}
	// A part whose collector does not say when its collect started gives
	// no drain point, however short its batch.
	quiet := &multiCollector{parts: []*collectPart{{mailbox: "q", c: &fakeCollector{}, main: true}},
		from: map[string]*collectPart{}, now: func() time.Time { return u.Add(time.Hour) }, drainAfter: u.Add(DrainPointAfter),
		stopped: func(string) bool { return false }, given: func(string, []string) {}}
	if _, err := quiet.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if qs, _ := quiet.drainState(u); qs["q"] {
		t.Fatal("a part that does not report gave a drain point")
	}
	// A mailbox that left the set (mailbox_unknown, its collects ended)
	// waits for no drain point; what it collected still counts.
	c.parts[2].gone = true
	c.held = []heldMsg{{msg: Message{MsgID: "from-c"}, at: u, part: c.parts[2]}}
	set, held := c.drainState(u)
	if _, in := set["c"]; in || !held {
		t.Fatalf("a mailbox that left: in the set %v, its message held %v", in, held)
	}
}

// A failed long-poll collect is no drain point; a stream never shows one.
func TestCollectReports(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	r := NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)), srv.Client(), nil)
	c := r.NewPollCollector(0).(*pollCollector)
	if _, err := c.Next(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if _, short := c.lastCollect(); short {
		t.Fatal("a failed collect reads as short")
	}
	if _, short := (&wsCollector{}).lastCollect(); short {
		t.Fatal("a stream's batch reads as a short collect")
	}
}

// failNext is a collector whose collects fail.
type failNext struct{ fakeCollector }

func (*failNext) Next(context.Context) ([]Message, error) { return nil, errors.New("collect failed") }

// A collector of several mailboxes dropped while the drain is open (a
// failed collect, a new set of mailboxes) leaves what it held back,
// deposited by t, owed: the drain waits for it to come back and be
// processed.
func TestRekeyFallbackDrainKeepsADroppedCollectorsHeld(t *testing.T) {
	for _, how := range []string{"failed collect", "new set"} {
		t.Run(how, func(t *testing.T) {
			f := newIKL(t, "")
			m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
			u := m.openedAt
			resp := Message{MsgID: "held-resp", DepositedAt: u.Add(-time.Second).Format(time.RFC3339Nano)}
			a := &collectPart{mailbox: m.st.Relay.Mailbox, c: &failNext{}, main: true, to: f.now(), drained: true}
			b := &collectPart{mailbox: "old", c: &fakeCollector{}} // its collected-to lags: resp is held
			mc := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: f.now,
				stopped: func(string) bool { return false }, given: func(string, []string) {},
				held: []heldMsg{{msg: resp, at: u.Add(-time.Second), part: a}}}
			m.mu.Lock()
			m.collector = mc
			if how == "new set" {
				m.resetCollector()
			}
			m.mu.Unlock()
			if how == "failed collect" {
				if _, err := m.Step(context.Background()); err == nil {
					t.Fatal("no error")
				}
			}
			m.mu.Lock()
			owed, kept := m.drainOwed["held-resp"], m.drainPoints[m.st.Relay.Mailbox]
			m.mu.Unlock()
			if !owed || !kept {
				t.Fatalf("dropped: the held hs.resp owed %v, the drain point kept %v", owed, kept)
			}
			short := &pollFake{start: u.Add(DrainPointAfter), short: true}
			if f.rf1Batch(m, short) {
				t.Fatal("judged while a held hs.resp of a dropped collector was unprocessed")
			}
			if !f.rf1Batch(m, short, resp) {
				t.Fatal("not judged once it came back and was processed")
			}
		})
	}
}

// A lone collector's drain point is the mailbox it polls: one made before
// the current mailbox changed (a rotation while it collected) credits its
// own mailbox, not the new current one, which still needs its own short
// collect.
func TestRekeyFallbackDrainPointIsThePolledMailbox(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	c := &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}
	m.mu.Lock()
	cur := m.st.Relay.Mailbox
	m.collector, m.collectorMailbox = c, "polled-before"
	m.mu.Unlock()
	if err := m.ProcessBatch(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	credited, wrong := m.drainPoints["polled-before"], m.drainPoints[cur]
	done := m.unlockDrain
	m.mu.Unlock()
	if !credited || wrong || done {
		t.Fatalf("polled mailbox credited %v, current credited %v, drain complete %v", credited, wrong, done)
	}
	if !f.rf1Batch(m, c) {
		t.Fatal("not judged once the current mailbox's own collect was short")
	}
}

// A lone collector dropped during its collect keeps the drain point it
// earned, under the mailbox it polled; the drain completes only at a
// batch of the vault's live collector.
func TestRekeyFallbackDrainPointOfARetiredCollector(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	c := &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}
	m.mu.Lock()
	m.collector, m.collectorMailbox = nil, m.st.Relay.Mailbox
	m.mu.Unlock()
	if err := m.ProcessBatch(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	kept, done := m.drainPoints[m.st.Relay.Mailbox], m.unlockDrain
	m.mu.Unlock()
	if !kept || done {
		t.Fatalf("drain point kept %v, drain complete %v", kept, done)
	}
	if !f.rf1Batch(m, &pollFake{start: f.now(), short: false}) { // a full batch: the point stands
		t.Fatal("not judged at the live collector's batch")
	}
}

// A batch from a collector the vault no longer uses (dropped during it)
// completes nothing: the set is the live collector's.
func TestRekeyFallbackDrainNotFromADroppedCollector(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	// Every mailbox it collected reached its drain point, nothing held.
	c := &multiCollector{parts: []*collectPart{
		{mailbox: m.st.Relay.Mailbox, c: &fakeCollector{}, main: true, to: f.now(), drained: true},
		{mailbox: "old", c: &fakeCollector{}, to: f.now(), drained: true},
	}, from: map[string]*collectPart{}, now: f.now, collected: true}
	m.mu.Lock()
	m.collector = nil
	m.mu.Unlock()
	if err := m.ProcessBatch(context.Background(), c, nil); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	done := m.unlockDrain
	m.mu.Unlock()
	if done {
		t.Fatal("a dropped collector's batch completed the drain")
	}
	if !f.rf1Batch(m, c) {
		t.Fatal("not judged once that collector is the vault's")
	}
}

// A lone collector that does not say when its collect started gives no
// drain point.
func TestRekeyFallbackDrainNeedsACollectReport(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	if f.rf1Batch(m, &fakeCollector{}) {
		t.Fatal("judged on a collector that reports no collect")
	}
}

// The 180 s is 180 s after the unlock: a short collect started at 179 s
// is no drain point, one at 180 s is.
func TestRekeyFallbackDrainPointAt180s(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	if f.rf1Batch(m, &pollFake{start: m.openedAt.Add(179 * time.Second), short: true}) {
		t.Fatal("a short collect at 179 s was a drain point")
	}
	if !f.rf1Batch(m, &pollFake{start: m.openedAt.Add(180 * time.Second), short: true}) {
		t.Fatal("a short collect at 180 s was not a drain point")
	}
}

// A rotation's collector of several mailboxes takes its drain points from
// 180 s after the unlock, as a lone collector does.
func TestRotationCollectorDrainAfter(t *testing.T) {
	fx := newRotFx(t)
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		mc, ok := m.rotationCollector(context.Background(), &fakeCollector{}).(*multiCollector)
		if !ok {
			t.Fatal("setup: no collector of several mailboxes")
		}
		if want := m.openedAt.Add(180 * time.Second); !mc.drainAfter.Equal(want) {
			t.Fatalf("drain points from %v, want %v", mc.drainAfter, want)
		}
	})
}

// With several mailboxes, every one still collected needs its drain point,
// not only the current one.
func TestRekeyFallbackDrainNeedsEveryMailbox(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	a := &collectPart{mailbox: m.st.Relay.Mailbox, c: &fakeCollector{}, main: true, to: f.now(), drained: true}
	b := &collectPart{mailbox: "old", c: &fakeCollector{}, to: f.now()}
	c := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: f.now, collected: true}
	if f.rf1Batch(m, c) {
		t.Fatal("judged with an old mailbox short of its drain point")
	}
	b.drained = true
	if !f.rf1Batch(m, c) {
		t.Fatal("not judged once every mailbox reached its drain point")
	}
}

// A set already empty (RK14 ended the current mailbox's collects and no
// old mailbox is collected: the idle collector) judges nothing (0.100.7
// §12.2 "The last real batch"): the drain does not complete and the
// fallback is not judged, even with nothing owed.
func TestRekeyFallbackDrainWithNoMailboxLeft(t *testing.T) {
	f := newIKL(t, "")
	m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
	m.mu.Lock()
	m.opt.RelayKeyRotation = true
	m.st.Relay.Collect.Stopped = f.now()
	m.mu.Unlock()
	if f.rf1Batch(m, idleCollector{}) {
		t.Fatal("judged in a batch of a set already empty")
	}
	m.mu.Lock()
	done := m.unlockDrain
	m.unlockDrain = true // complete: still nothing judged in an idle batch
	m.mu.Unlock()
	if done {
		t.Fatal("the drain completed in a batch of a set already empty")
	}
	if f.rf1Batch(m, idleCollector{}) {
		t.Fatal("judged in a batch of a set already empty, the drain complete")
	}
}

// The batch during which the final mailbox leaves the set (its collector
// dropped) is a real batch: it completes the drain and judges as usual
// (0.100.7 §12.2 "The last real batch"); a message it left owed holds it
// until processed, and what the dropped collector held is retired with its
// mailbox.
func TestRekeyFallbackDrainLastRealBatch(t *testing.T) {
	for _, owed := range []bool{false, true} {
		t.Run(map[bool]string{false: "nothing owed", true: "one owed"}[owed], func(t *testing.T) {
			f := newIKL(t, "")
			m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
			full := &pollFake{start: m.openedAt.Add(DrainPointAfter), short: false} // no drain point of its own
			m.mu.Lock()
			m.opt.RelayKeyRotation = true
			m.collector, m.collectorMailbox = full, m.st.Relay.Mailbox
			m.drainNote(Message{MsgID: "held-gone", DepositedAt: m.openedAt.Format(time.RFC3339Nano)}, "old-gone", false)
			if owed {
				m.st.Awaiting = map[string]*AwaitingHS{"aw-1": {}}
				m.msgID = "left-1"
				m.leaveForRedelivery(leftRule{answer: "aw-1"}, "p", true, m.now())
				m.msgID = ""
				m.drainNote(Message{MsgID: "left-1", DepositedAt: m.openedAt.Format(time.RFC3339Nano)}, "", false)
				delete(m.st.Awaiting, "aw-1") // its rule no longer applies
			}
			m.st.Relay.Collect.Stopped = f.now() // the final mailbox leaves during the batch
			m.collector = nil
			m.mu.Unlock()
			if err := m.ProcessBatch(context.Background(), full, nil); err != nil {
				t.Fatal(err)
			}
			m.mu.Lock()
			done := m.unlockDrain
			_, kept := m.obls["held-gone"]
			m.mu.Unlock()
			if kept {
				t.Fatal("the dropped collector's message was not retired with its mailbox")
			}
			if done == owed {
				t.Fatalf("owed %v: the drain completed %v", owed, done)
			}
		})
	}
}

// mbResetter is a collector whose collect sees the vault drop the
// collector it is part of (a rotation, a new set of mailboxes) and then
// brings msgs.
type mbResetter struct {
	fakeCollector
	m    *Manager
	msgs []Message
	err  error
}

func (c *mbResetter) Next(context.Context) ([]Message, error) {
	c.m.mu.Lock()
	c.m.resetCollector()
	c.m.mu.Unlock()
	return c.msgs, c.err
}

// A collector dropped while it collects: what it collected after the drop
// and holds back stays owed until it is processed; 0.100.7 §12.2 (a
// message already returned to the vault is processed whatever happens to
// its mailbox): when its main collect succeeds, after its batch, in the
// same step; when it fails, at the next step, before any collect.
func TestRekeyFallbackDrainKeepsWhatADroppedCollectorCollectedAfter(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "collect ok", true: "collect failed"}[fail], func(t *testing.T) {
			f := newIKL(t, "")
			m := f.rf1Drain(RekeyFallbackAfter+time.Minute, 10*time.Minute)
			u := m.openedAt
			resp := Message{MsgID: "late-held", DepositedAt: u.Add(85 * time.Second).Format(time.RFC3339Nano)}
			var main Collector = &pollNext{}
			if fail {
				main = &failNext{}
			}
			mc := &multiCollector{parts: []*collectPart{
				{mailbox: "old-a", c: &mbResetter{m: m, msgs: []Message{resp}}}, // the drop, then its message
				{mailbox: "old-b", c: &failNext{}},                              // fails: holds back what is later
				// collected past it: once old-b is out of the set, it may go
				{mailbox: m.st.Relay.Mailbox, c: main, main: true, to: u.Add(2 * time.Minute)},
			}, from: map[string]*collectPart{}, now: f.now, drainAfter: u.Add(DrainPointAfter),
				stopped: func(string) bool { return false }, given: func(string, []string) {}}
			m.mu.Lock()
			m.collector = mc
			m.mu.Unlock()
			_, err := m.Step(context.Background())
			if (err != nil) != fail {
				t.Fatalf("setup: Step error %v", err)
			}
			m.mu.Lock()
			owed := m.drainOwed["late-held"]
			_, seen := m.st.SeenMsgIDs["late-held"]
			waits := len(m.handoffs)
			m.mu.Unlock()
			if fail {
				if !owed || seen || waits != 1 {
					t.Fatalf("collected after the drop and held, the step failed: owed %v, processed %v, handed off %d", owed, seen, waits)
				}
				// The next step's collect fails too: what is handed off is
				// processed first, at the step's start, not only after a
				// batch that went through.
				m.mu.Lock()
				m.collector = &failNext{}
				m.mu.Unlock()
				if _, err := m.Step(context.Background()); err == nil {
					t.Fatal("setup: the next step's collect did not fail")
				}
				m.mu.Lock()
				owed = m.drainOwed["late-held"]
				_, seen = m.st.SeenMsgIDs["late-held"]
				waits = len(m.handoffs)
				m.mu.Unlock()
			}
			if owed || !seen || waits != 0 {
				t.Fatalf("collected after the drop and held: owed %v, processed %v, still handed off %d", owed, seen, waits)
			}
		})
	}
}
