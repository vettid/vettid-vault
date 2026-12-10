package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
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
	m.drainedOnce, m.fullyDrained = drained, drained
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
// collect brings the fallback (pair finding 1).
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
// no fallback and abandons no rekey; one that is followed does (pair
// finding 2).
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
				f.d.m.rates[f.p.ID] = &rateWindow{start: f.now(), n: PeerRateLimit}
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

// A short batch from a collector of several mailboxes that still holds a
// collected message back (an hs.resp, perhaps) does not open the
// fallback's post-unlock gate; a full drain does (pair finding 3).
func TestRekeyFallbackWaitsForHeldMessages(t *testing.T) {
	f := newIKL(t, "")
	f.rf1Rekey()
	f.off += RekeyFallbackAfter + time.Minute
	m := f.d.m
	m.mu.Lock()
	m.drainedOnce, m.fullyDrained, m.s1Drained = false, false, false // a fresh unlock
	m.mu.Unlock()
	part := &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true, to: f.now()}
	held := &multiCollector{parts: []*collectPart{part}, from: map[string]*collectPart{}, now: f.now, idle: time.Millisecond,
		held: []heldMsg{{msg: Message{MsgID: "held-resp"}, at: f.now(), part: part}}}
	if err := m.ProcessBatch(context.Background(), held, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.connOutgoing(handshake.PurposeRekey)) != 1 || len(f.connOutgoing(handshake.PurposeReconnect)) != 0 {
		t.Fatal("the fallback was judged while a collected message was still held back")
	}
	if err := m.ProcessBatch(context.Background(), &fakeCollector{}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.connOutgoing(handshake.PurposeRekey)) != 0 || len(f.connOutgoing(handshake.PurposeReconnect)) != 1 {
		t.Fatal("no fallback after a full drain")
	}
}

// A split abandons the vault's own rekeys but keeps a replaced line's,
// which is fork evidence (pair finding 5).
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
// not from the drain's start (pair finding 7).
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
// hours is processed first: the rekey goes on, no fallback (pair M4).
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
// peer vault does (pair M21).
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
// usable epoch, the one its reconnect names (pair M24).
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
// record's and the audit's ref stay "unanswered" (recheck item 3).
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
