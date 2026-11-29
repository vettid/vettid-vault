package vault

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
)

// followAll has every active device and connection of m advertise
// relay_follow (sticky, §3.4.1 "The gate"), so the gate is open: for the
// tests of what a rotation does once its key is generated. m.mu is held.
func followAll(m *Manager) {
	if m.st == nil {
		return
	}
	for _, p := range m.allPeers() {
		if p.State == PeerActive && !slices.Contains(p.PeerFeatures, capRelayFollow) {
			p.PeerFeatures = append(slices.Clone(p.PeerFeatures), capRelayFollow)
			slices.Sort(p.PeerFeatures)
			m.dirty = true
		}
	}
}

// shutGate stops followAll and takes relay_follow from the peers ids name
// (the connection when none): the gate is then closed on them.
func (fx *rotFx) shutGate(ids ...string) {
	fx.t.Helper()
	fx.gateShut = true
	fx.do(func(m *Manager) {
		for _, p := range m.allPeers() {
			if len(ids) == 0 && p.Kind == KindConnection || slices.Contains(ids, p.ID) {
				p.PeerFeatures = slices.DeleteFunc(slices.Clone(p.PeerFeatures), func(s string) bool { return s == capRelayFollow })
				m.dirty = true
			}
		}
	})
}

// advertise has the peer id advertise names, as a message from it would
// (noteFeatures).
func (fx *rotFx) advertise(id string, names ...string) {
	fx.do(func(m *Manager) { m.noteFeatures(m.peer(id), names) })
}

func (fx *rotFx) owed() RotationOwed {
	var o RotationOwed
	fx.do(func(m *Manager) {
		if m.st.RotationOwed != nil {
			o = *m.st.RotationOwed
		}
	})
	return o
}

func (fx *rotFx) connID() string { return fx.conn.peer.ID }

// statusWaiting is vault.status's relay_waiting to the app (nil: absent).
func (fx *rotFx) statusWaiting() *struct{ Connections, Devices []string } {
	fx.t.Helper()
	_ = fx.responses(fx.t)
	if err := fx.send("vault.status", []byte(`{}`)); err != nil {
		fx.t.Fatal(err)
	}
	for _, in := range fx.responses(fx.t) {
		if in.Type == "vault.status" {
			var b struct {
				W *struct{ Connections, Devices []string } `json:"relay_waiting"`
			}
			if err := json.Unmarshal(in.Body, &b); err != nil {
				fx.t.Fatal(err)
			}
			return b.W
		}
	}
	fx.t.Fatal("no vault.status answer")
	return nil
}

// syncWaiting counts the sync.event{kind: "relay.waiting"} the app got
// since the last call (responses).
func (fx *rotFx) syncWaiting() int {
	n := 0
	for _, in := range fx.responses(fx.t) {
		if in.Type == "sync.event" && strings.Contains(string(in.Body), `"relay.waiting"`) {
			n++
		}
	}
	return n
}

// §3.4.1 "The gate": with a connection not advertising relay_follow, a
// rotation rotates ik, kem and the wake key, generates no relay key, clears
// its marks and audits identity.rotated in its flush, as release 28 does,
// and owes a relay-key rotation, whose time a later closed rotation keeps.
func TestRelayGateClosedRotatesWithoutARelayKey(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	ik, mb, t0 := fx.ik(), fx.mailbox(), fx.clk
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	o := fx.owed()
	if fx.ik() == ik || fx.pending() != nil || fx.mailbox() != mb || !o.RelayKey.Equal(t0) {
		t.Fatalf("closed gate: ik moved %v, pending %+v, owed %+v", fx.ik() != ik, fx.pending(), o)
	}
	if rot, _ := fx.w.log(); len(rot) != 0 {
		t.Fatalf("a rotate with the gate closed: %v", rot)
	}
	if a := fx.acts("identity.rotated"); len(a) != 1 {
		t.Fatalf("identity.rotated %d times", len(a))
	}
	fx.setClk(fx.clk.Add(time.Hour))
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o := fx.owed(); !o.RelayKey.Equal(t0) || fx.pending() != nil {
		t.Fatalf("a second closed rotation moved the mark: %+v", o)
	}
	if w := fx.statusWaiting(); w == nil || !slices.Equal(w.Connections, []string{fx.connID()}) || len(w.Devices) != 0 {
		t.Fatalf("relay_waiting %+v", w)
	}
	ik2 := fx.ik()
	fx.restart()
	if fx.pending() != nil || fx.owed().RelayKey.IsZero() || fx.ik() != ik2 {
		t.Fatal("an unlock with the gate still closed generated a key, lost the mark or rotated ik again")
	}
}

// relay_follow is sticky: a later list without it keeps the peer counted.
func TestRelayGateFollowIsSticky(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	fx.advertise(fx.connID(), handshake.CapConfirm, capRelayFollow) // sorted, as a list must be
	fx.advertise(fx.connID(), handshake.CapConfirm)
	mb := fx.mailbox()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fx.mailbox() == mb || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("relay_follow did not stay: mailbox moved %v, owed %+v", fx.mailbox() != mb, fx.owed())
	}
}

// Checked again at each unlock: once the last peer advertises, the unlock
// generates a relay key alone, stored by its write, completes it, and the
// mark and relay_waiting go.
func TestRelayGateOpensAtAnUnlock(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	ik, mb := fx.ik(), fx.mailbox()
	fx.advertise(fx.connID(), capRelayFollow)
	if fx.pending() != nil {
		t.Fatal("a key generated before the unlock")
	}
	if w := fx.statusWaiting(); w != nil { // the mark is set, but nobody is waited for
		t.Fatalf("relay_waiting with none waited for: %+v", w)
	}
	fx.restart()
	if fx.mailbox() == mb || fx.pending() != nil || fx.ik() != ik || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("the unlock: mailbox moved %v, pending %+v, ik moved %v, owed %+v", fx.mailbox() != mb, fx.pending(), fx.ik() != ik, fx.owed())
	}
	if rot, _ := fx.w.log(); len(rot) != 1 {
		t.Fatalf("rotates %v", rot)
	}
	if w := fx.statusWaiting(); w != nil {
		t.Fatalf("relay_waiting after the key: %+v", w)
	}
}

// The way out of the refused state with the gate closed: credential.rotate
// discards the refused key and records the mark; no key is generated.
func TestRelayGateClosedAtTheWayOut(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(503, ""), relayErr(403, "forbidden")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Add(2 * time.Minute))
	fx.batch()
	if pr := fx.pending(); pr == nil || pr.Refused == "" {
		t.Fatal("not refused")
	}
	fx.shutGate()
	ik, t1 := fx.ik(), fx.clk
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	if fx.pending() != nil || fx.ik() == ik || !fx.owed().RelayKey.Equal(t1) || fx.statusRefused() {
		t.Fatalf("way out, gate closed: pending %+v, owed %+v", fx.pending(), fx.owed())
	}
}

// A key already pending is completed whatever the gate; the next key its
// second write would draw for a rotation made meanwhile is not drawn while
// the gate is closed: that rotation's marks clear and it is audited there,
// and the relay-key rotation stays owed.
func TestRelayGateClosedAtTheNextKey(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	k1 := fx.pendingMailbox()
	if k1 == "" {
		t.Fatal("no pending key")
	}
	fx.shutGate(fx.connID(), fx.devPeer.ID)
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Recovery: "r1"} }) // this rotation's mark
	if err := fx.m.RotateIdentity(context.Background()); err != nil {             // made while k1 is pending
		t.Fatal(err)
	}
	if fx.pendingMailbox() != k1 || fx.owed().RelayKey.IsZero() {
		t.Fatal("the rotation while pending did not owe a relay key")
	}
	fx.setClk(fx.clk.Add(2 * time.Minute))
	fx.batch() // the sooner retry succeeds: k1 current
	if fx.mailbox() != k1 || fx.pending() != nil {
		t.Fatalf("k1 not completed with the gate closed: mailbox %v, pending %+v", fx.mailbox() == k1, fx.pending())
	}
	o := fx.owed()
	if o.RelayKey.IsZero() || o.Recovery != "" || o.Transfer != "" {
		t.Fatalf("owed after the second write: %+v", o)
	}
	if a := fx.acts("identity.rotated"); len(a) != 2 || a[1].Ref != "recovery" {
		t.Fatalf("identity.rotated %+v, want one per rotation, the second naming its mark", a)
	}
	if !slices.Equal(o.RelayExempt, []string{fx.devPeer.ID}) {
		t.Fatalf("the exempt app not kept with the mark: %+v", o)
	}
}

// relay_waiting changes send the app sync.event{kind: "relay.waiting"},
// once per change, at a batch's end.
func TestRelayGateWaitingSyncEvent(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	_ = fx.syncWaiting()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.batch()
	if n := fx.syncWaiting(); n != 1 {
		t.Fatalf("%d sync.events for a new wait", n)
	}
	fx.batch()
	if n := fx.syncWaiting(); n != 0 {
		t.Fatalf("%d sync.events with no change", n)
	}
	fx.advertise(fx.connID(), capRelayFollow)
	fx.batch()
	if n := fx.syncWaiting(); n != 1 {
		t.Fatalf("%d sync.events when the wait ended", n)
	}
}

// When the app waited for is the holder's own app, the desktops get one
// high feed item naming it; with no desktop, none.
func TestRelayGateOwnAppFeedItem(t *testing.T) {
	for _, desktop := range []bool{true, false} {
		fx := newRotFx(t)
		app := fx.devPeer.ID
		fx.shutGate(app)
		var desk *tdev
		if desktop {
			desk = fx.addDevice(t, "desk1", KindDesktop, 0x60)
			fx.advertise("desk1", capRelayFollow)
		} else { // a desktop no longer active counts for nothing
			fx.do(func(m *Manager) { m.st.Devices["desk0"] = &Peer{ID: "desk0", Kind: KindDesktop, State: PeerStale} })
		}
		if err := fx.m.RotateIdentity(context.Background()); err != nil {
			t.Fatal(err)
		}
		fx.batch()
		fx.batch()
		a := fx.acts("relay.waiting")
		want := 0
		if desktop {
			want = 1
		}
		if len(a) != want || want == 1 && (a[0].DeviceID != app || a[0].Priority != "high" || !a[0].Feed) {
			t.Fatalf("desktop %v: feed items %+v", desktop, a)
		}
		if w := fx.statusWaiting(); w == nil || !slices.Equal(w.Devices, []string{app}) {
			t.Fatalf("relay_waiting %+v", w)
		}
		if desk != nil { // relay_waiting is the app's alone
			_ = fx.inbox(desk)
			fx.sendAs(desk, "vault.status", `{}`)
			got := fx.inbox(desk)["desk1"]
			if len(got) != 1 || got[0].Type != "vault.status" || strings.Contains(string(got[0].Body), "relay_waiting") {
				t.Fatalf("the desktop's vault.status: %v", got)
			}
		}
	}
}

// The devices the rotating event hands the new keys to (here the app, at a
// recovery's rotation) are not waited for, then or at a later unlock: the
// mark keeps them.
func TestRelayGateExemptsTheEventsNewPhone(t *testing.T) {
	fx := newRotFx(t)
	app := fx.devPeer.ID
	fx.shutGate(app, fx.connID())
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Recovery: "r1"} })
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o := fx.owed(); o.RelayKey.IsZero() || o.Recovery != "" || !slices.Equal(o.RelayExempt, []string{app}) {
		t.Fatalf("owed %+v", o)
	}
	if w := fx.statusWaiting(); w == nil || len(w.Devices) != 0 {
		t.Fatalf("relay_waiting waits for the exempt app: %+v", w)
	}
	mb := fx.mailbox()
	fx.advertise(fx.connID(), capRelayFollow)
	fx.restart()
	if fx.mailbox() == mb || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("the unlock waited for the exempt app: owed %+v", fx.owed())
	}
}

// The unlock's check generates no key while one is pending (that key's
// second write meets the mark), nor in a vault being deleted (§12.5).
func TestRelayGateUnlockCheckLeavesAPendingKey(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	k1 := fx.pendingMailbox()
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.m.RotateIdentity(context.Background()); err != nil { // the mark, set while k1 is pending
		t.Fatal(err)
	}
	if k1 == "" || fx.owed().RelayKey.IsZero() {
		t.Fatal("no mark while pending")
	}
	fx.w.rotate = []error{relayErr(503, "")}
	fx.restart()
	if fx.pendingMailbox() != k1 {
		t.Fatal("the unlock's check replaced the pending key")
	}
	fx.do(func(m *Manager) {
		m.dropPendingRelay()
		m.st.Deleting = &Deletion{}
		m.relayOwedAtUnlock(m.now())
		if m.st.Relay.Pending != nil {
			t.Error("a key generated in a vault being deleted")
		}
		m.st.Deleting = nil
		m.relayOwedAtUnlock(m.now())
		if m.st.Relay.Pending == nil {
			t.Error("no key without the deletion: the check is not what held it back")
		}
		m.dirty = false
	})
	fx.crash()
}

// "The gate never holds back a fresh key for a mailbox that no longer
// exists": a key refused past the grace (its registration refused, the
// current mailbox gone) is replaced at credential.rotate's way out even
// while the gate is closed, so the vault keeps a live mailbox.
func TestRelayGateWayOutWithTheMailboxGone(t *testing.T) {
	fx := newRotFx(t)
	fx.w.rotate = []error{relayErr(404, CodeMailboxUnknown)}
	fx.w.register = []error{relayErr(403, "forbidden")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	k1 := fx.pendingMailbox()
	if pr := fx.pending(); pr == nil || pr.Refused == "" {
		t.Fatalf("not refused: %+v", pr)
	}
	fx.shutGate()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	if mb := fx.mailbox(); fx.pending() != nil || mb == k1 || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("the way out with the mailbox gone: pending %+v, owed %+v", fx.pending(), fx.owed())
	}
}

// The recovered phone, which a recovery's rotation cannot name (it is an
// invitation then), is exempted when it pairs.
func TestRelayGateExemptsTheRecoveredPhoneAtItsPairing(t *testing.T) {
	fx := newRotFx(t)
	app := fx.devPeer.ID
	fx.shutGate(app, fx.connID())
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) {
		if len(m.st.RotationOwed.RelayExempt) != 0 {
			t.Fatalf("exempt before the pairing: %v", m.st.RotationOwed.RelayExempt)
		}
		m.recoveredPhonePaired(m.st.Devices[app], m.now())
		if !slices.Equal(m.st.RotationOwed.RelayExempt, []string{app}) {
			t.Fatalf("the pairing did not exempt the phone: %v", m.st.RotationOwed.RelayExempt)
		}
	})
	mb := fx.mailbox()
	fx.advertise(fx.connID(), capRelayFollow)
	fx.restart()
	if fx.mailbox() == mb {
		t.Fatal("the unlock waited for the recovered phone")
	}
	fx.do(func(m *Manager) { // no relay-key mark: nothing to exempt for
		m.st.RotationOwed = &RotationOwed{Recovery: "r2"}
		m.exemptPaired(m.st.Devices[app])
		if len(m.st.RotationOwed.RelayExempt) != 0 {
			t.Errorf("exempted with no relay-key mark: %v", m.st.RotationOwed.RelayExempt)
		}
		m.st.RotationOwed = nil
	})
}

// The closed next key keeps the devices its gate exempted for the pending
// key's own marks (a recovery's here), recorded before those clear.
func TestRelayGateClosedAtTheNextKeyKeepsItsExemption(t *testing.T) {
	fx := newRotFx(t)
	app := fx.devPeer.ID
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Recovery: "r1"} })
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.shutGate(fx.connID(), app)
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.setClk(fx.clk.Add(2 * time.Minute))
	fx.batch()
	if o := fx.owed(); fx.pending() != nil || o.RelayKey.IsZero() || o.Recovery != "" || !slices.Equal(o.RelayExempt, []string{app}) {
		t.Fatalf("pending %+v, owed %+v", fx.pending(), o)
	}
}

// The closed gate's flush names no mark an earlier audit named: a next key
// (whose Named holds the transfer its predecessor's second write audited)
// refused, then dropped at the way out with the gate closed.
func TestRelayGateClosedFlushNamesNoMarkTwice(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Transfer: "t1", DEKVersion: 0, At: m.now()} })
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	fx.w.rotate = []error{relayErr(503, "")}
	if err := fx.m.RotateIdentity(context.Background()); err != nil { // while k1 is pending: a next key owed
		t.Fatal(err)
	}
	fx.w.rotate = []error{nil, relayErr(403, "forbidden")} // k1 completes; the next key is refused
	fx.setClk(fx.clk.Add(2 * time.Minute))
	fx.batch()
	fx.setClk(fx.clk.Add(2 * time.Minute))
	fx.batch()
	if pr := fx.pending(); pr == nil || pr.Refused == "" || pr.Named == nil || pr.Named.Transfer != "t1" {
		t.Fatalf("no refused next key naming t1: %+v", pr)
	}
	if a := fx.acts("identity.rotated"); len(a) != 1 || a[0].Ref != "t1" {
		t.Fatalf("identity.rotated %+v", a)
	}
	fx.shutGate()
	if err := fx.credRotate(); err != nil {
		t.Fatal(err)
	}
	a := fx.acts("identity.rotated")
	if len(a) != 2 || a[1].Ref != "" || fx.pending() != nil {
		t.Fatalf("the closed flush's audit %+v, pending %+v", a, fx.pending())
	}
	if o := fx.owed(); o.Transfer != "" || o.RelayKey.IsZero() {
		t.Fatalf("owed %+v", o)
	}
	fx.do(func(m *Manager) {
		if m.rk.carryNamed != nil {
			t.Error("the named marks outlive the flush")
		}
	})
}

// Without relay-key rotation, a mark (from a state written with it) shows
// no relay_waiting and sends no sync.event.
func TestRelayGateNothingWithRotationOff(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.do(func(m *Manager) { m.opt.RelayKeyRotation = false })
	_ = fx.syncWaiting()
	fx.do(func(m *Manager) { m.st.Relay.Waiting = RelayWaiting{} })
	fx.batch()
	if n := fx.syncWaiting(); n != 0 {
		t.Fatalf("%d sync.events with rotation off", n)
	}
	if w := fx.statusWaiting(); w != nil {
		t.Fatalf("relay_waiting with rotation off: %+v", w)
	}
}
