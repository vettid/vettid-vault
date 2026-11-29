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
	fx.ackAll() // the answer waits while the app is in S1 (§3.4.1)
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
	// Exempt only at the event's own generation: the app is waited for now.
	if w := fx.statusWaiting(); w == nil || !slices.Equal(w.Devices, []string{fx.devPeer.ID}) {
		t.Fatalf("relay_waiting after the event %+v", w)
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
	fx.restart() // what the apps were told is stored
	fx.batch()
	if n := fx.syncWaiting(); n != 0 {
		t.Fatalf("%d sync.events after a restart with no change", n)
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

// A transfer's new phone (the active app) is not waited for at the event's
// own generation, but desktops are; a key generated later, at an unlock,
// waits for the phone like any device (§3.4.1 "Who is waited for": only
// "in the event that rotates them").
func TestRelayGateExemptsTheEventsNewPhoneOnlyAtTheEvent(t *testing.T) {
	fx := newRotFx(t)
	app := fx.devPeer.ID
	fx.shutGate(app)
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Transfer: "t1", At: m.now()} })
	mb := fx.mailbox()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fx.mailbox() == mb || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("the transfer's rotation waited for its new phone: owed %+v", fx.owed())
	}

	fx = newRotFx(t)
	app = fx.devPeer.ID
	fx.addDevice(t, "desk1", KindDesktop, 0x60)
	fx.shutGate(app, "desk1")
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Transfer: "t1", At: m.now()} })
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fx.pending() != nil || fx.owed().RelayKey.IsZero() {
		t.Fatal("a desktop without relay_follow was not waited for at the event")
	}
	if w := fx.statusWaiting(); w == nil || !slices.Equal(w.Devices, []string{"desk1", app}) {
		t.Fatalf("relay_waiting after the event %+v", w)
	}
	fx.advertise("desk1", capRelayFollow)
	fx.restart()
	if fx.pending() != nil || fx.owed().RelayKey.IsZero() {
		t.Fatal("the unlock's key did not wait for the phone")
	}
	fx.advertise(app, handshake.CapConfirm, capRelayFollow)
	mb = fx.mailbox()
	fx.restart()
	if fx.mailbox() == mb || !fx.owed().RelayKey.IsZero() {
		t.Fatalf("no key once the phone advertises: owed %+v", fx.owed())
	}
}

// At a recovery the old app is gone and the recovered phone is still an
// invitation, so nobody is waited for on its account at the event; once
// it has paired it is waited for like any device.
func TestRelayGateRecoveredPhoneWaitedForAfterTheEvent(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	fx.do(func(m *Manager) {
		m.st.RotationOwed = &RotationOwed{Recovery: "r1"}
		m.replaceApps("", m.now()) // as the recovery's event does
		if err := m.rotateIdentity(m.now()); err != nil {
			t.Fatal(err)
		}
		conns, devs, ok := m.relayWaiting()
		if !ok || len(devs) != 0 || !slices.Equal(conns, []string{fx.connID()}) {
			t.Fatalf("waiting after the recovery's rotation: %v %v %v", conns, devs, ok)
		}
	})
	phone := fx.addDevice(t, "app2", KindApp, 0x62)
	fx.advertise(fx.connID(), capRelayFollow)
	fx.do(func(m *Manager) {
		m.relayOwedAtUnlock(m.now())
		if m.st.Relay.Pending != nil {
			t.Error("a key generated without the recovered phone's relay_follow")
		}
		m.noteFeatures(m.peer(phone.peer.ID), []string{handshake.CapConfirm, capRelayFollow})
		m.relayOwedAtUnlock(m.now())
		if m.st.Relay.Pending == nil {
			t.Error("no key once the recovered phone advertises")
		}
		m.dirty = false
	})
	fx.crash()
}

// The unlock's check holds while a recovery's or a transfer's rotation is
// still owed (that rotation meets the mark), while a recovered phone has
// not paired, and with relay-key rotation off.
func TestRelayGateUnlockCheckHolds(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.advertise(fx.connID(), capRelayFollow)
	fx.do(func(m *Manager) {
		at := m.st.RotationOwed.RelayKey
		check := func(name string, set, unset func()) {
			set()
			m.relayOwedAtUnlock(m.now())
			if m.st.Relay.Pending != nil {
				t.Errorf("%s: a key generated", name)
				m.dropPendingRelay()
				m.st.RotationOwed = &RotationOwed{RelayKey: at}
			}
			unset()
		}
		check("recovery owed", func() { m.st.RotationOwed.Recovery = "r1" }, func() { m.st.RotationOwed.Recovery = "" })
		check("transfer owed", func() { m.st.RotationOwed.Transfer = "t1" }, func() { m.st.RotationOwed.Transfer = "" })
		check("phone unpaired", func() {
			m.st.Invites["rinv"] = &Invite{ID: "rinv", CreatedBy: inviteByRecovery, Exp: m.now().Add(time.Hour)}
		},
			func() { delete(m.st.Invites, "rinv") })
		check("rotation off", func() { m.opt.RelayKeyRotation = false }, func() { m.opt.RelayKeyRotation = true })
		m.st.Invites["inv1"] = &Invite{ID: "inv1", CreatedBy: "dev1", Exp: m.now().Add(time.Hour)} // an ordinary invitation holds nothing
		m.relayOwedAtUnlock(m.now())
		if m.st.Relay.Pending == nil {
			t.Error("no key with nothing holding it: the checks are not what held it back")
		}
		m.dirty = false
	})
	fx.crash()
}

// relay_waiting needs the relay-key mark: a peer without relay_follow and
// no rotation owed shows nothing.
func TestRelayGateNoWaitingWithoutTheMark(t *testing.T) {
	fx := newRotFx(t)
	fx.shutGate()
	if w := fx.statusWaiting(); w != nil {
		t.Fatalf("relay_waiting with no mark: %+v", w)
	}
	fx.do(func(m *Manager) { m.st.RotationOwed = &RotationOwed{Transfer: "t1", At: m.now()} }) // other marks only
	if w := fx.statusWaiting(); w != nil {
		t.Fatalf("relay_waiting with no relay-key mark: %+v", w)
	}
}

// The feed item names only the holder's own app: a desktop waited for is
// not announced to the desktops.
func TestRelayGateFeedItemOnlyForTheApp(t *testing.T) {
	fx := newRotFx(t)
	fx.addDevice(t, "desk1", KindDesktop, 0x60)
	fx.addDevice(t, "desk2", KindDesktop, 0x64)
	fx.shutGate("desk2")
	if err := fx.m.RotateIdentity(context.Background()); err != nil {
		t.Fatal(err)
	}
	fx.batch()
	if a := fx.acts("relay.waiting"); len(a) != 0 {
		t.Fatalf("a feed item for a desktop: %+v", a)
	}
}

// A met mark resets the feed item's record, so a later mark tells the
// desktops again.
func TestRelayGateMetMarkResetsTheFeedRecord(t *testing.T) {
	fx := newRotFx(t)
	fx.do(func(m *Manager) {
		m.st.RotationOwed = &RotationOwed{RelayKey: m.now()}
		m.st.Relay.Waiting.AppTold = "app"
		m.meetRelayMark()
		if m.st.Relay.Waiting.AppTold != "" || m.st.RotationOwed != nil {
			t.Errorf("after the mark is met: %+v, %+v", m.st.Relay.Waiting, m.st.RotationOwed)
		}
	})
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
	fx.batch() // what the apps were told is stored, and differs from nothing
	fx.do(func(m *Manager) { m.opt.RelayKeyRotation = false })
	_ = fx.syncWaiting()
	fx.batch()
	if n := fx.syncWaiting(); n != 0 {
		t.Fatalf("%d sync.events with rotation off", n)
	}
	if w := fx.statusWaiting(); w != nil {
		t.Fatalf("relay_waiting with rotation off: %+v", w)
	}
}
