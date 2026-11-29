package vault

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The gate (VAULT-MESSAGING §3.4.1 "The gate", owner decision O6c; §3.4.2
// RK0), only with Options.RelayKeyRotation. A new relay key is generated
// only once every active connection and device advertises relay_follow
// (sticky once seen, Peer.PeerFeatures), less the devices the rotating
// event hands the vault's new keys to. A service vault that does not
// advertise it keeps the gate closed toward it, as any peer.
//
// While the gate is closed the path rotates ik, kem and the wake key and
// clears its other owed marks in its flush, as release 28 does, and records
// the relay-key rotation owed (RotationOwed.RelayKey, a mark already set
// keeping its time), checked again at each unlock (relayOwedAtUnlock). A
// key already pending is completed whatever the gate.
//
// The deadline (thirty days after the mark, then rotating without those
// still not advertising) is not enforced by this release: until a release
// enforces it a closed gate only waits (§3.4.1 "Receivers first"; the
// lead's decision A, GC #20135).

// capRelayFollow is the receiving-side capability (§11.10.9, §10.8).
const capRelayFollow = "relay_follow"

// relayWaitsFor are the active connections and devices without
// relay_follow, less the devices in exempt, each in id order.
func (m *Manager) relayWaitsFor(exempt []string) (conns, devs []string) {
	for _, p := range m.relayRecipients() {
		if slices.Contains(exempt, p.ID) || slices.Contains(p.PeerFeatures, capRelayFollow) {
			continue
		}
		if p.Kind == KindConnection {
			conns = append(conns, p.ID)
		} else {
			devs = append(devs, p.ID)
		}
	}
	return conns, devs
}

// gateExempt are the devices the gate does not wait for: only at the
// generation the event itself makes, a device that receives the vault's
// new keys in the event that rotates them (§3.4.1 "Who is waited for"): a
// transfer's new phone (§11.14.10), while the transfer's or a recovery's
// mark is owed. The recovered phone (§11.14.6) is still an invitation at
// the recovery's rotation, so it is not waited for there anyway; the
// devices the event removes are no longer active. A key generated later
// (the owed mark at an unlock) waits for every device: it reaches the
// phone only by relay.address.update. A reading of this release (the spec
// should confirm): the event's new phone is the vault's active app.
func (m *Manager) gateExempt() []string {
	if o := m.st.RotationOwed; o != nil && (o.Recovery != "" || o.Transfer != "") {
		return m.activeApps()
	}
	return nil
}

// activeApps are the ids of the vault's active apps, in id order.
func (m *Manager) activeApps() []string {
	var out []string
	for _, id := range sortedKeys(m.st.Devices) {
		if p := m.st.Devices[id]; p != nil && p.Kind == KindApp && p.State == PeerActive {
			out = append(out, id)
		}
	}
	return out
}

// relayGateOpen is §3.4.1 "The gate", checked only when a new relay key
// would be generated.
func (m *Manager) relayGateOpen() bool {
	conns, devs := m.relayWaitsFor(m.gateExempt())
	return len(conns) == 0 && len(devs) == 0
}

// relayKeyMayStart reports whether a new relay key may be generated now:
// the gate is open, or the current mailbox is gone (its collects ended on
// mailbox_unknown, which every registration past the grace records
// first). "The gate never holds back a fresh key for a mailbox that no
// longer exists": a closed gate there would leave the vault with no live
// mailbox, and the relay_follow it waits for could not reach it.
func (m *Manager) relayKeyMayStart() bool {
	return m.relayGateOpen() || !m.st.Relay.Collect.Stopped.IsZero()
}

// owedRelayKey records the relay-key rotation owed by a path the closed
// gate held back, with the time it was first set.
func (m *Manager) owedRelayKey(now time.Time) {
	if m.st.RotationOwed == nil {
		m.st.RotationOwed = &RotationOwed{}
	}
	if o := m.st.RotationOwed; o.RelayKey.IsZero() {
		o.RelayKey = now.UTC()
	}
	m.dirty = true
}

// meetRelayMark clears the relay-key rotation owed: a new relay key meets
// it. The desktops' feed item is sent again for a later mark.
func (m *Manager) meetRelayMark() {
	if o := m.st.RotationOwed; o != nil && !o.RelayKey.IsZero() {
		o.RelayKey = time.Time{}
		m.st.Relay.Waiting.AppTold = ""
		m.clearMarks(&RotationOwed{})
	}
}

// relayOwedAtUnlock is the closed gate's check at each unlock: with the
// relay-key mark set, no key pending and the gate now open, a relay key
// alone is generated and stored as pending by the unlock's write, and its
// rotate follows that write (relayKeyAtUnlock). Its ik, kem and wake key
// were rotated when the mark was set. It holds while a recovery's or a
// transfer's rotation is still owed (retryOwedRotation makes it, with its
// own waits for the recovered phone's pairing and the transfer's notice,
// and its key meets the mark), and while a recovered phone has not yet
// paired: its first handshake goes to the address the open gave it. A
// reading of this release (the spec should confirm).
func (m *Manager) relayOwedAtUnlock(now time.Time) {
	o := m.st.RotationOwed
	if !m.relayRotation() || o == nil || o.RelayKey.IsZero() || o.Recovery != "" || o.Transfer != "" ||
		m.st.Relay.Pending != nil || m.st.Deleting != nil || m.recoveredPhoneUnpaired() || !m.relayKeyMayStart() {
		return
	}
	draw := suite.RandomBytes
	if m.opt.KeyRand != nil {
		draw = m.opt.KeyRand
	}
	seed, err := draw(32)
	if err != nil {
		return // tried again at the next unlock
	}
	m.meetRelayMark()
	m.newPendingRelay(seed, &RotationOwed{}, nil, now)
}

// relayWaiting is what vault.status's relay_waiting carries (§3.4.1 "What
// the member sees", §10.2): those the relay-key mark waits for, while it
// is set; ok false when there are none.
func (m *Manager) relayWaiting() (conns, devs []string, ok bool) {
	o := m.st.RotationOwed
	if !m.relayRotation() || o == nil || o.RelayKey.IsZero() {
		return nil, nil, false
	}
	conns, devs = m.relayWaitsFor(m.gateExempt())
	return conns, devs, len(conns) > 0 || len(devs) > 0
}

// relayWaitingJSON is relay_waiting's value.
func relayWaitingJSON(conns, devs []string) []byte {
	list := func(ids []string) []byte {
		if ids == nil {
			ids = []string{}
		}
		b, _ := json.Marshal(ids) // ids are the vault's own ids
		return b
	}
	return strictjson.NewBuilder().Raw("connections", list(conns)).Raw("devices", list(devs)).Bytes()
}

// syncRelayWaiting tells the apps when relay_waiting changed
// (sync.event{kind: "relay.waiting"}), and the member's desktops, once
// per time it is waited for, when the app waited for is the holder's own
// app, which cannot show it about itself: a high feed item (§3.4.1 "What
// the member sees"; text approved by the owner, GC #20142). With no
// desktop the member is not told (accepted). Run at each batch's end.
func (m *Manager) syncRelayWaiting(now time.Time) {
	if !m.relayRotation() {
		return
	}
	conns, devs, _ := m.relayWaiting()
	w := &m.st.Relay.Waiting
	if !slices.Equal(w.Connections, conns) || !slices.Equal(w.Devices, devs) {
		w.Connections, w.Devices = slices.Clone(conns), slices.Clone(devs)
		m.dirty = true
		m.notifyApps("sync.event", strictjson.NewBuilder().String("kind", "relay.waiting").Bytes(), now)
	}
	var app string
	for _, id := range devs {
		if p := m.st.Devices[id]; p != nil && p.Kind == KindApp {
			app = id
			break
		}
	}
	// relay_follow is sticky, so an app once off the list is not waited
	// for again: AppTold need not be cleared.
	if app != "" && w.AppTold != app && m.hasDesktop() {
		w.AppTold, m.dirty = app, true
		m.record(Activity{Kind: "relay.waiting", DeviceID: app, Feed: true, Priority: "high"}, now)
	}
}

// recoveredPhoneUnpaired reports whether a recovered phone's invitation
// is still open (retryOwedRotation's wait).
func (m *Manager) recoveredPhoneUnpaired() bool {
	for _, inv := range m.st.Invites {
		if inv.CreatedBy == inviteByRecovery {
			return true
		}
	}
	return false
}

// hasDesktop reports whether the vault has an active desktop.
func (m *Manager) hasDesktop() bool {
	for _, p := range m.st.Devices {
		if p.Kind == KindDesktop && p.State == PeerActive {
			return true
		}
	}
	return false
}
