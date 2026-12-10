package vault

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Capability names on every message (VAULT-MESSAGING 0.86.0, §5.3, §10.8,
// §6.3.1 "Capability": hs_confirm is advertised only; no rule depends on
// it but the device notice). A vault of this release advertises hs_confirm to
// every connection (in profile.update's features and in the inner
// `features` field of every message it deposits, handshake messages
// included) and to its devices in its §11.10.9 list; it counts a peer's
// names from any message that authenticates as that peer and passes
// acceptFrom steps 1-4, and a name, once seen, stays.

// CoreFeatures are the names the runtime itself advertises to every
// connection (§10.8): today hs_confirm. relay_follow is not in this
// release (vettid.org #540's relay-key rotation is not built).
func CoreFeatures() []string { return []string{handshake.CapConfirm} }

// featureVote is the vote feature's name, which a service is also told
// (§10.8, §10.19.1).
const featureVote = "vote"

// FeatureApprovalDocument (0.89.0, §10.4 "Approval documents") is advertised to a service connection in
// profile.update's features while this image implements approval documents and the last list of the member's app
// carries the name (not sticky). The same name as the release capability.
const FeatureApprovalDocument = altchan.CapApprovalDocument

// appFeature reports whether the last list of the vault's active app carries name.
func (m *Manager) appFeature(name string) bool {
	for _, p := range m.st.Devices {
		if p.Kind == KindApp && p.State == PeerActive && slices.Contains(p.LastFeatures, name) {
			return true
		}
	}
	return false
}

// AppFeaturesObserver is implemented by features that act when the names the member's app lists change in a way
// that matters (approval_document, 0.89.0): the items feature sends the services a profile.update.
type AppFeaturesObserver interface {
	// AppFeaturesChanged reports whether every connection it tells now has the current names; false: it is told
	// again at the next batch's end.
	AppFeaturesChanged(s *Session) bool
}

// syncAppFeatures tells AppFeaturesObserver features when whether the app lists approval_document differs from
// what every connection was last told (State.AppDocumentTold): after any change to it, whether the app's list
// changed or the devices did (a pairing, a transfer, a recovery, a removal). Run at each batch's end; the value is
// recorded only once every observer has told every connection, so a send that failed is tried again.
func (m *Manager) syncAppFeatures(now time.Time) {
	cur := m.appFeature(FeatureApprovalDocument)
	if cur == m.st.AppDocumentTold && !m.st.AppDocumentPending {
		return
	}
	all := m.notifyAppFeatures(now)
	// Written only when what is recorded changes (a feature that sent something marks its own change): a retry
	// that reached nobody writes nothing.
	if m.st.AppDocumentTold != cur || m.st.AppDocumentPending == all {
		m.st.AppDocumentTold, m.st.AppDocumentPending = cur, !all
		m.dirty = true
	}
}

func (m *Manager) notifyAppFeatures(now time.Time) bool {
	all := true
	for _, f := range m.features {
		if o, ok := f.(AppFeaturesObserver); ok {
			if !o.AppFeaturesChanged(m.session(now)) {
				all = false
			}
		}
	}
	return all
}

// TypeDeviceFeatures is a device's receiving-side capabilities (§10.2).
const TypeDeviceFeatures = "device.features"

// featuresFor is the inner `features` list for a message to p: to a
// connection the names advertised in its profile.update (hs_confirm, and
// to a service the optional features it can use); to a device the
// vault's §11.10.9 list.
func (m *Manager) featuresFor(p *Peer) []string {
	if p == nil {
		return nil
	}
	if p.Kind != KindConnection {
		return altchan.ReleaseCapabilities(!m.opt.RecoveryNotOffered)
	}
	names := CoreFeatures()
	if p.isService() && m.hasFeature(featureVote) {
		names = append(names, featureVote)
	}
	sort.Strings(names)
	return names
}

// sealFor seals in for p under ep, with the inner features field.
//
// Nothing is sealed under a demoted epoch (§3.4.1 "Epochs after an ik
// link": Q sends nothing to P until a new epoch is established), nor under
// one rejected or unseated at a resolve ("Epochs at a resolve"): such a
// message is not sent (errDemoted).
func (m *Manager) sealFor(p *Peer, ep *handshake.Epoch, in *envelope.Inner) ([]byte, error) {
	if p != nil && ep != nil {
		id := ep.ID()
		if e := p.epochMeta(id[:]); e != nil && e.held() {
			return nil, errDemoted
		}
	}
	in.Features = m.featuresFor(p)
	return ep.Seal(in)
}

// errDemoted: the epoch was demoted by an ik link (§3.4.1).
var errDemoted = errors.New("vault: epoch demoted")

// mergeNames adds names to a sorted list; it reports whether one was new.
func mergeNames(have []string, names []string) ([]string, bool) {
	changed := false
	for _, n := range names {
		i := sort.SearchStrings(have, n)
		if i < len(have) && have[i] == n {
			continue
		}
		have = append(have, "")
		copy(have[i+1:], have[i:])
		have[i] = n
		changed = true
	}
	return have, changed
}

// noteFeatures counts a peer's advertised names (§10.8 "On every message"):
// the caller has authenticated the message as p's and it passed acceptFrom
// steps 1-4 (p not suspended, its sender p's relay key, no second
// successor). A name is only ever added. A list that is not well formed
// counts for nothing.
func (m *Manager) noteFeatures(p *Peer, names []string) {
	if p != nil && p.Kind != KindConnection && m.st.Devices[p.ID] == p {
		// §6.3.1 "An app from before release 29" (R29-D4): a message from
		// a paired device whose features lack hs_confirm (not a pairing's
		// hs.init from a device not yet stored).
		if !p.Heard {
			p.Heard = true
			m.dirty = true
		}
		if !slices.Contains(names, handshake.CapConfirm) || !envelope.ValidFeatures(names) {
			defer m.deviceUpdateNeeded(p, m.now())
		}
	}
	if p == nil || names == nil || !envelope.ValidFeatures(names) {
		return
	}
	if p.Kind != KindConnection && !slices.Equal(p.LastFeatures, names) {
		p.LastFeatures = slices.Clone(names)
		m.dirty = true // features are told at the batch's end (syncAppFeatures)
	}
	if p.PeerFeatures == nil {
		p.PeerFeatures = []string{}
		m.dirty = true
	}
	var changed bool
	if p.PeerFeatures, changed = mergeNames(p.PeerFeatures, names); changed {
		m.dirty = true
	}
}

// deviceUpdateNeeded is §6.3.1 "An app from before release 29" (R29-D4):
// the feed item device.update_needed (priority high, device_id set) to the
// member's app and desktops, once per device until that device advertises
// hs_confirm. A device that has sent nothing yet is not judged.
func (m *Manager) deviceUpdateNeeded(p *Peer, now time.Time) {
	if p == nil || p.Kind == KindConnection || m.st.Devices[p.ID] != p || !p.Heard || p.hasConfirm() || p.UpdateNoticed {
		return
	}
	p.UpdateNoticed = true
	m.record(Activity{Kind: "device.update_needed", DeviceID: p.ID, Feed: true, Priority: "high"}, now)
	m.dirty = true
}

// hasConfirm reports whether p advertised hs_confirm (§6.3.1 "Capability").
func (p *Peer) hasConfirm() bool {
	i := sort.SearchStrings(p.PeerFeatures, handshake.CapConfirm)
	return i < len(p.PeerFeatures) && p.PeerFeatures[i] == handshake.CapConfirm
}

// NotePeerFeatures counts the names of a connection's profile.update
// (§10.8: hs_confirm is read from any connection and kept once seen).
// Only names this release reads are kept from it.
func (s *Session) NotePeerFeatures(names []string) {
	if s.m == nil || s.peer == nil {
		return
	}
	var keep []string
	for _, n := range names {
		if n == handshake.CapConfirm {
			keep = append(keep, n)
		}
	}
	if keep != nil {
		s.m.noteFeatures(s.peer, keep)
	}
}

// hDeviceFeatures is device.features (§10.2): the device's receiving-side
// capabilities, sent after each epoch it activates. A malformed body is
// dropped and audited (drop.features_malformed); otherwise the names are
// counted as from the inner field (written only when they change).
func (m *Manager) hDeviceFeatures(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(in.Body)
	var names []string
	if err == nil {
		var arr []json.RawMessage
		if arr, err = o.Array("features"); err == nil {
			for _, raw := range arr {
				n, e := strictjson.AsString(raw)
				if e != nil {
					err = e
					break
				}
				names = append(names, n)
			}
		}
	}
	if err != nil || !envelope.ValidFeatures(names) {
		m.audit(s.now, "features_malformed", s.peer.ID)
		return nil, nil
	}
	m.noteFeatures(s.peer, names)
	return nil, nil
}
