package items

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// The profile (§10.8): the shared profile every active connection
// receives in profile.update (§9.3) is a read-only core (0.18.0: the
// account's first_name and last_name from the snapshot and the vault's
// ik) plus the optional extras: the profile object's display name and
// photo, and the data items tagged @profile.

// Core is the shared profile's core (§10.8, 0.18.0), as last counted in
// the shared profile's version.
type Core struct {
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	IK        []byte `json:"ik"`
}

func (c *Core) equal(o *Core) bool {
	return c != nil && o != nil && c.FirstName == o.FirstName && c.LastName == o.LastName && bytes.Equal(c.IK, o.IK)
}

// currentCore is the core now: the snapshot's names and the current ik;
// nil without the names.
func currentCore(s *vault.Session) *Core {
	first, last, ok := s.AccountNames()
	if !ok {
		return nil
	}
	return &Core{FirstName: first, LastName: last, IK: append([]byte(nil), s.IdentityKey()...)}
}

// DisplayName implements vault.HandshakeProfiler.
func (f *Feature) DisplayName() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st.Profile.Name
}

// ConnectionAdded implements vault.ConnectionObserver: a new connection
// gets the current shared profile, with its core (§9.3, §10.8).
func (f *Feature) ConnectionAdded(s *vault.Session, id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.syncCore(s) {
		return // sent to every active connection, this one included
	}
	f.sendTo(s, id)
}

// ProfileCoreChanged implements vault.ProfileObserver: a stored snapshot
// whose names differ from the ones last sent, or a new ik, changes the
// shared profile (§10.8). After an ik rotation the connections whose
// epoch predates it get the update in their epoch under the new ik
// (ConnectionRotated).
func (f *Feature) ProfileCoreChanged(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncCore(s)
}

// The vault's retry after a ConnectionRotated that reports false goes
// through AppFeaturesChanged (vault.ProfileObserver's contract): the feature
// implements both.
var _ interface {
	vault.ProfileObserver
	vault.AppFeaturesObserver
} = (*Feature)(nil)

// ConnectionRotated implements vault.ProfileObserver: the update with
// the vault's new ik goes to the peer in the epoch under it (§10.8). It
// reports whether the peer now has the names it should: advertise skipped
// it while its rotation was pending, so a send that failed here is sent
// again at the batch ends.
func (f *Feature) ConnectionRotated(s *vault.Session, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.syncCore(s) {
		f.sendTo(s, id)
	}
	c, ok := s.Connection(id)
	return !ok || c.State != vault.PeerActive || !f.untold(s, c)
}

// untold reports whether connection c's last update does not carry what it
// should: its feature names, or (a service) this image's contract.
func (f *Feature) untold(s *vault.Session, c vault.PeerInfo) bool {
	return !sameNames(f.st.Profile.Advertised[c.ID], f.namesFor(s, c)) || f.contractDue(c)
}

// syncCore counts a changed core as a change of the shared profile and
// sends it (§10.8); it reports whether it did.
func (f *Feature) syncCore(s *vault.Session) bool {
	c := currentCore(s)
	if c == nil || c.equal(f.st.Profile.Core) {
		return false
	}
	f.st.Profile.Core = c
	f.st.Profile.Shared++
	f.sendAll(s, true)
	return true
}

// sendTo sends the current shared profile to one connection.
func (f *Feature) sendTo(s *vault.Session, id string) {
	body, ok := f.updateBody(s, f.st.Profile.Shared)
	if !ok {
		s.Record(vault.Activity{Kind: "profile.core_missing", Audit: true})
		return
	}
	if f.st.Profile.Shared == 0 {
		return // not reached: syncCore counted the core
	}
	c, _ := s.Connection(id)
	var service []byte
	if c.IsService() {
		service, _ = f.serviceBody(s, f.st.Profile.Shared)
	}
	f.sendBody(s, c, id, body, service)
}

// sendBody sends connection id (c, its record) the shared profile's
// update: service to a service connection, person to any other, and
// records whether it went out (noteSend).
func (f *Feature) sendBody(s *vault.Session, c vault.PeerInfo, id string, person, service []byte) {
	if c.IsService() {
		f.noteSend(s, id, f.sendService(s, id, service))
		return
	}
	sent := s.SendToConnection(id, "profile.update", person) == nil
	f.noteSend(s, id, sent)
	if sent {
		f.setAdvertisedNames(id, vault.CoreFeatures())
	}
}

// noteSend records whether a profile.update to connection id went out: a
// failed one marks the connection owed (BatchEnd sends it again), one that
// went out clears the mark.
func (f *Feature) noteSend(s *vault.Session, id string, ok bool) {
	if ok {
		if f.st.Profile.Owed[id] {
			delete(f.st.Profile.Owed, id)
			s.StateChanged()
		}
		return
	}
	if !f.st.Profile.Owed[id] {
		if f.st.Profile.Owed == nil {
			f.st.Profile.Owed = map[string]bool{}
		}
		f.st.Profile.Owed[id] = true
		s.StateChanged()
	}
}

// BatchEnd implements vault.BatchEndObserver: each connection a
// profile.update failed to is sent the current shared profile again. A
// changed core is counted first (syncCore, a defence: ProfileCoreChanged
// normally has), which sends it to every connection. One that is gone, or
// suspended on fork evidence (only a new invitation, which replaces it,
// ends that, §6.6), is never sent it: its mark goes, whatever else waits.
// One whose rotation is pending gets it in its epoch under the new ik
// (ConnectionRotated), one not active may come back, and one suspended on a
// rotation conflict may be resolved: they are skipped and stay owed, as
// every mark does without the complete core. A pending deletion (§12.5)
// returns first: nothing is sent, and every mark is kept.
func (f *Feature) BatchEnd(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s.DeletionPending() {
		return
	}
	f.syncCore(s)
	for _, id := range sortedKeys(f.st.Profile.Owed) {
		if c, ok := s.Connection(id); !ok || c.ForkSuspended {
			delete(f.st.Profile.Owed, id)
			s.StateChanged()
		}
	}
	// Without the complete core nothing could be sent (sendTo would audit profile.core_missing at every batch end):
	// the marks wait for it.
	if len(f.st.Profile.Owed) == 0 || f.st.Profile.Core == nil || f.st.Profile.Shared == 0 {
		return
	}
	person, ok := f.updateBody(s, f.st.Profile.Shared)
	if !ok {
		return
	}
	var service []byte // built once, for the first service connection
	for _, id := range sortedKeys(f.st.Profile.Owed) {
		c, _ := s.Connection(id)
		if c.State != vault.PeerActive || c.RotationPending || c.ConflictSuspended {
			continue
		}
		if c.IsService() && service == nil {
			// Not reached: the core gate above returned when there is no current core.
			if service, ok = f.serviceBody(s, f.st.Profile.Shared); !ok {
				continue
			}
		}
		f.sendBody(s, c, id, person, service)
	}
}

// sendService sends a service connection its profile.update and, when it
// is queued, records the feature names it carried (§10.8 `features`).
func (f *Feature) sendService(s *vault.Session, id string, body []byte) bool {
	if s.SendToConnection(id, "profile.update", body) != nil {
		return false
	}
	f.setAdvertised(s, id)
	if f.st.Profile.Contract == nil {
		f.st.Profile.Contract = map[string]string{}
	}
	f.st.Profile.Contract[id] = f.contract
	return true
}

func (f *Feature) setAdvertised(s *vault.Session, id string) {
	f.setAdvertisedNames(id, f.serviceNames(s))
}

func (f *Feature) setAdvertisedNames(id string, names []string) {
	if len(names) == 0 {
		delete(f.st.Profile.Advertised, id)
		return
	}
	if f.st.Profile.Advertised == nil {
		f.st.Profile.Advertised = map[string][]string{}
	}
	f.st.Profile.Advertised[id] = append([]string(nil), names...)
}

// serviceNames are the names a service connection is told (§10.8): the
// optional features it can use, the runtime's own (hs_confirm, 0.86.0), and
// (0.89.0) each app-gated name the member's app lists now.
func (f *Feature) serviceNames(s *vault.Session) []string {
	names := append(append([]string(nil), f.peerFeatures...), vault.CoreFeatures()...)
	for _, n := range f.appGated {
		if s.AppFeature(n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	out := names[:0]
	for i, n := range names {
		if i == 0 || names[i-1] != n {
			out = append(out, n)
		}
	}
	return out
}

// namesFor are the names connection c is told (§10.8).
func (f *Feature) namesFor(s *vault.Session, c vault.PeerInfo) []string {
	if c.IsService() {
		return f.serviceNames(s)
	}
	return vault.CoreFeatures()
}

// featuresJSON is a `features` array.
func featuresJSON(names []string) []byte {
	arr := []byte{'['}
	for i, n := range names {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, strictjson.MarshalString(n)...)
	}
	return append(arr, ']')
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// Unlocked implements vault.UnlockObserver: at the first unlock under a
// release whose image advertises a name the vault has not advertised to a
// service connection, or (0.90.10) whose `contract` differs from the one last
// sent to it, that connection gets one profile.update with the next version
// (§10.8 `features`, `contract`; a feature is only ever added, §11.10.8).
func (f *Feature) Unlocked(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.advertise(s)
}

// advertise sends the active connections whose last advertised set
// differs from this image's their update, once, with the next version
// (§10.8 (b): to every connection for hs_confirm, 0.86.0; to a service
// for its features too), and (0.90.10, trigger 5) each service connection
// whose last sent `contract` differs from this image's, a value never sent
// included. Both at one unlock go in one update.
func (f *Feature) advertise(s *vault.Session) (allTold bool) {
	if s.DeletionPending() {
		return true // §12.5: the vault is being deleted; nothing more is owed to a connection
	}
	// The next version is taken only by an update that went out: a pass whose sends all fail (a connection with no
	// session) changes nothing, the version included, so a retry writes nothing either. Only AppFeaturesChanged's
	// pass is tried again (its false, at the next batch's end); Unlocked's is not, and a connection it failed to is
	// told at the next unlock, or by an update sent for another cause.
	next := f.st.Profile.Shared + 1
	sent := false
	allTold = true
	for _, c := range s.Connections() {
		// A connection whose rotation is pending gets the update with the new ik when its epoch is active
		// (ConnectionRotated, which keeps the retry going if that send fails): not one to retry here. One suspended
		// on fork evidence is sent nothing, and only a new invitation, which replaces it, ends that: never one to
		// retry (§6.6).
		if c.State != vault.PeerActive || c.RotationPending || c.ForkSuspended {
			continue
		}
		if !f.untold(s, c) {
			continue
		}
		if f.st.Profile.Core == nil {
			break // no shared profile yet: the connection's first update carries them
		}
		var body []byte
		var ok bool
		if c.IsService() {
			body, ok = f.serviceBody(s, next)
		} else {
			body, ok = f.updateBody(s, next)
		}
		if !ok {
			if !f.coreMissingNoted { // audited once, not at every retry
				f.coreMissingNoted = true
				s.Record(vault.Activity{Kind: "profile.core_missing", Audit: true})
			}
			allTold = false
			break // the end below still marks what an earlier send of this pass changed
		}
		f.coreMissingNoted = false
		var done bool
		if c.IsService() {
			done = f.sendService(s, c.ID, body)
		} else if done = s.SendToConnection(c.ID, "profile.update", body) == nil; done {
			f.setAdvertisedNames(c.ID, vault.CoreFeatures())
		}
		// An update that went out clears an owed mark; one that failed sets none: AppFeaturesChanged's pass has its
		// own retry (AppDocumentPending), and a retry that reaches nobody writes nothing.
		if done {
			f.noteSend(s, c.ID, true)
		}
		if !done {
			allTold = false // AppFeaturesChanged's pass is tried again at the next batch's end
			continue
		}
		if !sent {
			f.st.Profile.Shared, sent = next, true
		}
	}
	if sent {
		s.StateChanged() // the version and the names sent are the feature's state
	}
	return allTold
}

// contractDue reports whether c is a service connection whose last sent
// `contract` is not this image's (§10.8, trigger 5; never sent counts).
func (f *Feature) contractDue(c vault.PeerInfo) bool {
	if !c.IsService() {
		return false
	}
	v, ok := f.st.Profile.Contract[c.ID]
	return !ok || v != f.contract
}

// serviceBody is the profile.update a service connection gets (§10.8, 0.69.0):
// the core and name? only, photo absent and items [], with the shared
// profile's version.
func (f *Feature) serviceBody(s *vault.Session, v uint64) ([]byte, bool) {
	c := currentCore(s)
	if c == nil {
		return nil, false
	}
	b := strictjson.NewBuilder()
	if f.st.Profile.Name != "" {
		b.String("name", f.st.Profile.Name)
	}
	b.Raw("items", []byte("[]"))
	// §10.8 (0.81.0): the names of the optional features a service can
	// use and (0.86.0) hs_confirm, sorted, each once.
	b.Raw("features", featuresJSON(f.serviceNames(s)))
	// §10.8 (0.90.10): the contract this image implements, to a service only.
	b.String("contract", f.contract)
	return peerwire.ProfileUpdateBody(v, c.FirstName, c.LastName, c.IK, b.Bytes()), true
}

// sendAll sends the current shared profile to every active connection,
// except those whose epoch predates the vault's latest ik rotation: they
// get it in the epoch under the new ik (§10.8). Without the complete core
// it sends none and audits profile.core_missing.
//
// A service connection is sent the reduced profile (serviceBody) and only
// when toServices: a change of the photo or of the @profile items alone
// sends a service nothing (§10.8).
func (f *Feature) sendAll(s *vault.Session, toServices bool) {
	body, ok := f.updateBody(s, f.st.Profile.Shared)
	if !ok {
		s.Record(vault.Activity{Kind: "profile.core_missing", Audit: true})
		return
	}
	sbody, _ := f.serviceBody(s, f.st.Profile.Shared)
	for _, c := range s.Connections() {
		// One suspended on fork evidence is sent nothing (§6.6): not tried, so never owed.
		if c.State != vault.PeerActive || c.RotationPending || c.ForkSuspended {
			continue
		}
		if c.IsService() {
			if toServices {
				f.noteSend(s, c.ID, f.sendService(s, c.ID, sbody))
			}
			continue
		}
		ok := s.SendToConnection(c.ID, "profile.update", body) == nil
		f.noteSend(s, c.ID, ok)
		if ok {
			f.setAdvertisedNames(c.ID, vault.CoreFeatures())
		}
	}
}

// profileItems are the data items tagged @profile, sorted by id.
func (f *Feature) profileItems() []*itemspec.Item {
	var out []*itemspec.Item
	for _, it := range f.sortedItems() {
		if it.Sensitivity == itemspec.Data && itemspec.HasTag(it.Tags, itemspec.ProfileTag) {
			out = append(out, it)
		}
	}
	return out
}

func profileItemJSON(it *itemspec.Item) []byte {
	arr := []byte{'['}
	for i, fl := range it.Fields {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, strictjson.NewBuilder().String("field_id", fl.ID).String("label", fl.Label).String("kind", fl.Kind).
			Raw("value", fl.Value).Bytes()...)
	}
	return strictjson.NewBuilder().String("item_id", it.ID).String("name", it.Name).String("category", it.Category).
		Raw("fields", append(arr, ']')).Bytes()
}

// sharedBody is the shared profile's extras ({name?, photo?, items}):
// what decides, with the core, whether a profile.update is due.
func (f *Feature) sharedBody() []byte {
	b := strictjson.NewBuilder()
	if f.st.Profile.Name != "" {
		b.String("name", f.st.Profile.Name)
	}
	if len(f.st.Profile.Photo) > 0 {
		b.Base64("photo", f.st.Profile.Photo)
	}
	arr := []byte{'['}
	for i, it := range f.profileItems() {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, profileItemJSON(it)...)
	}
	// 0.86.0 (§10.8): a person connection is told the runtime's own names
	// (hs_confirm) and nothing else.
	return b.Raw("items", append(arr, ']')).Raw("features", featuresJSON(vault.CoreFeatures())).Bytes()
}

// bodyWith is a profile.update body with version v and core c:
// {version, first_name, last_name, ik, name?, photo?, items} (§10.8).
func (f *Feature) bodyWith(c *Core, v uint64) []byte {
	return peerwire.ProfileUpdateBody(v, c.FirstName, c.LastName, c.IK, f.sharedBody())
}

// updateBody is the profile.update body with version v and the current
// core; ok is false without the core (§10.8: none is sent then).
func (f *Feature) updateBody(s *vault.Session, v uint64) ([]byte, bool) {
	c := currentCore(s)
	if c == nil {
		return nil, false
	}
	return f.bodyWith(c, v), true
}

// worstName is a name at its largest encoding (§10.8, 0.19.0): 160 bytes
// that each escape to two (`"`), 322 bytes as a JSON string with its
// quotes. The encoder (strictjson.MarshalString) writes names as raw UTF-8
// and escapes only `"` and `\` in them, since names have no control
// characters, U+2028 or U+2029 (peerwire.ValidAccountName).
var worstName = strings.Repeat(`"`, peerwire.MaxAccountName)

// checkProfile checks the shared profile's limits (§10.8) whenever the
// display name, the photo or the @profile items change: at most 32 items,
// and (0.19.0) the profile.update body at most 196,608 bytes with
// maximum-length names, so that a later name change never brings it over
// the limit.
func (f *Feature) checkProfile() error {
	c := &Core{FirstName: worstName, LastName: worstName, IK: make([]byte, 32)}
	if len(f.profileItems()) > MaxProfileItems {
		return vault.LimitError("profile_items", MaxProfileItems)
	}
	if n := len(f.bodyWith(c, strictjson.MaxSafeInteger)); n > MaxProfileUpdate {
		return vault.LimitSizeError("profile_size", MaxProfileUpdate, n)
	}
	return nil
}

// broadcastIfChanged sends profile.update to every active connection if
// the shared profile (its extras or its core) differs from before (§9.3).
func (f *Feature) broadcastIfChanged(s *vault.Session, before []byte) {
	toServices := false
	if c := currentCore(s); c != nil && !c.equal(f.st.Profile.Core) {
		f.st.Profile.Core = c
		toServices = true
	} else if bytes.Equal(before, f.sharedBody()) {
		return
	}
	if !toServices {
		toServices = bodyName(before) != f.st.Profile.Name
	}
	f.st.Profile.Shared++
	f.sendAll(s, toServices)
}

// bodyName is the name? member of a sharedBody.
func bodyName(shared []byte) string {
	o, err := strictjson.ParseObject(shared)
	if err != nil {
		return ""
	}
	n, _, _ := o.OptString("name")
	return n
}

// profileGet answers {version, name?, photo?, first_name, last_name, ik}
// (§10.8): the profile object and the read-only core.
func (f *Feature) profileGet(s *vault.Session, body []byte) (json.RawMessage, error) {
	if _, err := strictjson.ParseObject(body); err != nil {
		return nil, errBad
	}
	b := strictjson.NewBuilder().Uint("version", f.st.Profile.Version)
	if f.st.Profile.Name != "" {
		b.String("name", f.st.Profile.Name)
	}
	if len(f.st.Profile.Photo) > 0 {
		b.Base64("photo", f.st.Profile.Photo)
	}
	if first, last, ok := s.AccountNames(); ok {
		b.String("first_name", first).String("last_name", last)
	}
	return b.Base64("ik", s.IdentityKey()).Bytes(), nil
}

func isImage(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}) || bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
}

func parsePhoto(o strictjson.Object, allowEmpty bool) ([]byte, bool, error) {
	s, present, err := o.OptString("photo")
	if err != nil {
		return nil, false, errBad
	}
	if !present {
		return nil, false, nil
	}
	if s == "" {
		if !allowEmpty {
			return nil, false, errBad
		}
		return nil, true, nil
	}
	b, err := strictjson.DecodeStd(s, -1)
	if err != nil || len(b) > MaxPhoto || !isImage(b) {
		return nil, false, errBad
	}
	return b, true, nil
}

func (f *Feature) profileSet(s *vault.Session, body []byte) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	ver, err := o.Uint("version", 0, strictjson.MaxSafeInteger)
	if err != nil {
		return nil, errBad
	}
	if o.Has("first_name") || o.Has("last_name") || o.Has("ik") {
		return nil, errBad // §10.8 (0.18.0): the core is read-only
	}
	name, hasName, err := o.OptString("name")
	if err != nil || !itemspec.ValidText(name, MaxDisplayName) {
		return nil, errBad
	}
	photo, hasPhoto, err := parsePhoto(o, true)
	if err != nil {
		return nil, err
	}
	if ver != f.st.Profile.Version {
		return nil, errConflict
	}
	before := f.sharedBody()
	old := f.st.Profile
	if hasName {
		f.st.Profile.Name = name
	}
	if hasPhoto {
		f.st.Profile.Photo = photo
	}
	if err := f.checkProfile(); err != nil {
		f.st.Profile = old
		return nil, err
	}
	f.st.Profile.Version++
	s.SyncEvent("profile.changed", strictjson.NewBuilder().Uint("version", f.st.Profile.Version).Bytes())
	f.broadcastIfChanged(s, before)
	return strictjson.NewBuilder().Uint("version", f.st.Profile.Version).Bytes(), nil
}

// Update is a parsed profile.update body (from a peer, which may be
// malicious).
type Update struct {
	Version uint64
	// The core (§10.8, 0.18.0); Malformed when a core member is missing
	// or breaks its rules (the receiver drops it after the version check).
	FirstName string
	LastName  string
	IK        []byte
	Malformed bool
	Name      string // "" when absent
	Photo     []byte
	Items     []*itemspec.Item
}

// ParseUpdate parses a profile.update body strictly (§10.8): the version
// and the core as peerwire.ParseProfileUpdate parses them, and the field
// rules of §10.7 for the extras, at most 32 items. The core's members are
// checked too, but reported in Malformed rather than as an error, since
// §10.8 drops such an update only after the version check.
func ParseUpdate(body []byte) (*Update, error) {
	pu, err := peerwire.ParseProfileUpdate(body)
	if err != nil {
		return nil, errBad
	}
	o := strictjson.Object(pu.Members)
	u := &Update{Version: pu.Version, FirstName: pu.FirstName, LastName: pu.LastName, IK: pu.IK, Malformed: pu.Malformed}
	if u.Name, _, err = o.OptString("name"); err != nil || !itemspec.ValidText(u.Name, MaxDisplayName) {
		return nil, errBad
	}
	if u.Photo, _, err = parsePhoto(o, false); err != nil {
		return nil, err
	}
	arr := pu.Items
	seen := map[string]bool{}
	for _, raw := range arr {
		io, err := strictjson.AsObject(raw)
		if err != nil {
			return nil, errBad
		}
		it := &itemspec.Item{Sensitivity: itemspec.Data}
		if it.ID, err = io.String("item_id"); err != nil || !envelope.ValidULID(it.ID) || seen[it.ID] {
			return nil, errBad
		}
		seen[it.ID] = true
		if it.Name, err = io.String("name"); err != nil || !itemspec.ValidName(it.Name) {
			return nil, errBad
		}
		if it.Category, err = io.String("category"); err != nil || !itemspec.ValidCategory(it.Category) {
			return nil, errBad
		}
		c, err := itemspec.ParseContent(strictjson.Object{"name": io["name"], "fields": io["fields"]})
		if err != nil || !c.HasFields {
			return nil, errBad
		}
		ids := map[string]bool{}
		for _, fl := range c.Fields {
			if fl.ID == "" || ids[fl.ID] || fl.Keep {
				return nil, errBad // every value is present (no kept values here)
			}
			ids[fl.ID] = true
			it.Fields = append(it.Fields, itemspec.Field{ID: fl.ID, Label: fl.Label, Kind: fl.Kind, Value: fl.Value})
		}
		u.Items = append(u.Items, it)
	}
	return u, nil
}

// Marshal re-encodes a parsed update canonically (what the vault stores
// as the connection's profile): {version, first_name, last_name, ik,
// name?, photo?, items}.
func (u *Update) Marshal() []byte {
	b := strictjson.NewBuilder()
	if u.Name != "" {
		b.String("name", u.Name)
	}
	if len(u.Photo) > 0 {
		b.Base64("photo", u.Photo)
	}
	arr := []byte{'['}
	for i, it := range u.Items {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, profileItemJSON(it)...)
	}
	return peerwire.ProfileUpdateBody(u.Version, u.FirstName, u.LastName, u.IK, b.Raw("items", append(arr, ']')).Bytes())
}

// keepClaimed keeps a service's `contract` from the update just applied as
// its last claimed (0.90.10, §10.8 "Receiving"): a JSON string of the §10.8
// form; any other type or form counts as absent, and absent clears it.
func (f *Feature) keepClaimed(conn string, raw json.RawMessage) {
	if raw != nil {
		if v, err := strictjson.AsString(raw); err == nil && peerwire.ValidContract(v) {
			if f.st.Profile.Claimed == nil {
				f.st.Profile.Claimed = map[string]string{}
			}
			f.st.Profile.Claimed[conn] = v
			return
		}
	}
	delete(f.st.Profile.Claimed, conn)
}

// profileUpdate keeps a peer's profile.update (§10.8 "Receiving"): after
// the strict parse it ignores an update that is not newer, drops one
// without a complete core (drop.profile_malformed), ignores one with an
// earlier ik of the peer's rotation chain, drops one with any other ik
// (drop.profile_ik_mismatch), and keeps the rest.
func (f *Feature) profileUpdate(s *vault.Session, body []byte) error {
	u, err := ParseUpdate(body)
	if err != nil {
		return err
	}
	from := s.From()
	conn := from.ID
	// ParseUpdate parsed it strictly already: this only reads members by name.
	o, oerr := strictjson.ParseObject(body)
	if oerr == nil {
		// §10.8 (0.86.0): hs_confirm is read from any connection's update
		// and kept once seen, whatever the version.
		if arr, ok, err := o.OptArray("features"); err == nil && ok {
			var names []string
			for _, raw := range arr {
				if n, err := strictjson.AsString(raw); err == nil {
					names = append(names, n)
				}
			}
			s.NotePeerFeatures(names)
		}
	}
	if u.Version <= f.st.Profile.Peers[conn] {
		return nil // older or repeated (§8.4)
	}
	if u.Malformed {
		s.Record(vault.Activity{Kind: "drop.profile_malformed", ConnectionID: conn, Ref: conn, Audit: true})
		return nil
	}
	if !bytes.Equal(u.IK, from.IK) {
		if !s.PriorIdentity(conn, u.IK) {
			s.Record(vault.Activity{Kind: "drop.profile_ik_mismatch", ConnectionID: conn, Ref: conn, Audit: true})
		}
		return nil // sent before a rotation the vault has followed (§10.8 step 3)
	}
	if from.IsService() {
		u.Items = nil // §10.8: a service's items are not kept; its names, ik and photo (a logo) are
	}
	if err := s.SetConnectionProfile(conn, u.Marshal()); err != nil {
		return err
	}
	f.st.Profile.Peers[conn] = u.Version
	if from.IsService() {
		var claimed json.RawMessage
		if oerr == nil {
			claimed = o["contract"]
		}
		f.keepClaimed(conn, claimed)
	}
	for id := range f.st.Profile.Peers {
		if _, ok := s.Connection(id); !ok {
			delete(f.st.Profile.Peers, id)
		}
	}
	for _, m := range []map[string]string{f.st.Profile.Contract, f.st.Profile.Claimed} {
		for id := range m {
			if _, ok := s.Connection(id); !ok {
				delete(m, id)
			}
		}
	}
	s.NotifyAllDevices("connection.event", strictjson.NewBuilder().String("connection_id", conn).String("event", "profile").Bytes())
	return nil
}
