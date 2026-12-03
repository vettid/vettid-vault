package vault

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/vettid/vettid-vault/vms/envelope"
)

type appFeaturesStub struct {
	told int
	fail int // the next fail calls report a connection not told
}

func (o *appFeaturesStub) Name() string                   { return "appfeatstub" }
func (o *appFeaturesStub) Types() []TypeSpec              { return nil }
func (o *appFeaturesStub) Load(json.RawMessage) error     { return nil }
func (o *appFeaturesStub) Save() (json.RawMessage, error) { return nil, nil }
func (o *appFeaturesStub) AppFeaturesChanged(*Session) bool {
	o.told++
	if o.fail > 0 {
		o.fail--
		return false
	}
	return true
}
func (o *appFeaturesStub) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, nil
}

// §10.2, §10.4 "Approval documents" (0.89.0): the vault keeps a device's last features list as sent, not merged,
// so approval_document counts only while the app's last list carries it; features are told at a batch's end
// whenever that differs from what they were last told, whether the list changed or the devices did.
func TestAppFeaturesLastList(t *testing.T) {
	d := newDevFixture(t)
	o := &appFeaturesStub{}
	d.m.addFeature(o)
	app := d.self()
	p := d.m.st.Devices[d.devPeer.ID]
	note := func(names ...string) {
		d.m.mu.Lock()
		d.m.noteFeatures(p, names)
		d.m.syncAppFeatures(d.m.now()) // a batch's end
		d.m.mu.Unlock()
	}
	note("approval_document", "hs_confirm")
	if !d.m.appFeature(FeatureApprovalDocument) || o.told != 1 || !slices.Equal(p.LastFeatures, []string{"approval_document", "hs_confirm"}) {
		t.Fatalf("listed: %v, told %d", p.LastFeatures, o.told)
	}
	note("approval_document", "hs_confirm") // the same list: nothing to tell
	note("approval_document", "hs_confirm", "relay_follow")
	if o.told != 1 {
		t.Fatalf("told %d for lists that keep the name", o.told)
	}
	note("hs_confirm")
	if d.m.appFeature(FeatureApprovalDocument) || o.told != 2 || !slices.Contains(p.PeerFeatures, "approval_document") {
		t.Fatalf("not sticky: %v (merged %v), told %d", p.LastFeatures, p.PeerFeatures, o.told)
	}
	// A device.features message from the app: told at its batch's end.
	d.sendAs(app, TypeDeviceFeatures, `{"features":["approval_document","hs_confirm"]}`)
	if !slices.Contains(d.m.st.Devices[d.devPeer.ID].LastFeatures, "approval_document") || o.told != 3 {
		t.Fatalf("device.features: %v, told %d", d.m.st.Devices[d.devPeer.ID].LastFeatures, o.told)
	}
	// The devices change, the lists do not: the app that listed it goes (removed, or replaced by a transfer).
	d.m.mu.Lock()
	delete(d.m.st.Devices, p.ID)
	d.m.syncAppFeatures(d.m.now())
	told := o.told
	// A desktop's list, or an app that is not active, counts for nothing.
	desk := &Peer{ID: "desk-x", Kind: KindDesktop, State: PeerActive, LastFeatures: []string{"approval_document"}}
	idle := &Peer{ID: "app-x", Kind: KindApp, State: PeerPending, LastFeatures: []string{"approval_document"}}
	d.m.st.Devices[desk.ID], d.m.st.Devices[idle.ID] = desk, idle
	d.m.syncAppFeatures(d.m.now())
	got := d.m.appFeature(FeatureApprovalDocument)
	// A new app, paired, transferred or recovered, with the name: told.
	idle.State = PeerActive
	d.m.syncAppFeatures(d.m.now())
	d.m.mu.Unlock()
	if told != 4 || got || o.told != 5 {
		t.Fatalf("removed: told %d; desktop or inactive app counted: %v; activated: told %d", told, got, o.told)
	}
}

// A connection not told (a failed send) is told again at the next batch's end, until every one is; then nothing
// more. (One whose rotation is pending is told when its epoch is active: ConnectionRotated.) And Session.AppFeature answers from the real manager.
func TestAppFeaturesToldAgainUntilEveryoneIs(t *testing.T) {
	d := newDevFixture(t)
	o := &appFeaturesStub{fail: 2}
	d.m.addFeature(o)
	p := d.m.st.Devices[d.devPeer.ID]
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.noteFeatures(p, []string{"approval_document", "hs_confirm"})
	if !d.m.session(d.m.now()).AppFeature(FeatureApprovalDocument) {
		t.Fatal("the session does not see the app's list")
	}
	for i := 0; i < 4; i++ {
		d.m.syncAppFeatures(d.m.now())
	}
	if o.told != 3 || d.m.st.AppDocumentPending || !d.m.st.AppDocumentTold {
		t.Fatalf("told %d, pending %v", o.told, d.m.st.AppDocumentPending)
	}
}

var _ AppFeaturesObserver = (*appFeaturesStub)(nil) // a drifted signature would silently tell nothing

// batchChanger marks the state changed at a batch's end once, when armed.
type batchChanger struct{ armed bool }

func (b *batchChanger) Name() string                   { return "batchchanger" }
func (b *batchChanger) Types() []TypeSpec              { return nil }
func (b *batchChanger) Load(json.RawMessage) error     { return nil }
func (b *batchChanger) Save() (json.RawMessage, error) { return nil, nil }
func (b *batchChanger) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, nil
}
func (b *batchChanger) BatchEnd(s *Session) {
	if b.armed {
		b.armed = false
		s.StateChanged()
	}
}

// A feature's change at a batch's end (Session.StateChanged) is written by that batch, an empty one included; an
// idle batch with nothing changed writes nothing. And a retry that reaches nobody writes nothing.
func TestBatchEndChangesAreWrittenAndIdleBatchesAreNot(t *testing.T) {
	d := newDevFixture(t)
	b := &batchChanger{}
	d.m.addFeature(b)
	o := &appFeaturesStub{fail: 1000}
	d.m.addFeature(o)
	empty := func() { _ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, nil) }
	empty()
	seq := d.m.st.StateSeq
	empty()
	if d.m.st.StateSeq != seq {
		t.Fatalf("an idle batch wrote the state: %d -> %d", seq, d.m.st.StateSeq)
	}
	b.armed = true
	empty()
	if d.m.st.StateSeq == seq {
		t.Fatal("a batch-end change was not written")
	}
	// The app lists the name; the observer never reaches anyone: the first batch records it pending, and the
	// retries after it write nothing.
	p := d.m.st.Devices[d.devPeer.ID]
	d.m.mu.Lock()
	d.m.noteFeatures(p, []string{"approval_document", "hs_confirm"})
	d.m.mu.Unlock()
	empty()
	seq = d.m.st.StateSeq
	told := o.told
	for range 5 {
		empty()
	}
	if d.m.st.StateSeq != seq || o.told != told+5 || !d.m.st.AppDocumentPending {
		t.Fatalf("retries wrote the state: %d -> %d, told %d", seq, d.m.st.StateSeq, o.told-told)
	}
}

// profileRotatedStub is a ProfileObserver whose ConnectionRotated reports told.
type profileRotatedStub struct{ told bool }

func (o *profileRotatedStub) Name() string                   { return "profilerotatedstub" }
func (o *profileRotatedStub) Types() []TypeSpec              { return nil }
func (o *profileRotatedStub) Load(json.RawMessage) error     { return nil }
func (o *profileRotatedStub) Save() (json.RawMessage, error) { return nil, nil }
func (o *profileRotatedStub) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	return nil, nil
}
func (o *profileRotatedStub) ProfileCoreChanged(*Session)             {}
func (o *profileRotatedStub) ConnectionRotated(*Session, string) bool { return o.told }

// A connection whose names did not go out when its epoch under the new ik became active (a failed send) keeps the
// batch ends' retry going: AppDocumentPending is set, and the next batch's end tells the observers again.
func TestConnectionRotatedNotToldKeepsTheRetryGoing(t *testing.T) {
	d := newDevFixture(t)
	r := &profileRotatedStub{told: true}
	d.m.addFeature(r)
	o := &appFeaturesStub{}
	d.m.addFeature(o)
	d.m.mu.Lock()
	d.m.dirty = false
	d.m.connectionRotated("c1", testNow())
	pending, dirty := d.m.st.AppDocumentPending, d.m.dirty
	r.told = false
	d.m.connectionRotated("c1", testNow())
	d.m.mu.Unlock()
	if pending || dirty || !d.m.st.AppDocumentPending || !d.m.dirty {
		t.Fatalf("after told: pending %v, dirty %v; after not told: pending %v, dirty %v", pending, dirty, d.m.st.AppDocumentPending, d.m.dirty)
	}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, nil)
	if o.told != 1 || d.m.st.AppDocumentPending {
		t.Fatalf("the batch end: told %d, pending %v", o.told, d.m.st.AppDocumentPending)
	}
}

// A connection suspended on fork evidence reads as such to the features (PeerInfo.ForkSuspended); no other peer
// does.
func TestPeerInfoForkSuspended(t *testing.T) {
	fork := &ForkSuspension{At: testNow()}
	if !info(&Peer{Kind: KindConnection, Fork: fork}).ForkSuspended {
		t.Fatal("a fork-suspended connection not marked")
	}
	if info(&Peer{Kind: KindConnection}).ForkSuspended || info(&Peer{Kind: KindApp, Fork: fork}).ForkSuspended ||
		info(&Peer{Kind: KindConnection, Conflict: &RotationConflict{}}).ForkSuspended {
		t.Fatal("marked without fork evidence")
	}
}
