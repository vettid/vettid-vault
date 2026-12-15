package vault

import (
	"testing"
	"time"
)

// Features see a connection suspended on a rotation conflict
// (PeerInfo.ConflictSuspended), and a pending deletion
// (Session.DeletionPending), from the vault's own state.
func TestFeaturesSeeConflictAndDeletion(t *testing.T) {
	f := newFixture(t)
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	p := &Peer{ID: "c1", Kind: KindConnection, State: PeerActive}
	if info(p).ConflictSuspended {
		t.Fatal("ConflictSuspended without a conflict")
	}
	p.Conflict = &RotationConflict{}
	if !info(p).ConflictSuspended {
		t.Fatal("a rotation conflict is not ConflictSuspended")
	}
	s := f.m.session(time.Now())
	if s.DeletionPending() {
		t.Fatal("DeletionPending with no deletion")
	}
	f.m.st.Deleting = &Deletion{At: time.Now(), Via: "app"}
	if !s.DeletionPending() {
		t.Fatal("a marked deletion is not DeletionPending")
	}
	f.m.st.Deleting = nil
	f.m.deletePending = true
	if !s.DeletionPending() {
		t.Fatal("a deletion pending in this batch is not DeletionPending")
	}
	f.m.deletePending = false
}
