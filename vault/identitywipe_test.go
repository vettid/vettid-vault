package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"runtime"
	"testing"
	"time"
	"weak"

	"github.com/vettid/vettid-vault/vms/suite"
)

// An identity rotation wipes the old ik and its seed once the rotation's
// write is stored, and a handshake that still signs with the old ik keeps
// it until it ends; a rotation that fails keeps the old key.

func zero(b []byte) bool { return len(b) > 0 && bytes.Count(b, []byte{0}) == len(b) }

func rotateLocked(t *testing.T, m *Manager) error {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.rotateIdentity(m.now())
}

func persistLocked(m *Manager) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.persist(context.Background(), false)
}

func TestRotationWipesTheOldIdentityOnceStored(t *testing.T) {
	d := newDevFixture(t)
	oldIK, oldSeed := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if zero(oldIK) || zero(oldSeed) {
		t.Fatal("wiped before the rotation's write")
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(oldIK) || !zero(oldSeed) {
		t.Fatal("the old ik or its seed not wiped after the write")
	}
	if n := len(d.m.keys.oldIK) + len(d.m.keys.oldIKSeed); n != 0 {
		t.Fatalf("%d old keys still held", n)
	}
	if zero(d.m.keys.ik) || zero(d.m.st.IdentitySeed) {
		t.Fatal("the new ik wiped")
	}
}

// oldIdentityRefs takes weak pointers and spans of m's ik and its seed:
// the test itself keeps neither reachable.
func oldIdentityRefs(m *Manager) ([]weak.Pointer[byte], []keySpan) {
	ik, seed := m.keys.ik, m.st.IdentitySeed
	_ = ed25519.Sign(ik, []byte("cache it")) // crypto/ed25519 caches its expansion
	return []weak.Pointer[byte]{weak.Make(&ik[0]), weak.Make(&seed[0])},
		[]keySpan{spanOf(ik), spanOf(ed25519.PrivateKey(seed))}
}

// After the write nothing reaches the old ik or its seed, so the GC frees
// them, and crypto/ed25519's cached expansion with them.
func TestRotationDropsEveryOldIdentityReference(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	ws, spans := oldIdentityRefs(d.m)
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	if got := keyRefs(d.m, spans); len(got) == 0 {
		t.Fatal("the walk does not see the old ik before the write")
	}
	d.m.mu.Unlock()
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	if got := keyRefs(d.m, spans); len(got) > 0 {
		t.Errorf("the old ik or seed still reachable: %v", got)
	}
	d.m.mu.Unlock()
	if !collected(ws) {
		t.Fatal("the old ik or seed was not collected")
	}
	runtime.KeepAlive(d)
}

// A handshake begun before the rotation that still signs with the old ik
// (here a reconnect toward a peer the rotation does not touch) keeps it
// usable; it is wiped by the first write after that handshake ends. The
// seed goes at once.
func TestRotationKeepsTheOldIdentityForAHandshake(t *testing.T) {
	d := newDevFixture(t)
	d.asConnection(t, "c1", 0x70)
	d.m.mu.Lock()
	p := d.m.st.Connections["c1"]
	p.Reconnect = HeldToken{Token: "v4.public.VEVTVA", Exp: d.m.now().Add(24 * time.Hour)}
	p.LastEpochID = bytes.Repeat([]byte{0xe1}, 16)
	og := reconnectOf(t, d.m, p)
	p.State = PeerStale // the rotation's S5 abandons handshakes toward active peers only
	oldIK, oldSeed := d.m.keys.ik, d.m.st.IdentitySeed
	if !d.m.outgoing[og.ID].SignsWith(oldIK) {
		t.Fatal("the reconnect does not sign with ik")
	}
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if zero(oldIK) || !zero(oldSeed) {
		t.Fatalf("ik wiped %v (want false), seed wiped %v (want true)", zero(oldIK), zero(oldSeed))
	}
	d.m.mu.Lock()
	if d.m.outgoing[og.ID] == nil || !d.m.outgoing[og.ID].SignsWith(oldIK) {
		d.m.mu.Unlock()
		t.Fatal("the handshake lost its key")
	}
	d.m.dropOutgoing(og.ID)
	d.m.dirty = true
	d.m.mu.Unlock()
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(oldIK) {
		t.Fatal("the old ik not wiped after its handshake ended")
	}
	if n := len(d.m.keys.oldIK); n != 0 {
		t.Fatalf("%d old keys still held", n)
	}
}

// A rotation's write that fails keeps the old ik and its seed (memory is
// ahead of storage); the next write that stores the state wipes them.
func TestRotationWriteFailedKeepsTheOldIdentity(t *testing.T) {
	d := newDevFixture(t)
	fs := &faultStore{Store: d.m.opt.Store, failState: 1}
	d.m.opt.Store = fs
	oldIK, oldSeed := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err == nil {
		t.Fatal("the write did not fail")
	}
	if zero(oldIK) || zero(oldSeed) {
		t.Fatal("wiped after a write that failed")
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(oldIK) || !zero(oldSeed) {
		t.Fatal("not wiped by the write that stored the state")
	}
}

// A rotation that fails before it changes anything (a seed it cannot draw)
// keeps signing with the old ik.
func TestRotationFailedKeepsSigningWithTheOldIdentity(t *testing.T) {
	d := newDevFixture(t)
	draws := 0
	d.m.opt.KeyRand = func(n int) ([]byte, error) {
		draws++
		if draws == 2 {
			return nil, errors.New("no randomness")
		}
		return suite.RandomBytes(n)
	}
	d.m.mu.Lock()
	pub := d.m.keys.ik.Public().(ed25519.PublicKey)
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err == nil {
		t.Fatal("the rotation did not fail")
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	if !ed25519.Verify(pub, []byte("m"), ed25519.Sign(d.m.keys.ik, []byte("m"))) {
		t.Fatal("not signing with the old ik")
	}
	if len(d.m.keys.oldIK)+len(d.m.keys.oldIKSeed) != 0 {
		t.Fatal("old keys held after a failed rotation")
	}
}

// A zeroize (a crash) before the rotation's write wipes the old ik and its
// seed with the other keys.
func TestZeroizeWipesTheOldIdentity(t *testing.T) {
	d := newDevFixture(t)
	oldIK, oldSeed := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	d.m.Crash()
	if !zero(oldIK) || !zero(oldSeed) {
		t.Fatal("the old ik or seed not wiped by the zeroize")
	}
}

// A rotation that fails after drawing leaves nothing of what it drew.
func TestRotationFailedWipesItsDraws(t *testing.T) {
	d := newDevFixture(t)
	var drawn [][]byte
	d.m.opt.KeyRand = func(n int) ([]byte, error) {
		if len(drawn) == 1 {
			return nil, errors.New("no randomness")
		}
		b, err := suite.RandomBytes(n)
		drawn = append(drawn, b)
		return b, err
	}
	if err := rotateLocked(t, d.m); err == nil {
		t.Fatal("the rotation did not fail")
	}
	if len(drawn) != 1 || !zero(drawn[0]) {
		t.Fatal("the drawn ik seed was not wiped")
	}
}

// Two rotations before one write: the write wipes both old keys and seeds.
func TestTwoRotationsBeforeOneWrite(t *testing.T) {
	d := newDevFixture(t)
	ik0, seed0 := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	ik1, seed1 := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if zero(ik0) || zero(ik1) || zero(seed0) || zero(seed1) {
		t.Fatal("wiped before the write")
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(ik0) || !zero(ik1) || !zero(seed0) || !zero(seed1) {
		t.Fatal("not every old key and seed wiped")
	}
}

// A second rotation while the first's old key is kept for a handshake:
// the second's old key goes at its write, the first's when its handshake
// ends.
func TestRotationWhileAnOldKeyIsKept(t *testing.T) {
	d := newDevFixture(t)
	d.asConnection(t, "c1", 0x70)
	d.m.mu.Lock()
	p := d.m.st.Connections["c1"]
	p.Reconnect = HeldToken{Token: "v4.public.VEVTVA", Exp: d.m.now().Add(24 * time.Hour)}
	p.LastEpochID = bytes.Repeat([]byte{0xe1}, 16)
	og := reconnectOf(t, d.m, p)
	p.State = PeerStale
	ik0 := d.m.keys.ik
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	ik1 := d.m.keys.ik
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if zero(ik0) || !zero(ik1) {
		t.Fatalf("kept ik wiped %v (want false), second old ik wiped %v (want true)", zero(ik0), zero(ik1))
	}
	if n := len(d.m.keys.oldIK); n != 1 {
		t.Fatalf("%d old keys held, want the one kept", n)
	}
	d.m.mu.Lock()
	d.m.dropOutgoing(og.ID)
	d.m.dirty = true
	d.m.mu.Unlock()
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(ik0) || len(d.m.keys.oldIK) != 0 {
		t.Fatal("the kept key not wiped after its handshake ended")
	}
}

// The state stored and its header write failing: the state holds the new
// keys (it may lead the header by one write), so the old ones are wiped.
func TestRotationWipedWhenOnlyTheHeaderWriteFails(t *testing.T) {
	d := newDevFixture(t)
	d.m.opt.Store = &faultStore{Store: d.m.opt.Store, failHeader: 1}
	oldIK, oldSeed := d.m.keys.ik, d.m.st.IdentitySeed
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err == nil {
		t.Fatal("the header write did not fail")
	}
	if !zero(oldIK) || !zero(oldSeed) {
		t.Fatal("not wiped although the state was stored")
	}
}
