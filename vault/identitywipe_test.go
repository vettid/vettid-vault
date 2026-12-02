package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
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

// A rekey marked replaced (its hs.fin never sent) keeps no ik: the old one
// is wiped at the rotation's write, and the rekey still verifies as
// evidence (verify-only; as restored after a lock, TestOpenRekeysAtRestore).
func TestReplacedRekeyKeepsNoOldIdentity(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	var dev *Peer
	for _, p := range d.m.st.Devices {
		dev = p
	}
	d.m.dropRekey(dev.ID)
	d.m.startRekey(dev, d.m.now())
	var ogID string
	for id, o := range d.m.st.Outgoing {
		if o.PeerID == dev.ID && o.Purpose == handshake.PurposeRekey {
			ogID = id
		}
	}
	oldIK := d.m.keys.ik
	if ogID == "" || !d.m.outgoing[ogID].SignsWith(oldIK) {
		d.m.mu.Unlock()
		t.Fatal("no rekey signing with ik")
	}
	live := d.m.outgoing[ogID]
	d.m.markRekeysReplaced(dev)
	if !live.Done() {
		d.m.mu.Unlock()
		t.Fatal("the replaced rekey's live initiator not aborted")
	}
	if d.m.outgoing[ogID] == nil || d.m.outgoing[ogID] == live || d.m.outgoing[ogID].SignsWith(oldIK) {
		d.m.mu.Unlock()
		t.Fatal("the replaced rekey still signs, or is gone")
	}
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	if !zero(oldIK) {
		t.Fatal("a replaced rekey kept the old ik")
	}
}

// A replaced rekey whose verify-only copy cannot be made: the live
// initiator is aborted all the same, signs nothing and holds no key, the
// record stays (fork evidence), and after the rotation's write the old ik
// is zero and nothing reaches it. A late answer to it is dropped, the
// record kept.
func TestReplacedRekeyWhoseCopyFails(t *testing.T) {
	d := newDevFixture(t)
	d.m.mu.Lock()
	var dev *Peer
	for _, p := range d.m.st.Devices {
		dev = p
	}
	d.m.dropRekey(dev.ID)
	d.m.startRekey(dev, d.m.now())
	var ogID string
	for id, o := range d.m.st.Outgoing {
		if o.PeerID == dev.ID && o.Purpose == handshake.PurposeRekey {
			ogID = id
		}
	}
	if ogID == "" {
		d.m.mu.Unlock()
		t.Fatal("setup: no rekey")
	}
	d.m.st.Outgoing[ogID].Init.Th1 = nil // the verify-only copy cannot be made
	live := d.m.outgoing[ogID]
	d.m.markRekeysReplaced(dev)
	if !live.Done() || live.SignsWith(d.m.keys.ik) || d.m.outgoing[ogID] != live || !d.m.st.Outgoing[ogID].Replaced {
		d.m.mu.Unlock()
		t.Fatal("the live initiator not aborted, or the record not kept replaced")
	}
	// A late answer (here one that does not open) is dropped; the record stays.
	d.m.handleResp(context.Background(), ogID, []byte("late"), live.ResponderRelayKey(), d.m.now())
	kept := d.m.st.Outgoing[ogID] != nil
	live = nil
	ws, spans := oldIdentityRefs(d.m)
	d.m.mu.Unlock()
	if !kept || !d.audited("hs_resp_dropped") {
		t.Fatal("a late answer deleted the replaced rekey's record")
	}
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	if got := keyRefs(d.m, spans[:1]); len(got) > 0 {
		d.m.mu.Unlock()
		t.Fatalf("the old ik still reachable: %v", got)
	}
	d.m.mu.Unlock()
	if !collected(ws) {
		t.Fatal("not collected")
	}
	runtime.KeepAlive(d)
}

// failedDraws fails the rotation's draw number [failAt] (1-based) as [fail]
// says, and returns the draws it made.
func failedDraws(d *devFixture, failAt int, fail func(n int, drawn [][]byte) ([]byte, error)) *[][]byte {
	drawn := &[][]byte{}
	calls := 0
	d.m.opt.KeyRand = func(n int) ([]byte, error) {
		calls++
		if calls == failAt {
			b, err := fail(n, *drawn)
			if b != nil {
				*drawn = append(*drawn, b)
			}
			return b, err
		}
		b, err := suite.RandomBytes(n)
		*drawn = append(*drawn, b)
		return b, err
	}
	return drawn
}

// A rotation that fails at any later step (the new KEM, the relay draw,
// the rotation statement) leaves nothing of what it drew and keeps
// signing with the old ik.
func TestRotationFailedLaterWipesEveryDraw(t *testing.T) {
	cases := map[string]struct {
		failAt int
		relay  bool
		fail   func(d *devFixture) func(int, [][]byte) ([]byte, error)
	}{
		// A 31-byte KEM seed: the new KEM cannot be made.
		"kem": {2, false, func(*devFixture) func(int, [][]byte) ([]byte, error) {
			return func(int, [][]byte) ([]byte, error) { return bytes.Repeat([]byte{7}, 31), nil }
		}},
		// The relay seed cannot be drawn (rotation of the relay key on).
		"relay": {3, true, func(*devFixture) func(int, [][]byte) ([]byte, error) {
			return func(int, [][]byte) ([]byte, error) { return nil, errors.New("no randomness") }
		}},
		// The new ik equals the old: the rotation statement is refused.
		"statement": {1, false, func(d *devFixture) func(int, [][]byte) ([]byte, error) {
			seed := append([]byte(nil), d.m.st.IdentitySeed...)
			return func(int, [][]byte) ([]byte, error) { return seed, nil }
		}},
		// The same after the relay seed was drawn: it is wiped too.
		"statement after the relay draw": {1, true, func(d *devFixture) func(int, [][]byte) ([]byte, error) {
			seed := append([]byte(nil), d.m.st.IdentitySeed...)
			return func(int, [][]byte) ([]byte, error) { return seed, nil }
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			d := newDevFixture(t)
			d.m.opt.RelayKeyRotation = c.relay
			if c.relay {
				// A fresh relay key may start: the current mailbox's collects ended
				// (the gate never holds one back then).
				d.m.st.Relay.Collect.Stopped = d.m.now()
			}
			drawn := failedDraws(d, c.failAt, c.fail(d))
			d.m.mu.Lock()
			pub := d.m.keys.ik.Public().(ed25519.PublicKey)
			d.m.mu.Unlock()
			var madeIK ed25519.PrivateKey
			var madeKEM *suite.PrivateKey
			cleaned := false
			testRotationCleanedHook = func(ik ed25519.PrivateKey, kem *suite.PrivateKey) {
				madeIK, madeKEM, cleaned = ik, kem, true
			}
			defer func() { testRotationCleanedHook = nil }()
			if err := rotateLocked(t, d.m); err == nil {
				t.Fatal("the rotation did not fail")
			}
			if !cleaned || madeIK != nil && !zero(madeIK) {
				t.Fatal("the new identity key not wiped")
			}
			if name == "relay" && madeIK != nil || name == "kem" && madeIK == nil {
				t.Fatal("the new identity key made, or not, at the wrong step")
			}
			if strings.HasPrefix(name, "statement") {
				// The new KEM key was made before the statement failed: destroyed.
				if madeIK == nil || madeKEM == nil {
					t.Fatal("the statement case made no new keys")
				}
				if _, err := madeKEM.Seed(); !errors.Is(err, suite.ErrDestroyed) {
					t.Fatal("the new KEM key not destroyed")
				}
			}
			if len(*drawn) == 0 || name == "statement after the relay draw" && len(*drawn) != 3 {
				t.Fatalf("%d drawn", len(*drawn))
			}
			for i, b := range *drawn {
				if !zero(b) {
					t.Fatalf("draw %d not wiped", i+1)
				}
			}
			d.m.mu.Lock()
			defer d.m.mu.Unlock()
			if !ed25519.Verify(pub, []byte("m"), ed25519.Sign(d.m.keys.ik, []byte("m"))) {
				t.Fatal("not signing with the old ik")
			}
			if len(d.m.keys.oldIK) != 0 {
				t.Fatal("an old key held after a failed rotation")
			}
		})
	}
}

// The key kept for a handshake is unreachable once that handshake ended and
// a write stored the state.
func TestKeptKeyCollectedAfterItsHandshakeEnds(t *testing.T) {
	d := newDevFixture(t)
	d.asConnection(t, "c1", 0x70)
	d.m.mu.Lock()
	p := d.m.st.Connections["c1"]
	p.Reconnect = HeldToken{Token: "v4.public.VEVTVA", Exp: d.m.now().Add(24 * time.Hour)}
	p.LastEpochID = bytes.Repeat([]byte{0xe1}, 16)
	ogID := reconnectOf(t, d.m, p).ID
	p.State = PeerStale
	ws, spans := oldIdentityRefs(d.m)
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	d.m.dropOutgoing(ogID)
	d.m.dirty = true
	d.m.mu.Unlock()
	if err := persistLocked(d.m); err != nil {
		t.Fatal(err)
	}
	d.m.mu.Lock()
	if got := keyRefs(d.m, spans[:1]); len(got) > 0 {
		t.Errorf("the old ik still reachable: %v", got)
	}
	d.m.mu.Unlock()
	if !collected(ws) {
		t.Fatal("not collected")
	}
	runtime.KeepAlive(d)
}

// A rotation whose write failed, then a crash: the zeroize leaves nothing
// of the old ik or seed reachable.
func TestFailedWriteThenCrashCollects(t *testing.T) {
	d := newDevFixture(t)
	d.m.opt.Store = &faultStore{Store: d.m.opt.Store, failState: 1}
	d.m.mu.Lock()
	ws, _ := oldIdentityRefs(d.m)
	d.m.mu.Unlock()
	if err := rotateLocked(t, d.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(d.m); err == nil {
		t.Fatal("the write did not fail")
	}
	d.m.Crash()
	if !collected(ws) {
		t.Fatal("not collected after the crash")
	}
	runtime.KeepAlive(d)
}

// End to end: a connection request begun before a rotation finishes after
// it: its hs.fin is signed with the old ik (the one its hs.init named) and
// the inviter verifies it; the write after it ends wipes the old ik.
func TestRotationDuringAConnectionRequest(t *testing.T) {
	a, b := newVaultPair(t)
	_, link := a.linkFor(t, time.Hour)
	if r, _ := b.request(t, "connection.invite.accept", `{"link":"`+link+`"}`); r.Status != envelope.StatusOK {
		t.Fatalf("accept: %+v", r)
	}
	pump(t, b, a) // hs.init, under the old ik
	b.m.mu.Lock()
	oldIK := b.m.keys.ik
	b.m.mu.Unlock()
	if err := rotateLocked(t, b.m); err != nil {
		t.Fatal(err)
	}
	if err := persistLocked(b.m); err != nil {
		t.Fatal(err)
	}
	if zero(oldIK) {
		t.Fatal("wiped while the request signs with it")
	}
	pump(t, a, b) // hs.resp: B's hs.fin, signed with the old ik
	pump(t, b, a) // hs.fin: verified by A under the ik the hs.init named
	if event(a.appInbox(), "connection.request.pending") == nil {
		t.Fatal("the inviter did not verify the hs.fin")
	}
	b.m.mu.Lock()
	b.m.dirty = true
	b.m.mu.Unlock()
	if err := persistLocked(b.m); err != nil {
		t.Fatal(err)
	}
	if !zero(oldIK) {
		t.Fatal("the old ik not wiped after the request's handshake ended")
	}
}

// A handshake that ended (aborted or done) signs nothing more: it holds no
// old ik back.
func TestAnEndedHandshakeSignsNothing(t *testing.T) {
	d := newDevFixture(t)
	d.asConnection(t, "c1", 0x70)
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	p := d.m.st.Connections["c1"]
	p.Reconnect = HeldToken{Token: "v4.public.VEVTVA", Exp: d.m.now().Add(24 * time.Hour)}
	p.LastEpochID = bytes.Repeat([]byte{0xe1}, 16)
	i := d.m.outgoing[reconnectOf(t, d.m, p).ID]
	if !i.SignsWith(d.m.keys.ik) {
		t.Fatal("a live reconnect does not sign with ik")
	}
	i.Abort()
	if i.SignsWith(d.m.keys.ik) {
		t.Fatal("an aborted handshake still holds ik")
	}
}
