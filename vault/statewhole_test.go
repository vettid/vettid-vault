package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// fillSecrets puts two of each secret State.wipe wipes into st (#18022): a
// feature's saved part, a held request's note, proxy and folders, a
// connection's profile, held asks' answers and session keys, the account
// snapshot, the relay's pending and old seeds, the push wake seeds, retired
// KEMs, the pending unlink's send key, attachment keys, and the handshake
// snapshots. Two of each, so that a wipe of only the first is caught.
func fillSecrets(st *State) {
	b := func(s string) []byte { return []byte("secret " + s) }
	exp := time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	if st.Features == nil {
		st.Features = map[string]json.RawMessage{}
	}
	if st.Held == nil {
		st.Held = map[string]*HeldRequest{}
	}
	if st.Connections == nil {
		st.Connections = map[string]*Peer{}
	}
	if st.Outgoing == nil {
		st.Outgoing = map[string]*OutgoingHS{}
	}
	if st.Awaiting == nil {
		st.Awaiting = map[string]*AwaitingHS{}
	}
	if st.Requests == nil {
		st.Requests = map[string]*Request{}
	}
	if st.Devices == nil {
		st.Devices = map[string]*Peer{}
	}
	for _, n := range []string{"1", "2"} {
		st.Features["zz-wipe-"+n] = json.RawMessage(`{"secret":"feature ` + n + `"}`)
		st.Held["hw"+n] = &HeldRequest{
			ID: "hw" + n, DeviceID: "d1", Key: "p|hw" + n, Inner: b("inner " + n), Created: time.Now(), Expires: exp,
			Note:    json.RawMessage(`{"note":"` + n + `"}`),
			Proxy:   &ApprovalProxy{Host: "h" + n, Header: "Authorization", Prefix: "Bearer "},
			Folders: &ApprovalFolders{Cwd: &ApprovalFolder{Path: "/p" + n}},
		}
		st.Devices["dw"+n] = &Peer{
			ID: "dw" + n, Kind: KindDesktop, State: "active",
			Profile: json.RawMessage(`{"device":"` + n + `"}`),
			Sessions: handshake.KeyringState{
				Current: &handshake.EpochState{SendKey: b("dsend " + n), RecvKey: b("drecv " + n), RK: b("drk " + n)},
			},
		}
		st.Connections["cw"+n] = &Peer{
			ID: "cw" + n, Kind: "connection", State: "active",
			Profile:    json.RawMessage(`{"name":"` + n + `"}`),
			PairGrants: json.RawMessage(`[{"grant":"` + n + `"}]`),
			Asks:       &AskState{Held: []HeldAnswer{{Due: exp, Type: "t", Ref: "a", Body: json.RawMessage(`{"ask":"a` + n + `"}`)}, {Due: exp, Type: "t", Ref: "b", Body: json.RawMessage(`{"ask":"b` + n + `"}`)}}},
			Sessions: handshake.KeyringState{
				Current: &handshake.EpochState{SendKey: b("send " + n), RecvKey: b("recv " + n), RK: b("rk " + n)},
				Pending: &handshake.EpochState{SendKey: b("psend " + n), RecvKey: b("precv " + n), RK: b("prk " + n)},
			},
		}
		st.Relay.Old = append(st.Relay.Old, OldRelayKey{Seed: b("old relay " + n)})
		st.RetiredKEMs = append(st.RetiredKEMs, RetiredKEM{Seed: b("retired kem " + n)})
		st.attach().Entries["aw"+n] = &AttEntry{ID: "aw" + n, Key: b("k_att " + n), Thumb: b("thumb " + n), Blob: &AttBlob{Key: b("blob " + n)}}
		pending := func(id string) *Peer {
			return &Peer{ID: id, Kind: KindConnection, Profile: json.RawMessage(`{"name":"` + id + `"}`),
				PairGrants: json.RawMessage(`[{"grant":"` + id + `"}]`),
				Sessions:   handshake.KeyringState{Current: &handshake.EpochState{SendKey: b("psend " + id), RecvKey: b("precv " + id), RK: b("prk " + id)}}}
		}
		st.Outgoing["ow"+n] = &OutgoingHS{Init: handshake.InitiatorState{EphSeed: b("eph " + n), Ks: b("ks " + n), NI: b("ni " + n), Body: b("body " + n)},
			New: pending("pow" + n)}
		st.Awaiting["xw"+n] = &AwaitingHS{Resp: handshake.ResponderState{Ks: b("rks " + n), RK: b("rrk " + n), NR: b("nr " + n)}, New: pending("pxw" + n)}
		st.Requests["rw"+n] = &Request{Epoch: handshake.EpochState{SendKey: b("rsend " + n), RecvKey: b("rrecv " + n), RK: b("rrk2 " + n)},
			Peer: pending("prw" + n)}
	}
	st.Account = &AccountState{Snapshot: json.RawMessage(`{"first":"secret"}`)}
	st.Relay.Pending = &PendingRelay{Seed: b("pending relay")}
	st.Push = &PushRegistration{WakeSeed: b("push wake")}
	st.PushPending = &PushPending{WakeSeed: b("push pending wake")}
	st.PendingUnlink = &PendingUnlink{Epoch: &handshake.EpochState{SendKey: b("unlink send")}, Payload: b("unlink payload")}
}

// secretsOf lists, by a label that names where it is, every secret slice of
// st that State.wipe wipes (those fillSecrets puts and the state's own seeds).
// A slice a wipe sets to nil is listed as nil.
func secretsOf(st *State) map[string][]byte {
	out := map[string][]byte{
		"relay seed": st.Relay.Seed, "identity seed": st.IdentitySeed, "kem seed": st.KEMSeed, "wake seed": st.WakeSeed,
	}
	for k, raw := range st.Features {
		out["feature "+k] = raw
	}
	for k, h := range st.Held {
		out["held inner "+k], out["held note "+k] = h.Inner, h.Note
	}
	var all []*Peer
	for _, m := range []map[string]*Peer{st.Devices, st.Connections} {
		for _, p := range m {
			if p != nil {
				all = append(all, p)
			}
		}
	}
	for _, og := range st.Outgoing {
		if og != nil && og.New != nil {
			all = append(all, og.New)
		}
	}
	for _, aw := range st.Awaiting {
		if aw != nil && aw.New != nil {
			all = append(all, aw.New)
		}
	}
	for _, r := range st.Requests {
		if r != nil && r.Peer != nil {
			all = append(all, r.Peer)
		}
	}
	for _, p := range all {
		out["profile "+p.ID], out["pair grants "+p.ID] = p.Profile, p.PairGrants
		if p.Asks != nil {
			for i, a := range p.Asks.Held {
				out[fmt.Sprintf("ask answer %s %d", p.ID, i)] = a.Body
			}
		}
		for name, e := range map[string]*handshake.EpochState{"current": p.Sessions.Current, "pending": p.Sessions.Pending} {
			if e != nil {
				out["session "+name+" send "+p.ID], out["session "+name+" recv "+p.ID], out["session "+name+" rk "+p.ID] = e.SendKey, e.RecvKey, e.RK
			}
		}
	}
	if st.Account != nil {
		out["account snapshot"] = st.Account.Snapshot
	}
	if st.Relay.Pending != nil {
		out["relay pending seed"] = st.Relay.Pending.Seed
	}
	for i, o := range st.Relay.Old {
		out[fmt.Sprintf("relay old seed %d", i)] = o.Seed
	}
	for i, r := range st.RetiredKEMs {
		out[fmt.Sprintf("retired kem %d", i)] = r.Seed
	}
	if st.Push != nil {
		out["push wake seed"] = st.Push.WakeSeed
	}
	if st.PushPending != nil {
		out["push pending wake seed"] = st.PushPending.WakeSeed
	}
	if u := st.PendingUnlink; u != nil {
		out["unlink payload"] = u.Payload
		if u.Epoch != nil {
			out["unlink send key"] = u.Epoch.SendKey
		}
	}
	if st.Attach != nil {
		for k, e := range st.Attach.Entries {
			out["att key "+k], out["att thumb "+k] = e.Key, e.Thumb
			if e.Blob != nil {
				out["att blob key "+k] = e.Blob.Key
			}
		}
	}
	for k, og := range st.Outgoing {
		out["outgoing eph "+k], out["outgoing ks "+k], out["outgoing ni "+k], out["outgoing body "+k] = og.Init.EphSeed, og.Init.Ks, og.Init.NI, og.Init.Body
	}
	for k, aw := range st.Awaiting {
		out["awaiting ks "+k], out["awaiting rk "+k], out["awaiting nr "+k] = aw.Resp.Ks, aw.Resp.RK, aw.Resp.NR
	}
	for k, r := range st.Requests {
		out["request send "+k], out["request recv "+k], out["request rk "+k] = r.Epoch.SendKey, r.Epoch.RecvKey, r.Epoch.RK
	}
	for k, r := range st.Responses {
		out["cached answer "+k] = r.Inner
	}
	for i, e := range st.Outbox {
		out[fmt.Sprintf("outbox %d", i)] = e.Held
	}
	return out
}

// checkAllWiped checks that every label of want is in got and that its
// bytes are all zero (or were dropped), and that a held request's proxy and
// folders are dropped.
func checkAllWiped(t *testing.T, want map[string][]byte, got *State) {
	t.Helper()
	g := secretsOf(got)
	labels := make([]string, 0, len(want))
	for k, v := range want {
		if len(v) > 0 {
			labels = append(labels, k)
		}
	}
	sort.Strings(labels)
	if len(labels) < 60 {
		t.Fatalf("only %d secrets to check: the state was not filled", len(labels))
	}
	for _, k := range labels {
		v, ok := g[k]
		if !ok {
			t.Errorf("%s: not in the dropped state", k)
			continue
		}
		if !bytes.Equal(v, make([]byte, len(v))) {
			t.Errorf("%s: not wiped", k)
		}
	}
	for k, h := range got.Held {
		if h.Proxy != nil || h.Folders != nil {
			t.Errorf("held %s: proxy or folders kept", k)
		}
	}
}

// A decoded state each refused branch drops is wiped whole (#18022): every
// key, seed and stored plaintext zeroize wipes on a running vault.
func TestARefusedDecodedStateIsWipedWhole(t *testing.T) {
	for _, c := range []struct {
		name string
		prep func(st *State)
		err  error
		pin  uint64
	}{
		{"a rollback", nil, ErrRollback, 1 << 40},
		{"an unsupported state", func(st *State) { st.MessagingRelease = 28 }, ErrStateUnsupported, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.m.mu.Lock()
			fillSecrets(f.m.st)
			if c.prep != nil {
				c.prep(f.m.st)
			}
			if err := f.m.persist(context.Background(), false); err != nil {
				f.m.mu.Unlock()
				t.Fatal(err)
			}
			want := secretsOf(f.m.st)
			f.m.mu.Unlock()
			f.m.Crash()
			var dropped *State
			var keys *opened
			testDroppedStateHook = func(st *State) { dropped = st }
			testRefusedKeysHook = func(op *opened) { keys = op }
			defer func() { testDroppedStateHook, testRefusedKeysHook = nil, nil }()
			if _, _, err := f.unlock(testPIN, c.pin, 0); !errors.Is(err, c.err) {
				t.Fatalf("unlock: %v", err)
			}
			if dropped == nil || keys == nil {
				t.Fatal("no decoded state was dropped")
			}
			checkAllWiped(t, want, dropped)
			checkKeysWiped(t, keys)
		})
	}
}

// A lock (zeroize) wipes the same list on the running vault's state.
func TestALockWipesTheStateWhole(t *testing.T) {
	d := newDevFixture(t)
	var want map[string][]byte
	locked(d, func(m *Manager) {
		fillSecrets(m.st)
		want = secretsOf(m.st)
	})
	st := d.m.st
	if err := d.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkAllWiped(t, want, st)
	// The bytes themselves, as captured before the lock: a wipe that only dropped a slice would leave them.
	for k, v := range want {
		if len(v) > 0 && !bytes.Equal(v, make([]byte, len(v))) {
			t.Errorf("%s: its bytes were not wiped", k)
		}
	}
}

// checkKeysWiped checks the opened keys of a refused unlock: the DEK and the
// unlock key are wiped (op.wipe, not the DEK alone), and DEK_1 too when the
// vault had one (only while a credential replacement is pending).
func checkKeysWiped(t *testing.T, op *opened) {
	t.Helper()
	if op == nil {
		t.Fatal("no refused keys seen")
	}
	for name, k := range map[string][]byte{"dek": op.dek, "uk": op.uk} {
		if len(k) == 0 || !bytes.Equal(k, make([]byte, len(k))) {
			t.Errorf("%s: not wiped (%d bytes)", name, len(k))
		}
	}
	if !bytes.Equal(op.dek1, make([]byte, len(op.dek1))) {
		t.Error("dek1: not wiped")
	}
}

// A resumed recovery open (step 1 stored, step 2 not) whose password is
// wrong is refused after the state is opened: the unlock key and both DEKs
// are wiped all the same (#18022).
func TestARefusedResumeWipesItsKeys(t *testing.T) {
	f := newOpenFixture(t)
	f.st.failState = 1
	if m, out := f.open(testPIN, rPW); m != nil || out.Code != OpenRetry {
		t.Fatalf("failed completion: %+v", out)
	}
	var seen [][]byte
	testResumeKeysHook = func(uk, d0, d1 []byte) { seen = [][]byte{uk, d0, d1} }
	defer func() { testResumeKeysHook = nil }()
	if m, out := f.open(testPIN, "a wrong password here"); m != nil || out.Code != OpenWrong {
		t.Fatalf("resume with a wrong password: %+v", out)
	}
	if len(seen) != 3 {
		t.Fatal("the refused resume's keys were not seen")
	}
	for i, k := range seen {
		if len(k) == 0 || !bytes.Equal(k, make([]byte, len(k))) {
			t.Errorf("key %d (uk, d0, d1): not wiped (%d bytes)", i, len(k))
		}
	}
}

// A refused unlock while a PIN change waits after its step 1 holds a DEK_1
// too (the new PIN opens DEK_0 and DEK_1 through the `next` wrap): it is
// wiped with the DEK and the unlock key (#18022).
func TestARefusedUnlockDuringAReplacementWipesDEK1(t *testing.T) {
	f := newRFixture(t)
	f.pinChange()
	f.m.Crash()
	var keys *opened
	testRefusedKeysHook = func(op *opened) { keys = op }
	defer func() { testRefusedKeysHook = nil }()
	m, out := UnlockAlt(context.Background(), AltUnlockParams{
		Options: f.opts, VaultID: f.vid, PIN: rPIN2, UnlockSecret: testSecret2, pinOnly: true, MinStateSeq: 1 << 40,
	})
	if m != nil || out.OK || out.Code != CodeRollback {
		t.Fatalf("unlock: %+v", out)
	}
	if keys == nil || len(keys.dek1) == 0 {
		t.Fatal("the refused unlock held no DEK_1")
	}
	checkKeysWiped(t, keys)
}

// A decoded state with a null map entry (an outgoing or awaiting handshake,
// a request, an attachment) is wiped without a panic, its seeds included
// (#18022: the refusal paths now walk the whole state).
func TestARefusedStateWithNullEntriesIsWiped(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.m.mu.Lock()
	fillSecrets(f.m.st)
	if err := f.m.persist(ctx, false); err != nil {
		f.m.mu.Unlock()
		t.Fatal(err)
	}
	pt, err := json.Marshal(f.m.st)
	var doc map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(pt, &doc)
	}
	if err == nil {
		doc["outgoing"] = json.RawMessage(`{"x":null}`)
		doc["awaiting"] = json.RawMessage(`{"x":null}`)
		doc["requests"] = json.RawMessage(`{"x":null}`)
		doc["attach"] = json.RawMessage(`{"entries":{"x":null}}`)
		pt, err = json.Marshal(doc)
	}
	var blob []byte
	if err == nil {
		blob, err = encryptState(f.m.dek, f.m.hdr.DEKVersion, f.m.st.VaultID, f.m.st.StateSeq, pt)
	}
	if err == nil {
		_, err = f.store.Put(ctx, store.StateKey(f.m.st.VaultID), blob, f.m.stateVer)
	}
	f.m.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	f.m.Crash()
	var dropped *State
	testDroppedStateHook = func(st *State) { dropped = st }
	defer func() { testDroppedStateHook = nil }()
	if _, _, err := f.unlock(testPIN, 1<<40, 0); !errors.Is(err, ErrRollback) {
		t.Fatalf("unlock: %v", err)
	}
	if dropped == nil {
		t.Fatal("no decoded state was dropped")
	}
	for k, v := range map[string][]byte{"relay seed": dropped.Relay.Seed, "identity seed": dropped.IdentitySeed, "kem seed": dropped.KEMSeed} {
		if len(v) == 0 || !bytes.Equal(v, make([]byte, len(v))) {
			t.Errorf("%s: not wiped", k)
		}
	}
}

// A recovery open of a state of an earlier release is refused after the
// manager is made (R29-U1): zeroize wipes the state whole (#18022).
func TestARecoveryOpenOfAnUnsupportedStateWipesIt(t *testing.T) {
	var want map[string][]byte
	f := newOpenFixtureWith(t, func(f *openFixture) {
		f.m.mu.Lock()
		fillSecrets(f.m.st)
		f.m.st.MessagingRelease = 28
		want = secretsOf(f.m.st)
		f.m.dirty = true
		f.m.mu.Unlock()
		f.flush()
	})
	var dropped *State
	testDroppedStateHook = func(st *State) { dropped = st }
	defer func() { testDroppedStateHook = nil }()
	if m, out := f.open(testPIN, rPW); m != nil || out.Code != CodeStateUnsupported {
		t.Fatalf("%+v", out)
	}
	if dropped == nil {
		t.Fatal("no decoded state was dropped")
	}
	checkAllWiped(t, want, dropped)
}
