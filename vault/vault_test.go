package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/suite"
)

// testSealer is a test-only sealer (the real dev sealer lives behind the
// devenclave tag).
type testSealer struct{ key []byte }

func (s testSealer) Seal(_ context.Context, pt, aad []byte) ([]byte, error) {
	n, _ := suite.NewNonce()
	ct, err := suite.SealX(s.key, n, aad, pt)
	return append(n, ct...), err
}

func (s testSealer) Unseal(_ context.Context, b, aad []byte) ([]byte, error) {
	if len(b) < 40 {
		return nil, errors.New("short")
	}
	return suite.OpenX(s.key, b[:24], aad, b[24:])
}

// stubRelay records deposits and signs tokens like a relay client, with no
// network.
type stubRelay struct {
	mu       sync.Mutex
	getHook  func() // called by every GetBlob (tests)
	base     string
	key      ed25519.PrivateKey
	deposits []stubDeposit
	revoked  []string
	failWith error
	// newID, when set, names each stored deposit: the msg_id its 201 gives
	// and the one its collect shows (the random pair).
	newID func() string
	// failMailbox fails the deposits to one mailbox with its error.
	failMailbox map[string]error
	// mailboxDeleted counts DeleteMailbox calls; deleteErr fails them.
	mailboxDeleted int
	deleteErr      error
	// minted counts MintToken calls.
	minted int
	// claims holds claims put through this relay; two fixtures may share
	// it (a connection between two vaults in process).
	claims *map[string][]byte
	// claimDeletes records the claim ids deleted by the claim route.
	claimDeletes []string
	// blobs is an in-memory blob store (RELAY-PROTOCOL §6.8) two fixtures
	// may share; nil: the relay has no blobs.
	blobs *stubBlobs
	// now, if set, is the clock tokens are minted by (a simulated one);
	// check, if set, judges each deposit as a relay would (token exp,
	// revocation, quota; injected failures) before it is recorded.
	now   func() time.Time
	check func(mailbox, token string) error
	// stretch, if set, replaces the ttl of each token minted (by its
	// quota, a test tells a standing token from a reconnect token): an
	// issuer minting tokens over §7.1's caps.
	stretch func(ttl time.Duration, q *relayauth.Quota) time.Duration
	// checkPayload, if set, is check with the deposit's payload (the
	// random-pair harness's quota by message type).
	checkPayload func(mailbox, token string, payload []byte) error
}

// stubBlobs is a test relay's blob storage, keyed by blob id.
type stubBlobs struct {
	mu   sync.Mutex
	n    int
	byID map[string]stubBlob
}

type stubBlob struct {
	mailbox, sender string
	data            []byte
}

type stubDeposit struct {
	mailbox, token string
	payload        []byte
	id             string // the msg_id its 201 gave (newID), if set
}

func (r *stubRelay) BaseURL() string { return r.base }
func (r *stubRelay) Register(context.Context) (Limits, error) {
	// VisibilityTimeoutSeconds as a relay always sends it (RELAY-PROTOCOL
	// §6.1: 60): without it the vault never prunes the msg_ids a relay gave
	// and no longer has (leaseBound), and RK14's last_msg_id stays low.
	return Limits{MaxTokenLifetimeSeconds: 400 * 86400, OpenTokenMaxLifetimeSeconds: 7 * 86400, ClaimTTLSeconds: 7 * 86400,
		VisibilityTimeoutSeconds: 60}, nil
}
func (r *stubRelay) Collector(context.Context, bool) (Collector, error) {
	return nil, errors.New("no collect")
}
func (r *stubRelay) Deposit(_ context.Context, _, mailbox, token string, payload []byte) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failWith != nil {
		return "", r.failWith
	}
	if err := r.failMailbox[mailbox]; err != nil {
		return "", err
	}
	if r.check != nil {
		if err := r.check(mailbox, token); err != nil {
			return "", err
		}
	}
	if r.checkPayload != nil {
		if err := r.checkPayload(mailbox, token, payload); err != nil {
			var se storedErr
			if !errors.As(err, &se) {
				return "", err
			}
			// Stored, then answered err (an answer lost after the commit).
			r.deposits = append(r.deposits, stubDeposit{mailbox, token, append([]byte(nil), payload...), r.depositID()})
			return "", se.err
		}
	}
	id := r.depositID()
	r.deposits = append(r.deposits, stubDeposit{mailbox, token, append([]byte(nil), payload...), id})
	if id == "" {
		id = fmt.Sprintf("m%d", len(r.deposits))
	}
	return id, nil
}

func (r *stubRelay) depositID() string {
	if r.newID == nil {
		return ""
	}
	return r.newID()
}

// storedErr, from checkPayload, makes the stub store the deposit and then
// answer err (the random pair's R29RP_LOSTANS fault).
type storedErr struct{ err error }

func (e storedErr) Error() string { return "stored, then: " + e.err.Error() }

func (r *stubRelay) Revoke(_ context.Context, kind, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked = append(r.revoked, kind+":"+value)
	return nil
}
func (r *stubRelay) PutClaim(_ context.Context, blob []byte, _ time.Duration) (string, time.Time, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claims == nil {
		return "abcdefghijklmnopqrstuvwxyz", time.Now().Add(time.Hour), nil
	}
	id := "claim" + strings.Repeat("a", 20) + string(rune('a'+len(*r.claims)%26))
	(*r.claims)[id] = append([]byte(nil), blob...)
	return id, time.Now().Add(time.Hour), nil
}
func (r *stubRelay) GetClaim(_ context.Context, _, id string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claims == nil || (*r.claims)[id] == nil {
		return nil, errors.New("none")
	}
	b := (*r.claims)[id]
	delete(*r.claims, id) // single fetch
	return b, nil
}
func (r *stubRelay) DeleteClaim(_ context.Context, id string) error {
	r.mu.Lock()
	r.claimDeletes = append(r.claimDeletes, id)
	r.mu.Unlock()
	return nil
}
func (r *stubRelay) DeleteMailbox(context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.deleteErr != nil {
		return r.deleteErr
	}
	r.mailboxDeleted++
	return nil
}
func (r *stubRelay) client() *relayclient.Client {
	c := relayclient.New(r.base, r.key)
	if r.now != nil {
		c.Now = r.now
	}
	return c
}
func (r *stubRelay) MintToken(sub ed25519.PublicKey, ttl time.Duration, jti string, q *relayauth.Quota, ownerDevice bool) (string, error) {
	r.mu.Lock()
	r.minted++
	if r.stretch != nil {
		ttl = r.stretch(ttl, q)
	}
	r.mu.Unlock()
	return r.client().MintToken(relayauth.EncodeKey(sub), r.base, relayclient.TokenOptions{TTL: ttl, JTI: jti, Quota: q, OwnerDevice: ownerDevice})
}

var errStubNoBlob = &relayclient.Error{Status: 404, Code: "blob_unknown"}

func (r *stubRelay) PutBlob(_ context.Context, _, mailbox, _ string, data []byte) (string, time.Time, error) {
	if r.blobs == nil {
		return "", time.Time{}, &relayclient.Error{Status: 404, Code: "not_found"}
	}
	b := r.blobs
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.byID == nil {
		b.byID = map[string]stubBlob{}
	}
	b.n++
	id := fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", b.n)
	b.byID[id] = stubBlob{mailbox: mailbox, sender: relayauth.EncodeKey(r.key.Public().(ed25519.PublicKey)), data: append([]byte(nil), data...)}
	return id, time.Now().Add(7 * 24 * time.Hour), nil
}

func (r *stubRelay) GetBlob(_ context.Context, id string) ([]byte, error) {
	if h := r.getHook; h != nil {
		h()
	}
	if r.blobs == nil {
		return nil, errStubNoBlob
	}
	r.blobs.mu.Lock()
	defer r.blobs.mu.Unlock()
	b, ok := r.blobs.byID[id]
	if !ok || b.mailbox != mailboxOf(r.key) {
		return nil, errStubNoBlob
	}
	return append([]byte(nil), b.data...), nil
}

func (r *stubRelay) DeleteBlob(_ context.Context, id string) error {
	if r.blobs == nil {
		return nil
	}
	r.blobs.mu.Lock()
	defer r.blobs.mu.Unlock()
	if b, ok := r.blobs.byID[id]; ok && b.mailbox == mailboxOf(r.key) {
		delete(r.blobs.byID, id)
	}
	return nil
}

func (r *stubRelay) ListBlobs(context.Context) (BlobList, error) {
	if r.blobs == nil {
		return BlobList{}, &relayclient.Error{Status: 404, Code: "not_found"}
	}
	r.blobs.mu.Lock()
	defer r.blobs.mu.Unlock()
	var out BlobList
	for id, b := range r.blobs.byID {
		if b.mailbox == mailboxOf(r.key) {
			out.Blobs = append(out.Blobs, BlobEntry{BlobID: id, Size: int64(len(b.data)), Sender: b.sender})
			out.UsedBytes += int64(len(b.data))
		}
	}
	out.MaxBytes = 64 << 20
	return out, nil
}
func (r *stubRelay) MintOpenToken(ttl time.Duration, jti string) (string, error) {
	return r.client().MintOpenToken(r.base, ttl, jti)
}

type fakeCollector struct {
	mu    sync.Mutex
	acked []string
}

func (c *fakeCollector) Next(context.Context) ([]Message, error) { return nil, nil }
func (c *fakeCollector) Ack(_ context.Context, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.acked = append(c.acked, id)
	return nil
}
func (c *fakeCollector) Close() error { return nil }

const testPIN = "123456"

// testSecret is the phone's unlock secret in tests (release R, §11.14.1).
var testSecret = bytes.Repeat([]byte{0x42}, 32)

var testRelease = Release{PCR0: "dev", Number: 1}

type fixture struct {
	t     testing.TB
	store store.Store
	opts  Options
	relay *stubRelay
	m     *Manager
	vid   string
}

// fixtureNow, when set (the random pair search), is the clock fixtures
// are made by: their vaults' Options.Now, their relays' token clock, and
// the pairing's time, so that a run replays from its seed.
var fixtureNow func() time.Time

// testNow is fixtureNow, or the real clock.
func testNow() time.Time {
	if fixtureNow != nil {
		return fixtureNow()
	}
	return time.Now()
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{t: t, store: store.NewMemory()}
	f.opts = Options{Store: f.store, Sealer: testSealer{key: bytes.Repeat([]byte{7}, 32)}, Release: testRelease, MarkDeleting: NoHostMark, ConfirmAppKey: NoHostAppKey,
		Relay: func(base string, key ed25519.PrivateKey) Relay {
			f.relay = &stubRelay{base: base, key: key, now: fixtureNow}
			return f.relay
		}, Now: fixtureNow}
	k, err := MinKDF()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Create(context.Background(), CreateParams{Options: f.opts, UserGUID: "u1", PIN: testPIN, UnlockSecret: testSecret, KDF: k, RelayURL: "https://relay.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	f.m = m
	f.vid = m.VaultID()
	return f
}

func (f *fixture) unlock(pin string, minState, minHeader uint64) (*Manager, UnlockResult, error) {
	return Unlock(context.Background(), UnlockParams{Options: f.opts, VaultID: f.vid, PIN: pin, UnlockSecret: testSecret, MinStateSeq: minState, MinHeaderSeq: minHeader})
}

func TestCreateUnlock(t *testing.T) {
	f := newFixture(t)
	if err := f.m.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	m, res, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.StateSeq < 2 || res.HeaderSeq < 2 {
		t.Fatalf("seqs %+v", res)
	}
	if m.Locked() {
		t.Fatal("locked after unlock")
	}
}

// §11.8: failures are counted in the header and back off after 3; they
// never wipe the vault; success resets.
func TestBadPINBackoff(t *testing.T) {
	f := newFixture(t)
	vid := f.vid
	f.m.Crash()
	now := time.Now()
	f.opts.Now = func() time.Time { return now }
	var last uint64
	for i := 1; i <= 3; i++ {
		_, res, err := f.unlock("999999", 0, 0)
		if !errors.Is(err, ErrBadPIN) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if res.HeaderSeq <= last {
			t.Fatal("header_seq did not increase on failure (§13.2)")
		}
		last = res.HeaderSeq
	}
	if _, _, err := f.unlock(testPIN, 0, 0); !errors.Is(err, ErrBackoff) {
		t.Fatalf("no backoff after 3 failures: %v", err)
	}
	now = now.Add(31 * time.Second)
	m, _, err := f.unlock(testPIN, 0, 0)
	if err != nil || m.VaultID() != vid {
		t.Fatalf("unlock after backoff: %v", err)
	}
	if m.hdr.Backoff.Failures != 0 {
		t.Fatal("backoff not reset")
	}
}

// §13.2 rollback rules.
func TestRollbackRefused(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	vid := f.vid
	old, oldVer, _ := f.store.Get(ctx, store.StateKey(vid))
	f.m.mu.Lock()
	if err := f.m.persist(ctx, false); err != nil {
		t.Fatal(err)
	}
	f.m.mu.Unlock()
	f.m.Crash()
	_ = oldVer
	// Serve the older state object with the newer header.
	_, cur, _ := f.store.Get(ctx, store.StateKey(vid))
	if _, err := f.store.Put(ctx, store.StateKey(vid), old, cur); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.unlock(testPIN, 0, 0); !errors.Is(err, ErrRollback) {
		t.Fatalf("state behind header: %v", err)
	}
	g := newFixture(t)
	g.m.Crash()
	if _, _, err := g.unlock(testPIN, 1000, 0); !errors.Is(err, ErrRollback) {
		t.Fatal("min_state_seq not enforced")
	}
	if _, _, err := g.unlock(testPIN, 0, 1000); !errors.Is(err, ErrRollback) {
		t.Fatal("min_header_seq not enforced")
	}
}

// §12.3 split-brain guard: a conditional write that finds a newer version
// zeroizes immediately, without acking.
func TestSplitBrainZeroizes(t *testing.T) {
	f := newFixture(t)
	// A second instance unlocks while the first runs and writes the state
	// and the header (its unlock also writes the attempt's count, §11.8): the
	// first instance's versions are stale, and its state write conflicts.
	second, _, err := f.unlock(testPIN, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Crash()
	second.mu.Lock()
	if err := second.persist(context.Background(), false); err != nil { // the second instance writes the state too
		t.Fatal(err)
	}
	second.mu.Unlock()
	first := f.m
	c := &fakeCollector{}
	err = first.ProcessBatch(context.Background(), c, []Message{{MsgID: "x", Sender: "AAAA", Payload: []byte{1}}})
	if !errors.Is(err, ErrSplitBrain) || !first.Locked() {
		t.Fatalf("err %v locked %v", err, first.Locked())
	}
	if len(c.acked) != 0 {
		t.Fatal("acked after split brain")
	}
	if first.dek != nil || first.keys != nil || first.st != nil {
		t.Fatal("not zeroized")
	}
}

func TestStateBlobBinding(t *testing.T) {
	dek := bytes.Repeat([]byte{1}, 32)
	blob, err := encryptState(dek, 1, "v1", 7, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, seq, err := decryptState(dek, "v1", blob); err != nil || seq != 7 {
		t.Fatal("round trip")
	}
	if _, _, err := decryptState(dek, "v2", blob); err == nil {
		t.Fatal("state of another vault accepted")
	}
	b := bytes.Clone(blob)
	b[8] ^= 1 // state_seq
	if _, _, err := decryptState(dek, "v1", b); err == nil {
		t.Fatal("tampered state_seq accepted")
	}
}

func TestKDF(t *testing.T) {
	k, _ := MinKDF()
	pep := bytes.Repeat([]byte{2}, 32)
	a, err := deriveUnlockKey("123456", testSecret, k, pep, "v1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := deriveUnlockKey("123456", testSecret, k, pep, "v1")
	c, _ := deriveUnlockKey("123457", testSecret, k, pep, "v1")
	d, _ := deriveUnlockKey("123456", testSecret, k, bytes.Repeat([]byte{3}, 32), "v1")
	e, _ := deriveUnlockKey("123456", bytes.Repeat([]byte{0x43}, 32), k, pep, "v1")
	if !bytes.Equal(a, b) || bytes.Equal(a, c) || bytes.Equal(a, d) || bytes.Equal(a, e) {
		t.Fatal("unlock key derivation")
	}
	bad := k
	bad.MemoryKiB = 1024
	if _, err := deriveUnlockKey("123456", testSecret, bad, pep, "v1"); !errors.Is(err, ErrKDF) {
		t.Fatal("weak params accepted")
	}
	if _, err := deriveUnlockKey("123456", testSecret[:31], k, pep, "v1"); !errors.Is(err, ErrKDF) {
		t.Fatal("a short secret accepted")
	}
}

// The sealed header never carries the relay key, session keys or feature
// data (§3.3).
func TestHeaderContents(t *testing.T) {
	f := newFixture(t)
	b, err := json.Marshal(f.m.hdr)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{f.m.st.Relay.Seed, f.m.st.IdentitySeed, f.m.st.KEMSeed} {
		if bytes.Contains(b, secret) || bytes.Contains(b, []byte(fmt.Sprintf("%q", secret))) {
			t.Fatal("header holds a key")
		}
	}
	var o map[string]json.RawMessage
	_ = json.Unmarshal(b, &o)
	keys := make([]string, 0, len(o))
	for k := range o {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if bytes.Contains(b, f.m.dek) || bytes.Contains(b, []byte(fmt.Sprintf("%q", f.m.dek))) || bytes.Contains(b, []byte(fmt.Sprintf("%q", f.m.unlockKey))) {
		t.Fatal("header holds the DEK or the unlock key")
	}
	want := "[backoff created_at credential_backup dek_version dek_wrap header_seq kdf manifest_serial pepper provisional recovery_r sealed_release secret_check state_seq unlock_keys user_guid v vault_id]"
	if fmt.Sprint(keys) != want {
		t.Fatalf("header members %v", keys)
	}
}

// --- a paired device in-process, for routing and handler tests ---

type devFixture struct {
	*fixture
	dev     ed25519.PrivateKey
	devKey  ed25519.PrivateKey
	devPeer *Peer
	ep      *handshake.Epoch // device side
	seq     int
	// liveDrain: batches to the vault without Step (pumpOnly, the r29
	// helpers) come from a live long-poll collector of its current mailbox
	// whose collect was short and started at the unlock's drain point, so
	// the unlock's drain (0.100.6 §12.2) completes as in a vault: at the
	// end of the first such batch with nothing owed (batchCollector).
	// S9's boundary is not modelled: the collect starts at the unlock's
	// drain point, not 180 s after a later refusal.
	liveDrain bool
}

// batchCollector is the collector of a batch to d's vault without Step
// (see liveDrain), and done, which gives the vault back its own collector.
func (d *devFixture) batchCollector() (c Collector, done func()) {
	m := d.m
	m.mu.Lock()
	if !d.liveDrain || m.st == nil {
		m.mu.Unlock()
		return &fakeCollector{}, func() {}
	}
	pc := &pollFake{start: m.openedAt.Add(DrainPointAfter), short: true}
	prev, prevMb := m.collector, m.collectorMailbox
	m.collector, m.collectorMailbox = pc, m.st.Relay.Mailbox
	m.mu.Unlock()
	return pc, func() {
		m.mu.Lock()
		if m.collector == pc {
			m.collector, m.collectorMailbox = prev, prevMb
		}
		m.mu.Unlock()
	}
}

// batch processes msgs at d's vault, from batchCollector.
func (d *devFixture) batch(msgs []Message) error {
	c, done := d.batchCollector()
	defer done()
	return d.m.ProcessBatch(context.Background(), c, msgs)
}

func newDevFixture(t testing.TB) *devFixture {
	f := newFixture(t)
	m := f.m
	devIK := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x31}, 32))
	devRelay := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x32}, 32))
	devKEM, _ := suite.NewPrivateKey(bytes.Repeat([]byte{0x33}, 32))
	pk := devRelay.Public().(ed25519.PublicKey)
	addr := handshake.RelayAddr{URL: "https://relay.example.org", Mailbox: relayauth.MailboxID(pk), PK: pk}
	now := testNow()
	// Run a real pairing handshake directly between device and vault keys.
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{Purpose: handshake.PurposeApp, Ctx: "01JB2Z6V9K3M4N5P6Q7R8S9T0V",
		Identity: devIK, StaticKEM: devKEM.Public(), Relay: addr, Token: "v4.public.VEVTVA",
		ResponderIK: m.keys.ik.Public().(ed25519.PublicKey), ResponderEK: m.keys.kem.Public(), ResponderRelayKey: m.keys.relay.Public().(ed25519.PublicKey),
		Policy: handshake.PolicyVaultToDevice, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	pi, err := handshake.OpenInit(ini.Envelope(), m.lookupKEM, now)
	if err != nil {
		t.Fatal(err)
	}
	resp, renv, err := pi.Respond(handshake.ResponderConfig{Identity: m.keys.ik, Token: "v4.public.VEVTVA", Policy: handshake.PolicyVaultToDevice, CollectSender: pk, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ini.HandleResp(renv, m.keys.relay.Public().(ed25519.PublicKey), now)
	if err != nil {
		t.Fatal(err)
	}
	vfr, err := resp.HandleFin(res.Fin, pk, now)
	if err != nil {
		t.Fatal(err)
	}
	vep := vfr.Epoch
	p := &Peer{ID: "dev1", Kind: KindApp, State: PeerActive, IK: devIK.Public().(ed25519.PublicKey), KEM: devKEM.Public().Bytes(),
		Relay: PeerRelay{URL: addr.URL, Mailbox: addr.Mailbox, PK: pk}, Standing: HeldToken{Token: "v4.public.VEVTVA", Exp: now.Add(20 * 24 * time.Hour)}}
	m.st.Devices[p.ID] = p
	m.st.Issued = append(m.st.Issued, IssuedToken{JTI: "j1", Kind: TokStanding, Sub: relayauth.EncodeKey(pk), PeerID: p.ID, Exp: now.Add(20 * 24 * time.Hour)})
	m.sessions[p.ID] = &handshake.Keyring{}
	m.sessions[p.ID].Activate(vep, now)
	// Every vault holds the account's names from its enrollment on
	// (0.18.0, §10.8): an old snapshot, so tests' snapshots are newer.
	a, err := ParseAccountSnapshot(snapshotAt(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), ""))
	if err != nil {
		t.Fatal(err)
	}
	m.st.Account = &AccountState{Snapshot: a.Raw, AsOf: a.AsOf, Version: 1, ReceivedAt: now, FirstName: a.FirstName, LastName: a.LastName}
	return &devFixture{fixture: f, dev: devIK, devKey: devRelay, devPeer: p, ep: res.Epoch}
}

// send seals a message from the device and runs it through ProcessBatch.
func (d *devFixture) send(typ string, body []byte) error {
	d.seq++
	id, _ := envelope.NewULID(time.Now())
	// A release-29 device: hs_confirm in every message's features (R29-D4).
	raw, err := d.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: time.Now(), Body: body, Features: []string{handshake.CapConfirm}})
	if err != nil {
		return err
	}
	msg := Message{MsgID: fmt.Sprintf("r%d", d.seq), Sender: relayauth.EncodeKey(d.devPeer.Relay.PK), Payload: raw}
	return d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
}

// responses decrypts the vault's deposits to the device.
func (d *devFixture) responses(t testing.TB) []*envelope.Inner {
	var out []*envelope.Inner
	d.relay.mu.Lock()
	defer d.relay.mu.Unlock()
	for _, dep := range d.relay.deposits {
		env, err := envelope.Parse(dep.payload)
		if err != nil || env.Mode() != envelope.ModeSession {
			continue
		}
		var kr handshake.Keyring
		kr.Activate(d.ep, time.Now())
		if in, _, err := kr.Open(env, time.Now()); err == nil {
			out = append(out, in)
		}
	}
	d.relay.deposits = nil
	return out
}

func TestRequestResponseAndDedupe(t *testing.T) {
	d := newDevFixture(t)
	if err := d.send("vault.status", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	rs := d.responses(t)
	if len(rs) != 1 || rs[0].Status != envelope.StatusOK || rs[0].Type != "vault.status" {
		t.Fatalf("responses %v", rs)
	}
	// Unknown type: unsupported_type (§5.3).
	_ = d.send("nope.nope", []byte(`{}`))
	rs = d.responses(t)
	if len(rs) != 1 || rs[0].Error == nil || rs[0].Error.Code != "unsupported_type" {
		t.Fatalf("unknown type: %+v", rs)
	}
	// A type the device role may not send: forbidden.
	_ = d.send("connection.removed", []byte(`{}`))
	if rs = d.responses(t); len(rs) != 0 {
		t.Fatal("event type from wrong principal answered")
	}
	// Same relay msg_id again: a read leaves no mark (§7.5), so it is
	// answered again, which changes nothing.
	id, _ := envelope.NewULID(time.Now())
	raw, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "vault.status", TS: time.Now(), Body: []byte(`{}`)})
	msg := Message{MsgID: "same", Sender: relayauth.EncodeKey(d.devPeer.Relay.PK), Payload: raw}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{msg})
	if rs = d.responses(t); len(rs) != 2 {
		t.Fatalf("a read's copy: %d responses, want 2", len(rs))
	}
	// One that leaves a mark: deduped by its msg_id, no second answer.
	sid, _ := envelope.NewULID(time.Now())
	sraw, _ := d.ep.Seal(&envelope.Inner{ID: sid, Type: "settings.set", TS: time.Now(), Body: []byte(`{}`)})
	smsg := Message{MsgID: "same-set", Sender: msg.Sender, Payload: sraw}
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{smsg})
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{smsg})
	if rs = d.responses(t); len(rs) != 1 {
		t.Fatalf("msg_id dedupe: %d responses", len(rs))
	}
	// Same inner id in a new envelope: cached response, same answer.
	raw2, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "vault.status", TS: time.Now(), Body: []byte(`{}`)})
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: "other", Sender: msg.Sender, Payload: raw2}})
	if rs = d.responses(t); len(rs) != 1 || rs[0].Re != id {
		t.Fatalf("inner dedupe: %+v", rs)
	}
}

// §6.3 / §13.6: a message whose collect sender is not the principal of the
// session that would decrypt it is not processed.
func TestSenderMismatchDropped(t *testing.T) {
	d := newDevFixture(t)
	id, _ := envelope.NewULID(time.Now())
	raw, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "vault.status", TS: time.Now(), Body: []byte(`{}`)})
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, 32)).Public().(ed25519.PublicKey)
	_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: "z", Sender: relayauth.EncodeKey(other), Payload: raw}})
	if rs := d.responses(t); len(rs) != 0 {
		t.Fatal("processed a message from the wrong sender")
	}
	if a := d.m.Audit(); len(a) == 0 {
		t.Fatal("not audited")
	}
}

// §8.4: future and stale timestamps are rejected.
func TestTimestampWindow(t *testing.T) {
	d := newDevFixture(t)
	for _, ts := range []time.Time{time.Now().Add(10 * time.Minute), time.Now().Add(-17 * 24 * time.Hour)} {
		id, _ := envelope.NewULID(time.Now())
		raw, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "vault.status", TS: ts, Body: []byte(`{}`)})
		_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, []Message{{MsgID: id, Sender: relayauth.EncodeKey(d.devPeer.Relay.PK), Payload: raw}})
	}
	if rs := d.responses(t); len(rs) != 0 {
		t.Fatal("out-of-window message processed")
	}
}

// §8.5: ephemeral types need exp, are acked at once, and are deduped in
// memory.
func TestEphemeralClass(t *testing.T) {
	d := newDevFixture(t)
	var calls int
	d.m.register(TypeSpec{Type: "presence.test", Ephemeral: true, From: []string{KindApp}},
		HandlerFunc(func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { calls++; return nil, nil }))
	id, _ := envelope.NewULID(time.Now())
	mk := func(exp time.Time) []byte {
		raw, _ := d.ep.Seal(&envelope.Inner{ID: id, Type: "presence.test", TS: time.Now(), Exp: exp, Body: []byte(`{}`)})
		return raw
	}
	c := &fakeCollector{}
	sender := relayauth.EncodeKey(d.devPeer.Relay.PK)
	_ = d.m.ProcessBatch(context.Background(), c, []Message{{MsgID: "e0", Sender: sender, Payload: mk(time.Time{})}})
	if calls != 0 {
		t.Fatal("ephemeral without exp handled")
	}
	_ = d.m.ProcessBatch(context.Background(), c, []Message{{MsgID: "e1", Sender: sender, Payload: mk(time.Now().Add(30 * time.Second))}})
	_ = d.m.ProcessBatch(context.Background(), c, []Message{{MsgID: "e2", Sender: sender, Payload: mk(time.Now().Add(30 * time.Second))}})
	if calls != 1 {
		t.Fatalf("ephemeral handled %d times", calls)
	}
}

// §7.3 (0.101.2): a connection's bucket holds 2,000 and refills at 60 a
// minute; receipts and statuses take from a bucket of their own.
func TestPeerRateBucket(t *testing.T) {
	if PeerBucketSize != 2000 || PeerBucketRefill != 60 || peerBucketCost != time.Second {
		t.Fatal("§7.3: 2,000 a bucket, 60 a minute")
	}
	now := time.Now()
	take := func(m *Manager, typ string, upkeep bool, at time.Time, k int) (n int) {
		for range k {
			if m.bucketTake("p", typ, upkeep, at) {
				n++
			}
		}
		return n
	}
	for _, c := range []struct {
		name   string
		typ    string
		upkeep bool
	}{{"messages", "message.deliver", false}, {"receipts", "message.receipt", false}, {"statuses", TypeAttStatus, false}, {"upkeep", "identity.rotate", true}} {
		t.Run(c.name, func(t *testing.T) {
			m := &Manager{}
			if n := take(m, c.typ, c.upkeep, now, 2100); n != 2000 {
				t.Fatalf("a full bucket took %d", n)
			}
			if take(m, c.typ, c.upkeep, now.Add(999*time.Millisecond), 1) != 0 {
				t.Fatal("refilled within a second")
			}
			if n := take(m, c.typ, c.upkeep, now.Add(time.Minute), 100); n != 60 {
				t.Fatalf("a minute refilled %d, want 60", n)
			}
			if n := take(m, c.typ, c.upkeep, now.Add(240*time.Hour), 2100); n != 2000 {
				t.Fatalf("ten days refilled %d, want the bucket's 2,000", n)
			}
		})
	}
	t.Run("kinds apart", func(t *testing.T) {
		m := &Manager{}
		take(m, "message.deliver", false, now, 2000)
		if !m.bucketTake("p", "message.receipt", false, now) || !m.bucketTake("p", TypeAttStatus, false, now) || !m.bucketTake("p", "profile.update", true, now) {
			t.Fatal("receipts or upkeep used up by messages")
		}
		if !m.bucketTake("q", "message.deliver", false, now) {
			t.Fatal("another connection's bucket is shared")
		}
		take(m, "profile.update", true, now, 2100)
		if !m.bucketTake("p", "message.receipt", false, now) {
			t.Fatal("upkeep took from the receipts' bucket")
		}
	})
	t.Run("a clock far ahead", func(t *testing.T) {
		m := &Manager{}
		take(m, "message.deliver", false, now, 2000)
		if n := take(m, "message.deliver", false, now.AddDate(300, 0, 0), 2100); n != 2000 {
			t.Fatalf("a clock 300 years ahead refilled %d, want the bucket's 2,000", n)
		}
	})
	t.Run("no rounding", func(t *testing.T) { // the message bucket empty, nine upkeep steps of 100 ms, then exactly one message at a second
		m := &Manager{}
		take(m, "message.deliver", false, now, 2000)
		for i := 1; i <= 9; i++ {
			m.bucketTake("p", "profile.update", true, now.Add(time.Duration(i)*100*time.Millisecond))
		}
		if n := take(m, "message.deliver", false, now.Add(time.Second), 3); n != 1 {
			t.Fatalf("%d messages at one second, want exactly 1", n)
		}
		take(m, "message.deliver", false, now.Add(time.Second), 2000)
		if !m.bucketTake("p", "message.deliver", false, now.Add(2*time.Second)) {
			t.Fatal("a second's refill lost")
		}
	})
	t.Run("clock set back", func(t *testing.T) {
		m := &Manager{}
		take(m, "message.deliver", false, now.Add(time.Hour), 2000)
		if m.bucketTake("p", "message.deliver", false, now) {
			t.Fatal("credit from a clock set back")
		}
		if !m.bucketTake("p", "message.deliver", false, now.Add(time.Second)) {
			t.Fatal("no refill after a clock set back")
		}
	})
	for typ, want := range map[string]bool{"relay.token.issued": true, "relay.address.update": true, "relay.mailbox.closed": true,
		"relay.deposit.unopened": true, "profile.update": true, "identity.rotate": true, "call.update": true, "connection.removed": true,
		"vault.held": false, "message.deliver": false, "message.receipt": false, "att.x": false} {
		if inboundUpkeep(typ, true) != want {
			t.Errorf("inboundUpkeep(%s) = %v", typ, !want)
		}
	}
	if inboundUpkeep("relay.unknown", false) {
		t.Error("an unknown relay type is upkeep")
	}
	if m2 := (&Manager{}); m2.rateBucket("p", now).msg != peerBucketCap || m2.rateBucket("p", now).upk != peerBucketCap || m2.rateBucket("p", now).rcpt != peerBucketCap {
		t.Fatal("a new start's bucket is not full")
	}
}

// §8.6 error table on deposits.
func TestDepositErrors(t *testing.T) {
	d := newDevFixture(t)
	d.relay.failWith = &relayclient.Error{Status: 403, Code: CodeTokenRevoked}
	_ = d.send("settings.set", []byte(`{}`))
	if d.devPeer.State != PeerStale {
		t.Fatal("token_revoked did not mark the principal stale")
	}
	for _, e := range d.m.st.Outbox {
		if !e.Done {
			t.Fatal("entries for a revoked mailbox kept")
		}
	}
}

// FuzzDeviceMessage feeds arbitrary bodies of every registered type, from a
// paired device, through the full inbound path (§13.6: parsers fuzzed).
func FuzzDeviceMessage(f *testing.F) {
	d := newDevFixture(f)
	types := make([]string, 0, len(d.m.registry))
	for t := range d.m.registry {
		types = append(types, t)
	}
	sort.Strings(types)
	f.Add(uint8(0), []byte(`{}`))
	f.Add(uint8(3), []byte(`{"role":"desktop"}`))
	f.Add(uint8(9), []byte(`{"connection_id":"x","text":"hi"}`))
	f.Fuzz(func(t *testing.T, ti uint8, body []byte) {
		if _, err := envelope.Pad(body); err != nil || len(body) == 0 || body[0] != '{' {
			return
		}
		typ := types[int(ti)%len(types)]
		if typ == "vault.lock" || typ == "device.unlink" {
			return // these change the fixture itself
		}
		_ = d.send(typ, body)
		d.responses(t)
		if d.m.Locked() {
			t.Fatal("vault locked by a message")
		}
	})
}

// Deposits to one mailbox stay in order: an entry waiting for a retry
// holds back later deposits to the same mailbox (an hs.fin must precede
// traffic in its epoch), while other mailboxes proceed.
func TestOutboxOrderPerMailbox(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	f.m.mu.Lock()
	defer f.m.mu.Unlock()
	f.m.now = func() time.Time { return now }
	q := func(mb, tag string) {
		f.m.queueDeposit(&OutboxEntry{RelayURL: "https://r", Mailbox: mb, Token: "t", Payload: []byte(tag)}, now)
	}
	q("a", "a1")
	q("a", "a2")
	q("b", "b1")
	f.m.st.Outbox[len(f.m.st.Outbox)-3].NotBefore = now.Add(time.Second) // a1 waits for a retry
	f.m.flushThenDrain(context.Background())                             // a2 must not overtake it
	var got []string
	for _, d := range f.relay.deposits {
		got = append(got, string(d.payload))
	}
	if fmt.Sprint(got) != "[b1]" {
		t.Fatalf("deposits before the retry: %v", got)
	}
	now = now.Add(time.Minute)
	f.m.flushThenDrain(context.Background())
	got = nil
	for _, d := range f.relay.deposits {
		got = append(got, string(d.payload))
	}
	if fmt.Sprint(got) != "[b1 a1 a2]" {
		t.Fatalf("deposits: %v", got)
	}
}
