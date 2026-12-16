package vault

import (
	"context"
	"crypto/ed25519"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// retryProbe records, per relay call, whether its context allows relayclient's retries (withRetries), and answers
// as the relay it wraps.
type retryProbe struct {
	Relay
	mu    sync.Mutex
	calls map[string][]bool
}

func newRetryProbe(r Relay) *retryProbe { return &retryProbe{Relay: r, calls: map[string][]bool{}} }

func (p *retryProbe) note(name string, ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls[name] = append(p.calls[name], ctx.Value(retriesKey{}) != nil)
}

// with says that name was called, and every call of it allowed the retries.
func (p *retryProbe) with(t *testing.T, name string) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.calls[name]) == 0 {
		t.Fatalf("no %s call", name)
	}
	for _, r := range p.calls[name] {
		if !r {
			t.Fatalf("a %s call made one attempt (its site lost withRetries)", name)
		}
	}
}

func (p *retryProbe) Register(ctx context.Context) (Limits, error) {
	p.note("Register", ctx)
	return p.Relay.Register(ctx)
}

func (p *retryProbe) PutBlob(ctx context.Context, url, mailbox, token string, data []byte) (string, time.Time, error) {
	p.note("PutBlob", ctx)
	return "01JB2Z6V9K3M4N5P6Q7R8S9T7B", time.Now().Add(time.Hour), nil
}

func (p *retryProbe) GetBlob(ctx context.Context, id string) ([]byte, error) {
	p.note("GetBlob", ctx)
	return []byte("blob"), nil
}

func (p *retryProbe) DeleteBlob(ctx context.Context, id string) error {
	p.note("DeleteBlob", ctx)
	return nil
}

func (p *retryProbe) ListBlobs(ctx context.Context) (BlobList, error) {
	p.note("ListBlobs", ctx)
	return BlobList{}, nil
}

// A vault's creation registers with the relay before anything waits on its lock: with relayclient's retries.
func TestCreateRegisterKeepsRetry(t *testing.T) {
	f := newFixture(t)
	var probe *retryProbe
	inner := f.opts.Relay
	f.opts.Relay = func(base string, key ed25519.PrivateKey) Relay {
		probe = newRetryProbe(inner(base, key))
		return probe
	}
	k, err := MinKDF()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Create(context.Background(), CreateParams{Options: f.opts, UserGUID: "u2", PIN: testPIN, UnlockSecret: testSecret, KDF: k,
		RelayURL: "https://relay.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Crash()
	probe.with(t, "Register")
}

// A recovery's open registers before the vault is shared: with relayclient's retries.
func TestRecoveryOpenRegisterKeepsRetry(t *testing.T) {
	f := newOpenFixture(t)
	var probe *retryProbe
	inner := f.opts.Relay
	f.opts.Relay = func(base string, key ed25519.PrivateKey) Relay {
		probe = newRetryProbe(inner(base, key))
		return probe
	}
	m, out := f.open(testPIN, rPW)
	if m == nil || !out.OK {
		t.Fatalf("open: %+v", out)
	}
	defer m.Crash()
	probe.with(t, "Register")
}

// The blob calls made without the vault's lock keep relayclient's retries: an own mailbox's list (MailboxBlobs), a
// blob fetched or deleted in every own mailbox it may lie in (getBlobAny, deleteBlobIn), and an upload to a
// connection's mailbox (PutBlobTo).
func TestBlobCallsWithoutTheLockKeepRetry(t *testing.T) {
	d := newDevFixture(t)
	probe := newRetryProbe(nil)
	d.withLock(func(m *Manager) {
		probe.Relay = m.relay
		m.relay = probe
		m.st.Connections["c1"] = &Peer{ID: "c1", Kind: KindConnection, State: PeerActive,
			Relay: PeerRelay{URL: "https://relay.example.org", Mailbox: "mbox"}, Standing: HeldToken{Token: "v4.public.VEVTVA"}}
	})
	ctx := context.Background()
	if _, err := d.m.MailboxBlobs(ctx); err != nil {
		t.Fatal(err)
	}
	probe.with(t, "ListBlobs")
	mb := d.m.st.Relay.Mailbox
	if _, err := d.m.getBlobAny(ctx, mb, "01JB2Z6V9K3M4N5P6Q7R8S9T70"); err != nil {
		t.Fatal(err)
	}
	probe.with(t, "GetBlob")
	d.m.deleteBlobIn(ctx, mb, "01JB2Z6V9K3M4N5P6Q7R8S9T70")
	probe.with(t, "DeleteBlob")
	if _, _, err := d.m.PutBlobTo(ctx, "c1", []byte("b")); err != nil {
		t.Fatal(err)
	}
	probe.with(t, "PutBlob")
}

// An attachment's delivery uploads its blob to the connection's mailbox without the vault's lock: with relayclient's
// retries.
func TestAttachmentDeliveryUploadKeepsRetry(t *testing.T) {
	d := newDevFixture(t)
	probe := newRetryProbe(nil)
	id := "01JB2Z6V9K3M4N5P6Q7R8S9T70"
	d.withLock(func(m *Manager) {
		probe.Relay = m.relay
		m.relay = probe
		m.st.Connections["c1"] = &Peer{ID: "c1", Kind: KindConnection, State: PeerActive,
			Relay: PeerRelay{URL: "https://relay.example.org", Mailbox: "mbox"}, Standing: HeldToken{Token: "v4.public.VEVTVA"}}
		m.st.attach().Entries[id] = &AttEntry{ID: id, Conn: "c1", Dir: DirOut, State: AttSending, CW: true, Key: make([]byte, 32),
			Thumb: []byte("thumbnail")}
		m.attStart(t.Context())
	})
	d.m.deliver(t.Context(), d.m.att, id, []byte("the photo"), false, false)
	probe.with(t, "PutBlob")
}

// An owner's fetch of an attachment's content uploads a fresh blob to the device's mailbox without the vault's lock:
// with relayclient's retries.
func TestOwnerFetchUploadKeepsRetry(t *testing.T) {
	f := newOCFixture(t)
	probe := newRetryProbe(nil)
	id, reqID := "01JB2Z6V9K3M4N5P6Q7R8S9T70", "01JB2Z6V9K3M4N5P6Q7R8S9T72"
	f.withLock(func(m *Manager) {
		probe.Relay = m.relay
		m.relay = probe
		key := make([]byte, 32)
		obj, err := attwire.SealObject(key, m.st.VaultID, id, attwire.PartContent, []byte("the photo"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.store.Put(context.Background(), attwire.ContentKey(m.st.VaultID, id), obj, ""); err != nil {
			t.Fatal(err)
		}
		m.st.attach().Entries[id] = &AttEntry{ID: id, Conn: "c1", Dir: DirOut, State: AttSending, CW: true, Stopped: true, Key: key}
		if f.app.peer.Standing.Token == "" {
			f.app.peer.Standing.Token = "v4.public.VEVTVA"
		}
		m.attStart(t.Context())
		m.att.queueFetch(&attFetch{device: f.app.peer.ID, req: envelope.Inner{ID: reqID, Type: "message.attachment.get"}, att: id, at: m.now()})
	})
	var r *envelope.Inner
	for end := time.Now().Add(10 * time.Second); r == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		r = find(f.inbox(f.app)[f.app.peer.ID], reply(reqID))
	}
	if r == nil || errCode(r) != "" {
		t.Fatalf("the fetch was not answered with its blob: %+v", r)
	}
	probe.with(t, "PutBlob")
}
