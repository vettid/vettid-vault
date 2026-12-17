package vault

import (
	"context"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
)

// getHookRelay runs onGet at each blob fetch, before it.
type getHookRelay struct {
	Relay
	onGet func()
}

func (r *getHookRelay) GetBlob(ctx context.Context, id string) ([]byte, error) {
	if r.onGet != nil {
		r.onGet()
	}
	return r.Relay.GetBlob(ctx, id)
}

// A blob call is judged again by dispatch's rule when its blob has been fetched (ownerFetchRefusal): the holder
// gone during the fetch is credential_required with the no_holder body, and the deadline passed during it is
// owner_check_required; in neither case does the call run. The control, nothing changed, runs it.
func TestABlobCallIsJudgedAgainAfterItsFetch(t *testing.T) {
	for _, c := range []struct {
		name string
		then func(f *ocFixture)
		code string
		body string
	}{
		{"the holder gone", func(f *ocFixture) { f.oc.noHolder = true }, "credential_required", `{"reason":"no_holder"}`},
		{"the deadline passed", func(f *ocFixture) { f.pastDeadline() }, "owner_check_required", "{}"},
		{"nothing (control)", func(*ocFixture) {}, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newOCFixture(t)
			st := &blobStub{}
			f.m.addFeature(st)
			max, ttl := int64(1<<24), int64(3600)
			var once sync.Once
			f.withLock(func(m *Manager) {
				m.limits.MaxBlobBytes, m.limits.BlobTTLSeconds = &max, &ttl
				hr := &getHookRelay{Relay: m.relay}
				hr.onGet = func() { once.Do(func() { f.m.mu.Lock(); c.then(f); f.m.mu.Unlock() }) }
				m.relay = hr
			})
			data, key, sum, err := envelope.SealBlob([]byte("hello blob"))
			if err != nil {
				t.Fatal(err)
			}
			id := "01JB2Z6V9K3M4N5P6Q7R8S0009"
			f.relay.blobs = &stubBlobs{byID: map[string]stubBlob{id: {mailbox: mailboxOf(f.relay.key), data: data}}}
			body := `{"id":"` + id + `","key":"` + base64.StdEncoding.EncodeToString(key) + `","sha256":"` +
				base64.StdEncoding.EncodeToString(sum[:]) + `","size":` + strconv.Itoa(len("hello blob")) + `}`
			reqID := f.sendAs(f.app, "test.blobcall", body)
			var r *envelope.Inner
			for end := time.Now().Add(5 * time.Second); r == nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				r = find(f.inbox(f.app)[f.app.peer.ID], reply(reqID))
			}
			if r == nil {
				t.Fatal("the blob call was not answered")
			}
			if errCode(r) != c.code {
				t.Fatalf("answered %q, want %q (%s)", errCode(r), c.code, r.Body)
			}
			if c.code != "" && strings.TrimSpace(string(r.Body)) != c.body {
				t.Fatalf("the refusal's body is %q, want %q", r.Body, c.body)
			}
			st.mu.Lock()
			runs := st.runs
			st.mu.Unlock()
			if want := map[bool]int{true: 0, false: 1}[c.code != ""]; runs != want {
				t.Fatalf("the call ran %d times, want %d", runs, want)
			}
		})
	}
}
