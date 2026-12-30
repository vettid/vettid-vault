//go:build devenclave && e2e

package e2e

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/internal/relaytest"
)

// lossyFront is a relay front that can lose one collect's answer. It
// first learns a collector, by the signing key of the collect that brings
// a probe larger than probeSize. Once armed, that collector's next collect
// that returns messages is answered 502 after the relay has leased them
// (an answer lost on the way back), and its collects are then held until
// the front is opened.
type lossyFront struct {
	rp        *httputil.ReverseProxy
	learn     atomic.Bool
	learned   chan struct{}
	armed     atomic.Bool
	swallowed chan struct{}
	mu        sync.Mutex
	key       string        // the collector learned
	gate      chan struct{} // nil: open
}

// startLossy starts a relay (with opts) behind a lossy front, the relay's
// base URL being the front's.
func startLossy(t *testing.T, opts relaytest.Options) (*lossyFront, string) {
	f := &lossyFront{swallowed: make(chan struct{}, 1), learned: make(chan struct{}, 1)}
	s := httptest.NewUnstartedServer(f)
	frontURL := "http://" + s.Listener.Addr().String()
	opts["RELAY_BASE_URL"] = frontURL
	r := relaytest.Start(t, opts)
	target, err := url.Parse(r.URL)
	if err != nil {
		t.Fatal(err)
	}
	f.rp = &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) { p.SetURL(target); p.Out.Host = p.In.Host }, FlushInterval: -1}
	s.Start()
	t.Cleanup(func() { f.open(); s.Close() })
	return f, frontURL
}

func (f *lossyFront) open() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.gate != nil {
		close(f.gate)
		f.gate = nil
	}
}

func (f *lossyFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/v1/mailbox" {
		f.rp.ServeHTTP(w, r)
		return
	}
	key := r.Header.Get(relayauth.HeaderKey)
	f.mu.Lock()
	g, mine := f.gate, key != "" && key == f.key
	f.mu.Unlock()
	if g != nil && mine {
		select {
		case <-g:
		case <-r.Context().Done():
			return
		}
	}
	rec := httptest.NewRecorder()
	f.rp.ServeHTTP(rec, r)
	got := rec.Code == http.StatusOK && bytes.Contains(rec.Body.Bytes(), []byte(`"msg_id"`))
	if got && f.learn.Load() && rec.Body.Len() > probeSize && f.learn.CompareAndSwap(true, false) {
		f.mu.Lock()
		f.key = key
		f.mu.Unlock()
		f.learned <- struct{}{}
	}
	if got && mine && f.armed.CompareAndSwap(true, false) {
		f.mu.Lock()
		f.gate = make(chan struct{})
		f.mu.Unlock()
		f.swallowed <- struct{}{}
		http.Error(w, "lost", http.StatusBadGateway)
		return
	}
	copyRecorded(w, rec)
}

// probeSize: the probe's deposit is larger, every other one smaller.
const probeSize = 20000

func copyRecorded(w http.ResponseWriter, rec *httptest.ResponseRecorder) {
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

// §8.4 (no order is promised; handlers tolerate reordering) and §7.5
// (a withdrawal that names nothing leaves nothing): one mailbox, no
// rotation. A's share reaches B's vault, but the answer to that collect
// is lost, so the relay hands the share out again only after its
// visibility timeout. A takes the share back meanwhile, and B collects
// the take-back first. B's member must not end up with the share as live.
func TestTakeBackBeforeItsShareAfterALostAnswer(t *testing.T) {
	front, frontURL := startLossy(t, relaytest.Options{"RELAY_VISIBILITY_TIMEOUT": "15s"})
	a := newTestVault(t, frontURL, "a", nil)
	b := newTestVault(t, frontURL, "b", nil)
	ctx := ctxT(t, 180*time.Second)
	aConn, _ := connect(t, a, b, 600)

	if _, err := a.app.ShareRuleSet(ctx, map[string]any{"subject": map[string]any{"connection_id": aConn}, "tags": []string{"family"}, "mode": "auto"}); err != nil {
		t.Fatal(err)
	}
	// B's vault's collector: the one that brings a probe from A.
	front.learn.Store(true)
	if _, err := a.manager().SendRaw(ctx, aConn, "test.probe", []byte(`{"pad":"`+strings.Repeat("x", 2*probeSize)+`"}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-front.learned:
	case <-time.After(30 * time.Second):
		t.Fatal("the probe was not collected")
	}
	time.Sleep(2 * time.Second) // the probe is done with
	b.app.Events()              // drain
	front.armed.Store(true)
	item, iv, err := a.app.ItemPut(ctx, "", 0, "data", []string{"family"}, client.ItemContent{Name: "Wi-Fi at home",
		Fields: []client.ItemField{{Label: "Password", Kind: "password", Value: "fam-pw"}}})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-front.swallowed:
	case <-time.After(30 * time.Second):
		t.Fatal("no collect brought the share")
	}
	// A takes it back while the share is leased to the lost collect.
	if _, err := a.app.ItemTag(ctx, item, iv, nil); err != nil {
		t.Fatal(err)
	}
	gl, err := a.app.GrantList(ctx)
	if err != nil || !strings.Contains(string(gl["given"]), `"revoked"`) {
		t.Fatalf("A's grants after the untag: %s %v", gl["given"], err)
	}
	time.Sleep(2 * time.Second) // the take-back is deposited
	front.open()
	// The share comes again once its lease has run out. With the
	// take-back's mark (§8.4, 0.101.10) it arrives already taken back:
	// audited drop.taken_back, not stored, never announced. Without it,
	// it is stored as live: the wait ends at whichever comes first.
	deadline := time.Now().Add(90 * time.Second)
	for {
		audit, err := b.app.AuditSearchAll(ctx, client.AuditQuery{Kinds: []string{"drop.taken_back"}}, false, 0)
		if err != nil {
			t.Fatal(err)
		}
		if len(audit) > 0 {
			break
		}
		if bl, err := b.app.GrantList(ctx); err == nil && strings.Contains(string(bl["received"]), `"active"`) {
			t.Fatalf("B's member has a share A took back as live: %s", bl["received"])
		}
		if time.Now().After(deadline) {
			t.Fatal("the share never came again")
		}
		time.Sleep(time.Second)
	}
	time.Sleep(3 * time.Second) // a late event's chance
	for _, ev := range b.app.Events() {
		if ev.Type == "grant.event" && strings.Contains(string(ev.Body), `"shared"`) {
			t.Errorf("B's member was told of a share A took back: %s", ev.Body)
		}
	}
	bl, err := b.app.GrantList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bl["received"]), `"active"`) {
		t.Errorf("B's member has a share A took back as live: %s", bl["received"])
	}

}
