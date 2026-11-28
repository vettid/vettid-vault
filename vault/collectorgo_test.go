package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// acceptStream answers a WebSocket opening (RFC 6455 §4.2.2; the accept
// key's SHA-1 is the protocol's, not a security use) and then sends
// nothing, so the collector's reader stays blocked in its read until the
// test ends: the handler then closes the connection (a hijacked one is no
// longer the server's to close), and the reader ends on its EOF.
func acceptStream(t *testing.T) *httptest.Server {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		sum := sha1.Sum([]byte(req.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		_ = rw.Flush()
		<-done
	}))
	t.Cleanup(func() {
		close(done)
		srv.Close()
	})
	return srv
}

// The stream collector a tracked relay makes (Collector, websocket) reads
// its stream in one of the vault's own goroutines (Manager.Go, through the
// relay's goFn): a panic there ends the vault, never the process as a plain
// goroutine's would. Seen from the reader's own stack, on a real stream.
func TestTheStreamCollectorsReaderIsAVaultGoroutine(t *testing.T) {
	srv := acceptStream(t)
	m := &Manager{}
	c := NewClientRelay(srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32)), nil, time.Now)
	m.track(c)
	col, err := c.Collector(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := col.Next(ctx); err == nil {
		t.Fatal("a message from a silent stream")
	}
	reader := ""
	for end := time.Now().Add(2 * time.Second); reader == "" && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		buf := make([]byte, 1<<20)
		n := runtime.Stack(buf, true)
		for ; n == len(buf); n = runtime.Stack(buf, true) { // a dump that filled the buffer may be cut short
			buf = make([]byte, 2*len(buf))
		}
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, "(*wsCollector).start.func1.1(") {
				reader = g
			}
		}
	}
	if reader == "" {
		t.Fatal("no stream reader running")
	}
	if !strings.Contains(reader, "(*Manager).Go.func1(") {
		t.Fatalf("the reader is not one of the vault's goroutines:\n%s", reader)
	}
}
