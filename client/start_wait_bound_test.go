package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// startingAPI answers release_starting (retry_after 30) to the first
// `starting` asks for the enclave, then the enclave; starting < 0 never ends.
func startingAPI(t *testing.T, starting int64) (*MemberAPI, *atomic.Int64) {
	t.Helper()
	var asks atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := asks.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if starting < 0 || n <= starting {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "release_starting", "release": "r1", "retry_after": 30})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"instance_id": "i1", "release": "r1", "descriptor": "", "attestation": ""})
	}))
	t.Cleanup(srv.Close)
	return &MemberAPI{Base: srv.URL, HTTP: srv.Client()}, &asks
}

// EnclaveWait stops once startWaitTotal has passed since its first ask and
// returns the last release_starting; until then it asks again every 2 s.
func TestEnclaveWaitStopsAfterTheTotal(t *testing.T) {
	old := startWaitTotal
	startWaitTotal = 1500 * time.Millisecond
	t.Cleanup(func() { startWaitTotal = old })
	api, asks := startingAPI(t, -1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second) // a missing bound fails, not hangs
	defer cancel()
	began := time.Now()
	_, err := api.EnclaveWait(ctx, "")
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "release_starting" || ae.RetryAfter != 30 {
		t.Fatalf("err = %v, want the last release_starting", err)
	}
	// Asked at 0 and after one 2 s wait; no wait begins at 2 s.
	if n := asks.Load(); n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
	if d := time.Since(began); d < 2*time.Second || d > 3500*time.Millisecond {
		t.Fatalf("took %v, want one 2 s wait", d)
	}
}

// A release that is up within the total is returned.
func TestEnclaveWaitReturnsTheStartedRelease(t *testing.T) {
	api, asks := startingAPI(t, 1)
	e, err := api.EnclaveWait(context.Background(), "")
	if err != nil || e == nil || e.InstanceID != "i1" {
		t.Fatalf("EnclaveWait = %+v, %v", e, err)
	}
	if n := asks.Load(); n != 2 {
		t.Fatalf("asked %d times, want 2", n)
	}
}
