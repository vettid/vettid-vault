package vault

import (
	"testing"
	"time"
)

// A backlog P drains after a lock is not dropped by §7.3's per-peer
// rate limit: Q's 70 notes, deposited while P was locked, are each
// handled once (rotation off).
func TestRateLimitBacklogAfterALock(t *testing.T) {
	w := rpNewWorld(t, 34092, testing.Verbose(), rpModes{})
	const p, q = 0, 1
	w.lock(p)
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.open(p)
	w.unlockCollect(p)
	got := w.f.handledIDs(p)
	missing := 0
	for _, id := range w.sent[q] {
		if got[id] != 1 {
			missing++
		}
	}
	rl := 0
	for _, a := range w.f.m(p).st.Audit {
		if a.Event == "rate_limited" {
			rl++
		}
	}
	if len(w.sent[q]) != 70 || missing != 0 {
		t.Fatalf("sent %d, not handled once %d, rate_limited audits %d", len(w.sent[q]), missing, rl)
	}
}

// The same with Q as the side that was away: its deposits fail while it is
// offline, and its backlog of 70 goes in one go when it is back.
func TestRateLimitBacklogFromTheSenderAway(t *testing.T) {
	w := rpNewWorld(t, 34106, testing.Verbose(), rpModes{})
	const p, q = 0, 1
	w.fail[q] = 1000 // every deposit refused (503) while Q is offline
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.fail[q] = 0
	w.f.advance(time.Minute)
	for i := 0; i < 5; i++ {
		w.pullBoth() // the outbox's retries, now accepted
		w.f.advance(time.Minute)
	}
	for i := 0; i < 10; i++ {
		w.collect(p, 32, false, false, nil)
	}
	got := w.f.handledIDs(p)
	for _, id := range w.sent[q] {
		if got[id] != 1 {
			t.Fatalf("%s handled %d times; sent %d", id, got[id], len(w.sent[q]))
		}
	}
}

// A flood is cut once the bucket is empty, and refills at 60 a minute; a
// copy of a message already handled takes nothing from the bucket.
func TestRateLimitFloodBounded(t *testing.T) {
	w := rpNewWorld(t, 34107, false, rpModes{})
	const p, q = 0, 1
	pid := ""
	w.do(p, func(m *Manager, peer *Peer) {
		pid = peer.ID
		m.buckets = map[string]*peerBucket{pid: {msg: 3, rcpt: PeerBucketSize, at: w.f.clk}}
	})
	for i := 0; i < 5; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	w.collect(p, 1, true, false, nil) // the first, leased: given again below
	w.collect(p, 32, false, false, nil)
	got := w.f.handledIDs(p)
	n := 0
	for _, id := range w.sent[q] {
		n += got[id]
	}
	if n != 3 {
		t.Fatalf("handled %d of 5 with a bucket of 3 (a copy must take nothing)", n)
	}
	rl := 0
	for _, a := range w.f.m(p).st.Audit {
		if a.Event == "rate_limited" {
			rl++
		}
	}
	if rl != 2 {
		t.Fatalf("rate_limited %d, want 2", rl)
	}
	// A minute later the bucket holds 60 again.
	w.f.advance(time.Minute)
	for i := 0; i < 70; i++ {
		w.exec(rpAction{Op: rpSend, A: q}, nil)
	}
	w.pullBoth()
	for i := 0; i < 5; i++ {
		w.collect(p, 32, false, false, nil)
	}
	got = w.f.handledIDs(p)
	n = 0
	for _, id := range w.sent[q][5:] {
		n += got[id]
	}
	if n != PeerBucketRefill {
		t.Fatalf("handled %d of 70 a minute later, want %d", n, PeerBucketRefill)
	}
}
