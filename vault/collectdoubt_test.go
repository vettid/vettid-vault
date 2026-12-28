package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// doubtRelay is a relay stand-in for collects: each collect is answered by
// the next of its answers (the last one repeats), and the wait each asked
// for is kept. An answer with fail set is cut off at the transport: the
// relay may have leased its messages, the vault never reads them.
type doubtRelay struct {
	mu      sync.Mutex
	answers []doubtAnswer
	waits   []string
	srv     *httptest.Server
}

type doubtAnswer struct {
	status int
	body   string
	fail   bool
}

func newDoubtRelay(t *testing.T, answers ...doubtAnswer) *doubtRelay {
	d := &doubtRelay{answers: answers}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		d.mu.Lock()
		d.waits = append(d.waits, req.URL.Query().Get("wait"))
		a := d.answers[0]
		if len(d.answers) > 1 {
			d.answers = d.answers[1:]
		}
		d.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = w.Write([]byte(a.body))
	}))
	t.Cleanup(d.srv.Close)
	return d
}

// failingTransport cuts off the answers doubtRelay marks fail.
type failingTransport struct{ d *doubtRelay }

func (f failingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.d.mu.Lock()
	fail := f.d.answers[0].fail
	f.d.mu.Unlock()
	resp, err := http.DefaultTransport.RoundTrip(req)
	if fail && err == nil {
		resp.Body.Close()
		return nil, errors.New("connection reset (test)")
	}
	return resp, err
}

func (d *doubtRelay) lastWait() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.waits[len(d.waits)-1]
}

const (
	oneMsg  = `{"messages":[{"msg_id":"01","deposited_at":"2026-12-28T00:00:00Z","payload":"eA=="}]}`
	noMsg   = `{"messages":[]}`
	busyMsg = `{"code":"internal","message":"x"}`
)

// clockAt is a settable clock.
type clockAt struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clockAt) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clockAt) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func doubtCollector(t *testing.T, d *doubtRelay, clk *clockAt, wait time.Duration) *pollCollector {
	r := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{21}, 32)),
		&http.Client{Transport: failingTransport{d}}, clk.now)
	t.Cleanup(func() { r.Close() })
	pc := r.NewPollCollector(wait).(*pollCollector)
	pc.vis = RuleTVisibility
	return pc
}

func collectShort(t *testing.T, pc *pollCollector) bool {
	t.Helper()
	_, _ = pc.Next(context.Background())
	_, short := pc.lastCollect()
	return short
}

// RELAY-PROTOCOL 0.14.3 §6.3: a short batch after a collect attempt that
// failed or was not answered proves nothing until its collect starts the
// visibility timeout, the attempt's wait and 5 s after that attempt ended:
// a failure seen, one retried inside relayclient, and an answer cut off.
func TestCollectAfterAnUncertainAttemptIsNoProof(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	bound := RuleTVisibility + collectProofMargin
	for _, tc := range []struct {
		name    string
		answers []doubtAnswer
	}{
		{"a 500 retried inside the client", []doubtAnswer{{status: 500, body: busyMsg}, {status: 200, body: oneMsg}}},
		{"an answer cut off, retried", []doubtAnswer{{status: 200, body: oneMsg, fail: true}, {status: 200, body: oneMsg}}},
		{"a 200 whose body is never read", []doubtAnswer{{status: 200, body: `{"messages":[`}, {status: 200, body: oneMsg}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg})
			clk := &clockAt{t: t0}
			pc := doubtCollector(t, d, clk, 0)
			clk.add(LongPollWait + bound) // past the relay's creation
			if !collectShort(t, pc) {
				t.Fatal("setup: a short batch with nothing uncertain is no proof")
			}
			d.mu.Lock()
			d.answers = tc.answers
			d.mu.Unlock()
			if collectShort(t, pc) {
				t.Fatal("a short batch after an uncertain attempt inside its own collect proved the mailbox drained")
			}
			clk.add(bound - time.Second)
			if collectShort(t, pc) {
				t.Fatal("a short batch within the bound proved the mailbox drained")
			}
			clk.add(time.Second)
			if !collectShort(t, pc) {
				t.Fatal("a short batch past the bound proved nothing")
			}
		})
	}
}

// The attempt's wait counts too: a lease may be taken as late as its end.
func TestCollectDoubtCountsTheAttemptsWait(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 503, body: busyMsg})
	clk := &clockAt{t: t0.Add(-time.Hour)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.oneAttempt = true
	clk.add(time.Hour)
	if _, err := pc.Next(context.Background()); err == nil {
		t.Fatal("setup: the 503 was not returned")
	}
	want := t0.Add(20*time.Second + RuleTVisibility + collectProofMargin)
	if got := pc.r.doubt.proofFrom(RuleTVisibility); !got.Equal(want) {
		t.Fatalf("proof from %v, want %v (the attempt's end, its wait, the visibility timeout, 5 s)", got, want)
	}
}

// After a restart the vault does not know its earlier attempts: it counts
// from its relay's creation, with the longest wait it uses.
func TestCollectProofAfterARestart(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 0)
	clk.add(LongPollWait + RuleTVisibility + collectProofMargin - time.Second)
	if collectShort(t, pc) {
		t.Fatal("a short batch soon after the start proved the mailbox drained")
	}
	clk.add(time.Second)
	if !collectShort(t, pc) {
		t.Fatal("a short batch past the start's bound proved nothing")
	}
}

// The relay's visibility timeout, when longer than RuleTVisibility, sets
// the bound.
func TestCollectProofUsesTheRelaysVisibility(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 0)
	pc.vis = 5 * time.Minute
	clk.add(LongPollWait + 5*time.Minute + collectProofMargin - time.Second)
	if collectShort(t, pc) {
		t.Fatal("the relay's longer visibility timeout was not waited out")
	}
	clk.add(time.Second)
	if !collectShort(t, pc) {
		t.Fatal("a short batch past the relay's bound proved nothing")
	}
}

// An empty answer to a waiting collect may rest on an earlier look
// (§6.3 "When it looked"): it proves nothing, and the next collect asks
// with wait=0, which does, once the unlock's drain wants a point, then
// every proofEvery. A short batch with messages in it proves it as it is.
func TestEmptyLongPollAsksAgainWithWaitZero(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.wantFrom = t0.Add(3 * time.Minute)
	clk.add(LongPollWait + RuleTVisibility + collectProofMargin)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("before the drain wants a point: an empty long poll proved it, or asked again")
	}
	clk.add(3 * time.Minute)
	if collectShort(t, pc) {
		t.Fatal("an empty answer to a waiting collect proved the mailbox drained")
	}
	if !pc.probe {
		t.Fatal("no collect with wait=0 is due after an empty long poll")
	}
	if !collectShort(t, pc) || d.lastWait() != "0" {
		t.Fatalf("the collect with wait=0 (asked wait=%s) did not prove the mailbox drained", d.lastWait())
	}
	if collectShort(t, pc) || pc.probe || d.lastWait() == "0" {
		t.Fatal("right after a proof: a long poll again with wait=0")
	}
	clk.add(proofEvery)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("no collect with wait=0 due a proofEvery after the latest proof")
	}
	d.mu.Lock()
	d.answers = []doubtAnswer{{status: 200, body: oneMsg}}
	d.mu.Unlock()
	pc.probe = false
	if !collectShort(t, pc) || d.lastWait() == "0" {
		t.Fatal("a waiting collect's short batch with messages proved nothing")
	}
}

// §3.4.2 RK14, a mailbox about to end: what an uncertain attempt took
// stays open in the record (Unprocessed) through the next short batch of
// an old mailbox's part, so no prune ends it before the relay can give it
// again, nor is the round a drained one; past the bound it is pruned.
func TestOldMailboxNotDrainedAfterALostAnswer(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 0)
	clk.add(time.Hour)
	var drained []time.Time
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: pc}},
		from: map[string]*collectPart{}, now: clk.now, stopped: func(string) bool { return false },
		given: func(string, []string) {}, gone: func(string) {},
		drained: func(_ string, _, _ map[string]bool, at time.Time) { drained = append(drained, at) }}
	collectOnce(c.parts)
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(drained) != 1 {
		t.Fatalf("setup: %d drains with nothing uncertain", len(drained))
	}
	d.mu.Lock()
	d.answers = []doubtAnswer{{status: 200, body: oneMsg, fail: true}, {status: 200, body: noMsg}}
	d.mu.Unlock()
	_, _ = c.Next(context.Background()) // the answer cut off: the relay leased "01"
	clk.add(time.Second)
	_, _ = c.Next(context.Background()) // short without it
	if len(drained) != 1 || c.drainedAll() {
		t.Fatalf("a short batch right after a lost answer drained the old mailbox (%d drains, round drained %v)", len(drained), c.drainedAll())
	}
	clk.add(RuleTVisibility + collectProofMargin)
	_, _ = c.Next(context.Background())
	if len(drained) != 2 {
		t.Fatalf("past the bound: %d drains, want 2", len(drained))
	}
}

// A lone collector's batch (noteBatchDrained) prunes what the relay no
// longer has only when its collect proved the mailbox drained.
func TestLoneBatchNotDrainedAfterALostAnswer(t *testing.T) {
	fx, _, _ := rotated(t)
	d := newDoubtRelay(t, doubtAnswer{status: 500, body: busyMsg}, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: fx.m.now().Add(time.Hour)}
	pc := doubtCollector(t, d, clk, 0)
	clk.add(time.Hour)
	_, _ = pc.Next(context.Background()) // a 500, then short, inside one collect
	fx.do(func(m *Manager) {
		now := m.now()
		m.limits.VisibilityTimeoutSeconds = 30
		m.collectorMailbox = m.st.Relay.Mailbox
		cur := &m.st.Relay.Collect
		long := now.Add(-time.Hour)
		cur.Unprocessed, cur.GivenAt = []string{"07"}, map[string]time.Time{"07": long}
		m.noteBatchDrained(pc, nil, now)
		if len(cur.Unprocessed) != 1 {
			t.Fatalf("pruned after a short batch that proved nothing: %v", cur.Unprocessed)
		}
	})
	clk.add(RuleTVisibility + collectProofMargin)
	_, _ = pc.Next(context.Background())
	fx.do(func(m *Manager) {
		m.noteBatchDrained(pc, nil, m.now())
		if cur := &m.st.Relay.Collect; len(cur.Unprocessed) != 0 {
			t.Fatalf("not pruned after a proof: %v", cur.Unprocessed)
		}
	})
}

// The vault's collectors are judged with its relay's visibility timeout,
// and want a drain point from DrainPointAfter after the unlock (armProof).
func TestCollectorsArmedForProof(t *testing.T) {
	fx, _, _ := rotated(t)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: fx.m.now()}
	r := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32)), d.srv.Client(), clk.now)
	defer r.Close()
	fx.do(func(m *Manager) {
		m.limits.VisibilityTimeoutSeconds = 300
		c, _ := r.Collector(context.Background(), false)
		m.armProof(c)
		pc := c.(*pollCollector)
		if pc.vis != 5*time.Minute || !pc.wantFrom.Equal(m.openedAt.Add(DrainPointAfter)) {
			t.Fatalf("armed with vis %v, from %v", pc.vis, pc.wantFrom)
		}
		m.limits.VisibilityTimeoutSeconds = 0
		m.armProof(c)
		if pc.vis != RuleTVisibility {
			t.Fatalf("with no visibility timeout from the relay: vis %v", pc.vis)
		}
	})
}

// The collectors the vault makes are armed: the current mailbox's and
// each old one's (getCollector, rotationCollector).
func TestTheVaultsCollectorsAreArmed(t *testing.T) {
	fx, _, _ := rotated(t)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	r := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32)), d.srv.Client(), fx.m.now)
	t.Cleanup(func() { r.Close() })
	fx.do(func(m *Manager) {
		m.relay, m.rk.old, m.collector = r, nil, nil
		m.opt.PollWait = 20 * time.Second
		m.limits.VisibilityTimeoutSeconds = 300
	})
	c, err := fx.m.getCollector(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	mc, ok := c.(*multiCollector)
	if !ok || len(mc.parts) != 2 {
		t.Fatalf("setup: collector %T, want the current and the old mailbox", c)
	}
	for _, p := range mc.parts {
		pc, ok := p.c.(*pollCollector)
		if !ok {
			t.Fatalf("setup: part %s collects with %T", p.mailbox, p.c)
		}
		if pc.vis != 5*time.Minute {
			t.Fatalf("part %s (current %v) not armed: vis %v", p.mailbox, p.main, pc.vis)
		}
	}
}
