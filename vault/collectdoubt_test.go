package vault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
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
	during func() // run while the relay answers (a clock that moves meanwhile)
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
		if a.during != nil {
			a.during()
		}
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
		later   time.Duration // an attempt with no answer at all may still go out this much later
	}{
		{"a 500 retried inside the client", []doubtAnswer{{status: 500, body: busyMsg}, {status: 200, body: oneMsg}}, 0},
		{"an answer cut off, retried", []doubtAnswer{{status: 200, body: oneMsg, fail: true}, {status: 200, body: oneMsg}}, collectSentLater},
		{"a 200 whose body is never read", []doubtAnswer{{status: 200, body: `{"messages":[`}, {status: 200, body: oneMsg}}, collectSentLater},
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
			clk.add(bound + tc.later - time.Second)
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
	clk.add(RuleTVisibility + collectProofMargin + collectSentLater)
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

// net/http resends a GET by itself when the server closes a kept-alive
// connection before answering: the relay may have leased messages for the
// first copy. doubtTransport sees the second write (a trace) and records
// the attempt as not answered, though its caller gets a 200.
func TestCollectDoubtSeesNetHTTPsResend(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var seen atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				for {
					if _, err := http.ReadRequest(br); err != nil {
						c.Close()
						return
					}
					if seen.Add(1) == 2 { // read (the relay may lease), then dropped unanswered
						c.Close()
						return
					}
					body := noMsg
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nContent-Type: application/json\r\n\r\n%s", len(body), body)
				}
			}(c)
		}
	}()
	clk := &clockAt{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	d := newCollectDoubt(clk.now().Add(-time.Hour))
	tr := &http.Transport{}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: &doubtTransport{base: tr, doubt: d, now: clk.now}}
	u := "http://" + ln.Addr().String() + "/v1/mailbox?wait=25&max=32"
	for i := range 2 {
		resp, err := hc.Get(u)
		if err != nil {
			t.Fatalf("collect %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if i == 0 && !d.proofFrom(0).Before(clk.now()) {
			t.Fatal("setup: doubt after a clean collect")
		}
	}
	if seen.Load() != 3 {
		t.Fatalf("setup: the server saw %d requests, want 3 (net/http's resend)", seen.Load())
	}
	if want := clk.now().Add(collectSentLater + 25*time.Second + collectProofMargin); !d.proofFrom(0).Equal(want) {
		t.Fatalf("after net/http's resend: proof from %v, want %v", d.proofFrom(0), want)
	}
}

// A relay WithKey derives (an old or a pending mailbox's key) keeps its
// own doubt: its failed collects do not delay its parent's proof, nor the
// parent's its own.
func TestCollectDoubtPerMailbox(t *testing.T) {
	d := newDoubtRelay(t, doubtAnswer{status: 503, body: busyMsg})
	clk := &clockAt{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	parent := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{31}, 32)), d.srv.Client(), clk.now)
	t.Cleanup(func() { parent.Close() })
	child := parent.WithKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{32}, 32))).(*ClientRelay)
	before := parent.doubt.proofFrom(0)
	clk.add(time.Hour)
	pc := child.NewPollCollector(0).(*pollCollector)
	pc.oneAttempt = true
	if _, err := pc.Next(context.Background()); err == nil {
		t.Fatal("setup: the 503 was not returned")
	}
	if child.doubt == parent.doubt || !parent.doubt.proofFrom(0).Equal(before) {
		t.Fatal("a derived relay's failed collect moved its parent's proof")
	}
	if !child.doubt.proofFrom(0).After(clk.now()) {
		t.Fatal("the derived relay's own failure left no doubt")
	}
}

// A WebSocket session's close leaves what it leased and never gave: it
// counts as an attempt not answered, with the longest wait.
func TestCollectDoubtAtAStreamsClose(t *testing.T) {
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	r := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, 32)), d.srv.Client(), clk.now)
	t.Cleanup(func() { r.Close() })
	clk.add(time.Hour)
	w := &wsCollector{r: r}
	_ = w.Close()
	if want := clk.now().Add(collectSentLater + LongPollWait + collectProofMargin); !r.doubt.proofFrom(0).Equal(want) {
		t.Fatalf("after a stream's close: proof from %v, want %v", r.doubt.proofFrom(0), want)
	}
}

// The first drain of a lone collector (drainingCollect: the orphan blobs'
// purge waits for it, §10.5.1) needs a short batch that proves the
// mailbox drained, not only a short one.
func TestLoneFirstDrainNeedsAProof(t *testing.T) {
	fx, _, _ := rotated(t)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg})
	clk := &clockAt{t: fx.m.now()}
	pc := doubtCollector(t, d, clk, 0) // just made: within its start's bound, no proof yet
	msgs, _ := pc.Next(context.Background())
	if _, short := pc.lastCollect(); short || len(msgs) == 0 || len(msgs) >= MaxBatch {
		t.Fatalf("setup: %d messages, proof %v", len(msgs), short)
	}
	fx.do(func(m *Manager) {
		if m.drainingCollect(pc, msgs) {
			t.Fatal("a short batch that proves nothing drained the mailbox once")
		}
	})
	clk.add(LongPollWait + RuleTVisibility + collectProofMargin)
	msgs, _ = pc.Next(context.Background())
	fx.do(func(m *Manager) {
		if !m.drainingCollect(pc, msgs) {
			t.Fatal("a short batch that proves the drain was not taken")
		}
	})
}

// A lone collector's drain is judged by when its collect started (RK14
// step 1: "a collect ... that starts more than the lease bound after the
// message was last given"), not by when its batch is processed: a message
// given just under the bound before the collect's start stays open, though
// the batch comes later.
func TestLoneDrainJudgedByTheCollectsStart(t *testing.T) {
	fx, _, _ := rotated(t)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: fx.m.now().Add(time.Hour)}
	pc := doubtCollector(t, d, clk, 0)
	clk.add(time.Hour)
	start := clk.now()
	if _, err := pc.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, short := pc.lastCollect(); !short {
		t.Fatal("setup: the collect proved nothing")
	}
	fx.do(func(m *Manager) {
		m.limits.VisibilityTimeoutSeconds = 30
		bound, _ := m.leaseBound()
		m.collectorMailbox = m.st.Relay.Mailbox
		cur := &m.st.Relay.Collect
		cur.Unprocessed, cur.GivenAt = []string{"07"}, map[string]time.Time{"07": start.Add(-bound + time.Second)}
		m.noteBatchDrained(pc, nil, start.Add(2*time.Minute)) // the batch, processed later
		if len(cur.Unprocessed) != 1 {
			t.Fatal("pruned by the batch's time, not by the collect's start")
		}
	})
}

// While something waits for a proof (need), the collect with wait=0 goes
// out a proofSoon after the latest, not a proofEvery; one that fails
// counts as one, so a bad relay gets no more; with nothing waiting it is
// back to proofEvery.
func TestProofAskedSoonWhileWanted(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0.Add(time.Hour)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.lastProof = clk.now() // a proof just now, after the unlock's drain
	pc.need.Store(true)
	clk.add(30 * time.Second)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("within proofSoon of the latest proof: a collect with wait=0 is due")
	}
	clk.add(proofSoon)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("wanted, a proofSoon after the latest proof: no collect with wait=0 is due")
	}
	d.mu.Lock()
	d.answers = []doubtAnswer{{status: 500, body: busyMsg}, {status: 200, body: noMsg}}
	d.mu.Unlock()
	pc.c = pc.once // one attempt: the probe fails, as seen
	if collectShort(t, pc) || d.lastWait() != "0" {
		t.Fatalf("the probe (wait=%s) proved something, or was not asked with wait=0", d.lastWait())
	}
	clk.add(30 * time.Second)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("30 s after a failed probe: another is due")
	}
	clk.add(proofSoon)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("a proofSoon after the failed probe, and past its doubt: no collect with wait=0 is due")
	}
	if !collectShort(t, pc) || d.lastWait() != "0" {
		t.Fatal("the probe did not prove the mailbox drained")
	}
	pc.need.Store(false) // nothing waits any more
	clk.add(2 * proofSoon)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("nothing waiting: a collect with wait=0 before proofEvery")
	}
	clk.add(proofEvery)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("nothing waiting: none a proofEvery after the latest proof")
	}
}

// A contact sending steadily cannot drive the probe: with traffic, a
// waiting collect's short batch with messages in it proves the mailbox
// drained as it is, so no collect with wait=0 is asked, however long.
func TestSteadyTrafficNeedsNoProbe(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg})
	clk := &clockAt{t: t0.Add(time.Hour)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.need.Store(true)                                          // what it sends is processed: confirmed_through waits for a proof
	clk.add(LongPollWait + RuleTVisibility + collectProofMargin) // past the start's doubt
	for i := range 3 * 24 * 60 {                                 // three days, a message a minute
		clk.add(time.Minute)
		if !collectShort(t, pc) {
			t.Fatalf("round %d: a short batch with a message proved nothing", i)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, w := range d.waits {
		if w == "0" {
			t.Fatal("steady traffic drove a collect with wait=0")
		}
	}
}

// §3.4.1 "Order of processing": a part's collected-to moves only on a
// batch that proves its mailbox drained (RELAY-PROTOCOL 0.14.3 §6.3), not
// on a short one right after a lost answer.
func TestCollectedToOnlyOnProof(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 0)
	clk.add(time.Hour)
	c := &multiCollector{parts: []*collectPart{{mailbox: "old", c: pc}},
		from: map[string]*collectPart{}, now: clk.now, stopped: func(string) bool { return false },
		given: func(string, []string) {}, gone: func(string) {},
		drained: func(string, map[string]bool, map[string]bool, time.Time) {}}
	collectOnce(c.parts)
	if _, err := c.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	to := c.parts[0].to
	if to.IsZero() {
		t.Fatal("setup: a proof did not move collected-to")
	}
	d.mu.Lock()
	d.answers = []doubtAnswer{{status: 200, body: oneMsg, fail: true}, {status: 200, body: noMsg}}
	d.mu.Unlock()
	clk.add(time.Second)
	_, _ = c.Next(context.Background()) // the answer cut off
	clk.add(time.Second)
	_, _ = c.Next(context.Background()) // short without what it leased
	if !c.parts[0].to.Equal(to) {
		t.Fatalf("collected-to moved on a short batch right after a lost answer: %v -> %v", to, c.parts[0].to)
	}
	clk.add(RuleTVisibility + collectProofMargin + collectSentLater)
	_, _ = c.Next(context.Background())
	if !c.parts[0].to.After(to) {
		t.Fatal("past the bound: collected-to did not move")
	}
}

// noteProofWanted: the current mailbox's collector is told a proof is
// wanted while a batch processed messages that no proof covers yet (with
// message outcomes kept: confirmed_through could move), and not once a
// proof covers them.
func TestProofWantedAfterUnprovenWork(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	fx, _, _ := rotated(t)
	fx.do(func(m *Manager) {
		pc.short = false // the batch's collect proved nothing
		m.noteProofWanted(pc, 3)
		if pc.need.Load() {
			t.Fatal("no message outcomes kept: confirmed_through cannot move, yet a proof is wanted")
		}
		m.addFeature(newOutFake())
		m.noteProofWanted(pc, 3)
		if !pc.need.Load() {
			t.Fatal("processed messages no proof covers: no proof wanted")
		}
		m.noteProofWanted(pc, 0) // an empty answer after it, still unproven
		if !pc.need.Load() {
			t.Fatal("an empty unproven answer ended the want")
		}
		pc.short = true // a proof
		m.noteProofWanted(pc, 2)
		if pc.need.Load() {
			t.Fatal("a proof covers what its batch took: a proof is still wanted")
		}
	})
}

// noteProofWanted: a message of an old mailbox held for order (§3.4.1)
// and an S9 boundary waiting to start (after the unlock's drain) each
// want a proof of the current mailbox; neither, nothing.
func TestProofWantedHeldAndS9(t *testing.T) {
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.short = true // its latest collect proved its mailbox drained
	mc := &multiCollector{parts: []*collectPart{{mailbox: "cur", c: pc, main: true}}}
	fx, _ := s9Fx(t, time.Minute)
	fx.do(func(m *Manager) {
		m.noteProofWanted(mc, 0)
		if pc.need.Load() {
			t.Fatal("an S9 wait before the unlock's drain wants a proof")
		}
		m.unlockDrain = true // the drain is complete: S9's boundary waits for a short collect
		m.noteProofWanted(mc, 0)
		if !pc.need.Load() {
			t.Fatal("an S9 boundary waiting to start wants no proof")
		}
		for _, rec := range m.st.Relay.Recipients {
			rec.S9At = time.Time{}
		}
		m.noteProofWanted(mc, 0)
		if pc.need.Load() {
			t.Fatal("nothing waiting: a proof is wanted")
		}
		mc.held = []heldMsg{{}} // a message held for order
		m.noteProofWanted(mc, 0)
		if !pc.need.Load() {
			t.Fatal("a message held for order wants no proof")
		}
	})
}

// A probe that proves nothing without failing (a full batch: no doubt is
// added) counts as one: the next is due only a proofSoon after it.
func TestProbeThatProvesNothingCounts(t *testing.T) {
	var full strings.Builder
	full.WriteString(`{"messages":[`)
	for i := range MaxBatch {
		if i > 0 {
			full.WriteString(",")
		}
		fmt.Fprintf(&full, `{"msg_id":"%02d","deposited_at":"2026-12-28T00:00:00Z","payload":"eA=="}`, i)
	}
	full.WriteString(`]}`)
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0.Add(time.Hour)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.lastProof = clk.now().Add(-time.Hour)
	pc.need.Store(true)
	clk.add(2 * time.Minute) // past the start's doubt
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("setup: no probe due")
	}
	d.mu.Lock()
	d.answers = []doubtAnswer{{status: 200, body: full.String()}, {status: 200, body: noMsg}}
	d.mu.Unlock()
	if collectShort(t, pc) || d.lastWait() != "0" {
		t.Fatal("setup: the probe was not a full batch asked with wait=0")
	}
	clk.add(10 * time.Second)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("10 s after a probe that proved nothing: another is due")
	}
	clk.add(proofSoon)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("a proofSoon after it: no probe due")
	}
}

// At a batch's end the vault tells the current mailbox's collector
// whether a proof is wanted (here: an S9 boundary waiting to start).
func TestProofWantedAtTheBatchEnd(t *testing.T) {
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	fx, c := s9Fx(t, time.Minute)
	fx.do(func(m *Manager) { m.unlockDrain = true })
	fx.s9Batch(c, pc)
	if !pc.need.Load() {
		t.Fatal("an S9 boundary waits, yet the batch's end wants no proof")
	}
}

// Before the unlock's drain wants a point (u + 180 s), a proof that
// something else waits for (a message held for order) is still asked for.
func TestProofWantedBeforeTheDrainPoint(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: noMsg})
	clk := &clockAt{t: t0}
	pc := doubtCollector(t, d, clk, 20*time.Second)
	pc.wantFrom = t0.Add(time.Hour) // the drain's point is far off
	clk.add(LongPollWait + RuleTVisibility + collectProofMargin)
	if collectShort(t, pc) || pc.probe {
		t.Fatal("nothing waiting, before the drain wants a point: a probe is due")
	}
	pc.need.Store(true)
	if collectShort(t, pc) || !pc.probe {
		t.Fatal("a proof waited for before the drain point: no probe is due")
	}
}

// A WebSocket session that fails to open is an uncertain attempt too: the
// relay may have taken it and leased, so no short batch proves the
// mailbox drained until its leases can have ended.
func TestCollectDoubtAtAFailedStreamOpen(t *testing.T) {
	d := newDoubtRelay(t, doubtAnswer{status: 500, body: busyMsg})
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clk := &clockAt{t: t0}
	r := NewClientRelay(d.srv.URL, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{23}, 32)), &http.Client{}, clk.now)
	t.Cleanup(func() { r.Close() })
	clk.add(time.Hour)
	if _, err := r.Collector(context.Background(), true); err == nil {
		t.Fatal("setup: the stream opened")
	}
	if got, want := r.doubt.proofFrom(RuleTVisibility), clk.now().Add(LongPollWait+RuleTVisibility+collectProofMargin); got.Before(want) {
		t.Fatalf("after a failed open: proof from %v, before %v", got, want)
	}
}

// §6.3 judges a short batch by when its collect started: one that started
// before the bound proves nothing, though its answer came after it.
func TestProofJudgedByTheCollectsStart(t *testing.T) {
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clk := &clockAt{t: t0}
	d := newDoubtRelay(t, doubtAnswer{status: 200, body: oneMsg, during: func() { clk.add(time.Minute) }})
	pc := doubtCollector(t, d, clk, 0)
	from := pc.r.doubt.proofFrom(pc.vis)
	clk.add(from.Sub(clk.now()) - time.Second) // starts a second before the bound, answered a minute later
	if collectShort(t, pc) {
		t.Fatal("a collect started before the bound proved the mailbox drained")
	}
	if !collectShort(t, pc) {
		t.Fatal("setup: the next collect, started past the bound, proved nothing")
	}
}
