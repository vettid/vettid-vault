package vault

import (
	"net/http"
	"net/http/httptrace"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RELAY-PROTOCOL 0.14.3 §6.3 "A short batch": a collect attempt that
// failed or was not answered may still have taken leases at the relay, as
// late as the end of its wait, and the messages it leased stay hidden for
// the visibility timeout. A short batch whose collect started before
// those leases ended can be short without them, so it is no proof that the
// mailbox is drained (VAULT-MESSAGING §12.2 "A mailbox's drain point").

// collectProofMargin is §6.3's 5 s past the visibility timeout and the
// attempt's wait.
const collectProofMargin = 5 * time.Second

// collectSentLater: how long after the vault gave up on an attempt that got
// no answer the attempt may still reach the relay. The enclave's host sends
// a signed relay request no later than RelayRequestWithin after its signed
// time, however long it waited in the host's queue, and the vault gives up
// on an attempt no earlier than it signed it, so an attempt the vault gave
// up on counts as ending that much later (on the one machine's clock).
const collectSentLater = RelayRequestWithin

// RelayRequestWithin is how long after its signed time the enclave's host
// may still send a vault's signed relay request (RELAY-PROTOCOL §4.1): it
// starts none later and ends each by then, whatever waits in its queue
// (the supervisor reads it here). The vault counts a request it gave up on
// as able to reach the relay that long after (RELAY-PROTOCOL 0.14.3 §6.3).
const RelayRequestWithin = 75 * time.Second

// proofEvery is how long a poll collector of the current mailbox goes on
// long-polling between collects with wait=0 while its mailbox is idle: an
// empty answer to a waiting collect may rest on an earlier look at the
// relay (§6.3 "When it looked"), so only a wait=0 one shows a drained
// mailbox. A variable so that tests can shorten it.
var proofEvery = 10 * time.Minute

// proofSoon is how soon after the latest a collect with wait=0 is asked
// again while something waits for a proof of the current mailbox (the
// unlock's drain point, a message held for order, confirmed_through, an
// S9 boundary): at most one a minute for each mailbox.
var proofSoon = time.Minute

// collectDoubt is a relay key's record of its collect attempts that failed
// or were not answered (one mailbox: the key's), kept in memory: the
// latest end of such an attempt plus its wait, and so the earliest start
// of a collect whose short batch can prove its mailbox drained (with the
// visibility timeout, proofFrom). Its relay's creation counts as such an
// attempt, with the longest wait the vault uses (LongPollWait): before
// it, the vault does not know its attempts (a restart). It adds no
// collectSentLater: the enclave's host drops a vault process's requests
// when the process ends, so none from before the restart can still go
// out. A host that kept them would need it here too. A lock ends the
// vault's process too, so an unlock is such a start; a host that opened a
// vault again in the same process would have to wait collectSentLater
// as well.
type collectDoubt struct {
	mu sync.Mutex
	at time.Time // the latest end of an uncertain attempt, plus its wait
}

func newCollectDoubt(now time.Time) *collectDoubt {
	return &collectDoubt{at: now.Add(LongPollWait)}
}

// noteUnanswered records an attempt that got no answer at all (no
// status: a transport error, a timeout, a cancel), ending at end: it may
// still reach the relay as late as collectSentLater after.
func (d *collectDoubt) noteUnanswered(end time.Time, wait time.Duration) {
	d.note(end.Add(collectSentLater), wait)
}

// note records an attempt that ended at end without an answer the vault
// read, with wait.
func (d *collectDoubt) note(end time.Time, wait time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t := end.Add(wait); t.After(d.at) {
		d.at = t
	}
}

// proofFrom is the earliest start of a collect whose short batch proves
// the mailbox drained, with visibility timeout vis.
func (d *collectDoubt) proofFrom(vis time.Duration) time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.at.Add(vis + collectProofMargin)
}

// doubtTransport records, for doubt, every collect attempt (GET
// /v1/mailbox) its transport made that failed or was answered other than
// 2xx: relayclient's retries inside one call included, which its caller
// never sees, and net/http's own resend of a request on a connection the
// server closed before answering (it writes the request again, and a trace
// sees each write).
type doubtTransport struct {
	base  http.RoundTripper
	doubt *collectDoubt
	now   func() time.Time
}

func (t *doubtTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method != http.MethodGet || !strings.HasSuffix(req.URL.Path, "/v1/mailbox") {
		return t.base.RoundTrip(req)
	}
	var mu sync.Mutex
	writes := 0
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { mu.Lock(); writes++; mu.Unlock() },
	}))
	resp, err := t.base.RoundTrip(req)
	w, _ := strconv.Atoi(req.URL.Query().Get("wait"))
	wait := time.Duration(max(w, 0)) * time.Second
	mu.Lock()
	again := writes > 1 // an earlier write of it got no answer
	mu.Unlock()
	switch {
	case err != nil || again:
		t.doubt.noteUnanswered(t.now(), wait)
	case resp.StatusCode/100 != 2:
		t.doubt.note(t.now(), wait)
	}
	return resp, err
}

// withDoubt is a copy of hc whose transport records doubt.
func withDoubt(hc *http.Client, doubt *collectDoubt, now func() time.Time) *http.Client {
	c := *hc
	base := c.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	c.Transport = &doubtTransport{base: base, doubt: doubt, now: now}
	return &c
}

// proofVisibility is the visibility timeout a short batch is judged with:
// the relay's, at least RuleTVisibility (a relay that gives none).
func (m *Manager) proofVisibility() time.Duration {
	return max(time.Duration(m.limits.VisibilityTimeoutSeconds)*time.Second, RuleTVisibility)
}

// armProof gives poll collector c what it judges a short batch with: the
// visibility timeout, and from when the unlock's drain wants a drain point
// (it then asks with wait=0 at its next poll after an empty answer, not
// only every proofEvery). With m.mu held.
func (m *Manager) armProof(c Collector) {
	if pc, ok := c.(*pollCollector); ok {
		pc.vis, pc.wantFrom = m.proofVisibility(), m.openedAt.Add(DrainPointAfter)
	}
}

// currentPoll is the poll collector of c's current mailbox, if any: c
// itself, or a collector of several mailboxes' main part.
func currentPoll(c Collector) *pollCollector {
	switch x := c.(type) {
	case *pollCollector:
		return x
	case *multiCollector:
		x.mu.Lock()
		defer x.mu.Unlock()
		for _, p := range x.parts {
			if p.main {
				pc, _ := p.c.(*pollCollector)
				return pc
			}
		}
	}
	return nil
}

// noteProofWanted, at a batch's end, tells c's current mailbox's poll
// collector whether the vault waits for a proof that the mailbox is
// drained (RELAY-PROTOCOL 0.14.3 §6.3), so that it asks with wait=0
// within proofSoon of an empty answer, not proofEvery: a message of an old
// mailbox is held for order (§3.4.1, collected-to), something was
// processed since the latest proof so that confirmed_through could move
// (§8.3), or an S9 boundary waits to start (§3.4.1). With m.mu held.
func (m *Manager) noteProofWanted(c Collector, processed int) {
	pc := currentPoll(c)
	if pc == nil {
		return
	}
	if _, proved := pc.lastCollect(); proved {
		m.unproven = false // what the batch took was deposited before its start
	} else if processed > 0 {
		m.unproven = true
	}
	held := false
	if mc, ok := c.(*multiCollector); ok {
		held = mc.holds()
	}
	pc.need.Store(held || m.unproven && m.outcomes() != nil || m.judging() && m.s9Waiting())
}
