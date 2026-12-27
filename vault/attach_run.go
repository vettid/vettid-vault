package vault

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// The attachment runner (§10.5.1 "Transfers and memory"): one goroutine
// per unlocked vault that moves blobs and writes and deletes attachment
// objects in the background. It holds the vault's lock only to decide and
// to apply; every relay and store request runs without it. A vault runs at
// most attwire.VaultTransfers blob transfers at once; each also waits for
// the instance's admission (Options.Transfers). Its owner's fetches go
// first, reuploads after missing last.

// Transfer priorities for the instance's admission (lower first).
const (
	PrioOwnerFetch = 0
	PrioTransfer   = 1
	PrioReupload   = 2
)

// TransferGate admits a blob transfer for the instance (the supervisor's
// admission by memory, §10.5.1): Admit blocks until the transfer may
// start or ctx ends, and returns the function that ends it.
type TransferGate interface {
	Admit(ctx context.Context, prio int) (release func(), err error)
}

// OwnerFetchStart is how long an owner's message.attachment.get may wait
// for its transfer to start before it is answered busy (§10.5.1).
const OwnerFetchStart = 30 * time.Second

// AttachTick is the runner's period when nothing wakes it.
const AttachTick = 30 * time.Second

// attMinGap is the least time between two transfers of one attachment.
const attMinGap = time.Second

// attWriteBound bounds one store write of the runner (a store request is
// given 60 s, VAULT-HOST-PROTOCOL §9), and attWriteWait how long a deletion
// waits for the writes in flight: longer than that.
const (
	attWriteBound = 60 * time.Second
	attWriteWait  = 75 * time.Second
)

// attFetchBound is how long an owner's fetch may take from its request to
// its answer (§10.5.1: within 120 s).
const attFetchBound = 120 * time.Second

type attFetch struct {
	device string
	req    envelope.Inner // id and type of the request
	att    string
	at     time.Time
}

type attDiscard struct {
	blob   string
	sender string // the device's relay key, base64
}

type attRunner struct {
	ctx      context.Context
	cancel   context.CancelFunc
	wake     chan struct{}
	slots    int
	running  map[string]bool // entry ids with a transfer or a maintenance job in flight
	fetchQ   []*attFetch
	fetching map[string]int // device id -> content fetches in progress
	discards []attDiscard
	drops    []string // blob ids of the own mailbox to delete
	// owed: drops queued again, each with the own mailboxes whose relay
	// asked to wait before it got the delete (only those are asked again)
	owed []attOwedDrop
	// lastRun is when each entry's last transfer ended: none starts again
	// within attMinGap, whatever path left it due (no hot loop).
	lastRun map[string]time.Time
	// drained: the collect loop drained the mailbox once since the
	// unlock; purged: the orphan purge ran since then.
	drained, purged bool
	// relayWait: an own mailbox (by id) whose relay asked to wait (a 429
	// or 5xx's retry_after) gets no blob maintenance call (list, delete,
	// purge) before then; kept across passes, under m.mu.
	relayWait map[string]time.Time
}

func (r *attRunner) fetchesOf(device string) int {
	n := r.fetching[device]
	for _, f := range r.fetchQ {
		if f.device == device {
			n++
		}
	}
	return n
}

func (r *attRunner) queueFetch(f *attFetch) {
	r.fetchQ = append(r.fetchQ, f)
	r.poke()
}

func (r *attRunner) queueDiscard(blob string, pk ed25519.PublicKey) {
	r.discards = append(r.discards, attDiscard{blob: blob, sender: relayauth.EncodeKey(pk)})
	r.poke()
}

func (r *attRunner) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// attWake wakes the runner (no-op before it runs).
func (m *Manager) attWake() {
	if m.att != nil {
		m.att.poke()
	}
}

// attDropBlob deletes a blob of the own mailbox, best effort, from the
// runner (an orphan purge catches one lost to a lock).
func (m *Manager) attDropBlob(id string) {
	if m.att != nil && id != "" {
		m.att.drops = append(m.att.drops, id)
		m.att.poke()
	}
}

// attStart starts the runner (Start, with the vault's lock held). It
// lives as long as ctx, the run loop's: a vault whose loop ended (a lock,
// a shutdown) moves no blob. A runner still live is kept, even one started
// by an earlier Start under another context: no production path does that
// (only Run calls Start, enclave/host.go and vaultctl; tests that drive
// Step call Start once).
func (m *Manager) attStart(parent context.Context) {
	if m.att != nil && m.att.ctx.Err() == nil {
		return
	}
	// None, or one whose context has ended (an earlier Run returned) and
	// whose loop has not yet cleared it: a new one takes its place (the old
	// loop clears m.att only while it is still its own).
	ctx, cancel := context.WithCancel(parent)
	m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
	r := m.att
	m.Go(func() { m.attLoop(r) })
}

// attStop ends the runner (zeroize): transfers in flight are abandoned,
// their buffers wiped as they return.
func (m *Manager) attStop() {
	if m.att != nil {
		m.att.cancel()
		m.att = nil
	}
}

func (m *Manager) attTick() time.Duration {
	if m.opt.AttachTick > 0 {
		return m.opt.AttachTick
	}
	return AttachTick
}

func (m *Manager) attLoop(r *attRunner) {
	t := time.NewTimer(0)
	defer t.Stop()
	defer func() {
		if r := recover(); r != nil {
			m.recordFromCleanup(r) // a panic may hold m.mu: no cleanup, the vault ends
			panic(r)
		}
		m.mu.Lock()
		if m.att == r {
			m.att = nil // the run loop ended; a new one starts another runner
		}
		m.mu.Unlock()
	}()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.wake:
		case <-t.C:
		}
		if !m.attPass(r) {
			return
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
		t.Reset(m.attTick())
	}
}

// attPassLocked is the part of a pass under m.mu, released by a deferred
// unlock: a panic in it must not leave the lock held for attLoop's own
// deferred cleanup, which takes it again (the recover would never run).
func (m *Manager) attPassLocked(r *attRunner) (starts []attJob, mt *attWork, ok bool) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil || m.att != r || m.Panicked() {
		// After a panic the in-memory state may be half changed: no pass
		// erases, discards or uploads on its word.
		return nil, mt, false
	}
	now := m.attNow()
	for id, t := range r.lastRun {
		if time.Since(t) > time.Minute {
			delete(r.lastRun, id)
		}
	}
	m.attHousekeeping(now)
	m.attBusyFetches(m.now())
	starts = m.attSchedule(now)
	mt = m.attMaintenanceWork(now)
	m.attFlushThenDrain(r.ctx)
	return starts, mt, true
}

// attPass is one pass of the runner; false once the vault is locked.
func (m *Manager) attPass(r *attRunner) bool {
	starts, mt, ok := m.attPassLocked(r)
	if !ok {
		return false
	}
	for _, j := range starts {
		m.Go(j)
	}
	m.attMaintain(r, mt)
	return true
}

// --- scheduling ---

type attJob func()

// attBusyFetches answers busy to owner fetches that could not start
// within OwnerFetchStart (§10.5.1).
func (m *Manager) attBusyFetches(now time.Time) {
	r := m.att
	kept := r.fetchQ[:0]
	for _, f := range r.fetchQ {
		if now.Sub(f.at) >= OwnerFetchStart {
			m.attAnswerError(f, "busy")
			continue
		}
		kept = append(kept, f)
	}
	r.fetchQ = kept
}

func (m *Manager) attAnswerError(f *attFetch, code string) {
	p := m.st.Devices[f.device]
	if p == nil {
		return
	}
	req := f.req
	m.sendResponse(p, &req, volatileKey, &envelope.Inner{Type: req.Type, Re: req.ID, Status: envelope.StatusError,
		Error: &envelope.Error{Code: code}}, m.now())
}

// attPeerReady returns a connection that uploads can reach: active, with
// a standing token it issued the vault.
func (m *Manager) attPeerReady(conn string) *Peer {
	p := m.st.Connections[conn]
	if p == nil || p.State != PeerActive || p.Standing.Token == "" || attPeerHeld(p) || !serviceMayReceive(p, TypeAttDeliver) {
		// (GC #22136 item 1) Nor one sendTo sends nothing: an upload for it
		// would never be offered, so never counted against
		// attachment_reoffers. Its upload stays owed; missing_window ends it.
		return nil
	}
	return p
}

// attPeerHeld reports a connection that is sent nothing for now: suspended
// (§3.4, §6.6) or with two relay successors (§3.4.1 rule C).
func attPeerHeld(p *Peer) bool { return p.suspended() || p.RelayConflict != nil }

// attSchedule picks the transfers to start now, by priority, within the
// vault's free slots: owner fetches, then preparing, first deliveries and
// receiving fetches oldest first, then reuploads within peer_reuploads.
func (m *Manager) attSchedule(now time.Time) []attJob {
	r := m.att
	var out []attJob
	free := attwire.VaultTransfers - r.slots
	for free > 0 && len(r.fetchQ) > 0 {
		f := r.fetchQ[0]
		r.fetchQ = r.fetchQ[1:]
		r.slots++
		r.fetching[f.device]++
		free--
		out = append(out, m.ownerFetchJob(r, f))
	}
	a := m.st.Attach
	if a == nil || free <= 0 {
		return out
	}
	var later []*AttEntry
	for _, e := range sortedEntries(a) {
		if free <= 0 {
			break
		}
		if e.Erasing || r.running[e.ID] || now.Before(e.NotBefore) && !m.attTokenArrived(e) || time.Since(r.lastRun[e.ID]) < attMinGap {
			continue
		}
		var j attJob
		switch {
		case e.Dir == DirOut && e.State == AttPreparing && e.Blob != nil:
			j = m.outPrepareJob(r, e)
		case e.Dir == DirOut && e.State == AttSending && e.CW && e.DeliverID == "" && !e.Stopped:
			if p := m.attPeerReady(e.Conn); p != nil {
				j = m.outDeliverJob(r, e, false, m.attNoUpload(e))
			}
		case e.Dir == DirOut && e.LatePending && e.DeliverID != "":
			e.LatePending = false // the deliver went out before: the window decides now
			m.dirty = true
		case e.Dir == DirIn && e.State == AttFetching && e.Blob != nil:
			if !m.attFits(e) {
				m.attRefuseFull(e, now) // its reservation starts with the fetch: checked now
				continue
			}
			j = m.inFetchJob(r, e)
		case e.Dir == DirOut && e.Owed && e.State == AttSending && e.CW && !e.Stopped:
			later = append(later, e)
		}
		if j != nil {
			r.slots++
			r.running[e.ID] = true
			free--
			out = append(out, j)
		}
	}
	for _, e := range later {
		if free <= 0 {
			break
		}
		if pp := m.peer(e.Conn); e.Redeposit != "" && pp != nil && attPeerHeld(pp) {
			// (GC #21960 item 4) Toward a connection suspended since: the
			// re-deposit ends (told or audited), nothing is uploaded.
			m.redepositWithoutUpload(e, now)
			continue
		}
		if m.attPeerReady(e.Conn) == nil {
			continue
		}
		noUpload := m.attNoUpload(e)
		if !noUpload && e.Reoffers >= m.attLim().Reoffers {
			m.attReofferLimit(e, now) // never past attachment_reoffers (GC #22034 item 2)
			continue
		}
		if !noUpload && !m.attReuploadBudget(e, now) {
			if e.Redeposit != "" {
				// (§3.4.2 RK14 step 5, GC #21960) No budget: the message goes now
				// without blob, never withheld for the budget.
				m.redepositWithoutUpload(e, now)
			}
			continue // kept, served when the rolling budget allows (§10.5.1)
		}
		r.slots++
		r.running[e.ID] = true
		free--
		out = append(out, m.outDeliverJob(r, e, true, noUpload))
	}
	return out
}

// attTokenArrived: a fresh standing token arrived after the vault asked
// for one on a token quota.
func (m *Manager) attTokenArrived(e *AttEntry) bool {
	if e.TokenAsked.IsZero() {
		return false
	}
	p := m.st.Connections[e.Conn]
	return p != nil && p.Standing.Exp.After(e.TokenExp)
}

// attNoUpload: the next delivery goes without a blob (the recipient's
// blob storage is full; or a token quota that no fresh token cured).
func (m *Manager) attNoUpload(e *AttEntry) bool {
	return e.TokenTried && !m.attTokenArrived(e)
}

func (m *Manager) attReuploadBudget(e *AttEntry, now time.Time) bool {
	a := m.st.attach()
	var n int
	var b int64
	a.Reuploads[e.Conn], n, b = pruneStamps(a.Reuploads[e.Conn], now)
	lim := m.attLim()
	return n < lim.PeerReuploads && b+int64(e.Size) <= lim.PeerReuploadBytes
}

// --- transfers ---

// transfer runs fn as one transfer: the instance's admission first (with
// the deadline of ctx), then fn, then the slot is freed and memory
// returned to the system after a transfer of more than 1 MiB.
func (m *Manager) transfer(r *attRunner, prio int, id string, deadline time.Time, fn func(ctx context.Context) int) {
	defer func() {
		if r := recover(); r != nil {
			m.recordFromCleanup(r) // a panic may hold m.mu: no cleanup, the vault ends
			panic(r)
		}
		m.mu.Lock()
		if m.att == r {
			r.slots--
			delete(r.running, id)
			if !strings.HasPrefix(id, "fetch:") {
				r.lastRun[id] = time.Now()
			}
		}
		m.mu.Unlock()
		r.poke()
	}()
	ctx := r.ctx
	if g := m.opt.Transfers; g != nil {
		actx, cancel := ctx, context.CancelFunc(func() {})
		if !deadline.IsZero() {
			actx, cancel = context.WithDeadline(ctx, deadline)
		}
		release, err := g.Admit(actx, prio)
		cancel()
		if err != nil {
			fn(nil) // not admitted: fn answers what it must (busy)
			return
		}
		defer release()
	}
	if n := fn(ctx); n > 1<<20 {
		debug.FreeOSMemory() // §10.5.1: memory back after each transfer
	}
}

// attRetry schedules the retry of a transient failure (§8.6: full jitter
// from 0.25 s doubling to 30 s; after the first hour at most once every
// 10 minutes).
func attRetry(e *AttEntry, now time.Time, retryAfter int) {
	d := attBackoff(e)
	if now.Sub(e.SentAt) > time.Hour {
		d = 10 * time.Minute
	}
	if ra := relayWait(retryAfter); ra > d {
		d = ra
	}
	e.NotBefore = now.Add(d)
}

// attBackoff counts one more attempt of e and returns §8.6's full jitter
// for it: from 0.25 s doubling, at most 30 s.
func attBackoff(e *AttEntry) time.Duration {
	e.Attempts++
	d := time.Duration(250*(1<<min(e.Attempts, 7))) * time.Millisecond
	d = min(d, outboxMaxBackoff)
	return time.Duration(rand.Int64N(int64(d)) + 1)
}

// maxRelayRetryAfter bounds a relay's retry_after (seconds), as the
// client's maxRetryAfter and the push gateway's MaxRetryAfter do: a
// relay cannot hold a deposit, an upload or a restart back for longer.
const maxRelayRetryAfter = 3600

// relayWait is a relay's retry_after of s seconds as a wait: none for
// s <= 0, at most maxRelayRetryAfter, so the multiplication never
// overflows time.Duration. Every retry_after the vault schedules from a
// relay goes through it; the relay client itself waits out only one of at
// most relayclient.MaxRetrySleepSeconds and returns a longer one at once.
func relayWait(s int) time.Duration {
	if s <= 0 {
		return 0
	}
	return time.Duration(min(s, maxRelayRetryAfter)) * time.Second
}

// relayRetryAfter is a relay error's retry_after in seconds (0 if none).
func relayRetryAfter(err error) int {
	var e *relayclient.Error
	if errors.As(err, &e) {
		return e.RetryAfter
	}
	return 0
}

// transient reports a failure worth retrying: a transport error, a 5xx
// (500–599), a 429 rate limit. A status of 600 or above, which no relay
// sends, is not.
func transient(err error) bool {
	if err == nil {
		return false
	}
	if RelayCode(err) == "" {
		return true
	}
	st, ok := statusOf(err)
	return ok && (serverStatus(st) || st == 429 && RelayCode(err) != CodeQuotaExceeded)
}

// fetchBlob fetches and checks a blob of the own mailbox (sending step 5,
// receiving step 2): at most max_blob_bytes, sha256 in constant time,
// decryption, framing and padding, the declared size, and a photo type by
// sniffing. It returns the content and its sniffed type, or a reason:
// "unknown" (blob_unknown), "transient", ReasonBad or ReasonType.
func (m *Manager) fetchBlob(ctx context.Context, b AttBlob, maxBlob int) ([]byte, string, string, error) {
	data, err := m.getBlobAny(ctx, b.Mailbox, b.ID)
	if err != nil {
		switch {
		case RelayCode(err) == CodeBlobUnknown:
			return nil, "", "unknown", err
		case transient(err) || ctx.Err() != nil:
			return nil, "", "transient", err
		}
		return nil, "", ReasonBad, err
	}
	defer suite.Wipe(data)
	if maxBlob > 0 && len(data) > maxBlob {
		return nil, "", ReasonBad, errors.New("blob too large")
	}
	var sum [32]byte
	copy(sum[:], b.SHA256)
	content, err := envelope.OpenBlob(data, b.Key, sum, b.Size)
	if err != nil {
		return nil, "", ReasonBad, err
	}
	mime := attwire.Sniff(content)
	if mime == "" {
		suite.Wipe(content)
		return nil, "", ReasonType, errors.New("not a photo type")
	}
	return content, mime, "", nil
}

// putObject writes an attachment object: create-only, or, when an
// earlier attempt whose flush never happened left one, over it at its
// version (§10.5.1 write order). It writes nothing once the vault is
// locked, and a deletion waits for a write under way (attWaitWrites).
func (m *Manager) putObject(r *attRunner, key string, data []byte) (store.Version, error) {
	m.mu.Lock()
	if m.locked || m.att != r || m.Panicked() {
		m.mu.Unlock()
		return "", ErrLocked
	}
	m.attWrites.Add(1)
	m.mu.Unlock()
	defer m.attWrites.Done()
	// Not cancelled by a lock: a write that was sent completes (the channel
	// would return at once while the parent still performs it), within
	// attWriteBound; a deletion waits longer than that (attWriteWait).
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), attWriteBound)
	defer cancel()
	v, err := m.opt.Store.Put(ctx, key, data, "")
	if errors.Is(err, store.ErrConflict) {
		_, old, gerr := m.opt.Store.Get(ctx, key)
		if gerr != nil {
			return "", gerr
		}
		return m.opt.Store.Put(ctx, key, data, old)
	}
	return v, err
}

// attWaitWrites waits, at most d, for the runner's store writes in flight.
func (m *Manager) attWaitWrites(d time.Duration) {
	done := make(chan struct{})
	go func() { m.attWrites.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
	}
}

// attRetryApply schedules the retry of an entry after an error of the
// runner's own (a store request, sealing): every error path does, so that
// none reschedules at once.
func (m *Manager) attRetryApply(r *attRunner, id string) {
	m.attApply(r, id, func(e *AttEntry, now time.Time) {
		if e != nil {
			attRetry(e, now, 0)
			m.dirty = true
		}
	})
}

// attCorruptApply counts an object that did not open: retried with the
// backoff, and after attCorruptMax the attachment fails (bad, audited).
func (m *Manager) attCorruptApply(r *attRunner, id string) {
	m.attApply(r, id, func(e *AttEntry, now time.Time) {
		if e == nil || e.Erasing {
			return
		}
		e.Corrupt++
		m.dirty = true
		if e.Corrupt >= attCorruptMax {
			e.Owed, e.OwedMissing = false, false
			m.attFail(e, ReasonBad, now)
			return
		}
		attRetry(e, now, 0)
	})
}

// deleteObject deletes an attachment object at its recorded version (a
// missing object counts as deleted; a conflict is read and deleted); ver
// "" reads it first.
func (m *Manager) deleteObject(key string, ver store.Version) error {
	return deleteStored(context.Background(), m.opt.Store, key, ver)
}

func deleteStored(ctx context.Context, st store.Store, key string, ver store.Version) error {
	if !store.ValidKey(key) {
		return nil
	}
	if ver == "" {
		_, v, err := st.Get(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		ver = v
	}
	err := st.Delete(ctx, key, ver)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if errors.Is(err, store.ErrConflict) {
		_, v, gerr := st.Get(ctx, key)
		if errors.Is(gerr, store.ErrNotFound) {
			return nil
		}
		if gerr != nil {
			return gerr
		}
		err = st.Delete(ctx, key, v)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
	}
	return err
}

// attApply runs fn with the vault's lock held on the entry id, if the
// vault is still unlocked and the runner the same; fn gets nil for an
// entry that is gone. Then it flushes and delivers the outbox.
func (m *Manager) attApply(r *attRunner, id string, fn func(e *AttEntry, now time.Time)) bool {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil || m.att != r {
		return false
	}
	var e *AttEntry
	if m.st.Attach != nil {
		e = m.st.Attach.Entries[id]
	}
	fn(e, m.attNow())
	if err := m.flushIfDirty(context.Background()); err != nil {
		return false
	}
	return true
}

func (m *Manager) attDrain(r *attRunner) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil || m.att != r {
		return
	}
	m.attFlushThenDrain(r.ctx)
}

// attFlushThenDrain writes the state, then performs the due outbox entries
// (as flushThenDrain), for the runner: its writes do not end with its
// context (a lock's), its deposits do. A write that fails leaves what it
// did not store unsent (queue); what was stored before still goes.
func (m *Manager) attFlushThenDrain(ctx context.Context) {
	_ = m.flushIfDirty(context.Background())
	m.drainOutbox(ctx)
	_ = m.flushIfDirty(context.Background())
}

// outPrepareJob: sending steps 5 and 6, then 7 with the content in hand.
func (m *Manager) outPrepareJob(r *attRunner, e *AttEntry) attJob {
	id, blob, key, vid, maxBlob := e.ID, *e.Blob, append([]byte(nil), e.Key...), m.st.VaultID, m.attMaxBlob()
	blob.Key = append([]byte(nil), blob.Key...)
	return func() {
		defer suite.Wipe(key)
		defer suite.Wipe(blob.Key)
		m.transfer(r, PrioTransfer, id, time.Time{}, func(ctx context.Context) int {
			if ctx == nil {
				return 0
			}
			content, mime, why, err := m.fetchBlob(ctx, blob, maxBlob)
			if err != nil {
				m.attApply(r, id, func(e *AttEntry, now time.Time) {
					if e == nil || e.Erasing || e.State != AttPreparing {
						return
					}
					switch why {
					case "transient":
						attRetry(e, now, relayRetryAfter(err))
						m.dirty = true
					case "unknown":
						m.attFail(e, ReasonBad, now) // blob_unknown is bad (§10.5.1 step 5)
					default:
						m.attFail(e, why, now)
					}
				})
				m.attDrain(r)
				return 0
			}
			defer suite.Wipe(content)
			n := len(content)
			obj, err := attwire.SealObject(key, vid, id, attwire.PartContent, content)
			if err != nil {
				m.attRetryApply(r, id)
				return n
			}
			ver, err := m.putObject(r, attwire.ContentKey(vid, id), obj)
			if err != nil {
				m.attRetryApply(r, id)
				return n
			}
			var deliver bool
			ok := m.attApply(r, id, func(e *AttEntry, now time.Time) {
				if e == nil {
					_ = m.deleteObject(attwire.ContentKey(vid, id), ver) // erased meanwhile
					return
				}
				e.CW, e.CVer = true, ver
				if e.Erasing || e.State != AttPreparing {
					return
				}
				if e.Blob != nil {
					suite.Wipe(e.Blob.Key)
				}
				e.Mime, e.Blob, e.Attempts, e.NotBefore = mime, nil, 0, time.Time{}
				m.attSet(e, AttSending, "", now)
				m.record(Activity{Kind: "message.attachment_sent", ConnectionID: e.Conn, Ref: e.Msg, Direction: DirOut, Audit: true}, m.now())
				deliver = m.attPeerReady(e.Conn) != nil && e.DeliverID == ""
			})
			if !ok {
				return n
			}
			// Only after that flush: the device's blob goes (a crash before it
			// leaves the blob for the next unlock).
			if m.attCrashAt("prepared") {
				return n
			}
			m.deleteBlobIn(ctx, blob.Mailbox, blob.ID)
			if deliver {
				m.deliver(ctx, r, id, content, false, false)
			}
			m.attDrain(r)
			return n
		})
	}
}

// outDeliverJob: sending step 7, or a fresh upload on missing (reupload).
// noUpload sends the deliver without a blob.
func (m *Manager) outDeliverJob(r *attRunner, e *AttEntry, reupload, noUpload bool) attJob {
	id, key, vid := e.ID, append([]byte(nil), e.Key...), m.st.VaultID
	prio := PrioTransfer
	if reupload {
		prio = PrioReupload
	}
	return func() {
		defer suite.Wipe(key)
		m.transfer(r, prio, id, time.Time{}, func(ctx context.Context) int {
			if ctx == nil {
				return 0
			}
			var content []byte
			if !noUpload {
				obj, _, err := m.opt.Store.Get(ctx, attwire.ContentKey(vid, id))
				if err != nil {
					m.attRetryApply(r, id)
					return 0
				}
				if content, err = attwire.OpenObject(key, vid, id, attwire.PartContent, obj); err != nil {
					m.attCorruptApply(r, id) // a damaged object: retried, then failed
					return len(obj)
				}
				defer suite.Wipe(content)
			}
			m.deliver(ctx, r, id, content, reupload, noUpload)
			m.attDrain(r)
			return len(content)
		})
	}
}

// deliver uploads a fresh blob of content to the peer and queues
// message.attachment.deliver (§10.5.1 step 7, "Delivery to the peer"); a
// refusal for the recipient's blob storage queues it without a blob.
func (m *Manager) deliver(ctx context.Context, r *attRunner, id string, content []byte, reupload, noUpload bool) {
	var relayURL, mailbox, token string
	var up Relay
	var thumb []byte
	var thumbKey []byte
	var tw bool
	vid := ""
	redeposit := ""           // (GC #21960 item 2) the re-deposit this upload is for, as it starts
	uploadSkipped := noUpload // (GC #22034) no upload tried: nothing of an old mailbox to make again
	ok := m.attApply(r, id, func(e *AttEntry, now time.Time) {
		if e == nil || e.Erasing {
			return
		}
		if e.Redeposit != "" {
			// (GC #21960 item 4) Toward a connection suspended since: the
			// re-deposit ends (told or audited), nothing is uploaded.
			if pp := m.peer(e.Conn); pp != nil && attPeerHeld(pp) {
				m.redepositWithoutUpload(e, now)
				return
			}
			redeposit = e.Redeposit
		}
		p := m.attPeerReady(e.Conn)
		if p == nil {
			return
		}
		relayURL, mailbox, token = p.Relay.URL, p.Relay.Mailbox, p.Standing.Token
		up = m.relayFor(token) // with the token, under the lock (§3.4 (a))
		vid, tw, thumbKey = m.st.VaultID, e.TW, append([]byte(nil), e.Key...)
		thumb = append([]byte(nil), e.Thumb...)
	})
	defer suite.Wipe(thumbKey)
	if !ok {
		return // locked
	}
	if token == "" {
		m.attRetryApply(r, id) // not reachable now: retried later
		return
	}
	if tw {
		obj, _, err := m.opt.Store.Get(ctx, attwire.ThumbKey(vid, id))
		if err != nil {
			m.attRetryApply(r, id)
			return
		}
		if thumb, err = attwire.OpenObject(thumbKey, vid, id, attwire.PartThumb, obj); err != nil {
			m.attCorruptApply(r, id)
			return
		}
	}
	var blob *attwire.Blob
	var expires time.Time
	var upErr error
	if !noUpload {
		data, bkey, sum, err := envelope.SealBlob(content)
		if err != nil {
			suite.Wipe(thumb)
			m.attRetryApply(r, id)
			return
		}
		bid, exp, err := up.PutBlob(withRetries(ctx), relayURL, mailbox, token, data) // without m.mu
		suite.Wipe(data)
		if err == nil {
			blob = &attwire.Blob{ID: bid, Key: bkey, SHA256: sum, Size: len(content)}
			expires = exp
		} else {
			suite.Wipe(bkey)
			upErr = err
		}
	}
	m.attApply(r, id, func(e *AttEntry, now time.Time) {
		if e == nil {
			return
		}
		// (GC #22011 item 4) An upload made is stamped against peer_reuploads,
		// whatever comes of it below. (GC #22057 item 3) It counts as a
		// re-offer only once it is offered, or spent (an ending, a move): an
		// upload whose deliver could not go now never brings the limit early.
		made := reupload && blob != nil
		if made {
			m.stampReupload(e, now)
		}
		reoffered := func() {
			if made {
				e.Reoffers++
				made = false
			}
		}
		if e.Erasing || !(e.State == AttSending || attSoftFailed(e)) || e.State == AttFailed && e.Reason == ReasonUndelivered {
			reoffered() // ended meanwhile (refused for room, 0.101.4: not sent after all): spent
			return
		}
		p := m.attPeerReady(e.Conn)
		if p == nil {
			if e.Redeposit != "" {
				// A re-deposit whose peer became held during its upload: as the
				// first closure, it ends (told or audited) without an upload,
				// and the upload made is spent, unless P's missing is owed: a
				// next try then makes the upload again, for the missing, and
				// that one counts.
				if pp := m.peer(e.Conn); pp != nil && attPeerHeld(pp) {
					if !e.OwedMissing {
						reoffered()
					}
					m.redepositWithoutUpload(e, now)
					return
				}
			}
			if redeposit != "" && e.Redeposit != redeposit && !e.OwedMissing {
				// The re-deposit ended while its upload was in flight and no
				// missing is owed: the upload was for it alone, so it is spent,
				// as toward a ready peer. A re-deposit that replaced it
				// meanwhile never reuses it: its next try makes its own
				// upload if attachment_reoffers still allows one (this count
				// may have reached it), else goes without the blob.
				reoffered()
			}
			// Not offered: the next try makes it again. (GC #22215 item 3) After
			// an upload made or tried, that next try is backed off (at most
			// 30 s), so a peer flapping in and out of a hold is not uploaded to
			// on every pass; a transient refusal keeps the relay's retry_after,
			// as when the peer moved.
			if !uploadSkipped {
				if upErr != nil && transient(upErr) {
					attRetry(e, now, relayRetryAfter(upErr))
				} else {
					e.NotBefore = now.Add(attBackoff(e))
				}
				m.dirty = true
			}
			return
		}
		e.LatePending = false // the one attempt after an unlock past the window (§10.5.1)
		m.dirty = true
		if redeposit != "" && e.Redeposit != redeposit {
			// (GC #21960 item 2) The re-deposit ended while the upload was in
			// flight: nothing is queued for it. (GC #22011 item 2) With P's
			// missing owed and the mailbox the same, the upload answers it.
			if !(blob != nil && e.OwedMissing && p.Relay.Mailbox == mailbox) {
				reoffered() // spent
				return
			}
		}
		if !uploadSkipped && p.Relay.Mailbox != mailbox {
			// (GC #21960 item 6, #22011 item 1, #22034 item 1) The peer's
			// mailbox changed while an upload was in flight (uploadSkipped is
			// false, so it made a blob or got a refusal): whatever it got is of
			// the old mailbox, so it is made again to the new one, within
			// attachment_reoffers.
			reoffered() // spent on the old mailbox
			switch {
			case e.Reoffers >= m.attLim().Reoffers:
				m.attReofferLimit(e, now)
			case upErr != nil && transient(upErr):
				attRetry(e, now, relayRetryAfter(upErr))
			default:
				// (GC #22057 item 2) The new mailbox never failed: no hour's 10
				// minutes, but (GC #22136 item 2) a peer moving during every
				// upload is still backed off, at most 30 s.
				e.NotBefore = now.Add(attBackoff(e))
				m.dirty = true
			}
			return
		}
		if upErr != nil && e.Redeposit != "" && !transient(upErr) && RelayCode(upErr) != CodeTokenExpired &&
			RelayCode(upErr) != CodeQuotaExceeded {
			// (§3.4.2 RK14 step 5) A re-deposit's upload refused for good: the
			// message goes again without blob and expires_at, as when the
			// conditions do not hold; P's missing is answered by attMissing.
			upErr, noUpload = nil, true
		}
		if upErr != nil {
			switch {
			case RelayCode(upErr) == CodeQuotaExceeded && (RelayQuota(upErr) == "token" || RelayQuota(upErr) == "" && !e.TokenTried):
				if !e.TokenTried && m.attAskToken(p, e, now) {
					return // tried once more with the fresh token, or without a blob after an hour
				}
				noUpload = true
			case RelayCode(upErr) == CodeQuotaExceeded:
				noUpload = true // the recipient's blob storage: no retry; it asks with missing
			case RelayCode(upErr) == CodeTokenExpired:
				m.noStandingReconnect(p, now)
				e.TokenAsked, e.TokenExp = now, p.Standing.Exp
				e.NotBefore = now.Add(time.Hour)
				m.dirty = true
				return
			case transient(upErr):
				attRetry(e, now, relayRetryAfter(upErr))
				m.dirty = true
				return
			default:
				e.Stopped = true // token_revoked, mailbox_unknown, a refusal: the window decides
				m.dirty = true
				return
			}
		}
		if blob != nil {
			if e.Mime != "" {
				blob.Mime = e.Mime
			} else {
				blob.Mime = attwire.MimeJPEG
			}
			blob.Name, blob.HasName = e.Name, e.HasName
		}
		body := strictjson.NewBuilder().String("message_id", e.Msg)
		if e.DeliverID == "" && e.HasCaption && e.Caption != "" {
			body.String("text", e.Caption)
		}
		body.String("sent_at", envelope.FormatTS(e.SentAt))
		var view []byte
		if blob != nil {
			view = attwire.PeerViewJSON(blob, expires, e.Kind, e.Size, e.Width, e.Height, thumb)
		} else {
			view = attwire.PeerViewJSON(nil, time.Time{}, e.Kind, e.Size, e.Width, e.Height, thumb)
		}
		defer suite.Wipe(view) // the new blob's key (sealed by now)
		var inner string
		if e.Redeposit != "" {
			// (§3.4.2 RK14 step 5, PR 9b) The kept message itself, deposited
			// again with the fresh upload (or without a blob after a quota).
			inner = m.redepositAttachment(p, e, view, now)
			if inner == "" {
				reoffered() // the re-deposit ended (its cutoff, its kept message gone): spent
				e.Redeposit, e.RedepositCutoff, e.Owed = "", time.Time{}, e.OwedMissing
				// As success does (GC #21960 item 7): its attempts are over.
				e.Attempts, e.NotBefore, e.TokenAsked, e.TokenTried = 0, time.Time{}, time.Time{}, false
				m.dirty = true
				return
			}
		} else {
			inner = m.sendTo(p, TypeAttDeliver, body.Raw("attachment", view).Bytes(), m.now())
		}
		if inner == "" {
			attRetry(e, now, 0) // not offered: the next try makes it again
			m.dirty = true
			return
		}
		reoffered() // offered
		if e.DeliverAt.IsZero() {
			e.DeliverAt = now
		}
		e.DeliverID = inner
		e.Redeposit, e.RedepositCutoff = "", time.Time{}
		e.Caption, e.HasCaption = "", false
		e.Attempts, e.NotBefore, e.TokenAsked, e.TokenTried, e.LatePending = 0, time.Time{}, time.Time{}, false, false
		e.Owed, e.OwedMissing, e.Corrupt = false, false, 0 // its objects opened
		m.dirty = true
	})
	suite.Wipe(thumb)
	if blob != nil {
		suite.Wipe(blob.Key) // sealed into the deliver by now
	}
}

// attReofferLimit ends e's owed re-uploads at attachment_reoffers (GC
// #22034 item 2): a re-deposit's message goes without blob, and P's
// missing is answered withdrawn{limit}, the attachment failed (missing),
// as attMissing does at the limit.
func (m *Manager) attReofferLimit(e *AttEntry, now time.Time) {
	if e.Redeposit != "" {
		m.redepositWithoutUpload(e, now)
	}
	if e.Owed && e.OwedMissing {
		m.attSendStatus(e.Conn, strictjson.NewBuilder().String("message_id", e.Msg).String("status", StatusWithdrawn).String("reason", "limit"), now)
		m.attFail(e, ReasonMissing, now)
	}
	m.dirty = true
}

// stampReupload stamps an upload made for e against §10.5.1's
// peer_reuploads (its attachment_reoffers count is the caller's).
func (m *Manager) stampReupload(e *AttEntry, now time.Time) {
	a := m.st.attach()
	a.Reuploads[e.Conn] = append(a.Reuploads[e.Conn], AttStamp{At: now, Bytes: int64(e.Size), Att: e.ID})
	m.dirty = true
}

// attAskToken asks the peer for a fresh standing token after a token
// quota (§7.2, §8.6) and schedules the one retry: as soon as the token
// arrives, or after an hour without it, the delivery goes without a blob.
func (m *Manager) attAskToken(p *Peer, e *AttEntry, now time.Time) bool {
	e.TokenTried, e.TokenAsked, e.TokenExp = true, now, p.Standing.Exp
	e.NotBefore = now.Add(time.Hour)
	m.dirty = true
	if m.quotaWaits(p.ID) {
		// A deposit waits for a fresh token for the same quota: the
		// refresh it asks for is the one that passes the wait (§8.6).
		m.askQuotaRefresh(p, m.now())
	} else if !m.requestPending(p.ID, tokenRefreshType) {
		if id := m.sendTo(p, tokenRefreshType, peerwire.TokenRefreshBody(), m.now()); id != "" {
			m.requests[id] = p.ID
			m.requestTypes[id] = tokenRefreshType
		}
	}
	return true
}

// inFetchJob: receiving step 2.
func (m *Manager) inFetchJob(r *attRunner, e *AttEntry) attJob {
	id, blob, key, vid, maxBlob := e.ID, *e.Blob, append([]byte(nil), e.Key...), m.st.VaultID, m.attMaxBlob()
	blob.Key = append([]byte(nil), blob.Key...)
	return func() {
		defer suite.Wipe(key)
		defer suite.Wipe(blob.Key)
		m.transfer(r, PrioTransfer, id, time.Time{}, func(ctx context.Context) int {
			if ctx == nil {
				return 0
			}
			content, mime, why, err := m.fetchBlob(ctx, blob, maxBlob)
			if err != nil {
				m.attApply(r, id, func(e *AttEntry, now time.Time) {
					if e == nil || e.Erasing || e.State != AttFetching || e.Blob == nil || e.Blob.ID != blob.ID {
						return
					}
					switch why {
					case "transient":
						attRetry(e, now, relayRetryAfter(err))
					case "unknown":
						suite.Wipe(e.Blob.Key)
						e.Blob = nil // expired or deleted: asked for with missing
					case ReasonType:
						m.attUncount(e)               // type refusals do not count against peer_attachments
						m.attFail(e, ReasonType, now) // drops the blob
						m.attSendStatus(e.Conn, strictjson.NewBuilder().String("message_id", e.Msg).String("status", StatusRefused).String("reason", ReasonType), now)
						m.record(Activity{Kind: "message.attachment_refused", ConnectionID: e.Conn, Ref: e.Msg + ":" + ReasonType, Direction: DirIn, Audit: true}, m.now())
					default:
						e.Fetches++
						m.dropBlob(e)
						if e.Fetches >= m.attLim().Reoffers+1 {
							m.attFail(e, ReasonBad, now)
						}
					}
					m.dirty = true
				})
				m.attDrain(r)
				return 0
			}
			defer suite.Wipe(content)
			n := len(content)
			obj, err := attwire.SealObject(key, vid, id, attwire.PartContent, content)
			if err != nil {
				m.attRetryApply(r, id)
				return n
			}
			ver, err := m.putObject(r, attwire.ContentKey(vid, id), obj)
			if err != nil {
				m.attRetryApply(r, id)
				return n
			}
			ok := m.attApply(r, id, func(e *AttEntry, now time.Time) {
				if e == nil {
					_ = m.deleteObject(attwire.ContentKey(vid, id), ver)
					return
				}
				e.CW, e.CVer = true, ver
				if e.Erasing || e.State != AttFetching {
					return
				}
				if e.Blob != nil {
					suite.Wipe(e.Blob.Key)
				}
				e.Mime, e.Size, e.Blob, e.Attempts, e.NotBefore = mime, n, nil, 0, time.Time{}
				m.attSet(e, AttStored, "", now)
				m.record(Activity{Kind: "message.attachment_received", ConnectionID: e.Conn, Ref: e.Msg, Direction: DirIn, Audit: true}, m.now())
				// Queued in this flush, deposited after the blob is deleted.
				m.attSendStatus(e.Conn, strictjson.NewBuilder().String("message_id", e.Msg).String("status", StatusStored), now)
			})
			if ok {
				if m.attCrashAt("stored") {
					return n
				}
				m.deleteBlobIn(ctx, blob.Mailbox, blob.ID) // only then (§10.5.1 step 2)
			}
			m.attDrain(r)
			return n
		})
	}
}

// ownerFetchRefusal is the code that refuses owner device p's request of
// typ now, "" when none does, judged as dispatch judges it: the vault may
// have lost its credential's holder (credential_required), gone due or
// held (§3.6.3), or p's recovery may not allow typ, since the request was
// taken. The one rule for both answers given after their request: an
// attachment's fetch (up to 120 s later) and a blob call (runBlobCall).
// Under m.mu.
func (m *Manager) ownerFetchRefusal(p *Peer, typ string) string {
	m.refreshOwnerCred()
	switch {
	case !m.credentialReady() && !(p.Recovering && recoveryAllowed[typ] && m.credentialExists()):
		return "credential_required" // with its body (refusalBody), as dispatch's
	case p.Recovering:
		if !recoveryAllowed[typ] {
			return "forbidden"
		}
		return ""
	}
	if st := m.ownerCheckState(); st != OwnerCheckOK && !m.holdAllows(p, typ, nil, st) {
		return "owner_check_required"
	}
	return ""
}

// refusalBody is the body a refusal by code carries (§3.5.7, §3.5.9, as
// dispatch's): credential_required from a vault with a credential but no
// holder says so ({"reason":"no_holder"}); every other refusal has none.
// Under m.mu.
func (m *Manager) refusalBody(code string) json.RawMessage {
	if code == "credential_required" && m.credentialExists() {
		return json.RawMessage(NoHolderBody)
	}
	return nil
}

// ownerFetchRefusalNow is ownerFetchRefusal for f's device, taking m.mu; a
// device gone or a vault locked is refused (nothing is answered then).
func (m *Manager) ownerFetchRefusalNow(f *attFetch) string {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil {
		return "unavailable"
	}
	p := m.st.Devices[f.device]
	if p == nil {
		return "unavailable"
	}
	return m.ownerFetchRefusal(p, f.req.Type)
}

// ownerFetchJob: message.attachment.get{content} (§10.5.1 "Fetching"): a
// fresh blob of the stored content in the device's mailbox, answered as a
// volatile response.
func (m *Manager) ownerFetchJob(r *attRunner, f *attFetch) attJob {
	return func() {
		defer func() {
			if r := recover(); r != nil {
				m.recordFromCleanup(r) // a panic may hold m.mu: no cleanup, the vault ends
				panic(r)
			}
			m.mu.Lock()
			if m.att == r {
				if r.fetching[f.device]--; r.fetching[f.device] <= 0 {
					delete(r.fetching, f.device)
				}
			}
			m.mu.Unlock()
		}()
		m.transfer(r, PrioOwnerFetch, "fetch:"+f.req.ID, f.at.Add(OwnerFetchStart), func(ctx context.Context) int {
			answer := func(body []byte, code string) {
				m.mu.Lock()
				defer m.unlockOnPanic()
				if m.locked || m.st == nil || m.att != r {
					return
				}
				p := m.st.Devices[f.device]
				if p == nil {
					return
				}
				// Judged again under the lock the answer is sent under: the
				// blob's key is in the answer, so it is what must not reach
				// the owner after the deadline (the upload may have taken
				// most of the 120 s). A blob already put in the device's
				// mailbox stays there: the vault can delete only its own
				// mailbox's blobs, and this one is sealed with a key that is
				// never sent, so it is unreadable and ends with the relay's
				// blob TTL (counted against the vault's sender share in that
				// mailbox until then, unless the device purges the blobs it
				// does not expect).
				if body != nil {
					if c := m.ownerFetchRefusal(p, f.req.Type); c != "" {
						body, code = nil, c
					}
				}
				req := f.req
				out := &envelope.Inner{Type: req.Type, Re: req.ID, Status: envelope.StatusOK, Body: body}
				if code != "" {
					out = &envelope.Inner{Type: req.Type, Re: req.ID, Status: envelope.StatusError, Error: &envelope.Error{Code: code},
						Body: m.refusalBody(code)}
				}
				if code == "owner_check_required" {
					// The reading that refused it may be the first past the
					// deadline (OwnerCheck.Reached): stored before the answer
					// leaves, as a batch's are. A write that fails leaves the
					// latch in memory for the next write; the refusal is sent
					// either way, as it is the safe answer.
					_ = m.flushIfDirty(r.ctx)
				}
				m.sendResponse(p, &req, volatileKey, out, m.now())
				m.drainOutbox(r.ctx)
			}
			if ctx == nil {
				answer(nil, "busy")
				return 0
			}
			var vid, mime, name, url, mailbox, token string
			var up Relay
			var hasName bool
			var refused string
			var key []byte
			found := m.attApply(r, f.att, func(e *AttEntry, _ time.Time) {
				p := m.st.Devices[f.device]
				if p != nil {
					if refused = m.ownerFetchRefusal(p, f.req.Type); refused != "" {
						return
					}
				}
				if e == nil || e.Erasing || !e.CW || p == nil || p.Standing.Token == "" {
					return
				}
				vid, key, mime, name, hasName = m.st.VaultID, append([]byte(nil), e.Key...), e.Mime, e.Name, e.HasName
				url, mailbox, token = p.Relay.URL, p.Relay.Mailbox, p.Standing.Token
				up = m.relayFor(token) // with the token, under the lock (§3.4 (a))
			})
			if !found {
				return 0
			}
			if refused != "" {
				answer(nil, refused)
				return 0
			}
			if key == nil {
				answer(nil, "unavailable")
				return 0
			}
			defer suite.Wipe(key)
			// §10.5.1: answered within 120 s of the request; what is left of
			// them bounds the read and the upload (relay_error after).
			ctx, cancel := context.WithDeadline(ctx, f.at.Add(attFetchBound))
			defer cancel()
			obj, _, err := m.opt.Store.Get(ctx, attwire.ContentKey(vid, f.att))
			if err != nil {
				if ctx.Err() != nil {
					answer(nil, "relay_error")
				} else {
					answer(nil, "unavailable")
				}
				return 0
			}
			content, err := attwire.OpenObject(key, vid, f.att, attwire.PartContent, obj)
			if err != nil {
				answer(nil, "unavailable")
				return 0
			}
			defer suite.Wipe(content)
			data, bkey, sum, err := envelope.SealBlob(content)
			if err != nil {
				answer(nil, "internal")
				return len(content)
			}
			// The read may have taken most of the 120 s: judged again before
			// the upload (and once more with the answer, which carries the key).
			if c := m.ownerFetchRefusalNow(f); c != "" {
				suite.Wipe(data)
				suite.Wipe(bkey)
				answer(nil, c)
				return len(content)
			}
			bid, exp, err := up.PutBlob(withRetries(ctx), url, mailbox, token, data) // without m.mu
			suite.Wipe(data)
			if err != nil {
				suite.Wipe(bkey)
				answer(nil, "relay_error")
				return len(content)
			}
			b := attwire.Blob{ID: bid, Key: bkey, SHA256: sum, Size: len(content), Mime: mime, Name: name, HasName: hasName}
			if exp.IsZero() {
				exp = time.Now().Add(7 * 24 * time.Hour)
			}
			body := strictjson.NewBuilder().Raw("blob", b.JSON()).String("expires_at", envelope.FormatTS(exp)).Bytes()
			suite.Wipe(bkey)
			answer(body, "")
			return len(content)
		})
	}
}

// --- maintenance (no transfer slot) ---

// attOwedDrop is a blob drop still owed to some own mailboxes.
type attOwedDrop struct {
	id  string
	mbs []string
}

type attWork struct {
	thumbs   []attThumbWork
	erase    []attEraseWork
	drops    []string
	owed     []attOwedDrop
	discards []attDiscard
	missing  []string // entry ids that are due a missing (room checked)
	purge    bool
	needList bool
}

type attThumbWork struct {
	id, vid string
	key     []byte
	thumb   []byte
}

type attEraseWork struct {
	id, vid string
	cw, tw  bool
	cv, tv  store.Version
}

// attMaintenanceWork collects the pass's work that moves no blob.
func (m *Manager) attMaintenanceWork(now time.Time) *attWork {
	r := m.att
	w := &attWork{drops: r.drops, owed: r.owed, discards: r.discards}
	r.drops, r.owed, r.discards = nil, nil, nil
	if a := m.st.Attach; a != nil {
		for _, e := range sortedEntries(a) {
			if r.running[e.ID] {
				continue
			}
			switch {
			case e.Erasing:
				r.running[e.ID] = true
				w.erase = append(w.erase, attEraseWork{id: e.ID, vid: m.st.VaultID, cw: e.CW, tw: e.TW, cv: e.CVer, tv: e.TVer})
			case !e.TW && len(e.Thumb) > 0:
				r.running[e.ID] = true
				w.thumbs = append(w.thumbs, attThumbWork{id: e.ID, vid: m.st.VaultID, key: append([]byte(nil), e.Key...), thumb: append([]byte(nil), e.Thumb...)})
			}
		}
		w.missing = m.attMissingDue(now)
	}
	if r.drained && m.attMaxContent() > 0 && (!r.purged || now.Sub(m.st.attach().PurgedAt) >= 24*time.Hour) {
		w.purge = true
	}
	w.needList = len(w.discards) > 0 || len(w.missing) > 0 || w.purge
	return w
}

// attMissingDue picks, per connection, the attachment to ask for now
// (receiving step 3): one at a time, none while a fetch of that
// connection runs, at most once per missing_backoff, in turn.
func (m *Manager) attMissingDue(now time.Time) []string {
	a := m.st.Attach
	byConn := map[string][]*AttEntry{}
	busy := map[string]bool{}
	for _, e := range sortedEntries(a) {
		if e.Dir != DirIn || e.Erasing || e.State != AttFetching {
			continue
		}
		if e.Blob != nil || m.att.running[e.ID] {
			busy[e.Conn] = true
			continue
		}
		byConn[e.Conn] = append(byConn[e.Conn], e)
	}
	var out []string
	conns := make([]string, 0, len(byConn))
	for c := range byConn {
		conns = append(conns, c)
	}
	sort.Strings(conns)
	for c := range a.Turns {
		if _, ok := byConn[c]; !ok {
			delete(a.Turns, c)
		}
	}
	for _, c := range conns {
		if busy[c] || m.attPeerReady(c) == nil {
			continue
		}
		waiting := byConn[c]
		t := a.Turns[c]
		idx := -1
		if t != nil {
			for i, e := range waiting {
				if e.ID == t.Att {
					idx = i
				}
			}
		}
		switch {
		case idx < 0:
			// The turn's attachment is no longer waiting: the next one after
			// it (oldest first), or the oldest.
			next := 0
			if t != nil {
				for i, e := range waiting {
					if e.ID > t.Att {
						next = i
						break
					}
				}
			}
			t = &AttTurn{Att: waiting[next].ID, Since: now}
			a.Turns[c] = t
			idx = next
			m.dirty = true
		case now.Sub(t.Since) >= attwire.MissingTurn && len(waiting) > 1:
			idx = (idx + 1) % len(waiting)
			t = &AttTurn{Att: waiting[idx].ID, Since: now}
			a.Turns[c] = t
			m.dirty = true
		}
		e := waiting[idx]
		if !e.AskedAt.IsZero() && now.Before(e.AskedAt.Add(e.Backoff)) {
			continue
		}
		out = append(out, e.ID)
	}
	return out
}

// attMaintain does the pass's maintenance outside the lock and applies
// its results. An own relay that asked to wait (a 429 or 5xx's
// retry_after) is asked nothing (no list, delete or purge) until it has
// run out, across passes; the drops and discards it did not get are
// queued again for the pass after.
func (m *Manager) attMaintain(r *attRunner, w *attWork) {
	ctx := r.ctx
	rels, mbs := m.ownRelayMailboxes()
	// Oldest first: the drops owed from earlier passes, then this pass's
	// fresh ones, so that a full queue (attRequeue's lastN) loses the
	// oldest, never the newest.
	drops := append(make([]attOwedDrop, 0, len(w.owed)+len(w.drops)), w.owed...)
	for _, id := range w.drops {
		drops = append(drops, attOwedDrop{id: id}) // owed to every own mailbox
	}
	var keep []attOwedDrop // the mailboxes a waiting relay kept from each: queued again
	for _, d := range drops {
		if ctx.Err() != nil {
			return
		}
		var still []string
		for i, rel := range rels { // in whichever own mailbox holds it
			if d.mbs != nil && !slices.Contains(d.mbs, mbs[i]) {
				continue // done there already
			}
			// A blob named again meanwhile (a later message names it) is
			// not deleted, nor queued again.
			m.mu.Lock()
			named := m.st != nil && m.attBlobNamed(d.id)
			m.mu.Unlock()
			if named {
				still = nil
				break
			}
			if m.attWaiting(r, mbs[i]) || m.attAsked(r, mbs[i], rel.DeleteBlob(withRetries(ctx), d.id)) {
				still = append(still, mbs[i])
			}
		}
		if len(still) > 0 {
			keep = append(keep, attOwedDrop{id: d.id, mbs: still})
		}
	}
	m.attRequeue(r, keep, nil)
	for _, t := range w.thumbs {
		obj, err := attwire.SealObject(t.key, t.vid, t.id, attwire.PartThumb, t.thumb)
		suite.Wipe(t.thumb)
		suite.Wipe(t.key)
		var ver store.Version
		if err == nil {
			ver, err = m.putObject(r, attwire.ThumbKey(t.vid, t.id), obj)
		}
		if err == nil && m.attCrashAt("thumb") {
			return
		}
		m.attApply(r, t.id, func(e *AttEntry, _ time.Time) {
			delete(r.running, t.id)
			if err != nil {
				return
			}
			if e == nil {
				_ = m.deleteObject(attwire.ThumbKey(t.vid, t.id), ver)
				return
			}
			e.TW, e.TVer = true, ver
			suite.Wipe(e.Thumb)
			e.Thumb = nil
			m.dirty = true
		})
	}
	for _, x := range w.erase {
		err := m.deleteObject(attwire.ContentKey(x.vid, x.id), x.cv)
		if err == nil {
			err = m.deleteObject(attwire.ThumbKey(x.vid, x.id), x.tv)
		}
		m.attApply(r, x.id, func(e *AttEntry, now time.Time) {
			delete(r.running, x.id)
			if err != nil || e == nil {
				return
			}
			if e.CW != x.cw || e.TW != x.tw {
				return // an object was written meanwhile: deleted on the next pass
			}
			suite.Wipe(e.Key)
			delete(m.st.Attach.Entries, x.id)
			m.dirty = true
		})
	}
	if !w.needList || ctx.Err() != nil {
		return
	}
	// The current mailbox and the old ones still collected (§3.4 (a)),
	// read once: a second write meanwhile changes neither for this pass.
	own, mbs := m.ownRelayMailboxes()
	cur, olds := own[0], own[1:]
	listOf := func(i int) (BlobList, error) {
		if m.attWaiting(r, mbs[i]) {
			return BlobList{}, errAttRelayWaiting
		}
		l, err := own[i].ListBlobs(withRetries(ctx)) // without m.mu
		m.attAsked(r, mbs[i], err)
		return l, err
	}
	list, err := listOf(0)
	listed := err == nil
	oldLists := make([]BlobList, len(olds))
	oldListed := make([]bool, len(olds))
	for i := range olds {
		var oerr error
		oldLists[i], oerr = listOf(i + 1)
		oldListed[i] = oerr == nil
	}
	if err != nil && w.purge && !errors.Is(err, errAttRelayWaiting) {
		m.mu.Lock()
		if m.att == r {
			r.purged = true // a relay without the list: nothing to purge from
		}
		m.mu.Unlock()
	}
	// Discards: only a blob this device uploaded that nothing names
	// (without the current list nothing is deleted). One a waiting relay
	// did not get (or whose list it did not give) is queued again.
	var keepD []attDiscard
	for _, d := range w.discards {
		if !listed {
			if errors.Is(err, errAttRelayWaiting) || m.attWaiting(r, mbs[0]) {
				keepD = append(keepD, d)
			}
			continue
		}
		lists, okList := append([]BlobList{list}, oldLists...), append([]bool{true}, oldListed...)
		kept := false
		for i, l := range lists {
			if !okList[i] {
				kept = kept || m.attWaiting(r, mbs[i])
				continue
			}
			for _, b := range l.Blobs {
				if b.BlobID == d.blob && b.Sender != "" && b.Sender == d.sender {
					m.mu.Lock()
					named := m.st != nil && m.attBlobNamed(d.blob)
					m.mu.Unlock()
					if !named && (m.attWaiting(r, mbs[i]) || m.attAsked(r, mbs[i], own[i].DeleteBlob(withRetries(ctx), d.blob))) {
						kept = true
					}
				}
			}
		}
		if kept {
			keepD = append(keepD, d)
		}
	}
	m.attRequeue(r, nil, keepD)
	if len(w.missing) > 0 {
		m.attAskMissing(ctx, r, w.missing, listed, list)
	}
	if w.purge && listed {
		m.attPurge(r, list, cur, mbs[0])
		for i, rel := range olds {
			if oldListed[i] {
				m.attPurge(r, oldLists[i], rel, mbs[i+1])
			}
		}
	}
}

// attAskMissing asks the senders of the waiting attachments whose blobs
// are missing for them again (§10.5.1 step 3), under m.mu, released by a
// deferred unlock: a panic in it must not leave the lock held for attLoop's
// own deferred cleanup (the recover would never run).
func (m *Manager) attAskMissing(ctx context.Context, r *attRunner, missing []string, listed bool, list BlobList) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil || m.att != r {
		return
	}
	now := m.attNow()
	for _, id := range missing {
		e := m.st.Attach.Entries[id]
		if e == nil || e.Erasing || e.State != AttFetching || e.Blob != nil {
			continue
		}
		if listed && list.MaxBytes > 0 && list.MaxBytes-list.UsedBytes < int64(envelope.BlobLen(e.Size)) {
			continue // no room for it yet (§10.5.1 step 3)
		}
		m.attSendStatus(e.Conn, strictjson.NewBuilder().String("message_id", e.Msg).String("status", StatusMissing), now)
		e.Asked, e.AskedAt = true, now
		if e.Backoff == 0 {
			e.Backoff = attwire.MissingFirst
		} else {
			e.Backoff = min(2*e.Backoff, attwire.MissingMax)
		}
		m.dirty = true
	}
	m.attFlushThenDrain(ctx)
}

// attPurge deletes every blob of the own mailbox older than 24 hours that
// no entry names (§10.5.1 "Orphan blobs").
func (m *Manager) attPurge(r *attRunner, list BlobList, rel Relay, mb string) {
	del, ok := m.attPurgeList(r, list)
	if !ok {
		return
	}
	for _, id := range del {
		if m.attWaiting(r, mb) || m.attAsked(r, mb, rel.DeleteBlob(withRetries(r.ctx), id)) {
			return // the rest at the next purge
		}
	}
}

// errAttRelayWaiting: a blob list not asked for, its relay having asked
// to wait.
var errAttRelayWaiting = errors.New("vault: the relay asked to wait")

// attRequeueMax bounds the drops and discards queued again for a relay
// that asked to wait: past it the oldest are left to the orphan purge.
const attRequeueMax = 1024

// attWaiting reports whether own mailbox mb's relay asked the runner to
// wait past now.
func (m *Manager) attWaiting(r *attRunner, mb string) bool {
	m.mu.Lock()
	defer m.unlockOnPanic()
	return m.attNow().Before(r.relayWait[mb])
}

// attAsked records err's retry_after for own mailbox mb when it is a 429
// or 5xx's (at most an hour); it reports whether the relay asked to wait.
func (m *Manager) attAsked(r *attRunner, mb string, err error) bool {
	ra := relayWait(busyRetryAfter(err))
	if ra <= 0 {
		return false
	}
	m.mu.Lock()
	defer m.unlockOnPanic()
	if r.relayWait == nil {
		r.relayWait = map[string]time.Time{}
	}
	r.relayWait[mb] = m.attNow().Add(ra)
	return true
}

// attRequeue queues again the drops and discards a waiting relay did not
// get, ahead of any queued since, for the next pass (no wake: the pass
// after the wait takes them). At most attRequeueMax of each are kept.
func (m *Manager) attRequeue(r *attRunner, drops []attOwedDrop, discards []attDiscard) {
	if len(drops) == 0 && len(discards) == 0 {
		return
	}
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.att != r {
		return
	}
	r.owed = lastN(append(drops, r.owed...), attRequeueMax)
	r.discards = lastN(append(discards, r.discards...), attRequeueMax)
}

// lastN is the last n of s.
func lastN[T any](s []T, n int) []T {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// attPurgeList is attPurge's part under m.mu (a deferred unlock, as
// attAskMissing's): the orphan blobs to delete, the purge recorded.
func (m *Manager) attPurgeList(r *attRunner, list BlobList) ([]string, bool) {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked || m.st == nil || m.att != r || m.Panicked() {
		return nil, false
	}
	now := m.attNow()
	var del []string
	for _, b := range list.Blobs {
		t, err := time.Parse(time.RFC3339, b.CreatedAt)
		if err != nil || now.Sub(t) < 24*time.Hour || m.attBlobNamed(b.BlobID) {
			continue
		}
		del = append(del, b.BlobID)
	}
	r.purged = true
	m.st.attach().PurgedAt = now
	m.dirty = true
	_ = m.flushIfDirty(context.Background())
	return del, true
}

// attDrained notes that a collect returned less than a full batch: the
// mailbox was drained (the orphan purge waits for that, §10.5.1).
func (m *Manager) attDrained() {
	if m.att != nil && !m.att.drained {
		m.att.drained = true
		m.att.poke()
	}
}

// attCrashAt runs the AttachStep hook (tests): an error there is a crash at
// that step, the vault zeroized without a flush.
func (m *Manager) attCrashAt(step string) bool {
	h := m.opt.Hooks.AttachStep
	if h == nil || h(step) == nil {
		return false
	}
	m.Crash()
	return true
}
