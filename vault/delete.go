package vault

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Vault deletion (VAULT-MESSAGING §12.5, 0.9.0). A deletion is authorized
// by the credential feature (vault.delete: the holder with the PIN and the
// password, or a recovering app, §11.11.5) or by the host (account
// cancellation, the queue operation `delete`). It runs in this order, so
// that a crash at any point converges to "deleted" and never back to a
// running vault:
//
//  1. mark: in the request's flush, state and header record Deleting; the
//     credential and every feature's secrets are destroyed (VaultDeleting);
//     every connection is sent connection.removed and every owner device
//     device.unlinked{reason: "vault_deleted"}; every token the vault
//     issued is revoked by jti and every peer's relay key by sub; open
//     claims are deleted. A vault whose header says Deleting never runs
//     again: any later unlock or recovery finishes the deletion instead.
//     (0.51.0) Once the flush is stored the parent records the deletion on
//     the vault row (MarkDeleting, "Mark at the host"); nothing of step 2
//     leaves before its ok, and without one within 2 minutes the vault
//     ends locked, still marked, with its outbox undelivered.
//  2. relay and drain: the vault's own mailbox is deleted at the relay
//     (RELAY-PROTOCOL 0.5.0 §6.10) with its messages, denylist, blobs and
//     claims; the queued revocations and claim deletions concerned that
//     mailbox and are dropped. If the deletion fails (a relay before 0.5.0
//     answers not_found) they stay queued as the fallback. Then the outbox
//     is delivered once, best effort (the notices go to the connections'
//     and devices' mailboxes, not this one).
//  3. zeroize: every key in memory is wiped and the vault is locked.
//  4. erase: every written attachment object (0.32.0, by its recorded
//     version), the state object, then the headers of every release the vault
//     knew (its own last: it is the deletion marker), then the enclave's
//     member index, each by a conditional delete; a missing object is
//     already deleted. (0.51.0) A store error is retried for 60 s; then
//     the process ends without reporting, and the member API's resume
//     (the queue op delete_resume) finishes the erase.
//  5. report: the lifecycle event `deleted`, which the parent records and
//     the member API turns into the member's email and the removal of the
//     vault rows.

// Deletion is the deletion in progress.
type Deletion struct {
	At  time.Time `json:"at"`
	Via string    `json:"via"` // app, recovery or host
}

// DeleteConfirmation is the phrase vault.delete must carry (§12.5).
const DeleteConfirmation = "delete my vault"

// VaultDeleting is implemented by features that hold secrets: they are
// destroyed in the deletion's first flush.
type VaultDeleting interface {
	VaultDeleting(s *Session)
}

// DeleteHost is how the credential feature starts a deletion it has
// authorized.
type DeleteHost interface {
	DeleteVault(via string, now time.Time) error
}

// DeleteVault starts the deletion of the vault (§12.5); the runtime
// finishes it after the batch's flush.
func (s *Session) DeleteVault(via string) error {
	h, ok := s.host.(DeleteHost)
	if !ok {
		return errUnavailable
	}
	return h.DeleteVault(via, s.now)
}

func (h managerHost) DeleteVault(via string, now time.Time) error {
	// Marked right after the handler returns (outside the feature's lock),
	// in the same batch and flush (afterHandle).
	h.m.deleteRequest = via
	return nil
}

// Deleting reports whether a deletion has started (tests, hosts).
func (m *Manager) Deleting() bool {
	m.mu.Lock()
	defer m.unlockOnPanic()
	return m.st != nil && m.st.Deleting != nil
}

// beginDelete is step 1. It is idempotent.
func (m *Manager) beginDelete(via string, now time.Time) {
	if m.st == nil {
		return
	}
	// (0.97.0 §10.10) The call messages held in memory are dropped first:
	// step 2's drain sends none of them, and none holds back the notices.
	m.dropCallMsgs()
	if m.st.Deleting != nil {
		// Already marked in the state (0.51.0, §12.5): a marking flush
		// that stored the state and perhaps not the header. Step 1 is
		// completed from here (the header, then the host's mark) and
		// steps 2 to 5 follow; what the first run destroyed and queued is
		// in the stored state.
		m.hdr.Deleting = true
		m.deletePending = true
		return
	}
	// Release R (§11.14.3, §12.5): the recovery generation is closed at
	// the counter before anything is erased; the deletion goes ahead
	// whether or not the close was confirmed, and the audit says which.
	if g := m.hdr.Rec.Generation; g > 0 {
		ref := strconv.FormatUint(g, 10) + "/delete"
		if c := m.counter(); c != nil && c.Close(context.Background(), g) == nil {
			m.record(Activity{Kind: "recovery.generation_closed", Ref: ref, Audit: true}, now)
		} else {
			m.record(Activity{Kind: "recovery.generation_closed", Ref: ref + "/unconfirmed", Audit: true}, now)
		}
	}
	m.st.Deleting = &Deletion{At: now.UTC(), Via: via}
	m.hdr.Deleting = true
	m.deletePending = true
	sess := m.session(now)
	for _, f := range m.features {
		if d, ok := f.(VaultDeleting); ok {
			d.VaultDeleting(sess)
		}
	}
	if m.st.Transfer != nil {
		m.st.Transfer = nil
	}
	for _, sortedK := range sortedKeys(m.st.Connections) {
		p, sortedOK := m.st.Connections[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State == PeerActive {
			m.sendTo(p, peerwire.TypeConnectionRemoved, peerwire.ConnectionRemovedBody(), now)
		}
	}
	notice := strictjson.NewBuilder().String("reason", "vault_deleted").Bytes()
	for _, sortedK := range sortedKeys(m.st.Devices) {
		p, sortedOK := m.st.Devices[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if p.State == PeerActive {
			m.sendTo(p, "device.unlinked", notice, now)
		}
	}
	for i := range m.st.Issued {
		t := &m.st.Issued[i]
		if !t.Denied {
			t.Denied = true
			m.queueRevoke("jti", t.JTI, now)
		}
	}
	for _, p := range m.allPeers() {
		if p.Relay.PK != nil {
			m.denySubOnly(p, now)
		}
	}
	for _, id := range sortedKeys(m.st.Invites) {
		inv, sortedOK := m.st.Invites[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if !inv.Used {
			m.queueDeleteInviteClaim(inv, now)
		}
		delete(m.st.Invites, id)
	}
	m.dirty = true
}

// denySubOnly queues a sub revocation without touching the records.
func (m *Manager) denySubOnly(p *Peer, now time.Time) {
	m.queueRevoke("sub", relayauth.EncodeKey(p.Relay.PK), now)
}

// Retry schedules of a deletion (0.51.0, §12.5; VAULT-HOST-PROTOCOL §5.6,
// §9): from 1 s, doubling to 15 s, for 2 minutes in all for the host's
// mark and 60 s for a store error of step 4.
const (
	deleteRetryFirst = time.Second
	deleteRetryCap   = 15 * time.Second
	markDeletingFor  = 2 * time.Minute
	eraseRetryFor    = 60 * time.Second
	// othersDeleteFor bounds step 2's best-effort deletions of a pending
	// key's and the old mailboxes, together, so a stalled one leaves the
	// drain its time.
	othersDeleteFor = 10 * time.Second
	// pendingDeleteFor bounds the pending key's mailbox's deletion inside
	// othersDeleteFor (§12.5 step 2: "the client's retries, for at most
	// 5 s"), so a slow relay there still leaves each old mailbox its attempt.
	pendingDeleteFor = 5 * time.Second
)

// DeleteRetry overrides a deletion's retry schedules (tests); a zero field
// keeps its default.
type DeleteRetry struct {
	First, Cap  time.Duration
	Mark, Erase time.Duration
	Others      time.Duration // othersDeleteFor
	Pending     time.Duration // pendingDeleteFor
}

func (m *Manager) deleteRetry() DeleteRetry {
	r := DeleteRetry{First: deleteRetryFirst, Cap: deleteRetryCap, Mark: markDeletingFor, Erase: eraseRetryFor, Others: othersDeleteFor,
		Pending: pendingDeleteFor}
	if o := m.opt.DeleteRetry; o != nil {
		for _, f := range []struct{ to, from *time.Duration }{{&r.First, &o.First}, {&r.Cap, &o.Cap}, {&r.Mark, &o.Mark}, {&r.Erase, &o.Erase},
			{&r.Others, &o.Others}, {&r.Pending, &o.Pending}} {
			if *f.from != 0 {
				*f.to = *f.from
			}
		}
	}
	return r
}

// retryFor calls fn until it succeeds or budget has passed since the first
// call, waiting first, then twice as long each time up to most, between
// calls. Every call's context ends with the budget. It returns the last
// error.
func retryFor(ctx context.Context, budget, first, most time.Duration, fn func(ctx context.Context) error) error {
	deadline := time.Now().Add(budget)
	wait := first
	for {
		cctx, cancel := context.WithDeadline(ctx, deadline)
		err := fn(cctx)
		cancel()
		if err == nil {
			return nil
		}
		left := time.Until(deadline)
		if left <= 0 || ctx.Err() != nil {
			return err
		}
		if !sleep(ctx, min(wait, left)) || time.Until(deadline) <= 0 {
			return err
		}
		wait = min(2*wait, most)
	}
}

// holdForMark reports whether the outbox and the relay mailbox are held
// (0.51.0, P19): a deletion is marked in the state and its step 1 has not
// been completed (the header's mark and the host's ok, completeMark).
// Every path that delivers checks it, not only the deletion's own: a
// marking flush that failed leaves the notices and the requester's answer
// queued in a vault that may still run (the queue op account, the
// attachment runner, a push wake, a rotation).
func (m *Manager) holdForMark() bool {
	return m.st != nil && m.st.Deleting != nil && !m.markOK
}

// NoHostMark is Options.MarkDeleting for a vault that has no host to
// record its deletion (development, tests): it answers ok at once. Without
// any MarkDeleting a deletion is never recorded and the vault ends locked
// (fail closed).
func NoHostMark(context.Context, string) error { return nil }

// errNoMarkDeleting: Options.MarkDeleting is not set.
var errNoMarkDeleting = errors.New("vault: no MarkDeleting")

// ErrNotMarked reports a deletion whose step 1 could not be completed: the
// header's mark was not written, or the parent gave no ok to MarkDeleting
// within its 2 minutes (0.51.0, §12.5). The vault is locked with the mark
// stored where it was, and nothing of step 2 has left.
var ErrNotMarked = errors.New("vault: deletion not recorded at the host; locked")

// completeMark completes step 1 after the marking flush (0.51.0, §12.5):
// the header records Deleting (the flush may have stored the state alone,
// §13.2), then the parent records the deletion on the vault row
// (MarkDeleting, VAULT-HOST-PROTOCOL §5.6), retried for 2 minutes. Only
// then may step 2 begin: no device hears vault_deleted before the member
// API can finish the deletion without it (P19).
func (m *Manager) completeMark(ctx context.Context) error {
	if !m.markStored {
		if m.hdr.StateSeq < m.st.StateSeq {
			m.hdr.StateSeq = m.st.StateSeq
		}
		if err := m.writeHeader(ctx); err != nil {
			if errors.Is(err, ErrSplitBrain) {
				return err
			}
			return ErrNotMarked
		}
		if !m.markStored {
			return ErrNotMarked
		}
	}
	mark := m.opt.MarkDeleting
	if mark == nil {
		mark = func(context.Context, string) error { return errNoMarkDeleting } // fail closed
	}
	r := m.deleteRetry()
	vid := m.st.VaultID
	if err := retryFor(ctx, r.Mark, r.First, r.Cap, func(ctx context.Context) error { return mark(ctx, vid) }); err != nil {
		return ErrNotMarked
	}
	m.markOK = true
	return nil
}

// Step 2's bounds (0.51.0): it gets at most step2For, and inside a caller's
// deadline (a vault process's open or lock, which its supervisor bounds)
// it runs only with step2Least left, so that the bound cannot end the
// process in the middle of the notices. A step 2 that does not run is the
// crash between steps 1 and 2 of §12.5: the deletion still converges.
const (
	step2For   = 60 * time.Second
	step2Least = 10 * time.Second
)

// step2Context is step 2's context, or nil when step 2 is skipped.
func step2Context(ctx context.Context) (context.Context, context.CancelFunc) {
	end := time.Now().Add(step2For)
	if d, ok := ctx.Deadline(); ok {
		if time.Until(d) < step2Least {
			return nil, nil
		}
		if d.Before(end) {
			end = d
		}
	}
	return context.WithDeadline(ctx, end)
}

// finishDelete completes step 1 (completeMark) and runs steps 2–5 after the
// marking flush. It returns nil once the vault is gone (or another writer
// took it, ErrSplitBrain). Without the host's mark it locks the vault,
// reports `locked` and returns ErrNotMarked; after a step 4 that failed
// for 60 s it returns that error without reporting. After a panic, a
// deletion whose header mark was stored still finishes, without its
// notices (drainOutbox sends nothing after a panic): the host's mark is
// made if it is missing, the mailbox deleted, the store erased and
// `deleted` reported; the erase stores nothing. That is best effort: the
// process may end first (OnPanic), and the next unlock's finishMarked then
// completes it. A deletion whose mark was not made reports nothing (no
// `locked`).
func (m *Manager) finishDelete(ctx context.Context) error {
	if err := m.completeMark(ctx); err != nil {
		if errors.Is(err, ErrSplitBrain) {
			return err // zeroized by the conflicting write
		}
		vid := m.st.VaultID
		m.zeroize()
		if !m.Panicked() { // a panic's end is an error, never a lock (the process says so)
			m.report("locked", vid, m.opt.Release.PCR0)
		}
		return err
	}
	// Step 1 (the header's mark and the host's) committed the deletion,
	// so everything queued goes out now, also what a state write that
	// failed left unstored (queue): the vault is erased after step 2 and
	// the deletion revokes every token it issued, so no stored state is
	// left for those entries to contradict, and among them may be the
	// hs.fin or reconnect hs.init without which a peer cannot open a
	// deletion notice sealed in the new epoch.
	m.unstored = nil
	if m.relay != nil {
		if sctx, cancel := step2Context(ctx); sctx != nil {
			m.deleteMailbox(sctx)
			m.drainOutbox(sctx)
			m.deliverOwed(sctx) // §7.5: the notices that did not fit, from memory
			cancel()
		}
	}
	vid, guid := m.st.VaultID, m.st.UserGUID
	releases := []string{}
	if mv := m.st.ReleaseMove; mv != nil {
		releases = append(releases, mv.To, mv.From)
	}
	if m.st.SealedRelease != "" {
		releases = append(releases, m.st.SealedRelease)
	}
	own := m.hdr.SealedRelease
	stateVer, headerVer := m.stateVer, m.headerVer
	// §12.5 step 3 (0.32.0): the store key and recorded version of every
	// attachment object, taken before the keys go (no key material).
	atts := m.attObjects()
	m.zeroize()
	// A write of the runner already under way lands before the erase (it
	// cannot land after it, nor after the parent's sweep saw the prefix
	// empty); none starts once the vault is locked.
	m.attWaitWrites(attWriteWait)
	// Step 4: the attachment objects first, each at its recorded version,
	// then the state and the headers. What an erase without the index
	// misses, the parent sweeps after `deleted` (P15). Every delete is
	// idempotent, so a store error repeats the whole step (0.51.0: for up
	// to 60 s; then the member API's resume finishes it).
	r := m.deleteRetry()
	err := retryFor(ctx, r.Erase, r.First, r.Cap, func(ctx context.Context) error {
		for _, o := range atts {
			if err := deleteStored(ctx, m.opt.Store, o.Key, o.Ver); err != nil {
				return err
			}
		}
		return EraseStored(ctx, m.opt.Store, vid, guid, releases, own, stateVer, headerVer)
	})
	if err != nil {
		return err
	}
	m.report("deleted", vid, m.opt.Release.PCR0)
	return nil
}

// finishMarked handles a stored state that records Deleting, found by an
// unlock or a recovery's open (0.51.0, §12.5 "A state that records
// deleting never runs"): the vault is not started. Step 1 is completed
// (the header records Deleting, then the host's mark) and steps 2 to 5 run
// with the keys the state holds, so the notices and the mailbox deletion
// still happen. Nothing reports `unlocked`; the caller answers as for a
// missing vault. The manager is locked afterwards.
func (m *Manager) finishMarked(ctx context.Context) {
	m.beginDelete("", m.now())
	m.deletePending = false
	if err := m.loadKeys(); err == nil && m.opt.Relay != nil {
		m.relay = m.track(m.opt.Relay(m.st.Relay.URL, m.keys.relay))
	}
	_ = m.finishDelete(ctx)
	if !m.locked {
		m.zeroize()
	}
}

// deleteMailbox deletes the vault's relay mailbox (step 2), once; the
// request is idempotent at the relay, so a convergence run (finishMarked)
// may repeat it. The relay deletes with it every mailbox rotated into it
// that is still in its grace (RELAY-PROTOCOL §6.10). After a relay key
// rotation the vault also deletes the others itself, best effort, within
// othersDeleteFor in all so the drain's notices keep their time: a pending
// key's mailbox first, with the client's retries for at most
// pendingDeleteFor of that time (if its rotate landed
// and the second write did not, it is the live successor, which no
// cascade reaches), then each old one with its own key, one attempt each
// (against a relay that does not cascade; one past the vault's stop may
// still be at the relay until its grace ends, holding its open tokens and
// claims). A queued revocation or claim deletion is done once every
// mailbox it would go to (outboxMailboxes) is deleted: they concerned
// those mailboxes, which no longer exist. One for an old mailbox whose
// deletion failed or was cut off stays queued, as all do when the current
// one's fails (the pending mailbox is still asked then, the old ones are
// not); one for an old mailbox past the vault's stop is done
// whatever its deletion's answer, since the drain sends nothing for it.
func (m *Manager) deleteMailbox(ctx context.Context) {
	if m.holdForMark() {
		return
	}
	// Relayclient's retries (withRetries), with the lock held: the call goes
	// to the vault's own relay, step 2's bound (step2For) caps it, and the
	// vault locks once this ends, so no idle lock waits behind it; the
	// current mailbox is the one that matters most.
	curErr := m.relay.DeleteMailbox(withRetries(ctx))
	now := m.now()
	gone := map[string]bool{m.st.Relay.Mailbox: true}
	if m.relayRotation() && m.keys != nil {
		bounds := m.deleteRetry()
		octx, cancel := context.WithTimeout(ctx, bounds.Others)
		defer cancel()
		// The pending mailbox (a rotation's successor whose second write
		// never landed) is asked whatever became of the current one's
		// deletion: it may be live at the relay, and nothing else ends it.
		// A mailbox never made answers 204 too. Its retries get at most
		// pendingDeleteFor of the bound, so each old mailbox keeps its attempt.
		if m.keys.pendingRelay != nil {
			if r := m.pendingRelayClient(); r != nil {
				pctx, pcancel := context.WithTimeout(octx, bounds.Pending)
				_ = r.DeleteMailbox(withRetries(pctx))
				pcancel()
			}
		}
		if curErr != nil {
			return // the revocations and claim deletions remain the fallback
		}
		for i := range m.st.Relay.Old {
			if octx.Err() != nil {
				break // cut off: the rest stay queued
			}
			if i >= len(m.keys.oldRelay) {
				continue
			}
			r := m.oldRelayClient(i)
			if r == nil {
				continue
			}
			// Our relay answers 204 for a mailbox already gone;
			// mailbox_unknown is tolerated from one that does not.
			if err := r.DeleteMailbox(octx); err == nil || RelayCode(err) == CodeMailboxUnknown { // one attempt each
				gone[m.st.Relay.Old[i].Mailbox] = true
			}
		}
	}
	if curErr != nil {
		return // the revocations and claim deletions remain the fallback
	}
	for _, e := range m.st.Outbox {
		if e.Op != OpRevoke && e.Op != OpDeleteClaim && e.Op != OpDeletePairCode {
			continue
		}
		done := true
		for _, mb := range m.outboxMailboxes(e, now) {
			done = done && gone[mb]
		}
		if done {
			e.Done = true
		}
	}
	m.dirty = true
}

// outboxMailboxes are the vault's own mailboxes a queued revocation or
// claim deletion goes to, as the drain routes it (revoke, claimRelay): a
// claim's to the mailbox that put it, a token's jti to the one that issued
// it, a sender's key to the current one and every old one in its grace;
// an old mailbox only while in its grace (none at all when that one's
// grace is over: the entry sends nothing). m.mu is held.
func (m *Manager) outboxMailboxes(e *OutboxEntry, now time.Time) []string {
	cur := m.st.Relay.Mailbox
	if !m.relayRotation() {
		return []string{cur}
	}
	old := func(mb string) []string {
		if mb == "" || mb == cur {
			return []string{cur}
		}
		for i := range m.st.Relay.Old {
			if m.st.Relay.Old[i].Mailbox == mb && m.oldInGrace(i, now) {
				return []string{mb}
			}
		}
		return nil
	}
	switch {
	case e.Op == OpDeleteClaim || e.Op == OpDeletePairCode:
		return old(e.ByMailbox)
	case e.Kind == "jti":
		out := []string{cur}
		for _, t := range m.st.Issued {
			if t.JTI == e.Value && t.Iss != "" && t.Iss != cur {
				out = old(t.Iss)
			}
		}
		return out
	case e.Kind == "sub":
		out := []string{cur}
		for i := range m.st.Relay.Old {
			if m.oldInGrace(i, now) {
				out = append(out, m.st.Relay.Old[i].Mailbox)
			}
		}
		return out
	}
	return []string{cur}
}

// UserIndexHash is the store key component of a member's index object
// (§11.5): hex SHA-256("vettid/vms/2/user" || 0x00 || user_guid).
func UserIndexHash(userGUID string) string {
	h := sha256.Sum256([]byte("vettid/vms/2/user\x00" + userGUID))
	return hex.EncodeToString(h[:])
}

// EraseStored is step 4: it deletes the vault's state, the headers of the
// given releases (own last) and the member index if it still names this
// vault. Versions from a running vault make the deletes conditional on
// them; a missing object counts as deleted. It is idempotent.
func EraseStored(ctx context.Context, st store.Store, vaultID, userGUID string, releases []string, own string,
	stateVer, headerVer store.Version) error {
	del := func(key string, ver store.Version) error {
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
			// Written since: delete what is there now (a deletion wins).
			_, v, gerr := st.Get(ctx, key)
			if errors.Is(gerr, store.ErrNotFound) {
				return nil
			}
			if gerr != nil {
				return gerr
			}
			return st.Delete(ctx, key, v)
		}
		return err
	}
	if err := del(store.StateKey(vaultID), stateVer); err != nil {
		return err
	}
	seen := map[string]bool{own: true}
	for _, r := range releases {
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		if err := del(store.HeaderKey(vaultID, r), ""); err != nil {
			return err
		}
	}
	if own != "" {
		if err := del(store.HeaderKey(vaultID, own), headerVer); err != nil {
			return err
		}
	}
	if userGUID != "" {
		k := store.UserKey(UserIndexHash(userGUID))
		if b, v, err := st.Get(ctx, k); err == nil && string(b) == vaultID {
			if err := del(k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// ErrDeleted reports a vault whose header records a deletion: it was
// finished instead of opened.
var ErrDeleted = errors.New("vault: deleted")

// Outcomes of ResumeDelete (0.51.0, §12.5 "Without the app: the resume"),
// for the enclave's log. Only ResumeFinished and ResumeErased are
// reported `deleted`.
const (
	// ResumeFinished: the release's own header records Deleting; step 4
	// ran as for a header that records it.
	ResumeFinished = "finished"
	// ResumeErased: neither that header nor the state exists; the member
	// index was erased if it still named the vault (an erase that ran and
	// was not reported).
	ResumeErased = "erased"
	// ResumeLive: the header records no deletion. Nothing is touched.
	ResumeLive = "live"
	// ResumeState: no header for this release but a state object (the
	// vault may live under another release). Nothing is touched.
	ResumeState = "state"
	// ResumeUnreadable: the header (or whether one exists) could not be
	// read. Nothing is touched.
	ResumeUnreadable = "unreadable"
	// ResumeFailed: an erase that a resume may do failed; the next resume
	// tries again. Not reported.
	ResumeFailed = "erase_failed"
)

// ResumeDelete is the enclave's side of the queue operation delete_resume
// (0.51.0, §12.5, VAULT-HOST-PROTOCOL §6.1) for a vault that does not run
// on the instance (the caller checks that first). It decides from what it
// can read alone: the message is not an authority to delete (P20). It
// erases only a vault whose header sealed to release, unsealed here,
// records Deleting (a deletion the vault itself authorised and began), or
// whose header and state are both gone. userGUID is the queue message's,
// used only where there is no header to name the member, and then only
// for an index object that names this vault. The caller reports `deleted`
// for ResumeFinished and ResumeErased.
func ResumeDelete(ctx context.Context, st store.Store, s Sealer, release, vaultID, userGUID string) string {
	hkey, skey := store.HeaderKey(vaultID, release), store.StateKey(vaultID)
	if !store.ValidKey(hkey) || !store.ValidKey(skey) {
		return ResumeUnreadable
	}
	blob, _, err := st.Get(ctx, hkey)
	if errors.Is(err, store.ErrNotFound) {
		switch _, _, serr := st.Get(ctx, skey); {
		case serr == nil:
			return ResumeState
		case !errors.Is(serr, store.ErrNotFound):
			return ResumeUnreadable
		}
		if eraseIndex(ctx, st, vaultID, userGUID) != nil {
			return ResumeFailed
		}
		return ResumeErased
	}
	if err != nil {
		return ResumeUnreadable
	}
	h, err := PeekHeader(ctx, s, blob, vaultID, release)
	if err != nil {
		return ResumeUnreadable
	}
	if !h.Deleting {
		return ResumeLive
	}
	// As an unlock that finds the marker does (DEK-less: its own release's
	// header, last; the parent sweeps the attachment objects after
	// `deleted`, P15).
	if EraseStored(ctx, st, vaultID, h.UserGUID, nil, release, "", "") != nil {
		return ResumeFailed
	}
	return ResumeFinished
}

// eraseIndex deletes the member index object of userGUID if it names
// vaultID; a missing object counts as deleted.
func eraseIndex(ctx context.Context, st store.Store, vaultID, userGUID string) error {
	if userGUID == "" {
		return nil
	}
	k := store.UserKey(UserIndexHash(userGUID))
	if !store.ValidKey(k) {
		return nil
	}
	b, v, err := st.Get(ctx, k)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if string(b) != vaultID {
		return nil
	}
	if err := st.Delete(ctx, k, v); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err // a conflict: written since; the next resume reads it again
	}
	return nil
}
