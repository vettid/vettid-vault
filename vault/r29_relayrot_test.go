package vault

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// R29RP_RELAYROT (#9441 plan item 10): the random pair with relay-key
// rotation on in both vaults (Options.RelayKeyRotation; relay_follow
// stands in by followAll, as the switch-on is not made) and a relay that
// rotates (RELAY-PROTOCOL §6.7): one queue per mailbox; a rotate makes the
// successor and ends the old mailbox's grace 14 days later; a mailbox past
// its grace, or deleted, is gone (mailbox_unknown to its collects and to
// deposits) and leaves a tombstone (RELAY-PROTOCOL §6.10: a mailbox made again at its id
// refuses tokens with iat before its removal plus 90 s); revocations are
// the issuing mailbox's. Each side collects through its vault's own Step
// (beforeCollect, the rotation collector over the current mailbox and the
// old ones still collected, ProcessBatch), so RK14's collects are the
// vault's, not the harness's.

// rrGrace is the relay's rotation grace (RELAY-PROTOCOL §6.7: exactly 14
// days for a relay that serves VettID vaults).
const rrGrace = 14 * 24 * time.Hour

// rrTombstone is RELAY-PROTOCOL §6.10's 90 seconds after a removal before which a mailbox
// made again refuses a token's iat.
const rrTombstone = 90 * time.Second

// rrMailbox is one mailbox of the relay.
type rrMailbox struct {
	side      int
	pub       ed25519.PublicKey
	removeAt  time.Time // the end of its grace after a rotate away from it (zero: none)
	removed   bool
	notBefore time.Time // a tombstone's bound, for a mailbox made again at the id
	deny      []string  // "jti:<jti>", "sub:<sub>" (RELAY-PROTOCOL §5.5)
	succ      string    // the successor its last rotate made (RELAY-PROTOCOL §6.7: deleting it ends this one's grace too)
}

// rrState is the relay of a R29RP_RELAYROT run.
type rrState struct {
	mu sync.Mutex
	mb map[string]*rrMailbox
	// max and lease are the collect being made: its batch size, and
	// whether it leaves its batch unacked (delivered again later).
	max   int
	lease bool
	// what the run did, for the summary and the oracles
	rotates, removals, collects, unknown int
	removedNotes                         map[string]bool // a copy dropped with a removed mailbox
	// depSigner is the key of the deposit being made (its X-VettID-Key),
	// for RELAY-PROTOCOL §5.3 step 7 in check.
	depSigner ed25519.PublicKey
	// signers[s] are the keys side s's recorded deposits were made with,
	// in the order of its stub's deposits (the collect's sender).
	signers [2][]ed25519.PublicKey
}

func newRRState() *rrState {
	return &rrState{mb: map[string]*rrMailbox{}, removedNotes: map[string]bool{}}
}

// rrTotals sums what the mode did over a search (the summary).
var rrTotals struct {
	rotates, rotRuns, removals, unknown int
	sigInvalid, sigRuns                 int // RELAY-PROTOCOL §5.3 step 7 refusals: none expected (the vault deposits with the key its token names)
}

// live is the live mailbox mb at now, or nil when it is unknown or gone:
// removed, or past the end of its grace (the relay removes it then,
// RELAY-PROTOCOL §6.7, whether or not rrExpire has swept it yet). Every
// request to a mailbox (deposit, collect, rotate, revoke) judges by it.
func (r *rrState) live(mb string, now time.Time) *rrMailbox {
	x := r.mb[mb]
	if x == nil || x.removed || !x.removeAt.IsZero() && !now.Before(x.removeAt) {
		return nil
	}
	return x
}

// make registers mb for side s: afresh (true) when unknown or gone, a gone
// one's tombstone kept.
func (r *rrState) make(mb string, side int, pub ed25519.PublicKey, now time.Time) bool {
	x := r.mb[mb]
	if x != nil && !x.removed {
		return false
	}
	nx := &rrMailbox{side: side, pub: pub}
	if x != nil {
		nx.notBefore = x.notBefore
	}
	r.mb[mb] = nx
	return true
}

// remove ends mailbox mb at now (its grace's end, or a deletion): gone, a
// tombstone left.
func (r *rrState) remove(mb string, at time.Time) {
	x := r.mb[mb]
	if x == nil || x.removed {
		return
	}
	x.removed, x.notBefore = true, at.Add(rrTombstone)
	r.removals++
}

var errRRUnknown = &relayclient.Error{Status: 404, Code: CodeMailboxUnknown}

// rrRelay is the relay as one of side s's relay keys sees it. Deposits are
// recorded in the side's stub (pull reads them there, as in every mode);
// tokens are minted by the key's own.
type rrRelay struct {
	*stubRelay
	key  ed25519.PrivateKey
	side int
	w    *rpWorld
}

var _ RelayRotator = (*rrRelay)(nil)

func (r *rrRelay) mailbox() string { return relayauth.MailboxID(pubOf(r.key)) }

func (r *rrRelay) Register(ctx context.Context) (Limits, error) {
	l, _, err := r.RegisterCreated(ctx)
	return l, err
}

func (r *rrRelay) RegisterCreated(ctx context.Context) (Limits, bool, error) {
	r.w.rrExpire() // a mailbox past its grace is removed first, leaving its tombstone
	rr := r.w.rr
	rr.mu.Lock()
	created := rr.make(r.mailbox(), r.side, pubOf(r.key), r.w.f.clk)
	rr.mu.Unlock()
	l, err := r.stubRelay.Register(ctx)
	return l, created, err
}

func (r *rrRelay) Rotate(_ context.Context, newKey ed25519.PrivateKey) (RotateAnswer, error) {
	rr := r.w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	now := r.w.f.clk
	old := rr.live(r.mailbox(), now)
	if old == nil {
		return RotateAnswer{}, errRRUnknown
	}
	nw := relayauth.MailboxID(pubOf(newKey))
	rr.make(nw, r.side, pubOf(newKey), now)
	old.succ = nw
	// The old mailbox's deletion time is never moved later (RELAY-PROTOCOL §6.7).
	if end := now.Add(rrGrace); old.removeAt.IsZero() || end.Before(old.removeAt) {
		old.removeAt = end
	}
	rr.rotates++
	r.w.logf("relay: %d rotates %s > %s (grace to %s)", r.side, short(r.mailbox()), short(nw), old.removeAt.Format("01-02 15:04"))
	// RELAY-PROTOCOL 0.13.0 §6.7: the successor's tombstone bound, if any.
	return RotateAnswer{Mailbox: nw, TokensNotBefore: rr.mb[nw].notBefore}, nil
}

// Deposit is the side stub's (judged by check, recorded for pull), with the
// key it was made with recorded beside it.
func (r *rrRelay) Deposit(ctx context.Context, url, mailbox, token string, payload []byte) (string, error) {
	r.w.rr.mu.Lock()
	r.w.rr.depSigner = pubOf(r.key)
	r.w.rr.mu.Unlock()
	r.stubRelay.mu.Lock()
	n := len(r.stubRelay.deposits)
	r.stubRelay.mu.Unlock()
	id, err := r.stubRelay.Deposit(ctx, url, mailbox, token, payload)
	r.stubRelay.mu.Lock()
	grew := len(r.stubRelay.deposits) > n
	r.stubRelay.mu.Unlock()
	if grew {
		rr := r.w.rr
		rr.mu.Lock()
		rr.signers[r.side] = append(rr.signers[r.side], pubOf(r.key))
		rr.mu.Unlock()
	}
	rr := r.w.rr
	rr.mu.Lock()
	rr.depSigner = nil
	rr.mu.Unlock()
	return id, err
}

func (r *rrRelay) Collector(context.Context, bool) (Collector, error) {
	return &rrCollector{w: r.w, mb: r.mailbox()}, nil
}

func (r *rrRelay) Revoke(_ context.Context, kind, value string) error {
	rr := r.w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	x := rr.live(r.mailbox(), r.w.f.clk)
	if x == nil {
		return errRRUnknown
	}
	x.deny = append(x.deny, kind+":"+value)
	return nil
}

func (r *rrRelay) DeleteMailbox(context.Context) error {
	// A mailbox past its grace that rrExpire has not swept yet was removed
	// at its grace's end, its queue dropped then (TTL drops as there):
	// swept first, so the deletion finds it gone.
	r.w.rrExpire()
	rr := r.w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	// Deleting a mailbox also deletes each earlier one whose grace runs
	// toward it (RELAY-PROTOCOL §6.7: "Deleting the successor also deletes
	// an old mailbox still in its grace period").
	gone := map[string]bool{r.mailbox(): true}
	for more := true; more; {
		more = false
		for _, mb := range slices.Sorted(maps.Keys(rr.mb)) {
			if x := rr.mb[mb]; !gone[mb] && x.succ != "" && gone[x.succ] && rr.live(mb, r.w.f.clk) != nil {
				gone[mb], more = true, true
			}
		}
	}
	for _, mb := range slices.Sorted(maps.Keys(gone)) {
		x := rr.mb[mb]
		if x == nil || x.removed {
			continue
		}
		rr.remove(mb, r.w.f.clk)
		r.w.rrDrop(mb, x, r.w.f.clk) // what waits in it goes with it: a mailbox made again at the id starts empty
		r.w.logf("relay: %s deleted", short(mb))
	}
	return nil
}

func (r *rrRelay) WithKey(k ed25519.PrivateKey) Relay {
	return &rrRelay{stubRelay: r.stubRelay, key: k, side: r.side, w: r.w}
}

func (r *rrRelay) client() *relayclient.Client {
	c := relayclient.New(r.base, r.key)
	c.Now = func() time.Time { return r.w.f.clk }
	return c
}

func (r *rrRelay) MintToken(sub ed25519.PublicKey, ttl time.Duration, jti string, q *relayauth.Quota, ownerDevice bool) (string, error) {
	return r.client().MintToken(relayauth.EncodeKey(sub), r.base, relayclient.TokenOptions{TTL: ttl, JTI: jti, Quota: q, OwnerDevice: ownerDevice})
}

func (r *rrRelay) MintOpenToken(ttl time.Duration, jti string) (string, error) {
	return r.client().MintOpenToken(r.base, ttl, jti)
}

// rrCollector collects one mailbox: up to the collect's max of what waits
// in it, in deposit order; an ack removes a message unless the collect
// leases its batch.
type rrCollector struct {
	w  *rpWorld
	mb string
	// start, short: its last collect, as a long-poll's (0.100.6 §12.2).
	start time.Time
	short bool
}

func (c *rrCollector) lastCollect() (time.Time, bool) { return c.start, c.short }

func (c *rrCollector) Next(context.Context) ([]Message, error) {
	rr := c.w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	x := rr.live(c.mb, c.w.f.clk)
	if x == nil {
		rr.unknown++
		return nil, errRRUnknown
	}
	rr.collects++
	c.start, c.short = c.w.f.clk, false
	var out []Message
	for _, m := range c.w.q[x.side] {
		if m.mb == c.mb && len(out) < max(rr.max, 1) {
			out = append(out, m.m)
		}
	}
	c.short = len(out) < max(rr.max, 1) // everything queued fit under the limit used
	return out, nil
}

func (c *rrCollector) Ack(_ context.Context, id string) error {
	rr := c.w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if rr.lease {
		return nil
	}
	x := rr.live(c.mb, c.w.f.clk)
	if x == nil {
		return errRRUnknown
	}
	q := c.w.q[x.side][:0]
	for _, m := range c.w.q[x.side] {
		if !(m.mb == c.mb && m.m.MsgID == id) {
			q = append(q, m)
		}
	}
	c.w.q[x.side] = q
	return nil
}

func (c *rrCollector) Close() error { return nil }

// rrSetup turns the mode on after the pair is connected: each side's
// vault gets the rotation switch and a relay of the shared state, and is
// opened again with them; its mailbox is the relay's first.
func (w *rpWorld) rrSetup() {
	w.rr = newRRState()
	for s := 0; s < 2; s++ {
		d := w.f.d[s]
		side := s
		w.rr.mb[w.mbox[s]] = &rrMailbox{side: s, pub: w.pub[s]}
		o := &d.fixture.opts
		o.RelayKeyRotation, o.RelayKeyRotationUnfinished = true, true
		o.PollWait = time.Millisecond // the rotation collector's idle round (no current mailbox) does not wait
		shared := d.relay
		o.Relay = func(base string, key ed25519.PrivateKey) Relay {
			d.fixture.relay = shared // pull reads the side's deposits here
			return &rrRelay{stubRelay: shared, key: key, side: side, w: w}
		}
		if err := d.m.Lock(context.Background()); err != nil {
			w.t.Fatalf("side %d: lock: %v", s, err)
		}
		w.open(s)
		// The relay of the shared state numbers its own msg_ids: the
		// mailbox's record (RK14 step 1) begins with it, not with the
		// pairing's stand-in ids.
		d.withLock(func(m *Manager) { m.st.Relay.Collect = MailboxCollect{} })
	}
}

// rrCheck is check's judgement of side s's deposit to mailbox under this
// mode: a mailbox of the pair's vaults that is gone answers mailbox_unknown
// (another, an app's, is not judged); a token is
// judged by the key of the mailbox it is deposited to (one of another of
// the peer's mailboxes is refused), with that mailbox's denylist and a
// tombstone's bound. It returns the mailbox's key, or nil when the deposit
// is not to the peer (not judged here), and the refusal.
func (w *rpWorld) rrCheck(s int, mailbox, token string) (ed25519.PublicKey, error) {
	rr := w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	if rr.mb[mailbox] == nil {
		return nil, nil // not a mailbox of the pair's vaults (their apps'): not judged here, as in every mode
	}
	x := rr.live(mailbox, w.f.clk) // past its grace too: accepting it would drop it unseen at the sweep
	if x == nil {
		w.refused[CodeMailboxUnknown]++
		w.logf("relay: %d's deposit to %s refused %s", s, short(mailbox), CodeMailboxUnknown)
		return nil, errRRUnknown
	}
	if x.side == s {
		return nil, nil
	}
	c, err := relayauth.ParseToken(token, x.pub)
	if err != nil {
		for mb, y := range rr.mb {
			if mb != mailbox && y.side == x.side {
				if _, err := relayauth.ParseToken(token, y.pub); err == nil {
					w.refused["token_invalid"]++
					w.logf("relay: %d's deposit to %s refused: a token of %s", s, short(mailbox), short(mb))
					return nil, &relayclient.Error{Status: 401, Code: "token_invalid"}
				}
			}
		}
		return x.pub, nil // not a token this relay judges (an open token, a placeholder)
	}
	for _, d := range x.deny {
		if d == "jti:"+c.Jti || d == "sub:"+c.Sub {
			w.refused[CodeTokenRevoked]++
			return nil, &relayclient.Error{Status: 403, Code: CodeTokenRevoked}
		}
	}
	if !x.notBefore.IsZero() && c.Iat.Before(x.notBefore) {
		w.refused[CodeTokenRevoked]++
		w.logf("relay: %d's deposit to %s refused %s (tombstone)", s, short(mailbox), CodeTokenRevoked)
		return nil, &relayclient.Error{Status: 403, Code: CodeTokenRevoked}
	}
	return x.pub, nil
}

// rrExpire ends each mailbox whose grace is over, dropping what waits in
// it (counted: a note dropped so is lost unless delivered another way).
// The queue is judged at the grace's end; the tombstone's bound runs from
// the sweep's time, as the relay's sweep sets it (its now, never before
// the grace's end: such a mailbox is skipped here).
func (w *rpWorld) rrExpire() {
	rr := w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	for _, mb := range slices.Sorted(maps.Keys(rr.mb)) { // in one order: a run replays from its seed
		x := rr.mb[mb]
		if x.removed || x.removeAt.IsZero() || w.f.clk.Before(x.removeAt) {
			continue
		}
		rr.remove(mb, w.f.clk)
		w.rrDrop(mb, x, x.removeAt)
		w.logf("relay: %s removed (its grace over)", short(mb))
	}
}

// rrDrop drops what waits in mailbox mb, removed at at (its grace's end or
// a deletion; rr.mu held): a copy whose T, as the relay recorded it at the
// deposit, ended by then is a TTL drop, any other a loss (counted: a note
// dropped so is lost unless delivered another way).
func (w *rpWorld) rrDrop(mb string, x *rrMailbox, at time.Time) {
	rr := w.rr
	kept := w.q[x.side][:0]
	for _, m := range w.q[x.side] {
		if m.mb != mb {
			kept = append(kept, m)
			continue
		}
		if !at.Before(m.exp) {
			// Its T, as the relay recorded it at the deposit, ended no
			// later than the removal (a tie included): dropped at T, as
			// expire would drop it, so booked as a TTL drop (the lead's
			// yes, #9441). With any of its T left it is a loss below.
			w.expired++
			if m.note != "" {
				w.ttlNote[m.note] = true
				w.ttlAt[m.note] = append(w.ttlAt[m.note], rpDropped{mb: m.mb, id: m.m.MsgID, cause: "removed", at: w.f.clk})
			}
			if m.typ == peerwire.TypeRelayMailboxClosed {
				w.tellDropped[x.side] = append(w.tellDropped[x.side], m.at)
			}
			d := fmt.Sprintf("%s %s from %d (deposited %s) dropped at T", m.m.MsgID, m.typ, m.from, m.at.Format("01-02 15:04"))
			w.drops = append(w.drops, w.f.clk.Format("01-02 15:04 ")+d)
			w.logf("relay: %s (its mailbox gone too)", d)
			continue
		}
		if m.note != "" {
			rr.removedNotes[m.note] = true
		}
		w.logf("relay: %s %s from %d dropped with %s", m.m.MsgID, m.typ, m.from, short(mb))
	}
	w.q[x.side] = kept
}

// rrRemovedNote reports whether a copy of note id was dropped with a
// mailbox removed before its T ran out (the note oracle's log of a loss);
// false outside this mode.
func (w *rpWorld) rrRemovedNote(id string) bool {
	if w.rr == nil {
		return false
	}
	w.rr.mu.Lock()
	defer w.rr.mu.Unlock()
	return w.rr.removedNotes[id]
}

// rrCollect is collect under this mode: one Step of side s's vault, which
// collects its mailboxes as Run does; a mailbox_unknown is answered as
// Run answers it.
func (w *rpWorld) rrCollect(s, max int, lease bool) {
	w.rr.mu.Lock()
	w.rr.max, w.rr.lease = max, lease
	w.rr.mu.Unlock()
	m := w.f.m(s)
	ctx := context.Background()
	_, err := m.Step(ctx)
	switch {
	case err == nil:
	case errors.Is(err, ErrLocked):
	case RelayCode(err) == CodeMailboxUnknown:
		if err := m.relayMailboxUnknown(ctx); err != nil && !errors.Is(err, ErrLocked) {
			w.logf("side %d: after mailbox_unknown: %v", s, err)
		}
	case RelayCode(err) != "":
		w.logf("side %d: collect: %v", s, err)
	default:
		w.logf("side %d: batch error %v: restart", s, err)
		w.crash(s)
	}
	w.rr.mu.Lock()
	w.rr.lease = false
	w.rr.mu.Unlock()
	w.pullBoth()
}

// rrSigners takes the keys of side s's n deposits pull just took (its
// current key's for any the record lacks).
func (w *rpWorld) rrSigners(s, n int) []ed25519.PublicKey {
	rr := w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	out := rr.signers[s]
	rr.signers[s] = nil
	for len(out) < n {
		out = append(out, pubOf(w.f.m(s).keys.relay))
	}
	return out
}

// rrParse reads a token side o issued, under whichever of its mailboxes'
// keys it verifies, with that mailbox's denylist.
func (w *rpWorld) rrParse(o int, tok string) (relayauth.Claims, []string, error) {
	rr := w.rr
	rr.mu.Lock()
	defer rr.mu.Unlock()
	for _, x := range rr.mb {
		if x.side != o {
			continue
		}
		if c, err := relayauth.ParseToken(tok, x.pub); err == nil {
			return c, append([]string(nil), x.deny...), nil
		}
	}
	return relayauth.Claims{}, nil, errors.New("not side o's")
}

// issuerDenied reports whether side o's own record marks the token jti denied.
func (w *rpWorld) issuerDenied(o int, jti string) bool {
	if w.locked[o] {
		return false
	}
	st := w.f.m(o).st
	if st == nil {
		return false
	}
	for _, t := range st.Issued {
		if t.JTI == jti && t.Denied {
			return true
		}
	}
	return false
}

func short(mb string) string {
	if len(mb) > 6 {
		return mb[:6]
	}
	return mb
}
