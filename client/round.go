package client

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptrace"
	"slices"
	"sync/atomic"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
)

// VAULT-MESSAGING 0.101.17 §8.6 "A refused token is not final while a newer
// one may wait". A token_revoked names a token, not the device: the
// vault's cap (§7.2) can have revoked the held token while a newer one
// already waits in this device's mailbox. So a refusal marks the token and
// opens a round: the device reads its own mailbox, goes on with a newer
// token if one is there, and is refused (ErrRefused, Refused) only when
// none can be waiting.

const (
	// refusedKeep bounds the marks kept (§8.6 step 1, chosen).
	refusedKeep = 16
	// roundBatches bounds the batches one round's read takes (step 2,
	// chosen), and a refused device's reading on past a full batch.
	roundBatches = 4
	// collectMax is the most messages one collect asks for: a batch with
	// that many is full (step 2).
	collectMax = 32
	// DrainAfter is RELAY-PROTOCOL §6.3 "A short batch": a message handed
	// out to a collect whose answer was lost is hidden by its lease
	// (300 s) for up to that long, plus the relay's grace (60 s), the
	// longest long poll (25 s) and a margin. A short batch proves the
	// mailbox read to its end only this long after the device's start and
	// after its last collect that failed, got no answer, or brought a
	// batch that couldn't be stored (§8.6 step 4). It doesn't depend on
	// Config.PollWait.
	DrainAfter = (300 + 60 + 25 + 5) * time.Second
	// roundPause is the least time between two of a round's reads in
	// separate Polls ("a waiting request pauses about a second").
	roundPause = time.Second
)

// ErrRoundOpen: a deposit to the vault's mailbox was refused
// (token_revoked), or waits behind such a refusal, while a newer token may
// still be waiting in this device's mailbox (§8.6). Nothing was delivered.
// It is not terminal: the next Polls read the mailbox and either go on
// with a newer token or make the device refused (ErrRefused). To the
// sender of a message from memory it means the vault could not be reached.
var ErrRoundOpen = errors.New("client: the vault could not be reached (a refused token, reading for a newer one)")

// RefusedMark is a token the vault's mailbox refused (§8.6 step 1): its
// jti and its exp. Kept until the exp and for as long as it is the token
// held.
type RefusedMark struct {
	JTI string    `json:"jti"`
	Exp time.Time `json:"exp"`
}

// tokenClaims are the jti and exp of a token of this device's for its
// vault's mailbox; ok is false when it isn't one (or there's no vault
// record). d.mu is held.
func (d *Device) tokenClaims(tok string) (jti string, exp time.Time, ok bool) {
	v := d.st.Vault
	if v == nil || tok == "" {
		return "", time.Time{}, false
	}
	msg, err := relayauth.VerifyToken(tok, v.RelayPK)
	if err != nil {
		return "", time.Time{}, false
	}
	c, err := relayauth.ParseClaims(msg)
	if err != nil || c.Jti == "" {
		return "", time.Time{}, false
	}
	return c.Jti, c.Exp, true
}

// heldJTI is the jti of the token held for the vault's mailbox ("" with
// none). d.mu is held.
func (d *Device) heldJTI() string {
	if d.st.Vault == nil {
		return ""
	}
	j, _, _ := d.tokenClaims(d.st.Vault.Token)
	return j
}

// markedJTI reports whether a token is marked refused. d.mu is held.
func (d *Device) markedJTI(jti string) bool {
	return jti != "" && slices.ContainsFunc(d.st.RefusedTokens, func(m RefusedMark) bool { return m.JTI == jti })
}

// heldMarked: the token held is marked refused. d.mu is held.
func (d *Device) heldMarked() bool { return d.markedJTI(d.heldJTI()) }

// settledLocked: the device is refused under the token it holds (the
// round settled). d.mu is held.
func (d *Device) settledLocked() bool {
	return d.st.RefusedJTI != "" && d.st.RefusedJTI == d.heldJTI()
}

// inRound: a round is open (the held token is marked, the device isn't
// refused, and no device.unlinked came). d.mu is held.
func (d *Device) inRound() bool {
	return !d.unlinked && d.heldMarked() && !d.settledLocked()
}

// holdsBack: while the held token is marked (or the device refused under
// it) and no device.unlinked came, the vault's rekey hs.init and its
// newest relay.token.refresh request are left unacked and not recorded
// as seen (§8.6): their answer couldn't go out, and the vault doesn't ask
// again. d.mu is held.
func (d *Device) holdsBack() bool { return !d.unlinked && d.heldMarked() }

// markLocked marks a token refused (step 1): kept until its exp and for as
// long as it is the one held; past refusedKeep marks, the one whose token
// ends first goes, never the held one's. d.mu is held.
func (d *Device) markLocked(jti string, exp time.Time) {
	now, held := d.cfg.Now(), d.heldJTI()
	if !d.markedJTI(jti) {
		d.st.RefusedTokens = append(d.st.RefusedTokens, RefusedMark{JTI: jti, Exp: exp})
	}
	d.st.RefusedTokens = slices.DeleteFunc(d.st.RefusedTokens, func(m RefusedMark) bool {
		return m.JTI != held && !now.Before(m.Exp)
	})
	for len(d.st.RefusedTokens) > refusedKeep {
		i := -1
		for j, m := range d.st.RefusedTokens {
			if m.JTI != held && (i < 0 || m.Exp.Before(d.st.RefusedTokens[i].Exp)) {
				i = j
			}
		}
		d.st.RefusedTokens = slices.Delete(d.st.RefusedTokens, i, i+1)
	}
	d.touchLocked()
}

// touchLocked: the round's stored state (marks, the settled refusal, the
// held token) changed. It is saved at the end of the Poll, or at the
// next one's start: a mark made by a send outside a batch in a process
// that ends before then costs one more refused deposit at the next
// start, nothing else. A save already running doesn't count it as saved
// (saveLocked compares stateGen). d.mu is held.
func (d *Device) touchLocked() {
	d.stateGen++
	d.dirty = d.dirty || d.persists()
}

// revokedLocked handles a token_revoked answer to a deposit of kind (an
// OutboxEntry.Kind) made with tok and returns the error for it:
// ErrRefused when the device is refused now, ErrRoundOpen when a round is
// open. d.mu is held.
func (d *Device) revokedLocked(kind, tok string, err error) error {
	jti, exp, ok := d.tokenClaims(tok)
	if !ok || kind == "hs.fin" {
		// A pairing's hs.fin (no device.paired yet, so no standing token
		// of its own can be waiting), or not a token of ours for this
		// vault: refused as before this rule.
		return d.settleLocked(err)
	}
	if jti == d.roundTry || d.unlinked {
		// The round's one more try was refused before it took a deposit:
		// refused at once, without another read (step 3). Or the vault
		// unlinked this device: no token can come.
		d.markLocked(jti, exp)
		return d.settleLocked(err)
	}
	d.markLocked(jti, exp)
	if jti != d.heldJTI() {
		// An older token than the one held: the next deposit takes that.
		return ErrRoundOpen
	}
	if d.refusedErr == nil {
		d.refusedErr = err
	}
	d.roundN = d.collectN // a read counts only from the next collect on
	return ErrRoundOpen
}

// settleLocked makes the device refused under the token it holds (step 3,
// step 4): the member's waiting messages end unsent, except each waiting
// hs.resp and the newest standing token for the vault of each kind (a
// relay.token.issued, and an answer to the vault's relay.token.refresh),
// whose requests are acked already; a token taken later clears the
// refusal, and they go after it. d.mu is held.
func (d *Device) settleLocked(cause error) error {
	if d.refused != nil {
		return d.refused
	}
	if cause == nil {
		cause = d.refusedErr
	}
	if cause == nil {
		cause = &relayclient.Error{Status: 403, Code: "token_revoked"}
	}
	d.refused = fmt.Errorf("%w: %w", ErrRefused, cause)
	if jti, exp, ok := d.tokenClaims(d.st.Vault.Token); ok {
		d.markLocked(jti, exp) // refused under it: marked too
		d.st.RefusedJTI = jti
	}
	d.roundTry = ""
	d.loseOutboxButUpkeep()
	d.touchLocked()
	return d.refused
}

// loseOutboxButUpkeep drops the outbox entries but each hs.resp and the
// newest "token" and "token.re" entry; a dropped hs.fin fails its pairing
// with the refusal. d.mu is held.
func (d *Device) loseOutboxButUpkeep() {
	newest := map[string]uint64{}
	for _, o := range d.st.Outbox {
		if o.Kind == "token" || o.Kind == "token.re" {
			newest[o.Kind] = max(newest[o.Kind], o.seq)
		}
	}
	d.removeOutbox(func(o OutboxEntry) bool {
		switch {
		case o.Kind == "hs.resp":
			return false
		case o.Kind == "token" || o.Kind == "token.re":
			return o.seq != newest[o.Kind]
		case o.Kind == "hs.fin":
			d.finErr = d.refused
		}
		return true
	})
}

// takeTokenLocked decides whether a standing token from the vault is
// taken (§7.2, §8.6 step 3): while the held token is marked, any valid
// token not marked and not expired, also one with an earlier exp;
// otherwise only a later exp. A token taken while a round is open is its
// one more try; one taken while the device is refused clears the
// refusal. After device.unlinked none is taken. d.mu is held.
func (d *Device) takeTokenLocked(tok string, exp time.Time) bool {
	jti, _, ok := d.tokenClaims(tok)
	if !ok || d.markedJTI(jti) || d.unlinked {
		return false
	}
	switch {
	case d.heldMarked():
		if !exp.After(d.cfg.Now()) {
			return false
		}
		if d.inRound() {
			d.roundTry = jti
		}
		d.refused, d.refusedErr, d.st.RefusedJTI = nil, nil, ""
	case !exp.After(d.st.Vault.TokenExp):
		return false
	}
	d.st.Vault.Token, d.st.Vault.TokenExp = tok, exp
	d.touchLocked()
	return true
}

// unlinkedLocked: device.unlinked came (§8.6): a round ends at once, and
// with the held token marked the device is refused; no token is taken
// after it. d.mu is held.
func (d *Device) unlinkedLocked() {
	d.unlinked = true
	if d.heldMarked() && d.refused == nil {
		_ = d.settleLocked(nil)
	}
}

// tookDepositLocked: the relay took a deposit under tok: if it was the
// round's one more try, a later refusal of it starts a round of its own.
// d.mu is held.
func (d *Device) tookDepositLocked(tok string) {
	if d.roundTry != "" {
		if jti, _, ok := d.tokenClaims(tok); ok && jti == d.roundTry {
			d.roundTry = ""
		}
	}
}

// read is one collect of a Poll: its number and the time it started.
type read struct {
	n     uint64
	start time.Time
}

// drainedLocked: a batch from collect r with got messages proves the
// mailbox read to its end (step 4): not full, from a collect that started
// after the refusal and was answered once, and started DrainAfter past the
// device's start and past the end of its last collect that failed, got no
// answer (or was sent more than once) or brought a batch not stored.
// d.mu is held.
func (d *Device) drainedLocked(r read, got int) bool {
	return got < collectMax && r.n > d.roundN &&
		!r.start.Before(d.openedAt.Add(DrainAfter)) &&
		(d.unsureAt.IsZero() || !r.start.Before(d.unsureAt.Add(DrainAfter)))
}

// afterReadLocked is called after each batch a Poll collected (r, got
// messages, reads batches so far in this Poll, this one included): it
// settles the round when the batch proves the mailbox read to its end and
// says whether to read on at once (wait=0), up to roundBatches reads.
// d.mu is held.
func (d *Device) afterReadLocked(r read, got, reads int) bool {
	full := got >= collectMax
	switch {
	case d.unlinked:
		return false
	case d.inRound():
		if d.drainedLocked(r, got) {
			_ = d.settleLocked(nil)
			return false
		}
		return (full || got > 0) && reads < roundBatches
	case d.refused != nil:
		// A refused device whose batch comes back full reads on, so that
		// what is kept doesn't hide a token behind it.
		return full && reads < roundBatches
	}
	return false
}

// collectWait is the wait of a Poll's collect number reads: 0 while a
// round is open and for reading on within a Poll, and the long poll
// otherwise. d.mu is held.
func (d *Device) collectWait(reads int) time.Duration {
	if d.inRound() || reads > 1 {
		return 0
	}
	return d.cfg.PollWait
}

// roundPauseLocked waits out what is left of roundPause since the last
// read of an open round, so that a caller looping on Poll doesn't spin.
// sem is held, d.mu is not.
func (d *Device) roundPauseLocked(ctx context.Context) error {
	d.mu.Lock()
	wait := time.Duration(0)
	if d.inRound() && !d.roundReadAt.IsZero() {
		wait = roundPause - time.Since(d.roundReadAt)
	}
	d.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// collect collects once from the device's own mailbox (the Poll's read
// number reads), numbered, with the wait collectWait gives. A collect that
// failed, or whose request was written more than once (the relay client's
// retry, or net/http's resend on a connection that died: an earlier
// answer may be lost, its messages hidden by their lease), makes short
// batches prove nothing for DrainAfter from its end. sem is held, d.mu is
// not.
func (d *Device) collect(ctx context.Context, reads int) ([]relayclient.Message, read, error) {
	d.mu.Lock()
	wait := d.collectWait(reads)
	d.collectN++
	r := read{n: d.collectN, start: d.cfg.Now()}
	d.mu.Unlock()
	var writes atomic.Int32
	tctx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		WroteRequest: func(httptrace.WroteRequestInfo) { writes.Add(1) },
	})
	msgs, err := d.own.Collect(tctx, wait, collectMax)
	d.mu.Lock()
	if err != nil || writes.Load() > 1 {
		d.unsureAt = d.cfg.Now()
	}
	if wait == 0 {
		d.roundReadAt = time.Now()
	}
	d.mu.Unlock()
	return msgs, r, err
}

// heldReq is a relay.token.refresh request held back (§8.6): its msg_id
// and its inner id (a ULID, whose first 10 characters are its time in
// milliseconds).
type heldReq struct{ msgID, innerID string }

// ulidTime is the time part of a ULID, comparable as a string.
func ulidTime(id string) string { return id[:min(len(id), 10)] }

// holdRefreshLocked records a relay.token.refresh request held back; one
// delivered again is not recorded twice. d.mu is held.
func (d *Device) holdRefreshLocked(msgID, innerID string) {
	if !slices.ContainsFunc(d.heldRefresh, func(h heldReq) bool { return h.msgID == msgID }) {
		d.heldRefresh = append(d.heldRefresh, heldReq{msgID, innerID})
	}
}

// takeHeldRefreshes returns the msg_ids of the vault's relay.token.refresh
// requests held back, also in earlier batches, but the newest (by the
// time in its inner id; of two in the same millisecond, the one seen
// later): those are acked, only the newest stays (§8.6), and is kept across
// batches. d.mu is held.
func (d *Device) takeHeldRefreshes() []string {
	if len(d.heldRefresh) <= 1 {
		return nil
	}
	newest := d.heldRefresh[0]
	for _, h := range d.heldRefresh[1:] {
		if ulidTime(h.innerID) >= ulidTime(newest.innerID) {
			newest = h
		}
	}
	var ack []string
	for _, h := range d.heldRefresh {
		if h != newest {
			ack = append(ack, h.msgID)
		}
	}
	d.heldRefresh = []heldReq{newest}
	return ack
}

// newVaultRecordLocked: a new vault record is set (a pairing, a
// recovery): the round and the refusal of the one it replaces don't
// carry over. d.mu is held.
func (d *Device) newVaultRecordLocked() {
	d.unlinked, d.roundTry, d.refusedErr, d.heldRefresh, d.refused = false, "", nil, nil, nil
	if d.st.RefusedJTI != "" || len(d.st.RefusedTokens) > 0 {
		d.st.RefusedJTI, d.st.RefusedTokens = "", nil
		d.touchLocked() // only then is there anything to save
	}
}

// RoundOpen reports whether a round is open (§8.6): the vault's mailbox
// refused the token held and the device is still reading its own for a
// newer one. Nothing goes to the vault meanwhile; to a member the vault
// is not reachable, not refused.
func (d *Device) RoundOpen() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inRound()
}
