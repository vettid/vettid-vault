package client

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayclient"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// VAULT-MESSAGING 0.101.17 §8.6 "A refused token is not final while a newer
// one may wait" (round.go), against the in-memory relay and vault of
// persist_test.go. pair's device has been running for DrainAfter already;
// fresh sets it back to a start just now.

// fresh makes d a device started just now (§8.6 step 4).
func fresh(d *Device) {
	d.mu.Lock()
	d.openedAt = d.cfg.Now()
	d.mu.Unlock()
}

// elapse moves d's start and its last unsure collect back by dur, as if
// dur had passed.
func elapse(d *Device, dur time.Duration) {
	d.mu.Lock()
	d.openedAt = d.openedAt.Add(-dur)
	if !d.unsureAt.IsZero() {
		d.unsureAt = d.unsureAt.Add(-dur)
	}
	d.mu.Unlock()
}

// revokeHeld makes the relay refuse the token d holds, and returns it.
func revokeHeld(r *fakeRelay, d *Device) string {
	d.mu.Lock()
	tok := d.st.Vault.Token
	d.mu.Unlock()
	revokeTok(r, tok)
	return tok
}

func revokeTok(r *fakeRelay, tok string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revoked == nil {
		r.revoked = map[string]bool{}
	}
	r.revoked[tok] = true
}

// issue deposits relay.token.issued with a new standing token of ttl into
// the device's mailbox and returns the token.
func issue(v *fakeVault, ttl time.Duration) string {
	tok := v.token(ttl)
	v.send("relay.token.issued", strictjson.NewBuilder().String("token", tok).Bytes())
	return tok
}

func held(d *Device) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.st.Vault.Token
}

// deposits counts the deposits tried into the vault's mailbox since
// mark, taken or refused.
func deposits(r *fakeRelay, v *fakeVault, mark int) int {
	n := 0
	for _, e := range r.entries()[mark:] {
		if e == "deposit "+v.mailbox() || e == "refused "+v.mailbox() {
			n++
		}
	}
	return n
}

func send(d *Device) error {
	_, err := d.Send(context.Background(), "vault.status", []byte(`{}`))
	return err
}

// A newer token waiting in the mailbox: the refusal opens a round, the
// next Poll finds the token, and the device goes on with it, not refused.
// The message from memory failed as "not reachable", not as refused.
func TestRoundNewerTokenWaiting(t *testing.T) {
	r, v, d := pair(t)
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) || errors.Is(err, ErrRefused) {
		t.Fatalf("Send: %v, want ErrRoundOpen", err)
	}
	if !d.RoundOpen() || d.Refused() != nil {
		t.Fatal("no round open")
	}
	mark := len(r.entries())
	if err := send(d); !errors.Is(err, ErrRoundOpen) || deposits(r, v, mark) != 0 {
		t.Fatalf("Send in the round: %v, %d deposits", err, deposits(r, v, mark))
	}
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.RoundOpen() || d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the newer token didn't end the round")
	}
	if err := send(d); err != nil || deposits(r, v, mark) != 1 {
		t.Fatalf("Send with the newer token: %v", err)
	}
}

// With Persist, an outbox entry refused goes once more under the newer
// token the round finds, behind the batch that made it (step 3).
func TestRoundOutboxGoesOnceMore(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	fresh(d) // the token comes after the first read
	revokeHeld(r, d)
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !d.RoundOpen() {
		t.Fatal("no round after the hs.resp's refusal")
	}
	tok2 := issue(v, 60*24*time.Hour)
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.RoundOpen() || d.Refused() != nil || held(d) != tok2 {
		t.Fatal("round not ended by the newer token")
	}
	v.process()
	if v.rekeyResps != 1 {
		t.Fatalf("hs.resp not sent once more: %d", v.rekeyResps)
	}
}

// In the first DrainAfter after a start, a short batch proves nothing: the
// round stays open, nothing goes, nothing is lost, the device isn't
// refused; after it the device is refused (step 4).
func TestRoundFirstDrainAfterAStart(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	fresh(d)
	revokeHeld(r, d)
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	mark := len(r.entries())
	for range 2 {
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := deposits(r, v, mark); n != 0 {
		t.Fatalf("%d deposits tried in the round", n)
	}
	if !d.RoundOpen() || d.Refused() != nil || len(d.st.Outbox) != 1 {
		t.Fatalf("settled in the first DrainAfter: open %v, refused %v, outbox %d", d.RoundOpen(), d.Refused(), len(d.st.Outbox))
	}
	elapse(d, DrainAfter)
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll after DrainAfter: %v, want ErrRefused", err)
	}
}

// A collect whose answer was lost can hide a newer token by its lease: for
// DrainAfter after it a short batch proves nothing, and the token, handed
// out again after the lease, ends the round.
func TestRoundLostCollectHidesToken(t *testing.T) {
	r, v, d := pair(t)
	r.mu.Lock()
	r.lease = true
	r.mu.Unlock()
	tok2 := issue(v, 60*24*time.Hour)
	// The collect that took it lost its answer: leased, not seen.
	if _, err := d.own.Collect(context.Background(), 0, collectMax); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.failCollect = true
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err == nil {
		t.Fatal("collect didn't fail")
	}
	r.mu.Lock()
	r.failCollect = false
	r.mu.Unlock()
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !d.RoundOpen() || d.Refused() != nil {
		t.Fatal("settled while a token could be hidden")
	}
	elapse(d, DrainAfter)
	r.mu.Lock()
	r.leased = nil // the lease ended
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.RoundOpen() || d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the token handed out again didn't end the round")
	}
}

// A batch that couldn't be stored isn't acked, and its lease hides it: as
// after a lost collect, a short batch proves nothing for DrainAfter.
func TestRoundBatchNotStored(t *testing.T) {
	r, v, d := pair(t)
	fail := true
	d.cfg.Persist = func([]byte) error {
		if fail {
			return errors.New("disk full")
		}
		return nil
	}
	v.send("test.event", []byte(`{}`))
	if err := d.Poll(context.Background()); err == nil {
		t.Fatal("save didn't fail")
	}
	fail = false
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	for range 2 {
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !d.RoundOpen() || d.Refused() != nil {
		t.Fatal("settled while the batch not stored could hide a token")
	}
	elapse(d, DrainAfter)
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused", err)
	}
}

// Behind a full mailbox: the round reads on at once (wait=0), batch after
// batch, and finds the token behind 40 messages.
func TestRoundReadsOnPastAFullBatch(t *testing.T) {
	r, v, d := pair(t)
	for range 40 {
		v.send("test.event", []byte(`{}`))
	}
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.waits = nil
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.RoundOpen() || d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the token behind a full batch wasn't found")
	}
	r.mu.Lock()
	waits := append([]int(nil), r.waits...)
	r.mu.Unlock()
	if len(waits) != 2 || waits[0] != 0 || waits[1] != 0 {
		t.Fatalf("the round's collects waited %v, want [0 0]", waits)
	}
}

// The batch collected before the refusal proves nothing: only a collect
// started after it does. Here the token arrives while that batch is saved.
func TestRoundCountsOnlyCollectsAfterTheRefusal(t *testing.T) {
	r, v, d := pair(t)
	var tok2 string
	d.cfg.Persist = func([]byte) error {
		if tok2 == "" {
			tok2 = issue(v, 60*24*time.Hour)
		}
		return nil
	}
	revokeHeld(r, d)
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.Refused() != nil || held(d) != tok2 {
		t.Fatal("settled on the batch collected before the refusal")
	}
	v.process()
	if v.rekeyResps != 1 {
		t.Fatal("hs.resp not sent under the newer token")
	}
}

// A new answer to the vault's relay.token.refresh is an outbox kind of its
// own, so a refusal keeps it beside a relay.token.issued.
func TestRefreshAnswerIsItsOwnKind(t *testing.T) {
	if outboxKind("relay.token.refresh", "x") != "token.re" || outboxKind("relay.token.issued", "") != "token" {
		t.Fatal("outbox kinds")
	}
}

// A refused device whose batch comes back full reads on, so that what it
// keeps unacked doesn't hide a token behind it.
func TestRefusedReadsOnPastAFullBatch(t *testing.T) {
	r, v, d := pair(t)
	refuse(t, r, d)
	for range 40 {
		v.send("test.event", []byte(`{}`))
	}
	tok2 := issue(v, 60*24*time.Hour)
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the later token behind a full batch didn't clear the refusal")
	}
}

// A refused device reads on past a full batch at once: the long poll's
// wait only for the first collect of the Poll.
func TestRefusedReadsOnWithoutWaiting(t *testing.T) {
	r, v, d := pair(t)
	refuse(t, r, d)
	for range 40 {
		v.send("test.event", []byte(`{}`))
	}
	r.mu.Lock()
	r.waits = nil
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	waits := append([]int(nil), r.waits...)
	r.mu.Unlock()
	if len(waits) != 2 || waits[0] != 1 || waits[1] != 0 {
		t.Fatalf("waits %v, want [1 0]", waits)
	}
}

// A round reads up to four batches in one Poll: the token behind three
// full ones is found in it.
func TestRoundReadsFourBatches(t *testing.T) {
	r, v, d := pair(t)
	for range 3 * collectMax {
		v.send("test.event", []byte(`{}`))
	}
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.waits = nil
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	n := len(r.waits)
	r.mu.Unlock()
	if held(d) != tok2 || n != 4 {
		t.Fatalf("token found %v after %d collects", held(d) == tok2, n)
	}
}

// No more than four batches in one Poll: the token behind four full ones
// waits for the next Poll.
func TestRoundReadsNoMoreThanFourBatches(t *testing.T) {
	r, v, d := pair(t)
	for range 4 * collectMax {
		v.send("test.event", []byte(`{}`))
	}
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.waits = nil
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	n := len(r.waits)
	r.mu.Unlock()
	if n != 4 || held(d) == tok2 || !d.RoundOpen() {
		t.Fatalf("%d collects, token taken %v", n, held(d) == tok2)
	}
	if err := d.Poll(context.Background()); err != nil || held(d) != tok2 {
		t.Fatalf("the next Poll: %v", err)
	}
}

// A short fourth batch that proves the mailbox read to its end settles
// the round in that Poll.
func TestRoundShortFourthBatchSettles(t *testing.T) {
	r, v, d := pair(t)
	for range 3 * collectMax {
		v.send("test.event", []byte(`{}`))
	}
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused after a short fourth batch", err)
	}
}

// Marks and the held token survive a restart, and a round left open goes
// on after it: nothing is sent under the marked token. A refusal settled
// before the restart holds at once.
func TestRoundSurvivesARestart(t *testing.T) {
	r, v, d := pair(t)
	var saved []byte
	d.cfg.Persist = keep(&saved, nil)
	fresh(d)
	revokeHeld(r, d)
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil || !d.RoundOpen() {
		t.Fatalf("Poll: %v, open %v", err, d.RoundOpen())
	}
	cfg := d.cfg
	d.Close()
	d2, err := Load(cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if !d2.RoundOpen() {
		t.Fatal("the round didn't go on after the restart")
	}
	mark := len(r.entries())
	if err := d2.Poll(context.Background()); err != nil || !d2.RoundOpen() || deposits(r, v, mark) != 0 {
		t.Fatalf("after the restart: %v, open %v, %d deposits", err, d2.RoundOpen(), deposits(r, v, mark))
	}
	elapse(d2, DrainAfter)
	if err := d2.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused", err)
	}
	d2.Close()
	d3, err := Load(cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d3.Close()
	mark = len(r.entries())
	if !errors.Is(d3.Refused(), ErrRefused) || !errors.Is(send(d3), ErrRefused) || deposits(r, v, mark) != 0 {
		t.Fatal("the settled refusal didn't hold after the restart")
	}
	// It keeps collecting; the hs.resp it keeps doesn't go.
	if err := d3.Poll(context.Background()); err != nil || deposits(r, v, mark) != 0 || len(d3.st.Outbox) != 1 {
		t.Fatalf("refused: %v, %d deposits tried, outbox %d", err, deposits(r, v, mark), len(d3.st.Outbox))
	}
}

// A mark, and a settled refusal, are saved before Poll returns: a caller
// that stops right after the Poll (a refused connector) finds them at its
// next start.
func TestRoundSavedBeforePollReturns(t *testing.T) {
	r, v, d := pair(t)
	var saved []byte
	d.cfg.Persist = keep(&saved, nil)
	fresh(d)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	if err := d.Poll(context.Background()); err != nil || !d.RoundOpen() {
		t.Fatalf("Poll: %v, open %v", err, d.RoundOpen())
	}
	cfg := d.cfg
	d2, err := Load(cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	open := d2.RoundOpen()
	d2.Close()
	if !open {
		t.Fatal("the mark wasn't saved by the Poll")
	}
	elapse(d, DrainAfter)
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused", err)
	}
	d3, err := Load(cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d3.Close()
	if !errors.Is(d3.Refused(), ErrRefused) {
		t.Fatal("the settled refusal wasn't saved by the Poll that settled it")
	}
	_ = v
}

// While the held token is marked, or the device refused, the vault's rekey
// hs.init and its newest relay.token.refresh request stay unacked and
// unseen (the others are acked); a later token clears the refusal and both
// are answered.
func TestRoundHoldsBackTheVaultsRequests(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	refuse(t, r, d)
	hsInit := v.startRekey()
	first := v.send("relay.token.refresh", []byte(`{}`))
	last := v.send("relay.token.refresh", []byte(`{}`))
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	pending := strings.Join(r.pending(v.dev.Mailbox), " ")
	if pending != hsInit+" "+last {
		t.Fatalf("unacked: %q, want %q", pending, hsInit+" "+last)
	}
	d.mu.Lock()
	_, seenInit := d.st.Seen[hsInit]
	_, seenLast := d.st.Seen[last]
	d.mu.Unlock()
	if seenInit || seenLast {
		t.Fatal("held-back requests recorded as seen")
	}
	_ = first // acked: not in pending above
	tok2 := issue(v, 60*24*time.Hour)
	for range 2 {
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the later token didn't clear the refusal")
	}
	v.process()
	if v.rekeyResps != 1 || v.receivedTypes == nil || !strings.Contains(strings.Join(v.receivedTypes, " "), "relay.token.refresh") {
		t.Fatalf("not answered after the refusal cleared: %d hs.resp, %v", v.rekeyResps, v.receivedTypes)
	}
}

// Refused, the outbox keeps each hs.resp and the newest token for the
// vault of each kind, in order; the member's messages end unsent.
func TestRefusalKeepsTheUpkeep(t *testing.T) {
	_, _, d := pair(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, k := range []string{"", "token.re", "hs.resp", "token", "refresh", "token.re", "hs.confirm", "token", "hs.resp"} {
		d.queueLocked(OutboxEntry{Kind: k, Payload: []byte(k)})
	}
	// queueLocked keeps one of each token kind already; settle keeps them.
	_ = d.settleLocked(nil)
	if !d.heldMarked() || d.st.RefusedJTI == "" {
		t.Fatal("refused, but the held token not marked")
	}
	var kept []string
	for _, o := range d.st.Outbox {
		kept = append(kept, o.Kind)
	}
	if got := strings.Join(kept, ","); got != "hs.resp,token.re,token,hs.resp" {
		t.Fatalf("kept %q", got)
	}
}

// settle alone keeps the newest of each token kind, whatever the queue
// holds (a state saved before "token.re" may hold two "token" entries).
func TestRefusalKeepsTheNewestTokenOfEachKind(t *testing.T) {
	_, _, d := pair(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, k := range []string{"token", "token.re", "hs.resp", "token", "token.re", ""} {
		d.nextSeq++
		d.st.Outbox = append(d.st.Outbox, OutboxEntry{Kind: k, Payload: []byte{byte(i)}, seq: d.nextSeq})
	}
	_ = d.settleLocked(nil)
	var kept []byte
	for _, o := range d.st.Outbox {
		kept = append(kept, o.Payload[0])
	}
	if string(kept) != string([]byte{2, 3, 4}) {
		t.Fatalf("kept %v, want [2 3 4]", kept)
	}
}

// device.unlinked ends a round at once, also in the first DrainAfter.
func TestRoundEndsAtDeviceUnlinked(t *testing.T) {
	r, v, d := pair(t)
	fresh(d)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	v.send("device.unlinked", []byte(`{}`))
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused (the held token is marked)", err)
	}
	if d.RoundOpen() {
		t.Fatal("round still open after device.unlinked")
	}
	if ev := d.Events(); len(ev) != 1 || ev[0].Type != "device.unlinked" {
		t.Fatal("device.unlinked not handed on")
	}
	d.mu.Lock()
	hb := d.holdsBack()
	d.mu.Unlock()
	if hb {
		t.Fatal("still holding the vault's requests back after device.unlinked")
	}
	mark := len(r.entries())
	if err := send(d); !errors.Is(err, ErrRefused) {
		t.Fatalf("Send after device.unlinked: %v, want ErrRefused", err)
	}
	if deposits(r, v, mark) != 0 {
		t.Fatal("deposited after device.unlinked")
	}
	// No token is taken after it.
	before := held(d)
	issue(v, 60*24*time.Hour)
	_ = d.Poll(context.Background())
	if held(d) != before || d.Refused() == nil {
		t.Fatal("a token was taken after device.unlinked")
	}
}

// device.unlinked first, then a deposit refused under the held token: the
// device is refused at once, not a round.
func TestRoundUnlinkedThenRefused(t *testing.T) {
	r, v, d := pair(t)
	fresh(d)
	v.send("device.unlinked", []byte(`{}`))
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRefused) {
		t.Fatalf("Send: %v, want ErrRefused", err)
	}
	if d.RoundOpen() {
		t.Fatal("a round after device.unlinked")
	}
}

// The round's one more try refused before it took a deposit: refused at
// once, without another read (step 3). After a restart the same token's
// refusal starts a round of its own.
func TestRoundOneMoreTryRefused(t *testing.T) {
	r, v, d := pair(t)
	var saved []byte
	d.cfg.Persist = keep(&saved, nil)
	fresh(d) // a read couldn't settle it: only the try can
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	if err := d.Poll(context.Background()); err != nil || held(d) != tok2 {
		t.Fatalf("Poll: %v", err)
	}
	cfg := d.cfg
	revokeTok(r, tok2)
	if err := send(d); !errors.Is(err, ErrRefused) {
		t.Fatalf("one more try refused: %v, want ErrRefused", err)
	}
	// The same, after a restart: a round of its own.
	d.Close()
	d2, err := Load(cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	fresh(d2)
	if err := send(d2); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("after a restart: %v, want ErrRoundOpen", err)
	}
}

// A token taken after the one more try took a deposit: its later refusal
// starts a round of its own.
func TestRoundTryThatTookADepositStartsARound(t *testing.T) {
	r, v, d := pair(t)
	fresh(d)
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	_ = send(d)
	if err := d.Poll(context.Background()); err != nil || held(d) != tok2 {
		t.Fatal(err)
	}
	if err := send(d); err != nil {
		t.Fatal(err)
	}
	revokeTok(r, tok2)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("%v, want ErrRoundOpen", err)
	}
}

// While the held token is marked the device takes any valid token not
// marked, also one with an earlier exp; otherwise only a later exp
// (§7.2), and never a marked one.
func TestRoundTakesAnEarlierToken(t *testing.T) {
	r, v, d := pair(t)
	early := issue(v, 2*24*time.Hour)
	if err := d.Poll(context.Background()); err != nil || held(d) == early {
		t.Fatalf("an earlier token taken outside a round: %v", err)
	}
	revokeHeld(r, d)
	_ = send(d)
	early2 := v.token(2 * 24 * time.Hour)
	marked := v.token(90 * 24 * time.Hour)
	d.mu.Lock()
	jti, exp, _ := d.tokenClaims(marked)
	d.markLocked(jti, exp)
	d.mu.Unlock()
	// The earlier one first: once it is taken, the marked one, with a
	// later exp, would be taken by §7.2 but for its mark.
	v.send("relay.token.issued", strictjson.NewBuilder().String("token", early2).Bytes())
	v.send("relay.token.issued", strictjson.NewBuilder().String("token", marked).Bytes())
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if held(d) != early2 || d.RoundOpen() {
		t.Fatal("the earlier, unmarked token wasn't taken in the round")
	}
}

// At most refusedKeep marks: past it the one whose token ends first goes,
// never the held one's; a mark past its exp goes, unless it's the held
// one's.
func TestMarksAreBounded(t *testing.T) {
	_, v, d := pair(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	hj, _, _ := d.tokenClaims(d.st.Vault.Token)
	now := d.cfg.Now()
	d.markLocked(hj, now.Add(-time.Hour)) // held, and past its exp
	d.markLocked("old", now.Add(-time.Minute))
	d.markLocked("new", now.Add(time.Minute))
	if len(d.st.RefusedTokens) != 2 || !d.markedJTI(hj) || d.markedJTI("old") {
		t.Fatalf("past its exp: %+v", d.st.RefusedTokens)
	}
	d.st.RefusedTokens = nil
	d.markLocked(hj, now.Add(-time.Hour))
	for i := range refusedKeep {
		d.markLocked("m"+string(rune('a'+i)), now.Add(time.Duration(i+1)*time.Hour))
	}
	if len(d.st.RefusedTokens) != refusedKeep || !d.markedJTI(hj) || d.markedJTI("old") || d.markedJTI("ma") {
		t.Fatalf("marks: %+v", d.st.RefusedTokens)
	}
	_ = v
}

// The vault's answer to a deposit in the round isn't lost: Poll reports no
// error for an open round, and Run doesn't back off.
func TestPollInARoundIsNoError(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	fresh(d)
	revokeHeld(r, d)
	v.startRekey()
	start := time.Now()
	for range 3 {
		if err := d.Poll(context.Background()); err != nil {
			t.Fatalf("Poll in a round: %v", err)
		}
	}
	if !d.RoundOpen() {
		t.Fatal("no round")
	}
	// Two reads of the round in separate Polls, a pause apart.
	if el := time.Since(start); el < 1900*time.Millisecond {
		t.Fatalf("three Polls in a round took %v: no pause", el)
	}
}

var _ = handshake.TypeInit
var _ relayclient.Message

// A collect whose answer is lost after the relay handed out its messages,
// and that the relay client tries again (a 503), gets a short batch
// without an error: the token is hidden by its lease, so that batch
// proves nothing (it was sent twice), and the token, handed out again
// after the lease, ends the round.
func TestRoundAnswerLostToARetry(t *testing.T) {
	testRoundAnswerLost(t, func(r *fakeRelay) { r.loseCollect = 1 })
}

// The same through a connection that dies before the answer: net/http
// (or the relay client) sends the collect again.
func TestRoundAnswerLostToADeadConnection(t *testing.T) {
	testRoundAnswerLost(t, func(r *fakeRelay) { r.dropCollect = 1 })
}

func testRoundAnswerLost(t *testing.T, lose func(*fakeRelay)) {
	r, v, d := pair(t)
	r.mu.Lock()
	r.lease = true
	r.mu.Unlock()
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	tok2 := issue(v, 60*24*time.Hour)
	r.mu.Lock()
	lose(r)
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatalf("Poll: %v", err)
	}
	if !d.RoundOpen() || d.Refused() != nil {
		t.Fatal("settled on a collect whose earlier answer was lost")
	}
	elapse(d, DrainAfter)
	r.mu.Lock()
	r.leased = nil // the lease ended
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d.RoundOpen() || d.Refused() != nil || held(d) != tok2 {
		t.Fatal("the token handed out again didn't end the round")
	}
}

// What counts is when the collect started: one started inside DrainAfter
// after the start and answered after it proves nothing.
func TestRoundCollectStartedInsideDrainAfter(t *testing.T) {
	r, _, d := pair(t)
	var skew atomic.Int64
	d.cfg.Now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	fresh(d)
	revokeHeld(r, d)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.onCollect = func() { skew.Add(int64(DrainAfter + time.Second)) }
	r.mu.Unlock()
	if err := d.Poll(context.Background()); err != nil || !d.RoundOpen() {
		t.Fatalf("Poll: %v, open %v: settled by a collect started inside DrainAfter", err, d.RoundOpen())
	}
	r.mu.Lock()
	r.onCollect = nil
	r.mu.Unlock()
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v, want ErrRefused", err)
	}
}

// While the held token is marked, an expired token isn't taken.
func TestRoundExpiredTokenNotTaken(t *testing.T) {
	r, v, d := pair(t)
	short := v.token(time.Hour)
	d.cfg.Now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	fresh(d)
	revokeHeld(r, d)
	_ = send(d)
	v.send("relay.token.issued", strictjson.NewBuilder().String("token", short).Bytes())
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if held(d) == short || !d.RoundOpen() {
		t.Fatal("an expired token was taken")
	}
}

// The vault's newest relay.token.refresh request held back stays
// unacked when it is delivered again, and when the batch that brought it
// couldn't be saved; one held back in an earlier batch is acked once a
// newer one comes.
func TestRoundHeldRefreshAcrossBatches(t *testing.T) {
	r, v, d := pair(t)
	fail := false
	d.cfg.Persist = func([]byte) error {
		if fail {
			fail = false
			return errors.New("disk full")
		}
		return nil
	}
	r.mu.Lock()
	r.lease = true
	r.mu.Unlock()
	refuse(t, r, d)
	first := v.send("relay.token.refresh", []byte(`{}`))
	v.send("test.event", []byte(`{}`)) // a batch with something to save
	fail = true
	if err := d.Poll(context.Background()); err == nil {
		t.Fatal("save didn't fail")
	}
	for range 2 {
		r.mu.Lock()
		r.leased = nil // delivered again
		r.mu.Unlock()
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if p := strings.Join(r.pending(v.dev.Mailbox), " "); p != first {
			t.Fatalf("unacked %q, want %q", p, first)
		}
	}
	newest := ""
	for range 2 { // three requests in three batches: exactly one stays
		newest = v.send("relay.token.refresh", []byte(`{}`))
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if p := strings.Join(r.pending(v.dev.Mailbox), " "); p != newest {
		t.Fatalf("unacked %q, want only the newest %q", p, newest)
	}
}

// The held refresh request kept is the newest by inner id, not the one
// seen last: B held, then an older A delivered again: A is acked.
func TestHeldRefreshKeepsTheNewest(t *testing.T) {
	_, _, d := pair(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.holdRefreshLocked("mB", "01MB8Z0000000000000000000B")
	d.holdRefreshLocked("mA", "01MB8Y0000000000000000000A")
	if ack := d.takeHeldRefreshes(); len(ack) != 1 || ack[0] != "mA" {
		t.Fatalf("acked %v, want [mA]", ack)
	}
	if len(d.heldRefresh) != 1 || d.heldRefresh[0].msgID != "mB" {
		t.Fatalf("kept %v, want mB", d.heldRefresh)
	}
}

// A token for the vault minted while the device is refused isn't sent,
// so IssuedExp doesn't move on: it is minted again later.
func TestRefusedIssuedExpStays(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	refuse(t, r, d)
	d.mu.Lock()
	d.st.IssuedExp = d.cfg.Now().Add(5 * 24 * time.Hour)
	want := d.st.IssuedExp
	d.mu.Unlock()
	v.send("test.event", []byte(`{}`))
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	got := d.st.IssuedExp
	d.mu.Unlock()
	if !got.Equal(want) {
		t.Fatalf("IssuedExp moved to %v while the token couldn't go", got)
	}
}

// A mark set while a save runs isn't counted as saved by it: the Poll
// saves again before it returns.
func TestRoundMarkDuringASave(t *testing.T) {
	r, v, d := pair(t)
	var saved []byte
	once := true
	d.cfg.Persist = func(b []byte) error {
		saved = append([]byte(nil), b...)
		if once {
			once = false
			revokeHeld(r, d)
			if err := send(d); !errors.Is(err, ErrRoundOpen) {
				t.Errorf("Send during the save: %v", err)
			}
		}
		return nil
	}
	fresh(d)
	v.send("test.event", []byte(`{}`))
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	d2, err := Load(d.cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if !d2.RoundOpen() {
		t.Fatal("the mark set during the save wasn't saved")
	}
}

// The round's one more try that took a deposit from the outbox (Persist's
// flush): a later refusal of it opens a round of its own.
func TestRoundTryThatTookAnOutboxDeposit(t *testing.T) {
	r, v, d := pair(t)
	d.cfg.Persist = keep(new([]byte), nil)
	fresh(d)
	tok2 := issue(v, 60*24*time.Hour)
	revokeHeld(r, d)
	_ = send(d)
	if err := d.Poll(context.Background()); err != nil || held(d) != tok2 {
		t.Fatal(err)
	}
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	v.process()
	if v.rekeyResps != 1 {
		t.Fatal("hs.resp not deposited from the outbox")
	}
	revokeTok(r, tok2)
	if err := send(d); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("%v, want ErrRoundOpen", err)
	}
}

// A new vault record (pairing again after device.unlinked) starts clean:
// a later token is taken, and a refusal opens a round.
func TestNewVaultRecordResetsTheRound(t *testing.T) {
	r, v, d := pair(t)
	revokeHeld(r, d)
	_ = send(d)
	v.send("device.unlinked", []byte(`{}`))
	if err := d.Poll(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Poll: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.setVaultFromPrincipal(handshake.Principal{IK: v.ik.Public().(ed25519.PublicKey), KEM: v.kem.Public(),
		Relay: handshake.RelayAddr{URL: r.url(), Mailbox: v.mailbox(), PK: v.relayPK()}})
	tok := v.token(20 * 24 * time.Hour)
	exp, err := d.heldFromVault(tok)
	if err != nil {
		t.Fatal(err)
	}
	d.st.Vault.Token, d.st.Vault.TokenExp = tok, exp
	if d.refused != nil || d.unlinked {
		t.Fatal("the old pairing's refusal carried over")
	}
	later := v.token(30 * 24 * time.Hour)
	lexp, _ := d.heldFromVault(later)
	if !d.takeTokenLocked(later, lexp) {
		t.Fatal("a later token not taken")
	}
	if err := d.revokedLocked("", later, &relayclient.Error{Status: 403, Code: "token_revoked"}); !errors.Is(err, ErrRoundOpen) {
		t.Fatalf("refusal: %v, want ErrRoundOpen", err)
	}
}

// A mark from the flush at a Poll's start is saved when that Poll's
// collect then fails.
func TestRoundMarkSavedWhenTheCollectFails(t *testing.T) {
	r, v, d := pair(t)
	var saved []byte
	d.cfg.Persist = keep(&saved, nil)
	fresh(d)
	r.mu.Lock()
	r.failDeposit, r.depositStatus, r.depositCode = 100, http.StatusServiceUnavailable, "unavailable"
	r.mu.Unlock()
	v.startRekey()
	_ = d.Poll(context.Background()) // the hs.resp waits in the outbox
	d.mu.Lock()
	queued := len(d.st.Outbox)
	d.mu.Unlock()
	if queued == 0 {
		t.Fatal("nothing waits in the outbox")
	}
	r.mu.Lock()
	r.failDeposit = 0
	r.failCollect = true
	r.mu.Unlock()
	revokeHeld(r, d)
	if err := d.Poll(context.Background()); err == nil {
		t.Fatal("collect didn't fail")
	}
	d2, err := Load(d.cfg, saved)
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if !d2.RoundOpen() {
		t.Fatal("the mark from the flush wasn't saved")
	}
}
