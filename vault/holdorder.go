package vault

import (
	"context"
	"sort"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
)

// HoldForOrderMax is the hold for order's limit (VAULT-MESSAGING 0.101.12
// §3.4.1 "Per sender, and a limit of 8 minutes"; the owner's decision GC
// #37671): once it has passed since the start, by the vault's clock, of the
// first collect that brought a held message, the message may go at the
// vault's next check of the limit, with its sender's earlier held
// messages. The limit creates no proof.
const HoldForOrderMax = 8 * time.Minute

// holdSender is the sender a held message's relay key belongs to, as the
// vault knows it at the moment of the judgment (senderOf).
type holdSender struct {
	id    string
	known bool
}

// resolveSenders names the sender of every relay key among the held
// messages. It takes the vault's lock through senderOf, so c.mu is not
// held meanwhile (the vault's lock comes first wherever both are taken).
func (c *multiCollector) resolveSenders() map[string]holdSender {
	c.mu.Lock()
	keys := map[string]bool{}
	for _, h := range c.held {
		keys[h.msg.Sender] = true
	}
	c.mu.Unlock()
	out := make(map[string]holdSender, len(keys))
	for k := range keys {
		out[k] = c.senderFor(k)
	}
	return out
}

// senderFor is senderOf, or a known sender of its own for each key when
// none is set.
func (c *multiCollector) senderFor(key string) holdSender {
	if c.senderOf == nil {
		return holdSender{id: "key:" + key, known: true}
	}
	if id, ok := c.senderOf(key); ok {
		return holdSender{id: id, known: true}
	}
	return holdSender{id: "key:" + key}
}

// clock is the collector's clock (the vault's; the system's when none is
// set).
func (c *multiCollector) clock() time.Time {
	if c.now == nil {
		return time.Now()
	}
	return c.now()
}

// sortHeld puts held in (deposited_at, msg_id) order. With c.mu held.
func (c *multiCollector) sortHeld() {
	sort.SliceStable(c.held, func(i, j int) bool { return heldMsgBefore(c.held[i], c.held[j]) })
}

func heldMsgBefore(a, b heldMsg) bool {
	if !a.at.Equal(b.at) {
		return a.at.Before(b.at)
	}
	return msgIDBefore(a.msg.MsgID, b.msg.MsgID)
}

// liveParts is the number of mailboxes still in the set. With c.mu held.
func (c *multiCollector) liveParts() int {
	n := 0
	for _, p := range c.parts {
		if !p.gone {
			n++
		}
	}
	return n
}

// proven reports whether every mailbox still in the set is collected past
// h: the proof (§3.4.1 "Order of processing"). A message held here waits
// for every one, its own included, except that one a dropped collector
// held (handed) does not wait for its own (which gave it in order), and
// one alone in a set of one mailbox waits for nothing; neither exception
// releases a message kept back. With c.mu held.
func (c *multiCollector) proven(h heldMsg) bool {
	live := c.liveParts()
	for _, p := range c.parts {
		if p.gone {
			continue
		}
		if !h.kept && p.mailbox == h.part.mailbox && (h.handed || live == 1) {
			continue
		}
		if h.at.After(p.to) {
			return false
		}
	}
	return true
}

// due reports whether h's limit has passed at now. One kept back has none,
// nor one whose first collect's start is not known (fail closed: it waits
// for the proof).
func (h heldMsg) due(now time.Time) bool {
	return !h.kept && !h.got.IsZero() && !now.Before(h.got.Add(HoldForOrderMax))
}

// selectRelease marks, in held's order, what may go at now:
//   - by the limit: a message whose HoldForOrderMax has passed takes with
//     it every held message of its sender before it; one under a key the
//     vault knows for no one takes every held message before it, whoever
//     sent it, apart from those kept back (it may be the first under a key
//     one of them introduces);
//   - one kept back whose key has become known goes at once, as a message
//     of that sender whose limit has passed;
//   - by the proof: a message every mailbox is collected past (proven), and
//     never while an earlier message of its sender is still held; one kept
//     back that is still held blocks only its own key's later messages.
//
// With c.mu held, held sorted.
func (c *multiCollector) selectRelease(now time.Time, snd map[string]holdSender) []bool {
	who := func(i int) holdSender {
		if s, ok := snd[c.held[i].msg.Sender]; ok {
			return s
		}
		return holdSender{id: "key:" + c.held[i].msg.Sender} // a key held since the senders were named: unknown, fail closed
	}
	sel := make([]bool, len(c.held))
	withSender := func(i int) {
		id := who(i).id
		for j := 0; j < i; j++ {
			if who(j).id == id {
				sel[j] = true
			}
		}
		sel[i] = true
	}
	for i, h := range c.held {
		s := who(i)
		switch {
		case h.kept:
			if s.known {
				withSender(i)
			}
		case !h.due(now):
		case s.known:
			withSender(i)
		default:
			for j := 0; j < i; j++ {
				if !c.held[j].kept {
					sel[j] = true
				}
			}
			sel[i] = true
		}
	}
	blocked := map[string]bool{}
	for i, h := range c.held {
		if sel[i] {
			continue
		}
		id := who(i).id
		if !blocked[id] && c.proven(h) {
			sel[i] = true
			continue
		}
		blocked[id] = true
	}
	return sel
}

// takeSelected removes from held, and returns in order, at most a batch of
// the messages sel marks; the rest of them stay held and are selected
// again. It records each one's collect start (releasedGot) and how it was
// held (keepBack, takeEarlier). With c.mu held, held sorted.
func (c *multiCollector) takeSelected(sel []bool) []Message {
	var out []Message
	c.lastGot = map[string]time.Time{}
	c.lastHeld = map[string]heldMsg{}
	kept := c.held[:0:0]
	for i, h := range c.held {
		if sel[i] && len(out) < MaxBatch {
			out = append(out, h.msg)
			c.lastGot[h.msg.MsgID] = h.got
			c.lastHeld[h.msg.MsgID] = h
			continue
		}
		kept = append(kept, h)
	}
	c.held = kept
	return out
}

// nextLimit is the earliest time a held message's limit passes (false:
// none held has one). Every wait between collects ends for it (§3.4.1
// "When the limit acts").
func (c *multiCollector) nextLimit() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var at time.Time
	ok := false
	for _, h := range c.held {
		if h.kept || h.got.IsZero() {
			continue
		}
		if t := h.got.Add(HoldForOrderMax); !ok || t.Before(at) {
			at, ok = t, true
		}
	}
	return at, ok
}

// limitDue reports whether a held message's limit has passed at now.
func (c *multiCollector) limitDue(now time.Time) bool {
	at, ok := c.nextLimit()
	return ok && !now.Before(at)
}

// takenMeta is how a message of the latest release, or one takeEarlier
// gave, was held (false: not one of them). With the vault's lock held.
func (c *multiCollector) takenMeta(id string) (heldMsg, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.lastHeld[id]
	return h, ok
}

// provenFor reports whether the proof has come for a message of the
// latest release (its mailbox's own collect included, no exception: a
// message kept back waits for every mailbox of the set). One not held here
// counts as proven.
func (c *multiCollector) provenFor(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.lastHeld[id]
	if !ok {
		return true
	}
	h.kept = true
	return c.proven(h)
}

// keepBack holds a message of the latest release again, kept back (§3.4.1
// "Kept back"): it keeps its place and its first collect, and has no
// limit of its own any more. A message not of the latest release is not
// kept (false).
func (c *multiCollector) keepBack(id string) bool {
	return c.holdAgain(id, true)
}

// holdAgain holds a message of the latest release again, in its place and
// with its first collect; kept: kept back (keepBack), else as it was held
// (a batch with no room for its sender's earlier messages, ProcessBatch).
func (c *multiCollector) holdAgain(id string, kept bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.lastHeld[id]
	if !ok || c.isHeld(id) {
		return false
	}
	if kept {
		h.kept = true
	}
	c.held = append(c.held, h)
	c.sortHeld()
	return true
}

// takeEarlier removes and returns, in order, the held messages before the
// message id of the latest release whose sender is the same as its, as
// sameSender judges a relay key now (§3.4.1 "Taken one at a time": an
// earlier message of its sender still held goes first). One kept back
// whose key is still unknown (known) stays: it waits for its key or the
// proof, and a later message under the same key waits behind it, kept back
// in turn. Each taken is recorded as released (releasedGot, keepBack). At
// most room are taken: full reports that more are held, so the message
// waits behind them for a later release. With the vault's lock held, for
// sameSender and known.
func (c *multiCollector) takeEarlier(id string, room int, sameSender, known func(key string) bool) (out []Message, full bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.lastHeld[id]
	if !ok {
		return nil, false
	}
	c.sortHeld()
	rest := c.held[:0:0]
	same := map[string]bool{} // each key judged once a call
	sameKey := func(k string) bool {
		v, ok := same[k]
		if !ok {
			v = sameSender(k)
			same[k] = v
		}
		return v
	}
	for _, e := range c.held {
		if heldMsgBefore(e, h) && sameKey(e.msg.Sender) && (!e.kept || known(e.msg.Sender)) {
			if len(out) >= room {
				// At most a batch: what does not fit stays held, and so
				// does the message itself (full), for a later release.
				full = true
				rest = append(rest, e)
				continue
			}
			out = append(out, e.msg)
			c.lastGot[e.msg.MsgID] = e.got
			c.lastHeld[e.msg.MsgID] = e
			continue
		}
		rest = append(rest, e)
	}
	c.held = rest
	return out, full
}

// holdSenderOf names the sender of a relay key for the hold for order:
// the contact, device or agent it is on record for, current or earlier
// (§3.4.1 "Per sender"); false for a key the vault knows for no one. With
// m.mu held.
func (m *Manager) holdSenderOf(key string) (string, bool) {
	if m.locked || m.st == nil {
		return "", false // locked: no state to judge by (release() lets nothing go then, halted)
	}
	pk, ok := relayauth.DecodeKey(key)
	if !ok {
		return "", false
	}
	if p := m.peerByRelayKey(pk); p != nil {
		return p.ID, true
	}
	return "", false
}

// holdKeys judges relay keys for the hold within one batch (§3.4.1
// "Taken one at a time"): each key once, until a message is handled, since
// a handler can make a key known (reset). With m.mu held.
type holdKeys struct {
	m   *Manager
	ids map[string]holdSender
}

func (m *Manager) holdKeys() *holdKeys { return &holdKeys{m: m, ids: map[string]holdSender{}} }

// of is the sender of key now (holdSenderOf).
func (h *holdKeys) of(key string) holdSender {
	if s, ok := h.ids[key]; ok {
		return s
	}
	var s holdSender
	if id, ok := h.m.holdSenderOf(key); ok {
		s = holdSender{id: id, known: true}
	}
	h.ids[key] = s
	return s
}

// known reports whether the vault knows key for someone now.
func (h *holdKeys) known(key string) bool { return h.of(key).known }

// same returns whether a relay key belongs, now, to the same sender as
// key: the same key, or another key on record for the same contact,
// device or agent.
func (h *holdKeys) same(key string) func(string) bool {
	return func(k string) bool {
		if k == key {
			return true
		}
		a, b := h.of(key), h.of(k)
		return a.known && b.known && a.id == b.id
	}
}

// reset forgets what was judged: a message was handled.
func (h *holdKeys) reset() { clear(h.ids) }

// holdCollectors is the collectors that hold messages for their order: the
// vault's collector of several mailboxes, and the dropped ones waiting in
// handoffs. With m.mu held.
func (m *Manager) holdCollectors() []*multiCollector {
	var out []*multiCollector
	if mc, ok := m.collector.(*multiCollector); ok {
		out = append(out, mc)
	}
	return append(out, m.handoffs...)
}

// holdLimitWait is how long, by the vault's clock, until a held message's
// limit passes (zero: passed; false: no held message has one).
func (m *Manager) holdLimitWait() (time.Duration, bool) {
	m.mu.Lock()
	cs := m.holdCollectors()
	m.mu.Unlock()
	now := m.now()
	var best time.Duration
	ok := false
	for _, c := range cs {
		if c.keptKnown() {
			return 0, true // a message kept back whose key is known now goes at once
		}
		if at, has := c.nextLimit(); has {
			if d := at.Sub(now); !ok || d < best {
				best, ok = d, true
			}
		}
	}
	return max(best, 0), ok
}

// releaseByLimit is the vault's check of the limit (§3.4.1 "When the limit
// acts"): where a held message's limit has passed, in the collector or a
// dropped one, what may go is released and processed at once, without a
// collect. The batch is no collect, no short collect and no drain point:
// the limit creates no proof. It reports whether a batch was processed.
func (m *Manager) releaseByLimit(ctx context.Context) (bool, error) {
	m.mu.Lock()
	if m.locked {
		m.mu.Unlock()
		return false, nil
	}
	cs := m.holdCollectors()
	live, _ := m.collector.(*multiCollector)
	m.mu.Unlock()
	for _, c := range cs {
		if !c.dueNow() {
			continue
		}
		msgs := c.release()
		if len(msgs) == 0 {
			continue
		}
		c.setPart(nil, func() { c.collected, c.polledCurrent, c.drainedRound = false, false, false })
		if c == live {
			return true, m.ProcessBatch(ctx, c, msgs)
		}
		return true, m.handOffBatch(ctx, c, msgs)
	}
	return false, nil
}

// keepBackIn keeps a message of mc's latest release back in mc (§3.4.1
// "Kept back"). A collector that is no longer the vault's (dropped during
// its collect or its batch) then waits in handoffs, to be adopted by the
// next one or to release it at its proof, never closed while it holds it.
// With m.mu held.
func (m *Manager) keepBackIn(mc *multiCollector, id string) {
	m.holdAgainIn(mc, id, true)
}

// holdAgainIn holds a message of mc's latest release again (holdAgain;
// kept: kept back), in mc or, for a collector that is no longer the
// vault's, in handoffs as keepBackIn says; the batch's handled-through
// time goes back to its collect. With m.mu held, in ProcessBatch.
func (m *Manager) holdAgainIn(mc *multiCollector, id string, kept bool) {
	mc.holdAgain(id, kept)
	if h, ok := mc.takenMeta(id); ok && !h.got.IsZero() && (m.horizon.IsZero() || h.got.Before(m.horizon)) {
		// Not handled after all: the batch's handled-through time
		// (Session.HandledThrough) stays before its collect.
		m.horizon = h.got
	}
	if mc != m.collector && !m.handedOff(mc) {
		m.handoffs = append(m.handoffs, mc)
	}
}

// keptBefore reports whether a message kept back under the same relay key
// as message id of the latest release is held before it: id then waits
// behind it (§3.4.1 "Kept back": later messages under the same key wait
// behind it).
func (c *multiCollector) keptBefore(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, ok := c.lastHeld[id]
	if !ok {
		return false
	}
	for _, e := range c.held {
		if e.kept && e.msg.Sender == h.msg.Sender && heldMsgBefore(e, h) {
			return true
		}
	}
	return false
}

// keptKnown reports whether a message kept back has a key the vault knows
// now: it goes at once (§3.4.1 "Kept back"), with no limit to wait for. It
// takes the vault's lock (senderOf): never with it held.
func (c *multiCollector) keptKnown() bool {
	return len(c.keptKeysKnown()) > 0
}

// keptKeysKnown is the relay keys of messages kept back here that the vault
// knows now (none with no senderOf). Never with the vault's lock or c.mu
// held.
func (c *multiCollector) keptKeysKnown() map[string]bool {
	c.mu.Lock()
	keys := map[string]bool{}
	for _, h := range c.held {
		if h.kept {
			keys[h.msg.Sender] = true
		}
	}
	c.mu.Unlock()
	out := map[string]bool{}
	if c.senderOf == nil {
		return out
	}
	for k := range keys {
		if _, ok := c.senderOf(k); ok {
			out[k] = true
		}
	}
	return out
}

// dueNow reports whether a check of the limit lets something go now: a
// held message's limit has passed, or one kept back has a key known now.
// Never with the vault's lock held.
func (c *multiCollector) dueNow() bool {
	return c.limitDue(c.clock()) || c.keptKnown()
}
