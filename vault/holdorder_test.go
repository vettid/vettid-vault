package vault

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// holdModel drives a collector of several mailboxes through a rotation's
// hold for order (§3.4.1 "Order of processing", "Per sender, and a limit
// of 8 minutes", 0.101.12) the way the vault takes what it releases:
// one message at a time (takeEarlier first), keeping back one under an
// unknown key before its proof (keepBack). Senders change keys: an update
// deposited under a sender's known key makes its next key known when it is
// processed, and messages under the next key may come before it.
type holdModel struct {
	t     *testing.T
	rng   *rand.Rand
	now   time.Time
	c     *multiCollector
	parts []*collectPart
	// box: each mailbox's deposits, in order; acked: processed (gone from
	// the relay).
	box   map[string][]Message
	acked map[string]bool
	// owner: each relay key's sender; known: the keys the vault knows now.
	owner map[string]string
	known map[string]bool
	// introduces: an update message, the key its processing makes known.
	introduces map[string]string
	// gotAt: each held message's first collect start (the model's view).
	n         int
	processed []string
	kept      int
	limits    int
}

func newHoldModel(t *testing.T, seed uint64) *holdModel {
	m := &holdModel{t: t, rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), now: time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC),
		box: map[string][]Message{}, acked: map[string]bool{}, owner: map[string]string{}, known: map[string]bool{}, introduces: map[string]string{}}
	m.newCollector()
	return m
}

// newCollector is a collector made afresh (a start, or after a lock): it
// holds nothing, and its mailboxes are collected past nothing yet.
func (m *holdModel) newCollector() {
	m.parts = []*collectPart{{mailbox: "old", c: &fakeCollector{}}, {mailbox: "cur", c: &fakeCollector{}, main: true}}
	m.c = &multiCollector{parts: m.parts, from: map[string]*collectPart{}, now: func() time.Time { return m.now },
		senderOf: func(key string) (string, bool) {
			if m.known[key] {
				return m.owner[key], true
			}
			return "", false
		}}
}

func (m *holdModel) senderNow(key string) string {
	if m.known[key] {
		return m.owner[key]
	}
	return "key:" + key
}

// deposit puts a message from key into mailbox mb at now.
func (m *holdModel) deposit(mb, key string) Message {
	m.n++
	msg := Message{MsgID: fmt.Sprintf("01M%023d", m.n), Sender: key, DepositedAt: m.now.Format(time.RFC3339Nano)}
	m.box[mb] = append(m.box[mb], msg)
	return msg
}

// collect has mailbox p's collect bring what it holds that is neither
// processed nor held here, and, on a proof, move its collected-to.
func (m *holdModel) collect(p *collectPart) {
	for _, msg := range m.box[p.mailbox] {
		if m.acked[msg.MsgID] || m.c.isHeld(msg.MsgID) {
			continue
		}
		m.c.held = append(m.c.held, heldMsg{msg: msg, at: heldAt(msg, m.now), part: p, got: m.now})
		m.c.from[msg.MsgID] = p
	}
	p.to = m.now.Add(-collectedToWindow)
}

// take processes a release one message at a time, as ProcessBatch does,
// checking the order and the keeping back at each.
func (m *holdModel) take(out []Message) {
	for i := 0; i < len(out); i++ {
		msg := out[i]
		same := func(k string) bool {
			return k == msg.Sender || m.known[msg.Sender] && m.known[k] && m.owner[k] == m.owner[msg.Sender]
		}
		earlier, full := m.c.takeEarlier(msg.MsgID, MaxBatch-len(out), same, func(k string) bool { return m.known[k] })
		if len(earlier) == 0 && full {
			if !m.c.holdAgain(msg.MsgID, false) {
				m.t.Fatalf("%s not held again", msg.MsgID)
			}
			continue
		}
		if len(earlier) > 0 {
			out = append(append(append([]Message{}, out[:i]...), earlier...), out[i:]...)
			if len(out) > MaxBatch {
				m.t.Fatalf("a batch of %d", len(out))
			}
			i--
			continue
		}
		h, _ := m.c.takenMeta(msg.MsgID)
		if !m.known[msg.Sender] && !m.c.provenFor(msg.MsgID) {
			if !m.c.keepBack(msg.MsgID) {
				m.t.Fatalf("%s not kept back", msg.MsgID)
			}
			m.kept++
			continue
		}
		// The order: nothing still held of its sender (as known now) is
		// earlier than a message processed.
		s := m.senderNow(msg.Sender)
		for _, e := range m.c.held {
			if m.senderNow(e.msg.Sender) == s && heldMsgBefore(e, h) {
				m.t.Fatalf("%s (%s) processed while an earlier one of its sender, %s, is held (kept %v)", msg.MsgID, s, e.msg.MsgID, e.kept)
			}
		}
		if !m.c.provenFor(msg.MsgID) {
			m.limits++
		}
		m.processed = append(m.processed, msg.MsgID)
		m.acked[msg.MsgID] = true
		if k := m.introduces[msg.MsgID]; k != "" {
			m.known[k] = true
		}
	}
}

// releaseAll takes every batch the collector lets go now.
func (m *holdModel) releaseAll() {
	for range 1000 {
		out := m.c.release()
		if len(out) == 0 {
			return
		}
		if len(out) > MaxBatch {
			m.t.Fatalf("a release of %d, over a batch", len(out))
		}
		m.take(out)
	}
	m.t.Fatal("the release does not end")
}

// checkBound: after a check of the limit, no message held without being
// kept back is past its 8 minutes.
func (m *holdModel) checkBound() {
	for _, h := range m.c.held {
		if !h.kept && !m.now.Before(h.got.Add(HoldForOrderMax)) {
			m.t.Fatalf("%s held past its limit (collected %v, now %v)", h.msg.MsgID, h.got, m.now)
		}
	}
}

// The hold for order as a model: random senders, key changes whose update
// waits in a failing mailbox, bursts of more than a batch, several limits
// due at once, and locks. At every message taken, nothing earlier of its
// sender is still held; a message under an unknown key is kept back until
// its key is known or the proof comes; no message held without being kept
// back passes its limit at a check; and once the mailboxes collect again
// and the keys are known, nothing is left held and nothing was lost.
func TestHoldForOrderModel(t *testing.T) {
	limits, kept := 0, 0
	for seed := range uint64(400) {
		m := newHoldModel(t, seed)
		// Four senders, each with a current key on record and a next key
		// that an update introduces.
		var cur, next []string
		for s := range 4 {
			k, k2 := fmt.Sprintf("k%d", s), fmt.Sprintf("k%dn", s)
			m.owner[k], m.owner[k2] = fmt.Sprintf("s%d", s), fmt.Sprintf("s%d", s)
			m.known[k] = true
			cur, next = append(cur, k), append(next, k2)
		}
		stranger := "kx" // a key the vault knows for no one, ever
		updated := map[int]bool{}
		failing := map[string]bool{}
		var all []string
		for step := range 120 {
			// Deposits: a burst now and then, past a batch.
			n := m.rng.IntN(4)
			if m.rng.IntN(15) == 0 {
				n = 40 + m.rng.IntN(20)
			}
			for range n {
				s := m.rng.IntN(4)
				mb := []string{"old", "cur"}[m.rng.IntN(2)]
				switch r := m.rng.IntN(20); {
				case r == 0 && !updated[s]:
					// The update, under the current key; later messages may use
					// the next key at once.
					u := m.deposit(mb, cur[s])
					m.introduces[u.MsgID] = next[s]
					updated[s] = true
					all = append(all, u.MsgID)
				case r == 1:
					all = append(all, m.deposit(mb, stranger).MsgID)
				case updated[s] && m.rng.IntN(2) == 0:
					all = append(all, m.deposit(mb, next[s]).MsgID)
				default:
					all = append(all, m.deposit(mb, cur[s]).MsgID)
				}
			}
			// The old mailbox fails for long stretches, the current one now
			// and then.
			if m.rng.IntN(10) == 0 {
				failing["old"] = !failing["old"]
			}
			failing["cur"] = m.rng.IntN(8) == 0
			if step > 90 {
				failing = map[string]bool{} // they collect again
			}
			if m.rng.IntN(40) == 0 && step <= 90 {
				m.newCollector() // a lock: what was held is collected again
			}
			// A round: the limit before each mailbox's collect, then the proof.
			for _, p := range m.parts {
				m.releaseAll()
				m.checkBound()
				if !failing[p.mailbox] {
					m.collect(p)
				}
			}
			m.releaseAll()
			m.checkBound()
			m.now = m.now.Add(time.Duration(30+m.rng.IntN(90)) * time.Second)
		}
		// The end: two more rounds with every mailbox collected.
		for range 2 {
			m.now = m.now.Add(time.Minute) // past the collected-to window of the last deposits
			for _, p := range m.parts {
				m.collect(p)
			}
			m.releaseAll()
		}
		left := map[string]bool{}
		for _, id := range all {
			left[id] = !m.acked[id]
		}
		for _, h := range m.c.held {
			if m.known[h.msg.Sender] || !h.kept {
				t.Fatalf("seed %d: %s still held at the end (kept %v)", seed, h.msg.MsgID, h.kept)
			}
		}
		for id, l := range left {
			// Only the stranger's messages may be refused at the proof: they are
			// processed (judged as usual), never left.
			if l {
				t.Fatalf("seed %d: %s never processed", seed, id)
			}
		}
		limits += m.limits
		kept += m.kept
	}
	if limits == 0 || kept == 0 {
		t.Fatalf("the model never released by the limit (%d) or kept back (%d): no coverage", limits, kept)
	}
}

// holdCountCollector counts its collects.
type holdCountCollector struct {
	fakeCollector
	n   int
	err error // each collect's failure, if set
}

func (c *holdCountCollector) Next(context.Context) ([]Message, error) {
	c.n++
	return nil, c.err
}

// A message kept back under an unknown key in a collector the vault drops
// (§3.4.1 "Kept back"; the review's loop): the next collector adopts it
// still kept back, with its first collect. Its own mailbox, which gave it,
// is failing: the hand-off's exception does not release it, so the new
// collector goes on collecting rather than letting it go and keeping it
// back again; its limit does not act any more. It goes once every mailbox
// of the set, its own included, is collected past it.
func TestKeptBackMessageAdoptedWaitsForTheProof(t *testing.T) {
	t0 := testNow().UTC()
	now := t0
	clock := func() time.Time { return now }
	oldD, curD := &collectPart{mailbox: "old", c: &fakeCollector{}}, &collectPart{mailbox: "cur", c: &fakeCollector{}, main: true}
	unknown := func(string) (string, bool) { return "", false }
	dropped := &multiCollector{parts: []*collectPart{oldD, curD}, from: map[string]*collectPart{}, now: clock, senderOf: unknown,
		held: []heldMsg{{msg: Message{MsgID: "01X", Sender: "kx", DepositedAt: t0.Format(time.RFC3339Nano)}, part: oldD, at: t0, got: t0}}}
	dropped.from["01X"] = oldD
	// Its limit lets it go; taken under its unknown key before the proof, it
	// is kept back.
	now = t0.Add(HoldForOrderMax)
	if out := dropped.release(); len(out) != 1 || dropped.provenFor("01X") || !dropped.keepBack("01X") {
		t.Fatalf("setup: released %v", out)
	}
	oldC, curC := &holdCountCollector{err: errors.New("no answer")}, &holdCountCollector{}
	oldN, curN := &collectPart{mailbox: "old", c: oldC}, &collectPart{mailbox: "cur", c: curC, main: true}
	curN.to = now.Add(time.Hour) // the current mailbox is collected past it
	live := &multiCollector{parts: []*collectPart{oldN, curN}, from: map[string]*collectPart{}, now: clock, senderOf: unknown,
		stopped: func(string) bool { return false }, gone: func(string) {}, given: func(string, []string) {}}
	live.adopt(dropped)
	if len(live.held) != 1 || !live.held[0].kept || !live.held[0].handed || !live.held[0].got.Equal(t0) {
		t.Fatalf("adopted: %+v", live.held)
	}
	now = now.Add(time.Hour) // far past any limit
	if out := live.release(); len(out) != 0 {
		t.Fatalf("a message kept back went by the hand-off's exception or a limit: %v", out)
	}
	if _, err := live.Next(context.Background()); err != nil {
		t.Fatal(err)
	}
	if oldC.n == 0 || curC.n == 0 {
		t.Fatalf("the collector did not collect (old %d, current %d)", oldC.n, curC.n)
	}
	// Its own mailbox collected past it: the proof has come.
	oldC.err = nil
	oldN.to = t0.Add(time.Second)
	if out := live.release(); len(out) != 1 || out[0].MsgID != "01X" || !live.provenFor("01X") {
		t.Fatalf("at the proof: %v", out)
	}
}

// §3.4.1 "What the limit releases": a message whose limit has passed takes
// with it every held message of its sender before it, and no other
// sender's; one under a key the vault knows for no one takes every held
// message before it, apart from one kept back, which stays.
func TestHoldLimitReleasesItsSendersEarlierMessages(t *testing.T) {
	t0 := testNow().UTC()
	now := t0
	held := func(id, key string, at, got time.Duration, p *collectPart) heldMsg {
		return heldMsg{msg: Message{MsgID: id, Sender: key}, part: p, at: t0.Add(at), got: t0.Add(got)}
	}
	mk := func() (*multiCollector, *collectPart) {
		a, b := &collectPart{mailbox: "a", c: &fakeCollector{}}, &collectPart{mailbox: "b", c: &fakeCollector{}, main: true}
		b.to = t0.Add(time.Hour) // a is collected past nothing: no proof
		c := &multiCollector{parts: []*collectPart{a, b}, from: map[string]*collectPart{}, now: func() time.Time { return now },
			senderOf: func(k string) (string, bool) {
				switch k {
				case "kA", "kA2":
					return "A", true
				case "kB":
					return "B", true
				}
				return "", false
			}}
		return c, a
	}
	ids := func(ms []Message) (out []string) {
		for _, m := range ms {
			out = append(out, m.MsgID)
		}
		return out
	}
	c, a := mk()
	c.held = []heldMsg{
		held("01A1", "kA", 1*time.Second, 7*time.Minute, a),
		held("01B1", "kB", 2*time.Second, 7*time.Minute, a),
		held("01A2", "kA2", 3*time.Second, 0, a), // A's, under its other key: its limit has passed
	}
	now = t0.Add(HoldForOrderMax)
	if got := ids(c.release()); fmt.Sprint(got) != "[01A1 01A2]" {
		t.Fatalf("released %v, want A's two", got)
	}
	if len(c.held) != 1 || c.held[0].msg.MsgID != "01B1" {
		t.Fatalf("held %v, want B's", c.held)
	}

	c, a = mk()
	c.held = []heldMsg{
		held("01A1", "kA", 1*time.Second, 7*time.Minute, a),
		held("01K1", "kx", 2*time.Second, 7*time.Minute, a),
		held("01B1", "kB", 3*time.Second, 7*time.Minute, a),
		held("01X", "kx", 4*time.Second, 0, a), // an unknown key, its limit passed
		held("01B2", "kB", 5*time.Second, 7*time.Minute, a),
	}
	c.held[1].kept = true
	if got := ids(c.release()); fmt.Sprint(got) != "[01A1 01B1 01X]" {
		t.Fatalf("released %v, want everything before 01X but the one kept back", got)
	}
}
