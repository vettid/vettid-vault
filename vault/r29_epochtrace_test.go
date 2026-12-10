package vault

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
)

// epochLedger is trace-only (R29RP_TRACE): each side's session epochs with
// its peer as last seen (current, pending, retired until), and every kid
// ever seen for an epoch, so that a note dropped as unknown_kid can be
// tied to the epoch it was sealed under and to how the receiver let that
// epoch go.
type epochLedger struct {
	state  [2]map[string]string // epoch id (short) -> "current" | "pending" | "retired until …"
	recv   [2]map[string]string // recipient kid (hex) -> epoch id, kids the side receives on
	send   [2]map[string]string // recipient kid (hex) -> epoch id, kids the side sends to
	last   [2]map[string]string // epoch id -> its last change, for the note's report
	audits [2]int
}

func epShort(b []byte) string {
	h := hex.EncodeToString(b)
	if len(h) > 8 {
		h = h[:8]
	}
	return h
}

// epochSnap records side s's epochs and logs each change, with the audit
// events side s wrote since the last snapshot (what explains the change).
func (w *rpWorld) epochSnap(why string) {
	if !w.verbose {
		return
	}
	if w.el == nil {
		w.el = &epochLedger{}
		for s := 0; s < 2; s++ {
			w.el.state[s], w.el.recv[s], w.el.send[s], w.el.last[s] = map[string]string{}, map[string]string{}, map[string]string{}, map[string]string{}
		}
	}
	for s := 0; s < 2; s++ {
		if w.locked[s] {
			continue
		}
		m := w.f.m(s)
		if m == nil || m.st == nil {
			continue
		}
		now := map[string]string{}
		m.mu.Lock()
		p := w.f.p(s)
		var kr *handshake.Keyring
		if p != nil {
			kr = m.sessions[p.ID]
		}
		var ev []string
		if len(m.st.Audit) > w.el.audits[s] {
			for _, a := range m.st.Audit[w.el.audits[s]:] {
				if a.Event != "crossing_abandoned" {
					ev = append(ev, a.Event)
				}
			}
		}
		w.el.audits[s] = len(m.st.Audit)
		if kr != nil {
			st := kr.Export()
			add := func(e *handshake.EpochState, what string) {
				id := epShort(e.ID)
				now[id] = what
				w.el.recv[s][hex.EncodeToString(e.RecvKid)] = id
				w.el.send[s][hex.EncodeToString(e.SendRecipientKid)] = id
			}
			if st.Current != nil {
				add(st.Current, "current")
			}
			if st.Pending != nil {
				add(st.Pending, "pending")
			}
			for i := range st.Retired {
				add(&st.Retired[i].Epoch, "retired until "+st.Retired[i].Until.Format("01-02 15:04"))
			}
			st.Wipe()
		}
		m.mu.Unlock()
		ids := map[string]bool{}
		for id := range now {
			ids[id] = true
		}
		for id := range w.el.state[s] {
			ids[id] = true
		}
		keys := make([]string, 0, len(ids))
		for id := range ids {
			keys = append(keys, id)
		}
		sort.Strings(keys)
		for _, id := range keys {
			was, is := w.el.state[s][id], now[id]
			if was == is {
				continue
			}
			if was == "" {
				was = "new"
			}
			if is == "" {
				is = "gone"
			}
			c := fmt.Sprintf("%s: %s -> %s (after %s; audits: %s)", w.f.clk.Format("01-02 15:04:05"), was, is, why, strings.Join(ev, " "))
			w.el.last[s][id] = c
			w.logf("epoch %d %s %s", s, id, c[16:])
		}
		w.el.state[s] = now
	}
}

// droppedNote reports, for a note side s collected and did not handle,
// which epoch it was sealed under and that epoch's history at s, and what
// its sender still holds of it.
func (w *rpWorld) droppedNote(s int, note string, payload []byte) string {
	var b strings.Builder
	if env, err := envelope.Parse(payload); err == nil {
		k := env.RecipientKid().String()
		o := 1 - s
		id := w.el.send[o][k]
		if id == "" {
			id = w.el.recv[s][k]
		}
		fmt.Fprintf(&b, "sealed under epoch %q (sender's state now: %q); at the receiver: ", id, w.el.state[o][id])
		if c, ok := w.el.last[s][id]; ok {
			fmt.Fprintf(&b, "%q, last change %s", w.el.state[s][id], c)
		} else {
			b.WriteString("never held")
		}
	} else {
		fmt.Fprintf(&b, "not an envelope: %v", err)
	}
	held := "no outbox entry"
	if m := w.f.m(1 - s); m != nil {
		m.mu.Lock()
		for _, e := range m.stOutbox() {
			if e.InnerID == note {
				held = fmt.Sprintf("outbox entry: done %v, payload %d bytes, attempts %d", e.Done, len(e.Payload), e.Attempts)
			}
		}
		m.mu.Unlock()
	}
	fmt.Fprintf(&b, "; sender: %s", held)
	return b.String()
}
