package vault

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/strictjson"
)

// §7.5 (card GC #34225, test C): a random run over every producer of
// stored work, with the ceiling close above the state so that it is
// passed often. After every step, as soon as the state as counted is above
// C, whatever the step queued must be on the list of what must not be
// lost (or go from memory); and after every write the state fits C + M.
// This test, not a search of the code, is what finds the next path that
// stores work outside the one question.
func TestStateRandomProducers(t *testing.T) {
	seeds := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
	if testing.Short() {
		seeds = seeds[:2]
	}
	for _, seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { randomProducers(t, seed) })
	}
}

// mayPassC are the types an outbox entry may have when it is queued with
// the state as counted above C (§7.5's list of what must not be lost).
var mayPassC = map[string]bool{"data.revoked": true, "location.stopped": true, "connection.approved": true, "connection.removed": true}

func randomProducers(t *testing.T, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	d := newDevFixture(t)
	var ps []*Peer
	for i := range 24 {
		ps = append(ps, d.addSessionConn(t, i))
	}
	clk := d.m.now()
	d.m.mu.Lock()
	defer d.m.mu.Unlock()
	d.m.now = func() time.Time { return clk }
	d.m.dirty = true
	if err := d.m.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	d.m.opt.StateLimit = d.m.stateTotal()
	d.m.opt.StateCeiling = d.m.stateTotal() + 6*costReconnect // passed often
	ceiling := d.m.opt.StateCeiling
	pick := func() *Peer { return ps[rng.IntN(len(ps))] }
	producers := []struct {
		name string
		do   func()
	}{
		{"rekey", func() { d.m.startRekey(pick(), clk) }},
		{"reconnect", func() { d.m.startReconnect(pick(), clk) }},
		{"remint", func() {
			p := pick()
			p.Standing.Exp = clk.Add(5 * 24 * time.Hour)
			d.m.remintFor(p, clk)
		}},
		{"refresh", func() {
			p := pick()
			p.Standing.Exp = clk.Add(24 * time.Hour)
			d.m.refreshFor(p, clk)
		}},
		{"identity", func() {
			if rng.IntN(8) == 0 {
				_ = d.m.rotateIdentity(clk)
			}
		}},
		{"withdraw", func() {
			typ := []string{"data.revoked", "location.stopped", "connection.approved"}[rng.IntN(3)]
			d.m.sendTo(pick(), typ, strictjson.NewBuilder().String("grant_id", fmt.Sprintf("g%d", rng.IntN(1000))).Bytes(), clk)
		}},
		{"fan-out", func() { d.m.sendTo(pick(), "profile.update", []byte(`{"p":1}`), clk) }},
		{"device notice", func() { d.m.sendTo(d.devPeer, "sync.event", []byte(`{"kind":"x"}`), clk) }},
		{"content", func() {
			p := pick()
			if ok, _ := d.m.stateRoom(p.ID, 600); ok {
				d.m.sendTo(p, "x.deliver", []byte(`{"text":"hi"}`), clk)
			}
		}},
		{"heard", func() { d.m.heard(pick(), clk) }},
		{"serve", func() { d.m.serveOwed(clk) }},
		{"housekeeping", func() { d.m.housekeeping(clk) }},
		{"answer", func() {
			// A contact answers: its handshakes end, as at their hs.fin.
			p := pick()
			for id, og := range d.m.st.Outgoing {
				if og.PeerID == p.ID && og.New == nil {
					delete(d.m.outgoing, id)
					d.m.forgetOutgoing(id)
				}
			}
			p.Pending = nil
			d.m.heard(p, clk)
		}},
		{"drain", func() {
			for _, e := range d.m.st.Outbox {
				if !e.Done && rng.IntN(2) == 0 {
					e.Done = true // delivered
				}
			}
		}},
	}
	for step := range 600 {
		clk = clk.Add(time.Duration(rng.IntN(120)) * time.Minute)
		pr := producers[rng.IntN(len(producers))]
		before := map[string]bool{}
		for _, e := range d.m.st.Outbox {
			before[e.ID] = true
		}
		pre := d.m.stateTotal()
		pr.do()
		// A producer that ran with the state already above C queues nothing
		// but the list (handshakes included); work admitted below C may take
		// the state past it, its own bound.
		if pre > ceiling {
			for _, e := range d.m.st.Outbox {
				if !before[e.ID] && !e.Done && e.Op == OpDeposit && !mayPassC[e.Type] {
					t.Fatalf("step %d (%s): queued %q with the state at %d, above C %d", step, pr.name, e.Type, pre, ceiling)
				}
			}
		}
		if step%10 == 0 {
			d.m.dirty = true
			if err := d.m.persist(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			if d.m.size.used > ceiling+stateMustMargin {
				t.Fatalf("step %d: %d bytes stored, past C + M", step, d.m.size.used)
			}
		}
	}
}
