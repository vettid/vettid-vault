package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/strictjson"
)

// §7.5 (card GC #34225, test C): a random run over every producer of
// stored work, with content, own work's account and M close to full so
// that they are passed often. After every step every account is within its
// bound (the door), and after every write the accounts add up to the
// encoded state and nothing was queued without a class.
// This test, not a search of the code, is what finds the next path that
// stores work outside the one question.
func TestStateRandomProducers(t *testing.T) {
	heavyState(t)
	seeds := []uint64{1, 2, 3, 4, 5, 6, 7, 8}
	if testing.Short() {
		seeds = seeds[:2]
	}
	writes := checkRawSplit(t) // the accounts' raw split, on every write
	defer func() {
		if floor := int64(300 * len(seeds) / 8); !t.Failed() && writes.Load() < floor {
			t.Errorf("only %d writes compared", writes.Load())
		}
	}()
	for _, seed := range seeds {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { randomProducers(t, seed) })
	}
}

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
	d.m.opt.StateLimit = d.m.stateUsed() + 64<<10                     // content nearly full
	d.m.opt.StateBand = max(1, d.m.acctUsed(AcctOwn)+6*costReconnect) // own work's account passed often
	d.m.opt.StateMargin = 8 * d.m.outboxCost(1024)                    // and M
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
		pr.do()
		// The door keeps every account within its bound; after a write the
		// accounts add up to the state.
		for _, a := range []Account{AcctOwn, AcctWithdraw, AcctCopies} {
			if d.m.acctUsed(a) > d.m.accountBound(a) {
				t.Fatalf("step %d (%s): %s at %d, past its bound %d", step, pr.name, a, d.m.acctUsed(a), d.m.accountBound(a))
			}
		}
		if step%10 == 0 {
			d.m.dirty = true
			if err := d.m.persist(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			pt, _ := json.Marshal(d.m.st)
			acc, err := d.m.measureAccounts(pt)
			if err != nil || acc.sum() != len(pt) {
				t.Fatalf("step %d: accounts %v (%v), state %d", step, acc, err, len(pt))
			}
			if d.m.unclassed != 0 {
				t.Fatalf("step %d: %d entries queued with no class: %v", step, d.m.unclassed, d.m.unclassedTypes)
			}
		}
	}
}
