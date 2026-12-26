package vault

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/envelope"
)

// storedGrowth sums what messages can leave in the state, without the
// padding (keys starting "pad"): marks, the senders of relay marks, kept
// answers, held copies, queued outbox entries and keep marks. Audit rows
// are bounded by AuditMax for all senders, apart (card GC #34571).
func storedGrowth(m *Manager) int {
	n := 0
	for k := range m.st.SeenInner {
		if !strings.HasPrefix(k, "pad") && !strings.Contains(k, "|pad") {
			n += seenEntrySize(k)
		}
	}
	for k := range m.st.SeenMsgIDs {
		n += seenEntrySize(k)
	}
	for k, id := range m.st.MsgIDPeer {
		n += len(k) + len(id) + 8
	}
	for k, r := range m.st.Responses {
		n += responseEntrySize(k, r)
	}
	for _, h := range m.st.Held {
		n += len(h.Inner) + 256
	}
	for _, e := range m.st.Outbox {
		if !e.Done {
			n += m.outboxCost(len(e.Payload) + len(e.Held))
		}
	}
	for _, ks := range m.st.KeepMarks {
		for _, k := range ks {
			n += len(k) + 4
		}
	}
	return n
}

// gateBoundSkip: steps that end the vault, its unlock or the sender's own
// standing, which a flood of them would test nothing more by.
var gateBoundSkip = map[string]bool{
	"vault.lock": true, "vault.delete": true, "device.unlink": true, "credential.reset": true,
	"credential.lock": true, "credential.recover": true, TypeOwnerCheck: true, "pin.change": true,
	"credential.password.change": true, "credential.unlock": true, "connection.removed": true,
	"device.session.end": true,
}

// gateBoundFiller lengthens a padding key.
var gateBoundFiller = strings.Repeat("f", 200)

// D: the bound of every core type's gate entry, through dispatch, for each
// kind of sender that may send it, measured as stored: 300 of each, past
// the whole reserve, and past the sender's quarter (its reserve free).
//   - normal and read: nothing stored;
//   - reserve: none past the whole reserve (the app: within its own), at
//     most the sender's reserve past its quarter;
//   - keep: at most its bounded marks.
func TestStateGateBoundThroughDispatch(t *testing.T) {
	if testing.Short() {
		t.Skip("long")
	}
	d := newDevFixture(t)
	desk := d.addDevice(t, "desk1", KindDesktop, 0x81)
	ag := d.addDevice(t, "agent1", KindAgent, 0x82)
	conn := d.asConnection(t, "c1", 0x83)
	d.m.mu.Lock()
	for _, p := range []*Peer{desk.peer, ag.peer} {
		p.Access = &AccessSession{ID: "s-" + p.ID, Expires: time.Now().Add(24 * time.Hour)}
	}
	var types []string
	for typ := range d.m.registry {
		if !strings.HasPrefix(typ, "test.") && !strings.HasPrefix(typ, "spend.") && !gateBoundSkip[typ] {
			types = append(types, typ)
		}
	}
	d.m.mu.Unlock()
	sort.Strings(types)
	senders := map[string]*tdev{KindConnection: conn, KindApp: d.self(), KindDesktop: desk, KindAgent: ag}
	const n = 300
	checked := 0
	for _, typ := range types {
		d.m.mu.Lock()
		te := d.m.registry[typ]
		d.m.mu.Unlock()
		for _, kind := range te.spec.From {
			sd := senders[kind]
			if sd == nil {
				continue
			}
			req := te.request(kind)
			class, _ := gateClassOf(kind, typ, false, req)
			if class == gateWithdraw {
				class = gateKeep
			}
			for phase := 0; phase < 2; phase++ {
				d.m.mu.Lock()
				// Reset what earlier types left, and pad to the fill.
				d.m.st.SeenInner, d.m.st.SeenMsgIDs, d.m.st.MsgIDPeer = map[string]time.Time{}, map[string]time.Time{}, nil
				d.m.st.Responses, d.m.st.KeepMarks = map[string]CachedResponse{}, nil
				d.m.st.Held = map[string]*HeldRequest{}
				d.m.rates, d.m.heldBack = map[string]*rateWindow{}, nil
				// In UTC with a fixed nine-digit fraction: the encoded time
				// carries the zone and trims trailing zeros, so the padding's
				// size would follow the machine's zone and clock.
				now := d.m.now().UTC().Truncate(time.Second).Add(-time.Second + 123456789)
				// Long keys, so few entries: each write sorts the map.
				if phase == 0 { // past the whole reserve, for everyone
					d.m.opt.StateLimit = 1
					for i := 0; i < 12000; i++ {
						d.m.st.SeenInner[fmt.Sprintf("pad|%06d|%s", i, gateBoundFiller)] = now
					}
				} else { // past the sender's quarter, the whole limit with room
					d.m.opt.StateLimit = 4 << 20
					for i := 0; i < 4600; i++ {
						d.m.st.SeenInner[fmt.Sprintf("%s|pad%06d%s", sd.peer.ID, i, gateBoundFiller)] = now
					}
				}
				d.m.dirty = true
				_ = d.m.persist(context.Background(), false)
				if phase == 0 && d.m.size.used <= d.m.stateLimit()+stateAllReserve+stateAppReserve ||
					phase == 1 && (d.m.size.conn[sd.peer.ID] <= d.m.stateLimit()/4 || d.m.size.conn[sd.peer.ID] >= d.m.stateLimit()/4+stateConnReserve) {
					d.m.mu.Unlock()
					t.Fatalf("%s phase %d: the padding did not reach the fill (used %d, part %d)", typ, phase, d.m.size.used, d.m.size.conn[sd.peer.ID])
				}
				before := storedGrowth(d.m)
				pk := relayauth.EncodeKey(sd.peer.Relay.PK)
				d.m.mu.Unlock()
				var msgs []Message
				for i := 0; i < n; i++ {
					id, _ := envelope.NewULID(time.Now())
					raw, err := sd.ep.Seal(&envelope.Inner{ID: id, Type: typ, TS: time.Now(), Body: []byte(`{}`)})
					if err != nil {
						t.Fatal(err)
					}
					msg := Message{MsgID: fmt.Sprintf("gb-%s-%s-%d-%d", typ, kind, phase, i), Sender: pk, Payload: raw}
					if kind == KindConnection {
						msg.JTI = "standing-" + sd.peer.ID
					}
					msgs = append(msgs, msg)
				}
				_ = d.m.ProcessBatch(context.Background(), &fakeCollector{}, msgs)
				d.m.mu.Lock()
				if d.m.locked {
					d.m.mu.Unlock()
					t.Fatalf("%s from a %s locked the vault", typ, kind)
				}
				grew := storedGrowth(d.m) - before
				d.m.mu.Unlock()
				bound := 4 << 10 // flags, a notice
				switch {
				case class == gateKeep:
					bound += gateKeepMarks * 256
				case class == gateReserve && phase == 1:
					bound += stateConnReserve
				case class == gateReserve && kind == KindApp:
					bound += stateAppReserve
				}
				if grew > bound {
					t.Errorf("%s from a %s (class %d), phase %d: %d bytes stored, bound %d", typ, kind, class, phase, grew, bound)
				}
				checked++
			}
		}
	}
	if checked < 140 {
		t.Fatalf("only %d entries checked", checked)
	}
	t.Logf("%d entries checked through dispatch", checked)
}
