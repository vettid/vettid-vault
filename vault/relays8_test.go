package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// RK14 step 3: Q keeps its recent deposits (VAULT-MESSAGING §3.4.2 RK14).

// keepFx is a connection out of S1 that advertises relay_follow, the
// attachment runner stopped, nothing waiting.
func keepFx(t *testing.T) (*rotFx, string) {
	t.Helper()
	fx := outOfS1(t)
	c := fx.connID()
	fx.do(func(m *Manager) {
		for _, e := range m.st.Outbox {
			e.Done = true
		}
	})
	return fx, c
}

// sendBody queues typ with body to c and drains it (the relay takes it).
func sendBody(t *testing.T, fx *rotFx, c, typ, body string) string {
	t.Helper()
	var id string
	fx.do(func(m *Manager) { id = m.sendTo(m.peer(c), typ, []byte(body), m.now()) })
	fx.drain()
	return id
}

func kept(fx *rotFx, c string) (out []KeptEntry) {
	fx.do(func(m *Manager) {
		if k := m.peer(c).Keep; k != nil {
			out = append(out, k.Entries...)
		}
	})
	return out
}

// A member's message the relay accepted is kept: its inner (the same id,
// readable, no seq), the relay's msg_id, its 201, the mailbox, its type,
// and a message.deliver's message_id.
func TestKeepAcceptedDeposit(t *testing.T) {
	fx, c := keepFx(t)
	id := sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"hi"}`)
	ks := kept(fx, c)
	if len(ks) != 1 {
		t.Fatalf("%d kept, want 1", len(ks))
	}
	k := ks[0]
	in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
	if err != nil || in.ID != id || in.Seq != 0 || in.Type != "message.deliver" {
		t.Fatalf("the kept inner: %v %+v", err, in)
	}
	if k.InnerID != id || k.MsgID == "" || k.At.IsZero() || !k.First.Equal(k.At) || k.Type != "message.deliver" || k.MessageID != "m-1" {
		t.Fatalf("the kept entry: %+v", k)
	}
	fx.do(func(m *Manager) {
		if k.Mailbox != m.peer(c).Relay.Mailbox {
			t.Fatal("not the mailbox it went to")
		}
	})
}

// What is not kept, each with its own recovery.
func TestKeepNotKept(t *testing.T) {
	for _, typ := range []string{peerwire.TypeTokenIssued, "relay.token.refresh", "identity.rotate", peerwire.TypeRelayAddressUpdate,
		peerwire.TypeConnectionRemoved, "connection.declined", "sync.since"} {
		if keepable(&OutboxEntry{Op: OpDeposit, PeerID: "c"}, typ) {
			t.Errorf("%s kept", typ)
		}
	}
	for name, e := range map[string]*OutboxEntry{
		"handshake": {Handshake: true}, "confirm": {Confirm: true}, "ephemeral": {Ephemeral: true}, "call": {CallHeld: true},
		"quota refresh": {QuotaRefresh: true},
	} {
		e.Op, e.PeerID = OpDeposit, "c"
		if keepable(e, "message.deliver") {
			t.Errorf("%s kept", name)
		}
	}
	for _, typ := range []string{"message.deliver", TypeAttDeliver, "message.receipt", TypeAttStatus, "data.shared", "intro.offer", "call.offer", "profile.update", "relay.mailbox.closed"} {
		if !keepable(&OutboxEntry{Op: OpDeposit, PeerID: "c"}, typ) {
			t.Errorf("%s not kept", typ)
		}
	}
}

// Kept with rotation off and toward a peer without relay_follow too: the
// keep serves §8.3 "Told when it cannot be opened" (0.100.4), which needs
// no rotation.
func TestKeepWithoutRotation(t *testing.T) {
	for _, how := range []string{"off", "no-follow"} {
		fx, c := keepFx(t)
		fx.gateShut = true
		fx.do(func(m *Manager) {
			if how == "off" {
				m.opt.RelayKeyRotation = false
			} else {
				m.peer(c).PeerFeatures = nil
			}
		})
		sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
		if len(kept(fx, c)) != 1 {
			t.Fatalf("%s: not kept", how)
		}
	}
}

// A delivered or read receipt ends the keep of the message it names; any
// other receipt does not.
func TestKeepReceiptEnds(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-2"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.keepReceipt(p, []byte(`{"message_id":"m-1","receipt":"failed","at":"2026-11-30T00:00:00Z"}`))
		if len(p.Keep.Entries) != 2 {
			t.Fatal("a receipt other than delivered or read ended the keep")
		}
		m.keepReceipt(p, []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`))
		m.keepReceipt(p, []byte(`{"message_id":"m-2","receipt":"read","at":"2026-11-30T00:00:00Z"}`))
		if len(p.Keep.Entries) != 0 {
			t.Fatal("delivered or read did not end the keep")
		}
	})
}

// The receipt through the dispatch of a connection's message.
func TestKeepReceiptThroughDispatch(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		in := &envelope.Inner{Type: "message.receipt", Body: []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)}
		m.dispatch(context.Background(), p, in, nil, nil, nil, m.now())
		if len(p.Keep.Entries) != 0 {
			t.Fatal("a dispatched receipt did not end the keep")
		}
	})
}

// A local delete keeps the entry, marked deleted (audited only, never
// told), through the Session the messaging feature calls.
func TestKeepLocalDelete(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		s := m.session(m.now())
		s.KeptDeleted(c, "m-1")
		k := m.peer(c).Keep.Entries
		if len(k) != 1 || !k[0].Deleted || keepTold(&k[0]) {
			t.Fatal("a local delete ended the keep, or left it told")
		}
	})
}

// fillKeep adds n kept entries of typ to c's keep, oldest first.
func fillKeep(m *Manager, c string, n int, typ string, size int, at time.Time) {
	p := m.peer(c)
	if p.Keep == nil {
		p.Keep = &RelayKeep{}
	}
	for i := 0; i < n; i++ {
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: fmt.Sprintf("%s-%04d", typ, i), MsgID: fmt.Sprintf("01J%04d", i),
			At: at, First: at, Mailbox: p.Relay.Mailbox, Type: typ, Inner: make([]byte, size)})
	}
}

// The cap: past 2,000 entries the oldest receipts go first, then the
// oldest of the rest; a dropped member message is recorded per mailbox
// (count, highest msg_id, the first's id), a receipt only audited.
func TestKeepCapEntries(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		fillKeep(m, c, 1, "message.receipt", 10, m.now())
		fillKeep(m, c, KeepEntries, "message.deliver", 10, m.now())
		m.keepCap(p, m.now())
		if len(p.Keep.Entries) != KeepEntries || p.Keep.Entries[0].Type != "message.deliver" || len(p.Keep.Dropped) != 0 {
			t.Fatal("the receipt was not dropped first")
		}
		if !auditedIn(m, "keep_dropped") {
			t.Fatal("the dropped receipt was not audited")
		}
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: "newest", MsgID: "01J9999", Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: m.now(), First: m.now()})
		m.keepCap(p, m.now())
		r := p.Keep.Dropped
		if len(r) != 1 || r[0].Count != 1 || r[0].Ref != "message.deliver-0000" || r[0].MaxMsgID != "01J0000" {
			t.Fatalf("the drop record: %+v", r)
		}
	})
}

// The byte cap (8 MiB of kept inners) drops the oldest too; a deleted
// message dropped is audited, not recorded.
func TestKeepCapBytes(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		fillKeep(m, c, 9, "message.deliver", 1<<20, m.now())
		p.Keep.Entries[0].Deleted = true
		m.keepCap(p, m.now())
		if len(p.Keep.Entries) != 8 || p.Keep.Entries[0].InnerID != "message.deliver-0001" || len(p.Keep.Dropped) != 0 || !auditedIn(m, "keep_dropped") {
			t.Fatal("the byte cap did not drop the oldest, or recorded a deleted one")
		}
	})
}

// The window: not pinned, an entry leaves the keep 60 days (real time)
// after its first 201, silently; its exp passing ends it sooner.
func TestKeepWindowAndExp(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		fillKeep(m, c, 2, "message.deliver", 10, t0)
		p.Keep.Entries[1].Exp = t0.Add(time.Hour)
		m.keepTick(p, t0.Add(time.Hour))
		if len(p.Keep.Entries) != 1 || auditedIn(m, "held_expired") {
			t.Fatal("an unpinned entry past its exp did not end silently")
		}
		m.opt.TimeScale = 24
		m.keepTick(p, t0.Add(KeepWindow-time.Second))
		m.opt.TimeScale = 0
		if len(p.Keep.Entries) != 1 {
			t.Fatal("the window ended early (scaled?)")
		}
		m.keepTick(p, t0.Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("the window did not end the keep")
		}
	})
}

// pinFollow moves c to a new mailbox and pins its passed mailbox.
func pinFollow(m *Manager, c string) string {
	p := m.peer(c)
	old := p.Relay.Mailbox
	p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
	m.keepPin(p, []string{old}, m.now())
	return old
}

// At a follow the passed mailbox's entries are pinned: past their own
// window they stay until 60 days after the follow, then each is told
// message.delivery_unconfirmed (a member message) or audited (a receipt;
// a deleted message), with the drop record told with its count (step 6).
func TestKeepPinAndStep6(t *testing.T) {
	fx, c := keepFx(t)
	var follow time.Time
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		fillKeep(m, c, 1, "message.deliver", 10, t0)
		fillKeep(m, c, 1, "message.receipt", 10, t0)
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: "deleted", Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: t0, First: t0, Deleted: true})
		p.Keep.Dropped = []KeepDropRecord{{Mailbox: p.Relay.Mailbox, Count: 3, MaxMsgID: "01J0003", Ref: "first-dropped", Until: t0.Add(KeepWindow)}}
		follow = t0.Add(30 * 24 * time.Hour)
		m.st.Relay.Recipients = nil
		pinFollow(m, c)
		p.Keep.Pins[p.Keep.Entries[0].Mailbox] = follow
		m.keepTick(p, t0.Add(KeepWindow)) // past the entries' own window, the pin still runs
		if len(p.Keep.Entries) != 2 || len(p.Keep.Dropped) != 1 {
			t.Fatalf("pinned entries left at their own window (%d left), or a deleted one stayed", len(p.Keep.Entries))
		}
		m.keepTick(p, follow.Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("the pin's end did not end the keep")
		}
	})
	n, fed := 0, 0
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed {
				n++
				if a.Feed {
					fed++
				}
			}
		}
	})
	if n != 4 {
		t.Fatalf("%d told, want the member message and the record's 3", n)
	}
	fx.do(func(m *Manager) {
		if !auditedIn(m, "keep_unconfirmed") {
			t.Fatal("not audited")
		}
	})
}

// A pinned entry whose exp passes is audited drop.held_expired.
func TestKeepPinnedExp(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		fillKeep(m, c, 1, "message.deliver", 10, m.now())
		p.Keep.Entries[0].Exp = m.now().Add(time.Hour)
		pinFollow(m, c)
		m.keepTick(p, m.now().Add(time.Hour))
		if !auditedIn(m, "held_expired") {
			t.Fatal("a pinned entry's exp was not audited")
		}
	})
}

// A follow through a real rule U update pins the passed mailbox.
func TestKeepPinThroughRuleU(t *testing.T) {
	d, td, p, k := rkConnU(t)
	p.PeerFeatures = append(p.PeerFeatures, capRelayFollow)
	d.withLock(func(m *Manager) {
		p.Keep = &RelayKeep{Entries: []KeptEntry{{InnerID: "x", Mailbox: p.Relay.Mailbox, Type: "message.deliver", At: m.now(), First: m.now()}}}
	})
	old := p.Relay.Mailbox
	k1 := rkKey(0x61)
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))))
	if _, ok := p.Keep.Pins[old]; !ok {
		t.Fatal("the follow did not pin the passed mailbox")
	}
}

// A deposit retried keeps its first 201; the keep survives a restart.
func TestKeepRetryAndRestart(t *testing.T) {
	fx, c := keepFx(t)
	var e OutboxEntry
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), m.now())
		e = *m.st.Outbox[n] // a copy, its payload kept for the retry below
	})
	fx.drain()
	first := kept(fx, c)[0]
	fx.setClk(fx.clk.Add(time.Hour))
	fx.do(func(m *Manager) {
		m.keepDeposit(m.peer(c), &e, "01JRETRY", m.now())
		k := m.peer(c).Keep.Entries
		if len(k) != 1 || k[0].MsgID != "01JRETRY" || !k[0].First.Equal(first.First) || !k[0].At.After(first.At) {
			t.Fatalf("a retry: %+v", k)
		}
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	})
	fx.restart()
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].First.Equal(first.First) || ks[0].MsgID != "01JRETRY" {
		t.Fatalf("the keep was lost at the restart: %+v", ks)
	}
}

// Removing the connection deletes its keep, the kept inners wiped.
func TestKeepEndsWithTheConnection(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		inner := p.Keep.Entries[0].Inner
		m.removeConnection(p, "out", m.now())
		if p.Keep != nil || strings.Trim(string(inner), "\x00") != "" {
			t.Fatal("the keep outlived the removal, or its inner was not wiped")
		}
	})
}

// #21117 follow-ups to RK14's hold.

// The hold's notes are internal: never in the member's log.
func TestRK14NotesNotAudited(t *testing.T) {
	fx, c, mb := heldFx(t)
	send(t, fx, c, "test.note")
	fx.drain()
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("h"), Handshake: true}
		m.queueDeposit(e, m.now())
		m.muRefused(p, e, "", m.now())
		for _, a := range fx.sink.got {
			if strings.Contains(a.Kind, "held_mailbox_unknown") || strings.Contains(a.Kind, "handshake_mailbox_unknown") {
				t.Fatalf("a note in the member's log: %s", a.Kind)
			}
		}
		noted := false
		for _, a := range m.st.Audit {
			noted = noted || a.Event == "deposit_held_mailbox_unknown"
		}
		if !noted {
			t.Fatal("setup: the hold was not noted")
		}
	})
}

// releaseHeld does not move a held entry on its own token.
func TestRK14ReleaseKeepsOwnToken(t *testing.T) {
	fx, c, mb := heldFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, RelayURL: p.Relay.URL, Mailbox: mb, Payload: []byte("x"), Type: "message", Token: "own", RelayHeld: true}
		m.queueDeposit(e, m.now())
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		if m.releaseHeld(e, m.now()) || e.Mailbox != mb || !e.RelayHeld {
			t.Fatal("an own-token entry was moved")
		}
	})
}

// The hold's limit is 60 days.
func TestRK14LimitIsSixtyDays(t *testing.T) {
	if HoldLimit != 60*24*time.Hour {
		t.Fatalf("HoldLimit %v", HoldLimit)
	}
	if KeepWindow != 60*24*time.Hour {
		t.Fatalf("KeepWindow %v", KeepWindow)
	}
}

// Another peer's held entry on its own token is not ended by this peer's
// follow.
func TestRK14FollowLeavesOtherPeersOwnToken(t *testing.T) {
	fx, c, _ := heldFx(t)
	fx.devFixture.asConnection(t, "c2", 0x80)
	fx.do(func(m *Manager) {
		p2 := m.peer("c2")
		e := &OutboxEntry{Op: OpDeposit, PeerID: "c2", RelayURL: p2.Relay.URL, Mailbox: p2.Relay.Mailbox, Payload: []byte("x"), Type: "message", Token: "own", RelayHeld: true}
		m.queueDeposit(e, m.now())
		p := m.peer(c)
		old := p.Relay
		p.Relay = PeerRelay{URL: old.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		m.readdressQueued(p, old, m.now())
		if e.Done || !e.RelayHeld {
			t.Fatal("another peer's held own-token entry was ended by this follow")
		}
	})
}

var _ = handshake.PurposeRekey

// A receipt the vault refuses (here: the connection suspended for a fork)
// does not end the keep: only an accepted one does.
func TestKeepRefusedReceiptKeeps(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Fork = &ForkSuspension{At: m.now()}
		in := &envelope.Inner{Type: "message.receipt", Body: []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)}
		m.dispatch(context.Background(), p, in, nil, nil, nil, m.now())
		if len(p.Keep.Entries) != 1 {
			t.Fatal("a refused receipt ended the keep")
		}
	})
}

// A message deleted locally before its 201 is kept as deleted.
func TestKeepDeletedBefore201(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) { m.keepDeleted(c, "m-early") })
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-early"}`)
	ks := kept(fx, c)
	if len(ks) != 1 || !ks[0].Deleted {
		t.Fatal("deleted before its 201, kept as told")
	}
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.keepTick(p, m.now().Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("the deleted id's record outlived its window")
		}
	})
}

// keepDeleted marks only a message.deliver or attachment's entries.
func TestKeepDeletedOnlyDeliveries(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep = &RelayKeep{Entries: []KeptEntry{{InnerID: "r", Type: "message.receipt", MessageID: "m-1", At: m.now(), First: m.now()}}}
		m.keepDeleted(c, "m-1")
		if p.Keep.Entries[0].Deleted {
			t.Fatal("a receipt was marked deleted")
		}
	})
}

// A drop record keeps the highest msg_id and the latest window; one not
// pinned ends silently at its window.
func TestKeepDropRecordMaxAndLife(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Keep = &RelayKeep{}
		m.keepDrop(p, &KeptEntry{InnerID: "a", MsgID: "01J0009", Type: "message.deliver", Mailbox: "mb", At: t0.Add(time.Hour), First: t0.Add(time.Hour)}, t0)
		m.keepDrop(p, &KeptEntry{InnerID: "b", MsgID: "01J0001", Type: "message.deliver", Mailbox: "mb", At: t0, First: t0}, t0)
		r := p.Keep.Dropped[0]
		if r.Count != 2 || r.MaxMsgID != "01J0009" || r.Ref != "a" || !r.Until.Equal(t0.Add(time.Hour).Add(KeepWindow)) {
			t.Fatalf("the record: %+v", r)
		}
		m.keepTick(p, r.Until.Add(-time.Second))
		if len(p.Keep.Dropped) != 1 {
			t.Fatal("ended before its window")
		}
		m.keepTick(p, r.Until)
		if p.Keep != nil {
			t.Fatal("an unpinned record outlived its window")
		}
	})
	if n, _ := fedKind(fx, NoticeUnconfirmed, ""); n != 0 {
		t.Fatal("an unpinned record told")
	}
}

// The current mailbox is never pinned; the pin's 60 days are real time.
func TestKeepPinRealTimeNotCurrent(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.pinMailboxForTest(p)
		if _, ok := p.Keep.Pins[p.Relay.Mailbox]; ok {
			t.Fatal("the current mailbox was pinned")
		}
		fillKeep(m, c, 1, "message.deliver", 10, m.now())
		pinFollow(m, c)
		m.opt.TimeScale = 24
		defer func() { m.opt.TimeScale = 0 }()
		m.keepTick(p, m.now().Add(KeepWindow/24))
		if len(p.Keep.Entries) != 1 {
			t.Fatal("the pin is scaled")
		}
	})
}

func (m *Manager) pinMailboxForTest(p *Peer) {
	if p.Keep == nil {
		p.Keep = &RelayKeep{}
	}
	m.pinMailbox(p, p.Relay.Mailbox, m.now())
}

// A 201 at a mailbox the vault has followed away from pins it.
func TestKeep201AtPassedMailboxPins(t *testing.T) {
	fx, c := keepFx(t)
	var e OutboxEntry
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), m.now())
		e = *m.st.Outbox[n]
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		m.keepDeposit(p, &e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		if _, ok := p.Keep.Pins[e.Mailbox]; !ok {
			t.Fatal("a 201 at a passed mailbox was not pinned")
		}
	})
}

// A type the registry marks ephemeral is not kept, whatever the entry's
// own flag (an entry queued before 0.88.7 recorded none).
func TestKeepNotRegistryEphemeral(t *testing.T) {
	fx, c := keepFx(t)
	const typ = "test.ephemeral"
	fx.do(func(m *Manager) {
		m.registry[typ] = &typeEntry{spec: TypeSpec{Type: typ, Ephemeral: true}}
	})
	var e OutboxEntry
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), typ, []byte(`{}`), m.now())
		if len(m.st.Outbox) == n {
			t.Fatal("setup: not queued")
		}
		e = *m.st.Outbox[n]
		e.Ephemeral = false // as queued before 0.88.7
		m.keepDeposit(m.peer(c), &e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		if p := m.peer(c); p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatalf("the ephemeral %s was kept", typ)
		}
	})
}

// #342 review round.

// A lock's wipe (and a refused decoded state's) wipes the kept inners.
func TestKeepWipedWithTheState(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1","text":"secret"}`)
	fx.do(func(m *Manager) {
		inner := m.peer(c).Keep.Entries[0].Inner
		m.st.wipePlaintexts()
		if strings.Trim(string(inner), "\x00") != "" {
			t.Fatal("a kept inner outlived the state's wipe")
		}
	})
}

// The refusal's own pass: an entry left held at a passed mailbox keeps the
// later deposits to the peer's current mailbox behind it.
func TestRK14RefusalPassKeepsTheOrder(t *testing.T) {
	fx, c, mb := heldFx(t)
	first := send(t, fx, c, "test.note")
	later := send(t, fx, c, "test.note")
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newer-mailbox", PK: rkPub(rkKey(0x61))}
		later.Mailbox, later.RelayURL = p.Relay.Mailbox, p.Relay.URL
		first.Mailbox = mb // still addressed to the passed mailbox, which answers mailbox_unknown
	})
	fx.drain() // one pass: the relay answers mailbox_unknown at the passed mailbox
	fx.do(func(m *Manager) {
		if !first.RelayHeld || first.Done {
			t.Fatal("setup: the entry refused at the passed mailbox is not held for the next pass")
		}
		if later.Done {
			t.Fatal("a later deposit went ahead of the one refused at the passed mailbox")
		}
	})
}

// The window runs from the entry's latest 201; a locally deleted entry
// keeps its first.
func TestKeepWindowFromTheLatest201(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Keep = &RelayKeep{Entries: []KeptEntry{
			{InnerID: "kept", Type: "message.deliver", Mailbox: p.Relay.Mailbox, First: t0, At: t0.Add(10 * 24 * time.Hour)},
			{InnerID: "deleted", Type: "message.deliver", Mailbox: p.Relay.Mailbox, First: t0, At: t0.Add(10 * 24 * time.Hour), Deleted: true},
		}}
		m.keepTick(p, t0.Add(KeepWindow))
		if len(p.Keep.Entries) != 1 || p.Keep.Entries[0].InnerID != "kept" {
			t.Fatalf("at the first 201's window: %+v", p.Keep.Entries)
		}
		m.keepTick(p, t0.Add(10*24*time.Hour).Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("the latest 201's window did not end it")
		}
	})
}

// A deleted pinned entry leaving at its own window is audited.
func TestKeepDeletedPinnedLeavingAudited(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Keep = &RelayKeep{Entries: []KeptEntry{{InnerID: "del", Type: "message.deliver", Mailbox: p.Relay.Mailbox, First: t0, At: t0, Deleted: true}}}
		old := pinFollow(m, c)
		p.Keep.Pins[old] = t0.Add(24 * time.Hour) // the pin outlasts the entry's own window
		m.keepTick(p, t0.Add(KeepWindow))
		if !auditedIn(m, "keep_deleted_ended") || len(p.Keep.Entries) != 0 {
			t.Fatal("a deleted pinned entry left unaudited, or stayed")
		}
	})
}

// keepDeleted marks kept entries, and records a delete for a 201 still to
// come, whatever the switch says (the keep needs no rotation, 0.100.4).
func TestKeepDeletedWithRotationOff(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.gateShut = true
	fx.do(func(m *Manager) {
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		m.keepDeleted(c, "m-1")
		if !m.peer(c).Keep.Entries[0].Deleted {
			t.Fatal("a kept entry was not marked deleted with rotation off")
		}
		if _, ok := m.peer(c).Keep.Deleted["m-1"]; !ok {
			t.Fatal("no pre-201 record with rotation off")
		}
	})
}

// A pin made at a 201 runs from the follow (the follow message's position).
func TestKeepPinAt201FromTheFollow(t *testing.T) {
	fx, c := keepFx(t)
	var e OutboxEntry
	var follow time.Time
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), m.now())
		e = *m.st.Outbox[n]
		p := m.peer(c)
		// The relay's time for the follow, far off: never read for the pin.
		p.EarlierRelays = append(p.EarlierRelays, EarlierRelay{Relay: PeerRelay{Mailbox: e.Mailbox}, CutAt: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)})
		follow = m.now()
		pinFollow(m, c) // nothing kept yet: the passed mailbox is pinned all the same
		if at, ok := p.Keep.Pins[e.Mailbox]; !ok || !at.Equal(follow.UTC()) {
			t.Fatalf("the follow pinned %v (%v), want %v", at, ok, follow)
		}
	})
	fx.setClk(fx.clk.Add(time.Hour))
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.keepDeposit(p, &e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		if at := p.Keep.Pins[e.Mailbox]; !at.Equal(follow.UTC()) {
			t.Fatalf("pinned from %v, want the follow %v", at, follow)
		}
		if p.Keep.Entries[0].Mailbox != e.Mailbox {
			t.Fatal("not the entry's own mailbox")
		}
	})
}

// A 201 at a passed mailbox with no pin (a follow from before the hold
// applied) is pinned from the follow's relay time only when that is before
// the vault's now; a far-future or zero time is now.
func TestKeepFollowedAtClamped(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		past := now.Add(-10 * 24 * time.Hour)
		for _, tc := range []struct {
			name string
			cut  time.Time
			want time.Time
		}{
			{"far future", time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), now},
			{"zero", time.Time{}, now},
			{"far past", past, past},
		} {
			p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "passed"}, CutAt: tc.cut}}
			if got := m.followedAt(p, "passed", now); !got.Equal(tc.want) {
				t.Fatalf("%s: %v, want %v", tc.name, got, tc.want)
			}
		}
		// Two earlier mailboxes: each its own follow's time.
		p.EarlierRelays = []EarlierRelay{{Relay: PeerRelay{Mailbox: "a"}, CutAt: past}, {Relay: PeerRelay{Mailbox: "b"}, CutAt: past.Add(time.Hour)}}
		if got := m.followedAt(p, "a", now); !got.Equal(past) {
			t.Fatalf("a: %v", got)
		}
		if got := m.followedAt(p, "b", now); !got.Equal(past.Add(time.Hour)) {
			t.Fatalf("b: %v", got)
		}
		if got := m.followedAt(p, "c", now); !got.Equal(now) {
			t.Fatalf("a mailbox never followed: %v", got)
		}
	})
}

// A follow through a real rule U update pins the passed mailbox even with
// nothing kept for it yet.
func TestKeepPinThroughRuleUWithNothingKept(t *testing.T) {
	d, td, p, k := rkConnU(t)
	p.PeerFeatures = append(p.PeerFeatures, capRelayFollow)
	old := p.Relay.Mailbox
	k1 := rkKey(0x61)
	sendCFrom(d, td, rkPub(k), peerwire.TypeRelayAddressUpdate, rkMarshal(t, rkBody(t, d, k1, rkLink(t, k, k1))))
	if p.Keep == nil {
		t.Fatal("no pin made")
	}
	if _, ok := p.Keep.Pins[old]; !ok {
		t.Fatal("the follow did not pin the passed mailbox")
	}
}

// The unreadable-entry marker follows the same rules as an entry: none for
// a type that is not kept, and none without an inner id (audited), so that
// two such markers never overwrite each other.
func TestKeepUnreadableMarkerRules(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		n := len(m.st.Outbox)
		m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now())
		sealed := m.st.Outbox[n].Payload // c's epoch cannot read it back
		for _, e := range []*OutboxEntry{
			{Op: OpDeposit, PeerID: c, Mailbox: p.Relay.Mailbox, Type: "connection.removed", InnerID: "not-kept", Payload: sealed},
			{Op: OpDeposit, PeerID: c, Mailbox: p.Relay.Mailbox, Type: "message.deliver", Payload: sealed},
			{Op: OpDeposit, PeerID: c, Mailbox: p.Relay.Mailbox, Type: "message.deliver", Payload: sealed},
		} {
			m.keepDeposit(p, e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		}
		if p.Keep != nil && len(p.Keep.Entries) != 0 {
			t.Fatalf("markers kept: %+v", p.Keep.Entries)
		}
		if !auditedIn(m, "keep_unreadable_no_id") {
			t.Fatal("a marker without an inner id was not audited")
		}
		// Two entries without an inner id stay two.
		m.keepAdd(p, KeptEntry{Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: m.now(), First: m.now()}, &OutboxEntry{Mailbox: p.Relay.Mailbox}, m.now())
		m.keepAdd(p, KeptEntry{Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: m.now(), First: m.now()}, &OutboxEntry{Mailbox: p.Relay.Mailbox}, m.now())
		if len(p.Keep.Entries) != 2 {
			t.Fatalf("%d entries, want 2", len(p.Keep.Entries))
		}
	})
}

// A drop record lasts its latest entry's window from that entry's latest
// 201 (a retried deposit's), not its first.
func TestKeepDropRecordUntilFromTheRetry(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		e := &OutboxEntry{Mailbox: p.Relay.Mailbox}
		// The first 201, then the retry's an hour later, through keepAdd.
		m.keepAdd(p, KeptEntry{InnerID: "a", MsgID: "01J0001", Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: t0, First: t0}, e, t0)
		m.keepAdd(p, KeptEntry{InnerID: "a", MsgID: "01J0002", Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: t0.Add(time.Hour), First: t0.Add(time.Hour)}, e, t0.Add(time.Hour))
		k := p.Keep.Entries[0]
		if !k.First.Equal(t0) || !k.At.Equal(t0.Add(time.Hour)) {
			t.Fatalf("the retry: first %v, at %v", k.First, k.At)
		}
		m.keepDrop(p, &k, t0.Add(time.Hour))
		if r := p.Keep.Dropped[0]; !r.Until.Equal(t0.Add(time.Hour).Add(KeepWindow)) {
			t.Fatalf("until %v", r.Until)
		}
	})
}

// Upkeep and receipts are never told; a member message is.
func TestKeepToldTypes(t *testing.T) {
	for typ, want := range map[string]bool{"message.deliver": true, "profile.update": false, "relay.address.update": false, "message.receipt": false} {
		if got := keepTold(&KeptEntry{Type: typ}); got != want {
			t.Fatalf("%s told: %v", typ, got)
		}
	}
	if keepTold(&KeptEntry{Type: "message.deliver", Deleted: true}) {
		t.Fatal("a deleted message told")
	}
}

// An entry unreadable at its 201 keeps a marker, told at step 6.
func TestKeepUnreadableMarker(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		var sealed []byte
		n := len(m.st.Outbox)
		m.sendTo(m.peer("dev1"), "test.note", []byte(`{}`), m.now())
		sealed = m.st.Outbox[n].Payload // sealed for the app: c's epoch cannot read it back
		e := &OutboxEntry{Op: OpDeposit, PeerID: c, Mailbox: p.Relay.Mailbox, Type: "message.deliver", InnerID: "unreadable", Payload: sealed}
		m.keepDeposit(p, e, "01JAAAAAAAAAAAAAAAAAAAAAAA", m.now())
		k := p.Keep.Entries
		if len(k) != 1 || k[0].InnerID != "unreadable" || k[0].Inner != nil || k[0].Type != "message.deliver" {
			t.Fatalf("no marker: %+v", k)
		}
		pinFollow(m, c)
		m.keepTick(p, m.now().Add(KeepWindow))
	})
	told := false
	fx.do(func(m *Manager) {
		for _, a := range fx.sink.got {
			told = told || a.Kind == NoticeUnconfirmed && a.Ref == "unreadable"
		}
	})
	if !told {
		t.Fatal("the marker was not told at step 6")
	}
}

// Housekeeping runs the keep's ticks, also with rotation off.
func TestKeepTicksAtHousekeeping(t *testing.T) {
	fx, c := keepFx(t)
	fx.gateShut = true
	fx.do(func(m *Manager) {
		p := m.peer(c)
		fillKeep(m, c, 1, "message.deliver", 10, m.now())
		m.opt.RelayKeyRotation = false
		defer func() { m.opt.RelayKeyRotation = true }()
		m.housekeeping(m.now().Add(KeepWindow))
		if p.Keep != nil {
			t.Fatal("housekeeping did not run the keep's ticks with rotation off")
		}
	})
}

// At the cap a receipt anywhere goes before the oldest message.
func TestKeepCapReceiptFirstWherever(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		fillKeep(m, c, KeepEntries, "message.deliver", 10, m.now())
		fillKeep(m, c, 1, "message.receipt", 10, m.now())
		m.keepCap(p, m.now())
		for _, e := range p.Keep.Entries {
			if e.Type == "message.receipt" {
				t.Fatal("the receipt stayed and a message went")
			}
		}
		if p.Keep.Entries[0].InnerID != "message.deliver-0000" {
			t.Fatal("the oldest message went before the receipt")
		}
	})
}

// keepDeposit runs the cap.
func TestKeepDepositRunsTheCap(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) { fillKeep(m, c, KeepEntries, "message.receipt", 10, m.now()) })
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		if n := len(m.peer(c).Keep.Entries); n != KeepEntries {
			t.Fatalf("%d kept, want the cap", n)
		}
	})
}

// A receipt ends only its own message's keep; a device's receipt ends none.
func TestKeepReceiptOnlyItsOwn(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-2"}`)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		m.keepReceipt(p, []byte(`{"message_id":"m-1","receipt":"read","at":"2026-11-30T00:00:00Z"}`))
		if len(p.Keep.Entries) != 1 || p.Keep.Entries[0].MessageID != "m-2" {
			t.Fatal("a receipt ended another message's keep")
		}
		in := &envelope.Inner{Type: "message.receipt", Body: []byte(`{"message_id":"m-2","receipt":"read","at":"2026-11-30T00:00:00Z"}`)}
		m.dispatch(context.Background(), m.peer("dev1"), in, nil, nil, nil, m.now())
		if len(p.Keep.Entries) != 1 {
			t.Fatal("a device's receipt ended a connection's keep")
		}
	})
}

// countingReceipts refuses the receipt as a peer key, as a handler can.
type countingReceipts struct{ m *Manager }

func (h countingReceipts) Handle(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	h.m.peerKeyRefusals++
	return nil, nil
}

// A receipt refused as a peer key while handled ends no keep.
func TestKeepReceiptPeerKeyGate(t *testing.T) {
	fx, c := keepFx(t)
	sendBody(t, fx, c, "message.deliver", `{"message_id":"m-1"}`)
	fx.do(func(m *Manager) {
		old := m.registry["message.receipt"]
		defer func() { m.registry["message.receipt"] = old }()
		m.registry["message.receipt"] = &typeEntry{spec: TypeSpec{Type: "message.receipt", From: []string{KindConnection}}, handler: countingReceipts{m}}
		p := m.peer(c)
		in := &envelope.Inner{ID: "01JAAAAAAAAAAAAAAAAAAAAAAA", Type: "message.receipt", TS: m.now(),
			Body: []byte(`{"message_id":"m-1","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`)}
		m.dispatch(context.Background(), p, in, m.sessions[c].Current(), nil, nil, m.now())
		if len(p.Keep.Entries) != 1 {
			t.Fatal("a receipt refused as a peer key ended the keep")
		}
	})
}

// A second follow does not move a pin; a drop-record-only mailbox is
// pinned; records are per mailbox.
func TestKeepPinsAndRecords(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep = &RelayKeep{Dropped: []KeepDropRecord{{Mailbox: p.Relay.Mailbox, Count: 1, Ref: "r", Until: m.now().Add(KeepWindow)}}}
		old := pinFollow(m, c)
		first, ok := p.Keep.Pins[old]
		if !ok {
			t.Fatal("a drop-record-only mailbox was not pinned")
		}
		fx.setClk(fx.clk.Add(time.Hour))
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: "newest-mailbox", PK: rkPub(rkKey(0x62))}
		m.keepPin(p, []string{"newer-mailbox"}, m.now())
		if !p.Keep.Pins[old].Equal(first) {
			t.Fatal("a second follow moved the pin")
		}
		m.keepDrop(p, &KeptEntry{InnerID: "x", MsgID: "01J0001", Type: "message.deliver", Mailbox: "other", At: m.now()}, m.now())
		if len(p.Keep.Dropped) != 2 {
			t.Fatal("records are not per mailbox")
		}
	})
}

// A retried deposit keeps Deleted.
func TestKeepRetryKeepsDeleted(t *testing.T) {
	fx, c := keepFx(t)
	var e OutboxEntry
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendTo(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), m.now())
		e = *m.st.Outbox[n]
	})
	fx.drain()
	fx.do(func(m *Manager) {
		m.keepDeleted(c, "m-1")
		m.peer(c).Keep.Deleted = nil // only the entry's own mark
		m.keepDeposit(m.peer(c), &e, "01JRETRYAAAAAAAAAAAAAAAAAA", m.now())
		if !m.peer(c).Keep.Entries[0].Deleted {
			t.Fatal("a retry dropped Deleted")
		}
	})
}

// What leaves the keep is wiped: by a receipt, the window and the cap.
func TestKeepWipesWhatLeaves(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		mk := func(id, typ string, at time.Time) KeptEntry {
			return KeptEntry{InnerID: id, MessageID: id, Type: typ, Mailbox: p.Relay.Mailbox, At: at, First: at, Inner: []byte("plaintext")}
		}
		t0 := m.now()
		p.Keep = &RelayKeep{Entries: []KeptEntry{mk("r", "message.deliver", t0), mk("w", "message.deliver", t0.Add(-KeepWindow))}}
		rIn, wIn := p.Keep.Entries[0].Inner, p.Keep.Entries[1].Inner
		m.keepReceipt(p, []byte(`{"message_id":"r","receipt":"read","at":"2026-11-30T00:00:00Z"}`))
		m.keepTick(p, t0)
		if strings.Trim(string(rIn), "\x00") != "" || strings.Trim(string(wIn), "\x00") != "" {
			t.Fatal("an inner that left the keep was not wiped")
		}
		p.Keep = &RelayKeep{}
		fillKeep(m, c, KeepEntries+1, "message.deliver", 1, t0)
		p.Keep.Entries[0].Inner = []byte("plaintext")
		cIn := p.Keep.Entries[0].Inner
		m.keepCap(p, t0)
		if strings.Trim(string(cIn), "\x00") != "" {
			t.Fatal("an inner dropped at the cap was not wiped")
		}
	})
}

// Step 6's audits name the entry and the record's ref; upkeep is not told.
func TestKeepStep6AuditsAndUpkeep(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		t0 := m.now()
		p.Keep = &RelayKeep{
			Entries: []KeptEntry{
				{InnerID: "msg", Type: "message.deliver", Mailbox: p.Relay.Mailbox, At: t0, First: t0},
				{InnerID: "prof", Type: "profile.update", Mailbox: p.Relay.Mailbox, At: t0, First: t0},
			},
			Dropped: []KeepDropRecord{{Mailbox: p.Relay.Mailbox, Count: 2, MaxMsgID: "01J9", Ref: "rec-ref", Until: t0.Add(KeepWindow)}},
		}
		pinFollow(m, c)
		m.keepTick(p, t0.Add(KeepWindow))
		refs := map[string]bool{}
		for _, a := range m.st.Audit {
			if a.Event == "keep_unconfirmed" {
				refs[a.Ref] = true
			}
		}
		if !refs["msg"] || !refs["prof"] || !refs["rec-ref"] {
			t.Fatalf("step 6's audits: %v", refs)
		}
	})
	fx.do(func(m *Manager) {
		refs := map[string]int{}
		for _, a := range fx.sink.got {
			if a.Kind == NoticeUnconfirmed {
				refs[a.Ref]++
			}
		}
		if refs["prof"] != 0 {
			t.Fatal("upkeep was told")
		}
		if refs["msg"] != 1 || refs["rec-ref"] != 2 {
			t.Fatalf("the notices' refs: %v", refs)
		}
	})
}

// The kept entry stores the inner's exp; a lower-case msg_id is upper-cased;
// the cap by literal.
func TestKeepExpMsgIDAndLiterals(t *testing.T) {
	if KeepEntries != 2000 || KeepBytes != 8388608 || KeepWindow != 60*24*time.Hour {
		t.Fatal("the keep's sizes")
	}
	fx, c := keepFx(t)
	var e OutboxEntry
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Millisecond)
	fx.do(func(m *Manager) {
		n := len(m.st.Outbox)
		m.sendWith(m.peer(c), "message.deliver", []byte(`{"message_id":"m-1"}`), SendOptions{Exp: exp}, m.now())
		e = *m.st.Outbox[n]
		m.keepDeposit(m.peer(c), &e, "01jaaaaaaaaaaaaaaaaaaaaaaa", m.now())
		k := m.peer(c).Keep.Entries[0]
		if !k.Exp.Equal(exp) {
			t.Fatalf("exp %v, want %v", k.Exp, exp)
		}
		if k.MsgID != "01JAAAAAAAAAAAAAAAAAAAAAAA" {
			t.Fatalf("msg_id %q not upper-cased", k.MsgID)
		}
	})
}
