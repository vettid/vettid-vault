package vault

import (
	"context"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/peerwire"
)

// markResent gives inner id id the told-once mark a reserved resend has.
func markResent(p *Peer, id string, at time.Time) {
	if p.Resent == nil {
		p.Resent = map[string]ResentMark{}
	}
	p.Resent[id] = ResentMark{At: at}
}

// dropReserved drops a copy of inner id id (message msg) into mailbox mb's
// drop record, reserved there, and returns that record's index.
func dropReserved(t *testing.T, m *Manager, p *Peer, id, msg, mb string) int {
	t.Helper()
	if p.Keep == nil {
		p.Keep = &RelayKeep{}
	}
	now := m.now()
	e := KeptEntry{InnerID: id, MessageID: msg, MsgID: "009", At: now, First: now, Mailbox: mb, Type: "message.deliver"}
	m.keepDrop(p, &e, now)
	for i, r := range p.Keep.Dropped {
		if r.Mailbox == mb {
			for _, rid := range r.Reserved {
				if rid == id {
					return i
				}
			}
		}
	}
	t.Fatalf("setup: %s not reserved in %s's record: %+v", id, mb, p.Keep.Dropped)
	return -1
}

// TestUnopenedSettledAtEachExpiry: wherever a copy of a reserved message
// ends at its exp (drop.held_expired, never told), its mark is settled, so
// no drop record tells it later (§8.3: an expired one is not told).
func TestUnopenedSettledAtEachExpiry(t *testing.T) {
	held := func(m *Manager, c string) *OutboxEntry {
		e := &OutboxEntry{ID: "o-x", Op: OpDeposit, PeerID: c, InnerID: "m-x", Type: "message.deliver",
			Held: []byte("a held inner, unsealed"), HeldExp: m.now().Add(-time.Second)}
		m.st.Outbox = append(m.st.Outbox, e)
		markResent(m.peer(c), "m-x", m.now())
		return e
	}
	cases := map[string]func(t *testing.T, fx *rotFx, c string) []string{
		"a kept entry, pinned": func(t *testing.T, fx *rotFx, c string) (ids []string) {
			fx.do(func(m *Manager) {
				p := m.peer(c)
				fillKeep(m, c, 1, "message.deliver", 10, m.now())
				p.Keep.Entries[0].Exp = m.now().Add(time.Hour)
				ids = []string{p.Keep.Entries[0].InnerID}
				markResent(p, ids[0], m.now())
				pinFollow(m, c)
				m.keepTick(p, m.now().Add(time.Hour))
			})
			return ids
		},
		"a kept entry, not pinned": func(t *testing.T, fx *rotFx, c string) (ids []string) {
			fx.do(func(m *Manager) {
				p := m.peer(c)
				fillKeep(m, c, 1, "message.deliver", 10, m.now())
				p.Keep.Entries[0].Exp = m.now().Add(time.Hour)
				ids = []string{p.Keep.Entries[0].InnerID}
				markResent(p, ids[0], m.now())
				m.keepTick(p, m.now().Add(time.Hour))
				if p.Keep != nil && len(p.Keep.Entries) != 0 {
					t.Fatal("setup: the expired entry stayed")
				}
			})
			return ids
		},
		"a kept entry at a telling": func(t *testing.T, fx *rotFx, c string) (ids []string) {
			old, _ := keepThree(t, fx, c)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				for i := range p.Keep.Entries {
					p.Keep.Entries[i].Exp = m.now().Add(-time.Second)
					ids = append(ids, p.Keep.Entries[i].InnerID)
					markResent(p, p.Keep.Entries[i].InnerID, m.now())
				}
				m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
			})
			return ids
		},
		"reserving its resend": func(t *testing.T, fx *rotFx, c string) (ids []string) {
			k := qKept(t, fx, c, "m-1")
			fx.do(func(m *Manager) {
				qWithExp(t, m, c, m.now().Add(-time.Second))
				markResent(m.peer(c), k.InnerID, m.now())
				qNotice(m, c, k.Mailbox, k.MsgID)
				if len(qResends(m, c)) != 0 {
					t.Fatal("setup: an expired message's resend was made")
				}
			})
			return []string{k.InnerID}
		},
		"a held entry at sealing": func(t *testing.T, fx *rotFx, c string) []string {
			fx.do(func(m *Manager) {
				e := held(m, c)
				m.sealHeld(m.peer(c))
				if !e.Done {
					t.Fatal("setup: not ended at sealing")
				}
			})
			return []string{"m-x"}
		},
		"a held entry at the drain": func(t *testing.T, fx *rotFx, c string) []string {
			fx.do(func(m *Manager) {
				e := held(m, c)
				m.drainOutbox(context.Background())
				if !e.Done {
					t.Fatal("setup: not ended at the drain")
				}
			})
			return []string{"m-x"}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			fx, c := keepFx(t)
			ids := setup(t, fx, c)
			if len(ids) == 0 {
				t.Fatal("setup: no ids")
			}
			fx.do(func(m *Manager) {
				p := m.peer(c)
				for _, id := range ids {
					if !p.Resent[id].Settled {
						t.Fatalf("%s expired, its mark not settled: %+v", id, p.Resent[id])
					}
				}
			})
		})
	}
}

// TestUnopenedDeleteSettles: the member's delete settles every copy the
// vault still holds, at once, so that a drop record holding the message
// reserved never tells it, whatever ends first: a resend still waiting
// (which goes on: 0.100.4) or a kept copy.
func TestUnopenedDeleteSettles(t *testing.T) {
	for _, held := range []string{"a resend still waiting", "a kept copy"} {
		t.Run(held, func(t *testing.T) {
			fx, c := keepFx(t)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				now := m.now()
				markResent(p, "m-b", now)
				var resend *OutboxEntry
				if held == "a resend still waiting" {
					resend = &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b",
						Type: "message.deliver", Resend: true, KeepFirst: now}
					m.st.Outbox = append(m.st.Outbox, resend)
				} else {
					fillKeep(m, c, 1, "message.deliver", 10, now)
					p.Keep.Entries[0].InnerID, p.Keep.Entries[0].MessageID = "m-b", "msg-b"
				}
				i := dropReserved(t, m, p, "m-b", "msg-b", "mb-other")
				m.keepDeleted(c, "msg-b")
				if !p.Resent["m-b"].Settled {
					t.Fatalf("deleted, not settled: %+v", p.Resent["m-b"])
				}
				if resend != nil && resend.Done {
					t.Fatal("setup: the resend did not go on")
				}
				m.keepRecordUnconfirmed(p, &p.Keep.Dropped[i], now)
				if resend != nil {
					m.notDelivered(resend, "undelivered_window", now)
				}
				m.resentTicks()
			})
			if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
				t.Fatalf("a deleted message was told %d times", n)
			}
		})
	}
}

// A message deleted under an earlier version (its mark not settled then)
// is settled when its re-deposit ends at its bound.
func TestUnopenedDeletedEarlierSettlesAtItsEnd(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		markResent(p, "m-b", now)
		if p.Keep == nil {
			p.Keep = &RelayKeep{}
		}
		p.Keep.Deleted = map[string]time.Time{"msg-b": now.Add(-KeepWindow)}
		o := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b",
			Type: "message.deliver", Resend: true, KeepFirst: now.Add(-KeepWindow - time.Hour)}
		m.st.Outbox = append(m.st.Outbox, o)
		m.deletedRedepositTicks(now)
		if !o.Done || !p.Resent["m-b"].Settled {
			t.Fatalf("done %v, mark %+v", o.Done, p.Resent["m-b"])
		}
	})
}

// A delivered receipt that takes a kept copy of a reserved message settles
// it: the drop record holding its other copy tells nothing.
func TestUnopenedReceiptForAKeptCopySettles(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		markResent(p, "m-b", now)
		fillKeep(m, c, 1, "message.deliver", 10, now)
		p.Keep.Entries[0].InnerID, p.Keep.Entries[0].MessageID = "m-b", "msg-b"
		i := dropReserved(t, m, p, "m-b", "msg-b", "mb-other")
		m.keepReceipt(p, []byte(`{"message_id":"msg-b","receipt":"delivered","at":"2026-11-30T00:00:00Z"}`))
		if p.Keep == nil || len(p.Keep.Entries) != 0 || !p.Resent["m-b"].Settled {
			t.Fatalf("kept %d, mark %+v", len(p.Keep.Entries), p.Resent["m-b"])
		}
		m.keepRecordUnconfirmed(p, &p.Keep.Dropped[i], now)
	})
	if n := len(fx.acts(NoticeUnconfirmed)); n != 0 {
		t.Fatalf("a delivered message was told %d times", n)
	}
}

// No copy tells a settled message, whatever ends it.
func TestUnopenedSettledMarkNeverTold(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Resent = map[string]ResentMark{"m-b": {At: m.now(), Settled: true}}
		o := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b",
			Type: "message.deliver", Resend: true}
		m.st.Outbox = append(m.st.Outbox, o)
		m.notDelivered(o, "undelivered_window", m.now())
	})
	if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
		t.Fatalf("a settled message was told %d times", n)
	}
}

// TestUnopenedRecordEndsExpiredCopiesFirst: a drop record that tells (at
// its pin's end or at a telling) first ends the copies of its reserved
// messages past their exp that housekeeping has not ended yet (it ends a
// record's pin before its resends; a telling comes at any time): a resend
// past its own exp, or a held copy past its held exp, ends held_expired,
// untold, and the record tells nothing of it.
func TestUnopenedRecordEndsExpiredCopiesFirst(t *testing.T) {
	for _, at := range []string{"the pin's end", "a telling"} {
		for _, copy := range []string{"a resend", "a held copy"} {
			t.Run(at+", "+copy, func(t *testing.T) {
				fx, c := keepFx(t)
				fx.do(func(m *Manager) {
					p := m.peer(c)
					now := m.now()
					markResent(p, "m-b", now)
					o := &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b", Type: "message.deliver"}
					if copy == "a resend" {
						o.Resend, o.ResendExp = true, now.Add(time.Hour)
					} else {
						o.Held, o.HeldExp = []byte("a held inner, unsealed"), now.Add(time.Hour)
					}
					other := &OutboxEntry{ID: "o-z", Op: OpDeposit, PeerID: "another-peer", InnerID: "m-z", Type: "message.deliver",
						Held: []byte("another peer's held inner"), HeldExp: now.Add(time.Hour)}
					m.st.Outbox = append(m.st.Outbox, o, other)
					dropReserved(t, m, p, "m-b", "msg-b", p.Relay.Mailbox)
					old := pinFollow(m, c)
					if at == "the pin's end" {
						m.keepTick(p, now.Add(KeepWindow))
					} else {
						later := now.Add(2 * time.Hour)
						m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, later, later)
					}
					if p.Keep != nil && len(p.Keep.Dropped) != 0 {
						t.Fatalf("setup: the record did not end: %+v", p.Keep.Dropped)
					}
					if !o.Done || !p.Resent["m-b"].Settled || !auditedIn(m, "held_expired") {
						t.Fatalf("done %v, mark %+v", o.Done, p.Resent["m-b"])
					}
					if auditedIn(m, "keep_unconfirmed") {
						t.Fatal("audited keep_unconfirmed for an expired message")
					}
					if other.Done {
						t.Fatal("another peer's copy was ended by this peer's record")
					}
				})
				if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
					t.Fatalf("an expired message was told %d times", n)
				}
			})
		}
	}
}

// auditsOf counts the audit entries of event ev for ref.
func auditsOf(m *Manager, ev, ref string) int {
	n := 0
	for _, a := range m.st.Audit {
		if a.Event == ev && a.Ref == ref {
			n++
		}
	}
	return n
}

// A record ends only the held copies that have expired: one exactly at its
// exp ends, one with a later exp and one with none stay.
func TestUnopenedRecordKeepsLiveHeldCopies(t *testing.T) {
	for _, at := range []string{"the pin's end", "a telling"} {
		t.Run(at, func(t *testing.T) {
			fx, c := keepFx(t)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				now := m.now()
				markResent(p, "m-b", now)
				dropReserved(t, m, p, "m-b", "msg-b", p.Relay.Mailbox)
				when := now.Add(KeepWindow)
				if at == "a telling" {
					when = now.Add(2 * time.Hour)
				}
				held := func(id string, exp time.Time) *OutboxEntry {
					return &OutboxEntry{ID: "o-" + id, Op: OpDeposit, PeerID: c, InnerID: id, MessageID: "msg-" + id,
						Type: "message.deliver", Held: []byte("held inner " + id), HeldExp: exp}
				}
				edge := held("m-edge", when)
				later := held("m-later", when.Add(time.Second))
				none := held("m-none", time.Time{})
				m.st.Outbox = append(m.st.Outbox, edge, later, none)
				old := pinFollow(m, c)
				if at == "the pin's end" {
					m.keepTick(p, when)
				} else {
					m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, when, when)
				}
				if !edge.Done || auditsOf(m, "held_expired", "m-edge") != 1 {
					t.Fatalf("the copy at its exp: done %v, held_expired %d", edge.Done, auditsOf(m, "held_expired", "m-edge"))
				}
				for _, o := range []*OutboxEntry{later, none} {
					if o.Done || o.Held == nil || auditsOf(m, "held_expired", o.InnerID) != 0 {
						t.Fatalf("a live held copy %s was ended", o.InnerID)
					}
				}
			})
		})
	}
}

// A resend whose exp and cutoff have both passed before one housekeeping
// ends as expired (§8.3): held_expired once, never told.
func TestUnopenedResendExpiredBeforeItsCutoff(t *testing.T) {
	fx, c := keepFx(t)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		now := m.now()
		markResent(p, "m-b", now)
		m.st.Outbox = append(m.st.Outbox, &OutboxEntry{ID: "o-b", Op: OpDeposit, PeerID: c, InnerID: "m-b", MessageID: "msg-b",
			Type: "message.deliver", Resend: true, ResendExp: now.Add(time.Hour), Cutoff: now.Add(2 * time.Hour),
			Held: []byte("a resend's held inner")})
		m.housekeeping(now.Add(3 * time.Hour))
		if n := auditsOf(m, "held_expired", "m-b"); n != 1 {
			t.Fatalf("held_expired %d times, want 1", n)
		}
		if auditsOf(m, "undelivered_cutoff", "m-b") != 0 {
			t.Fatal("the expired resend ended at its cutoff")
		}
	})
	if n := len(fx.acts(NoticeUnconfirmed)) + len(fx.acts(NoticeNotDelivered)); n != 0 {
		t.Fatalf("an expired resend was told %d times", n)
	}
}
