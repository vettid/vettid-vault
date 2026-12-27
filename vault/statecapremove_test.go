package vault

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// connectAgain: side inv makes an invitation, side acc accepts it, and both
// approve (the member's calls, made directly). It reports the accept's
// error ("" when accepted) and whether the two are then connected again:
// each holds one active connection, not suspended, to the other.
func connectAgain(t *testing.T, f *r29Fx, inv, acc int) (string, bool) {
	t.Helper()
	a, b := f.d[inv], f.d[acc]
	_, link := a.linkFor(t, time.Hour)
	write := func(m *Manager) {
		m.dirty = true
		if err := m.persist(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	b.m.mu.Lock()
	og, err := b.m.acceptInvite(context.Background(), link, "", f.clk)
	if err != nil {
		b.m.mu.Unlock()
		if he, ok := err.(*HandlerError); ok {
			return he.Code, false
		}
		return err.Error(), false
	}
	newID := og.New.ID
	write(b.m)
	b.m.mu.Unlock()
	f.settle()
	approve := func(m *Manager, dir, id string) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, r := range m.st.Requests {
			if r.Dir == dir && !r.Approved && (id == "" || r.ID == id) {
				if err := m.approveRequest(r, f.clk); err != nil {
					t.Fatalf("approve %s: %v", dir, err)
				}
				write(m)
				return true
			}
		}
		return false
	}
	if !approve(a.m, ReqIn, "") {
		return "no request at the inviter", false
	}
	f.settle()
	if !approve(b.m, ReqOut, newID) {
		return "no request at the accepter", false
	}
	f.settle()
	for _, d := range []*devFixture{a, b} {
		d.m.mu.Lock()
		n := 0
		for _, p := range d.m.st.Connections {
			if p.State == PeerActive && !p.suspended() {
				n++
			}
		}
		d.m.mu.Unlock()
		if n != 1 {
			return "", false
		}
	}
	return "", true
}

// removePaused: the paused side (1) removes side 0, side 0's vault
// reachable or not at the removal.
func removePaused(t *testing.T, f *r29Fx, reachable bool) {
	t.Helper()
	q := f.m(1)
	q.mu.Lock()
	q.removeConnection(f.p(1), "out", f.clk)
	q.dirty = true
	if err := q.persist(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	q.mu.Unlock()
	if !reachable {
		f.lose(1, 0, kAny)
	}
	f.settle()
}

// §7.5: a storage pause ends by the contact's removal. The paused vault
// removes the contact; its connection.removed reaches the contact's vault,
// which removes the connection too; then either side's invitation
// connects them again at once. Should the notice never arrive, the
// contact's vault still holds the connection: when the contact invites,
// the paused vault's hs.init is dropped there as from a known peer
// (hs_init_from_known_peer) and the contact's member sees no request; when
// the paused vault invites, the contact's acceptance ends in exists. Once
// the contact's member removes the connection too, either side connects.
func TestStateStoragePauseEndsByRemoval(t *testing.T) {
	for _, inv := range []int{0, 1} {
		t.Run(fmt.Sprintf("notice arrives, inviter %d", inv), func(t *testing.T) {
			f, _ := storageSuspended(t)
			room(f)
			removePaused(t, f, true)
			if code, ok := connectAgain(t, f, inv, 1-inv); !ok {
				t.Fatalf("not connected again: %q; audits %v / %v", code, auditEvents(f.d[0].m), auditEvents(f.d[1].m))
			}
		})
		t.Run(fmt.Sprintf("notice lost, inviter %d", inv), func(t *testing.T) {
			f, _ := storageSuspended(t)
			room(f)
			removePaused(t, f, false)
			code, ok := connectAgain(t, f, inv, 1-inv)
			if want := map[int]string{0: "no request at the inviter", 1: "exists"}[inv]; ok || code != want {
				t.Fatalf("connected %v, %q: want %q", ok, code, want)
			}
		})
		t.Run(fmt.Sprintf("notice lost, both removed, inviter %d", inv), func(t *testing.T) {
			f, _ := storageSuspended(t)
			room(f)
			removePaused(t, f, false)
			p := f.m(0)
			p.mu.Lock()
			for _, c := range p.st.Connections {
				p.removeConnection(c, "out", f.clk) // its member removes the connection too
			}
			p.dirty = true
			if err := p.persist(context.Background(), false); err != nil {
				t.Fatal(err)
			}
			p.mu.Unlock()
			f.settle()
			if code, ok := connectAgain(t, f, inv, 1-inv); !ok {
				t.Fatalf("not connected after both removed: %q", code)
			}
		})
	}
}
