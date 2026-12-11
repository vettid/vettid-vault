package vault

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-relay/relayclient"
	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// PR 9b: §3.4.2 RK14 step 5's "Attachments": for a kept
// message.attachment.deliver whose blob was in the ended mailbox, Q makes a
// fresh upload to P's current mailbox first, under §10.5.1's conditions for
// answering a missing, and the message is deposited again with the new
// blob and expires_at; otherwise it goes without them.

const (
	att9bID  = "01JB2Z6V9K3M4N5P6Q7R8S9TA0"
	att9bMsg = "01JB2Z6V9K3M4N5P6Q7R8S9TA1"
	newBlob  = "01JB2Z6V9K3M4N5P6Q7R8S0001" // rotRelay's PutBlob
)

// att9bFx keeps an attachment's deliver to c (its blob "b-old"), records
// the outgoing attachment (sending, its blob stored) unless edit drops it,
// and returns the fixture after P's telling for the old mailbox.
func att9bFx(t *testing.T, edit func(m *Manager, a *AttEntry)) (*rotFx, string) {
	t.Helper()
	return att9bFxView(t, attwire.PeerViewJSON(&attwire.Blob{ID: "b-old", Key: make([]byte, 32), Size: 10, Mime: attwire.MimeJPEG},
		time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), "photo", 10, 4, 4, []byte{1}), edit)
}

func att9bFxView(t *testing.T, view []byte, edit func(m *Manager, a *AttEntry)) (*rotFx, string) {
	t.Helper()
	fx, c := keepFx(t)
	sendBody(t, fx, c, TypeAttDeliver, `{"message_id":"`+att9bMsg+`","sent_at":"2026-12-01T00:00:00Z","attachment":`+string(view)+`}`)
	fx.do(func(m *Manager) {
		a := &AttEntry{ID: att9bID, Conn: c, Msg: att9bMsg, Dir: DirOut, State: AttSending, CW: true, Size: 10,
			Kind: "photo", Width: 4, Height: 4, SentAt: m.now().Add(-time.Hour),
			DeliverID: "01JB2Z6V9K3M4N5P6Q7R8S9TF0"} // delivered before, to the ended mailbox
		m.st.attach().Entries[att9bID] = a
		if edit != nil {
			edit(m, a)
		}
		p := m.peer(c)
		old := p.Relay.Mailbox
		k1 := rkKey(0x6a)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
	})
	fx.drain()
	return fx, c
}

// att9bRun runs the attachment's one delivery as the runner would (a
// runner without its loop), with the relay's upload answering err.
func att9bRun(t *testing.T, fx *rotFx, err error, check ...func(m *Manager)) {
	t.Helper()
	var r *attRunner
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		r = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		m.att = r
	})
	fx.w.mu.Lock()
	fx.w.blobErr = err
	fx.w.mu.Unlock()
	fx.m.deliver(context.Background(), r, att9bID, []byte("0123456789"), true, false)
	fx.do(func(m *Manager) { m.att = nil })
	for _, f := range check {
		fx.do(f)
	}
	fx.drain()
}

// keptBody is the one kept entry's inner id and body.
func keptBody(t *testing.T, fx *rotFx, c string) (string, string) {
	t.Helper()
	ks := kept(fx, c)
	if len(ks) != 1 {
		t.Fatalf("%d kept", len(ks))
	}
	in, err := envelope.ParseInner(ks[0].Inner, envelope.ModeSealed)
	if err != nil {
		t.Fatal(err)
	}
	return ks[0].InnerID, string(in.Body)
}

func att9b(fx *rotFx) (a AttEntry) {
	fx.do(func(m *Manager) { a = *m.st.Attach.Entries[att9bID] })
	return a
}

// The upload is owed first and nothing is deposited until it is made; then
// the same message (its inner id, message_id, sent_at) goes again with the
// new blob and expires_at, counted as a re-offer and a re-upload.
func TestRedepositUploadsFirst(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	a := att9b(fx)
	if !a.Owed || a.Redeposit != first || a.RedepositCutoff.IsZero() {
		t.Fatalf("upload not owed first: %+v", a)
	}
	fx.do(func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done {
				t.Fatalf("deposited before the upload: %+v", o)
			}
		}
		if k := m.peer(c).Keep.Entries[0]; k.Mailbox != "" {
			t.Fatalf("still in the ended mailbox: %q", k.Mailbox)
		}
	})
	att9bRun(t, fx, nil, func(m *Manager) {
		// before its 201: the outbox entry carries the cutoff, first 201 and message_id
		k := m.peer(c).Keep.Entries[0]
		n := 0
		for _, o := range m.st.Outbox {
			if !o.Done && o.InnerID == first {
				n++
				if !o.Cutoff.Equal(k.Cutoff) || !o.KeepFirst.Equal(k.First) || o.MessageID != att9bMsg || o.Tried {
					t.Fatalf("re-deposit entry %+v", o)
				}
			}
		}
		if n != 1 {
			t.Fatalf("%d re-deposits queued", n)
		}
	})
	id, b := keptBody(t, fx, c)
	if id != first || !strings.Contains(b, newBlob) || strings.Contains(b, "b-old") || !strings.Contains(b, "expires_at") ||
		!strings.Contains(b, `"message_id":"`+att9bMsg+`"`) || !strings.Contains(b, `"sent_at":"2026-12-01T00:00:00Z"`) {
		t.Fatalf("re-deposit %s %s", id, b)
	}
	a = att9b(fx)
	if a.Owed || a.Redeposit != "" || a.Reoffers != 1 || a.DeliverID != first {
		t.Fatalf("after the re-deposit: %+v", a)
	}
	fx.do(func(m *Manager) {
		if n := len(m.st.attach().Reuploads[c]); n != 1 {
			t.Fatalf("%d re-uploads counted", n)
		}
		if !auditedIn(m, "redeposit_upload") || !auditedIn(m, "redeposit") {
			t.Fatal("not audited")
		}
	})
}

// Without §10.5.1's conditions the message goes at once without blob.
func TestRedepositWithoutTheConditionsGoesWithoutBlob(t *testing.T) {
	cases := map[string]func(m *Manager, a *AttEntry){
		"no attachment": func(m *Manager, a *AttEntry) { delete(m.st.Attach.Entries, a.ID) },
		"delivered":     func(_ *Manager, a *AttEntry) { a.State = AttDelivered },
		"failed bad":    func(_ *Manager, a *AttEntry) { a.State, a.Reason = AttFailed, ReasonBad },
		"blob gone":     func(_ *Manager, a *AttEntry) { a.CW = false },
		"past missing_window": func(m *Manager, a *AttEntry) {
			a.SentAt = m.now().Add(-attwire.MissingWindow - time.Minute)
		},
		"reoffers spent": func(m *Manager, a *AttEntry) { a.Reoffers = m.attLim().Reoffers },
		"peer_reuploads spent": func(m *Manager, a *AttEntry) {
			for i := 0; i < m.attLim().PeerReuploads; i++ {
				m.st.attach().Reuploads[a.Conn] = append(m.st.attach().Reuploads[a.Conn], AttStamp{At: m.now(), Bytes: 1})
			}
		},
		"another message": func(_ *Manager, a *AttEntry) { a.Msg = "01JB2Z6V9K3M4N5P6Q7R8S9TA9" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			fx, c := att9bFx(t, edit)
			_, b := keptBody(t, fx, c)
			if strings.Contains(b, "blob") || strings.Contains(b, "expires_at") || !strings.Contains(b, att9bMsg) {
				t.Fatalf("re-deposited body %s", b)
			}
			fx.do(func(m *Manager) {
				if e := m.st.Attach.Entries[att9bID]; e != nil && (e.Redeposit != "" || e.Owed) {
					t.Fatalf("upload owed: %+v", e)
				}
			})
		})
	}
}

// failed (unconfirmed) still qualifies, and goes back to sending.
func TestRedepositUploadFromFailedUnconfirmed(t *testing.T) {
	fx, _ := att9bFx(t, func(_ *Manager, a *AttEntry) { a.State, a.Reason = AttFailed, ReasonUnconfirmed })
	if a := att9b(fx); a.State != AttSending || a.Redeposit == "" || !a.Owed {
		t.Fatalf("%+v", a)
	}
}

// An upload refused for good: the message goes without blob. A transient
// failure keeps it owed, nothing deposited.
func TestRedepositUploadRefused(t *testing.T) {
	fx, c := att9bFx(t, nil)
	att9bRun(t, fx, relayErr(503, "unavailable"))
	if a := att9b(fx); a.Redeposit == "" || !a.Owed {
		t.Fatalf("a transient failure ended the owed upload: %+v", a)
	}
	if _, b := keptBody(t, fx, c); !strings.Contains(b, "b-old") {
		t.Fatalf("deposited on a transient failure: %s", b)
	}
	fx.setClk(fx.clk.Add(time.Hour))
	att9bRun(t, fx, relayErr(403, CodeMailboxUnknown))
	_, b := keptBody(t, fx, c)
	if strings.Contains(b, "blob") || strings.Contains(b, "expires_at") || !strings.Contains(b, att9bMsg) {
		t.Fatalf("after a refusal: %s", b)
	}
	if a := att9b(fx); a.Redeposit != "" || a.Reoffers != 0 {
		t.Fatalf("%+v", a)
	}
}

// The attachment failing while its upload is owed (missing_window, a
// refusal at housekeeping): the message goes at once without blob.
func TestRedepositUploadEndedByTheAttachment(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		m.attFail(m.st.Attach.Entries[att9bID], ReasonUnconfirmed, m.now())
	})
	fx.drain()
	_, b := keptBody(t, fx, c)
	if strings.Contains(b, "blob") || !strings.Contains(b, att9bMsg) {
		t.Fatalf("after the attachment failed: %s", b)
	}
	if a := att9b(fx); a.Redeposit != "" {
		t.Fatalf("%+v", a)
	}
}

// Still waiting at its cutoff (no budget, no token, a lock): told, as any
// re-deposit at its cutoff, and no longer owed for it.
func TestRedepositUploadAtItsCutoff(t *testing.T) {
	fx, _ := att9bFx(t, nil)
	cut := att9b(fx).RedepositCutoff
	fx.do(func(m *Manager) {
		m.redepositUploadTicks(cut.Add(-time.Second))
		if m.st.Attach.Entries[att9bID].Redeposit == "" {
			t.Fatal("ended before its cutoff")
		}
		m.redepositUploadTicks(cut)
		if e := m.st.Attach.Entries[att9bID]; e.Redeposit != "" || e.Owed {
			t.Fatalf("%+v", e)
		}
	})
	fx.do(func(m *Manager) {
		for _, n := range fx.sink.got {
			if n.Kind == NoticeUnconfirmed {
				return
			}
		}
		t.Fatal("not told at the cutoff")
	})
}

// The upload made after the cutoff, or after the kept message has gone:
// nothing is deposited (told, or audited).
func TestRedepositUploadTooLate(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.setClk(att9b(fx).RedepositCutoff)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].Attempts = 2 }) // tried before
	att9bRun(t, fx, nil, func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done {
				t.Fatalf("queued past its cutoff: %+v", o)
			}
		}
	})
	if _, b := keptBody(t, fx, c); !strings.Contains(b, "b-old") {
		t.Fatalf("deposited past its cutoff: %s", b)
	}
	if !told9b(fx) {
		t.Fatal("not told past its cutoff")
	}
	if a := att9b(fx); a.Reoffers != 1 || a.Redeposit != "" || a.Owed || a.Attempts != 0 {
		t.Fatalf("the upload made was not counted, or the re-deposit not ended: %+v", a)
	}
	fx2, c2 := att9bFx(t, nil)
	fx2.do(func(m *Manager) { m.peer(c2).Keep.Entries = nil })
	att9bRun(t, fx2, nil)
	fx2.do(func(m *Manager) {
		if !auditedIn(m, "redeposit_upload_gone") {
			t.Fatal("not audited")
		}
		for _, o := range m.st.Outbox {
			if !o.Done {
				t.Fatalf("deposited without its kept message: %+v", o)
			}
		}
	})
}

// A second telling covering the same kept message owes nothing more.
func TestRedepositUploadOwedOnce(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		e := &p.Keep.Entries[0]
		if !m.uploadFirst(p, e, m.now()) {
			t.Fatal("the owed upload not recognised")
		}
		if n := m.st.Attach.Entries[att9bID]; n.Redeposit != e.InnerID {
			t.Fatalf("%+v", n)
		}
	})
}

func told9b(fx *rotFx) (told bool) {
	fx.do(func(m *Manager) {
		for _, n := range fx.sink.got {
			told = told || n.Kind == NoticeUnconfirmed
		}
	})
	return told
}

// Toward a suspended connection no upload is owed: the message is told at
// once, as any re-deposit there.
func TestRedepositUploadNotOwedWhenSuspended(t *testing.T) {
	fx, _ := att9bFx(t, func(m *Manager, a *AttEntry) { m.peer(a.Conn).Conflict = &RotationConflict{} })
	if a := att9b(fx); a.Redeposit != "" || a.Owed {
		t.Fatalf("upload owed toward a suspended connection: %+v", a)
	}
	if !told9b(fx) {
		t.Fatal("not told at once")
	}
}

// Housekeeping ends an upload still waiting at its cutoff.
func TestRedepositUploadCutoffThroughHousekeeping(t *testing.T) {
	fx, _ := att9bFx(t, nil)
	cut := att9b(fx).RedepositCutoff
	fx.do(func(m *Manager) { m.housekeeping(cut) })
	if a := att9b(fx); a.Redeposit != "" || !told9b(fx) {
		t.Fatalf("housekeeping left it: %+v", a)
	}
}

// queuedWithoutBlob reports whether the kept message's re-deposit is
// queued, without blob and expires_at.
func queuedWithoutBlob(t *testing.T, m *Manager, inner string) bool {
	t.Helper()
	for _, o := range m.st.Outbox {
		if o.Done || o.InnerID != inner && heldID(o.Held) != inner {
			continue
		}
		return true
	}
	return false
}

// The kept message leaving the keep while its upload is owed (the cap, its
// window) goes at once without blob: never left neither deposited nor told.
func TestRedepositUploadKeptLeaving(t *testing.T) {
	for _, how := range []string{"cap", "window"} {
		t.Run(how, func(t *testing.T) {
			fx, c := att9bFx(t, nil)
			first, _ := keptBody(t, fx, c)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				if how == "cap" {
					m.keepDrop(p, &p.Keep.Entries[0], m.now())
					if !queuedWithoutBlob(t, m, first) {
						t.Fatal("not deposited as it left the keep")
					}
				} else {
					// its window: at its cutoff too here (the clock stood still), so told
					m.keepTick(p, keepBase(&p.Keep.Entries[0]).Add(KeepWindow))
				}
				if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" || a.Owed {
					t.Fatalf("%+v", a)
				}
			})
			if how == "window" {
				if !told9b(fx) {
					t.Fatal("not told as it left the keep at its cutoff")
				}
				return
			}
			fx.drain()
			if _, b := keptBody(t, fx, c); strings.Contains(b, "blob") || !strings.Contains(b, att9bMsg) {
				t.Fatalf("re-deposited %s", b)
			}
		})
	}
}

// A deleted message leaving the keep takes its owed upload with it,
// audited only.
func TestRedepositUploadDeletedLeaving(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Deleted = true
		m.keepTick(p, keepBase(&p.Keep.Entries[0]).Add(KeepWindow))
		if queuedWithoutBlob(t, m, first) || !auditedIn(m, "redeposit_upload_ended") {
			t.Fatal("a deleted message's owed upload not ended, audited")
		}
		if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" {
			t.Fatalf("%+v", a)
		}
	})
}

// The member deleting the message while its upload is owed: it is still
// deposited again (without blob), as any re-deposit of a deleted message.
func TestRedepositUploadMessageDeleted(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		(managerHost{m}).AttachErase(nil, att9bID)
		if !queuedWithoutBlob(t, m, first) {
			t.Fatal("not deposited at the delete")
		}
		if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" || a.Owed {
			t.Fatalf("%+v", a)
		}
	})
}

// A deliver first sent without a blob (after a quota) owes no upload: its
// blob was never in the ended mailbox.
func TestRedepositNoUploadWithoutAKeptBlob(t *testing.T) {
	view := attwire.PeerViewJSON(nil, time.Time{}, "photo", 10, 4, 4, []byte{1})
	fx, c := att9bFxView(t, view, nil)
	if a := att9b(fx); a.Redeposit != "" || a.Owed {
		t.Fatalf("upload owed for a deliver without blob: %+v", a)
	}
	if _, b := keptBody(t, fx, c); strings.Contains(b, "blob") || !strings.Contains(b, att9bMsg) {
		t.Fatalf("re-deposited %s", b)
	}
}

// A delivered or read receipt for the message ends the upload owed for its
// re-deposit: P has it.
func TestRedepositUploadEndedByAReceipt(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		m.keepReceipt(m.peer(c), []byte(`{"message_id":"`+att9bMsg+`","receipt":"delivered"}`))
		if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" || a.Owed {
			t.Fatalf("still owed after the receipt: %+v", a)
		}
		if !auditedIn(m, "redeposit_receipt_ended") {
			t.Fatal("not audited")
		}
	})
}

// --- (GC #21960) ---

const att9bID2 = "01JB2Z6V9K3M4N5P6Q7R8S9TB0"
const att9bMsg2 = "01JB2Z6V9K3M4N5P6Q7R8S9TB1"

// (Item 1) The uploads owed count against peer_reuploads: with room for
// one, a second kept attachment goes at once without blob.
func TestRedepositBudgetCountsOwedUploads(t *testing.T) {
	fx, c := keepFx(t)
	view := attwire.PeerViewJSON(&attwire.Blob{ID: "b-old", Key: make([]byte, 32), Size: 10, Mime: attwire.MimeJPEG},
		time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), "photo", 10, 4, 4, []byte{1})
	for _, msg := range []string{att9bMsg, att9bMsg2} {
		sendBody(t, fx, c, TypeAttDeliver, `{"message_id":"`+msg+`","sent_at":"2026-12-01T00:00:00Z","attachment":`+string(view)+`}`)
	}
	fx.do(func(m *Manager) {
		lim := DefaultAttachLimits
		lim.PeerReuploads = 1
		m.opt.AttachLimits = &lim
		for id, msg := range map[string]string{att9bID: att9bMsg, att9bID2: att9bMsg2} {
			m.st.attach().Entries[id] = &AttEntry{ID: id, Conn: c, Msg: msg, Dir: DirOut, State: AttSending, CW: true, Size: 10,
				Kind: "photo", Width: 4, Height: 4, SentAt: m.now().Add(-time.Hour)}
		}
		p := m.peer(c)
		old := p.Relay.Mailbox
		k1 := rkKey(0xe1)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k1)), PK: rkPub(k1)}
		m.keepPin(p, []string{old}, m.now())
		m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		owed := 0
		for _, id := range []string{att9bID, att9bID2} {
			if m.st.Attach.Entries[id].Redeposit != "" {
				owed++
			}
		}
		if owed != 1 {
			t.Fatalf("%d uploads owed with room for one", owed)
		}
		queued := 0
		for _, o := range m.st.Outbox {
			if !o.Done && !o.Cutoff.IsZero() {
				queued++
			}
		}
		if queued != 1 {
			t.Fatalf("%d re-deposits queued at once, want the one over the budget", queued)
		}
	})
}

// (Item 1, through the real scheduler) An owed upload with no budget left
// is sent at once without blob, not withheld.
func TestRedepositSchedulerWithoutBudgetSendsWithoutBlob(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		a := m.st.Attach.Entries[att9bID]
		a.DeliverID = "01JB2Z6V9K3M4N5P6Q7R8S9TC0" // as delivered once before
		for i := 0; i < m.attLim().PeerReuploads; i++ {
			m.st.attach().Reuploads[c] = append(m.st.attach().Reuploads[c], AttStamp{At: m.now(), Bytes: 1})
		}
		if jobs := m.attSchedule(m.now()); len(jobs) != 0 {
			t.Fatalf("%d jobs with no budget", len(jobs))
		}
		if a.Redeposit != "" || a.Owed || !queuedWithoutBlob(t, m, first) {
			t.Fatalf("not sent without blob: %+v", a)
		}
	})
}

// (Item 2) The re-deposit ending while its upload is in flight: counted,
// nothing queued after.
func TestRedepositEndedDuringTheUpload(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			m.keepReceipt(m.peer(c), []byte(`{"message_id":"`+att9bMsg+`","receipt":"delivered"}`))
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil, func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done && (o.Type == TypeAttDeliver || o.PeerID == c && o.MessageID == att9bMsg) {
				t.Fatalf("queued after its re-deposit ended: %+v", o)
			}
		}
	})
	if a := att9b(fx); a.Reoffers != 1 || a.Redeposit != "" {
		t.Fatalf("%+v", a)
	}
}

// (Item 6) The peer's mailbox changing during the upload: made again.
func TestRedepositMailboxChangedDuringTheUpload(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			p := m.peer(c)
			k := rkKey(0xe2)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil)
	if a := att9b(fx); a.Redeposit == "" || !a.Owed || a.Reoffers != 1 {
		t.Fatalf("not kept for another upload: %+v", a)
	}
	if _, b := keptBody(t, fx, c); !strings.Contains(b, "b-old") {
		t.Fatalf("deposited with the upload to the old mailbox: %s", b)
	}
}

// (Item 3) The re-deposit's upload ending leaves an owed missing owed.
func TestRedepositEndKeepsAMissingOwed(t *testing.T) {
	fx, c := att9bFx(t, nil)
	cut := att9b(fx).RedepositCutoff
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		m.attMissing(c, att9bMsg, a, m.now()) // P asks too
		m.redepositUploadTicks(cut)
		if a.Redeposit != "" || !a.Owed {
			t.Fatalf("the missing's owed upload went with the re-deposit: %+v", a)
		}
	})
}

// (Item 4) A connection suspended after the upload was owed: nothing is
// uploaded, and the message is told.
func TestRedepositSuspendedBeforeTheUpload(t *testing.T) {
	for _, how := range []string{"conflict", "relay"} {
		t.Run(how, func(t *testing.T) {
			fx, c := att9bFx(t, nil)
			fx.do(func(m *Manager) {
				p := m.peer(c)
				if how == "conflict" {
					p.Conflict = &RotationConflict{}
				} else {
					p.RelayConflict = &RelayConflict{}
				}
			})
			fx.w.mu.Lock()
			before := len(fx.w.blobSigners)
			fx.w.mu.Unlock()
			att9bRun(t, fx, nil)
			fx.w.mu.Lock()
			uploads := len(fx.w.blobSigners) - before
			fx.w.mu.Unlock()
			if uploads != 0 {
				t.Fatalf("%d uploads toward a suspended connection", uploads)
			}
			if a := att9b(fx); a.Redeposit != "" || !told9b(fx) {
				t.Fatalf("not ended: %+v", a)
			}
		})
	}
}

// (Item 5) keptLeaving with an empty inner id touches nothing.
func TestRedepositKeptLeavingNeedsAnID(t *testing.T) {
	fx, c := att9bFx(t, func(_ *Manager, a *AttEntry) { a.State = AttDelivered }) // no upload owed
	fx.do(func(m *Manager) {
		n, audits := len(m.st.Outbox), len(m.st.Audit)
		m.keptLeaving(m.peer(c), &KeptEntry{}, m.now())
		if len(m.st.Outbox) != n || len(m.st.Audit) != audits {
			t.Fatal("an empty inner id queued, told or audited something")
		}
	})
	if told9b(fx) {
		t.Fatal("an empty inner id told something")
	}
}

// (Item 8) A second kept deliver for the same attachment does not take
// over its owed upload; a receipt for another message ends nothing.
func TestRedepositOwedOnceAndReceiptsAreTheirOwn(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		a := m.st.Attach.Entries[att9bID]
		owed := a.Redeposit
		if m.uploadFirst(p, &KeptEntry{InnerID: "01JB2Z6V9K3M4N5P6Q7R8S9TD0", MessageID: att9bMsg}, m.now()) || a.Redeposit != owed {
			t.Fatalf("a second kept deliver took over: %+v", a)
		}
		m.keepReceipt(p, []byte(`{"message_id":"`+att9bMsg2+`","receipt":"read"}`))
		if a.Redeposit != owed || !a.Owed {
			t.Fatalf("another message's receipt ended it: %+v", a)
		}
	})
}

// (Item 8) uploadFirst only for this connection's own outgoing entry.
func TestRedepositUploadFirstChecks(t *testing.T) {
	cases := map[string]func(m *Manager, a *AttEntry){
		"erasing":    func(_ *Manager, a *AttEntry) { a.Erasing = true },
		"incoming":   func(_ *Manager, a *AttEntry) { a.Dir = DirIn },
		"other peer": func(_ *Manager, a *AttEntry) { a.Conn = "someone-else" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			fx, _ := att9bFx(t, edit)
			if a := att9b(fx); a.Redeposit != "" {
				t.Fatalf("owed: %+v", a)
			}
		})
	}
}

// (Item 8) An expired kept entry leaving is audited, not deposited; a
// deleted one at the cutoff tick is not told.
func TestRedepositExpiredAndDeletedEnds(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Exp = m.now().Add(-time.Second)
		m.keptLeaving(p, &p.Keep.Entries[0], m.now())
		if queuedWithoutBlob(t, m, first) || !auditedIn(m, "redeposit_upload_ended") {
			t.Fatal("an expired message was deposited, or not audited")
		}
	})
	fx2, c2 := att9bFx(t, nil)
	cut := att9b(fx2).RedepositCutoff
	fx2.do(func(m *Manager) {
		p := m.peer(c2)
		if p.Keep.Deleted == nil {
			p.Keep.Deleted = map[string]time.Time{}
		}
		p.Keep.Deleted[att9bMsg] = m.now()
		m.redepositUploadTicks(cut)
	})
	if told9b(fx2) {
		t.Fatal("a deleted message was told at the cutoff")
	}
}

// (Item 8) The cutoff before the keep's window, through housekeeping.
func TestRedepositCutoffBeforeTheWindowThroughHousekeeping(t *testing.T) {
	fx, _ := att9bFx(t, nil)
	var cut time.Time
	fx.do(func(m *Manager) {
		cut = m.now().Add(time.Hour)
		m.st.Attach.Entries[att9bID].RedepositCutoff = cut
		m.housekeeping(cut)
	})
	if a := att9b(fx); a.Redeposit != "" || !told9b(fx) {
		t.Fatalf("not ended at its cutoff: %+v", a)
	}
}

// (Item 8) An expired token or a quota keeps the upload owed; a refusal
// for good sends the message without blob.
func TestRedepositUploadErrorKinds(t *testing.T) {
	for name, err := range map[string]error{
		"token_expired": relayErr(401, CodeTokenExpired),
		"quota":         relayErr(429, CodeQuotaExceeded),
	} {
		t.Run(name, func(t *testing.T) {
			fx, c := att9bFx(t, nil)
			att9bRun(t, fx, err)
			if a := att9b(fx); a.Redeposit == "" {
				t.Fatalf("%s ended the owed upload: %+v", name, a)
			}
			if _, b := keptBody(t, fx, c); !strings.Contains(b, "b-old") {
				t.Fatalf("%s deposited: %s", name, b)
			}
		})
	}
}

// (Item 8) The re-deposit carries a fresh ts.
func TestRedepositFreshTS(t *testing.T) {
	fx, c := att9bFx(t, nil)
	var before time.Time
	fx.do(func(m *Manager) {
		in, err := envelope.ParseInner(m.peer(c).Keep.Entries[0].Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		before = in.TS
	})
	fx.setClk(fx.clk.Add(time.Hour))
	att9bRun(t, fx, nil)
	fx.do(func(m *Manager) {
		in, err := envelope.ParseInner(m.peer(c).Keep.Entries[0].Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		if !in.TS.After(before) {
			t.Fatalf("ts %v not after %v", in.TS, before)
		}
	})
}

// --- (GC #22011) ---

// att9bKept keeps an attachment's deliver to c (its blob "b-old") with
// its outgoing entry sending and owed for P's missing, and no telling yet.
func att9bKept(t *testing.T) (*rotFx, string) {
	t.Helper()
	fx, c := keepFx(t)
	view := attwire.PeerViewJSON(&attwire.Blob{ID: "b-old", Key: make([]byte, 32), Size: 10, Mime: attwire.MimeJPEG},
		time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), "photo", 10, 4, 4, []byte{1})
	sendBody(t, fx, c, TypeAttDeliver, `{"message_id":"`+att9bMsg+`","sent_at":"2026-12-01T00:00:00Z","attachment":`+string(view)+`}`)
	fx.do(func(m *Manager) {
		a := &AttEntry{ID: att9bID, Conn: c, Msg: att9bMsg, Dir: DirOut, State: AttSending, CW: true, Size: 10,
			Kind: "photo", Width: 4, Height: 4, SentAt: m.now().Add(-time.Hour),
			DeliverID: "01JB2Z6V9K3M4N5P6Q7R8S9TF1"} // delivered before (GC #22057)
		m.st.attach().Entries[att9bID] = a
		m.attMissing(c, att9bMsg, a, m.now()) // P asks: owed for its missing
	})
	return fx, c
}

// tellWhileUploading has P move to a new mailbox and tell the old one
// while the attachment's upload is in flight.
func tellWhileUploading(fx *rotFx, c string, seed byte) {
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			p := m.peer(c)
			old := p.Relay.Mailbox
			k := rkKey(seed)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
			m.keepPin(p, []string{old}, m.now())
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
		})
	}
	fx.w.mu.Unlock()
}

// (Item 1) A missing upload in flight to the old mailbox when P moves and
// tells it: the re-deposit's upload is made again, never named in X.
func TestRedepositBegunDuringAMissingUpload(t *testing.T) {
	fx, c := att9bKept(t)
	tellWhileUploading(fx, c, 0xe3)
	att9bRun(t, fx, nil)
	a := att9b(fx)
	if a.Redeposit == "" || !a.Owed || a.Reoffers != 1 {
		t.Fatalf("not made again: %+v", a)
	}
	if _, b := keptBody(t, fx, c); !strings.Contains(b, "b-old") {
		t.Fatalf("deposited naming the blob in the old mailbox: %s", b)
	}
}

// (Item 3) Made again only within attachment_reoffers: past it, the
// message goes without blob.
func TestRedepositMailboxRetryWithinTheReoffers(t *testing.T) {
	fx, c := att9bKept(t)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].Reoffers = m.attLim().Reoffers - 1 })
	tellWhileUploading(fx, c, 0xe4)
	att9bRun(t, fx, nil)
	// (GC #22034 item 2) At the limit: the re-deposit without blob, P's
	// missing answered withdrawn{limit}, nothing owed, no re-offer past it.
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		if a.Redeposit != "" || a.Owed || a.OwedMissing || a.Reoffers != m.attLim().Reoffers {
			t.Fatalf("at the limit: %+v", a)
		}
	})
	if b := keptDeliverBody(t, fx, c); strings.Contains(b, "blob") {
		t.Fatalf("not without blob: %s", b)
	}
}

// keptDeliverBody is the body of the one kept message.attachment.deliver to c.
func keptDeliverBody(t *testing.T, fx *rotFx, c string) string {
	t.Helper()
	var out []string
	for _, k := range kept(fx, c) {
		if k.Type != TypeAttDeliver {
			continue
		}
		in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(in.Body))
	}
	if len(out) != 1 {
		t.Fatalf("%d kept delivers", len(out))
	}
	return out[0]
}

// (Item 2) A receipt ending the re-deposit in flight, P's missing owed and
// the mailbox the same: the upload answers the missing (an ordinary deliver).
func TestRedepositEndedInFlightAnswersTheMissing(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) { m.attMissing(c, att9bMsg, m.st.Attach.Entries[att9bID], m.now()) })
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			m.keepReceipt(m.peer(c), []byte(`{"message_id":"`+att9bMsg+`","receipt":"delivered"}`))
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil, func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done && o.Type == TypeAttDeliver && o.Cutoff.IsZero() && o.PeerID == c {
				return
			}
		}
		t.Fatal("the upload made did not answer P's missing")
	})
	if a := att9b(fx); a.Reoffers != 1 || a.Owed {
		t.Fatalf("%+v", a)
	}
}

// (Item 4) An upload made is counted when the entry was erased meanwhile.
func TestRedepositUploadCountedWhenErased(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.w.mu.Lock()
	fx.w.onBlob = func() { fx.do(func(m *Manager) { (managerHost{m}).AttachErase(nil, att9bID) }) }
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil)
	fx.do(func(m *Manager) {
		if n := len(m.st.attach().Reuploads[c]); n != 1 {
			t.Fatalf("%d re-uploads counted", n)
		}
		if a := m.st.Attach.Entries[att9bID]; a.Reoffers != 1 {
			t.Fatalf("spent, not counted as a re-offer: %+v", a)
		}
	})
}

// (Item 6) Every ending of an owed upload: a re-deposit's leaves P's
// missing owed; a final one clears both.
func TestRedepositOwedMissingEndings(t *testing.T) {
	endings := map[string]struct {
		end      func(t *testing.T, fx *rotFx, m *Manager, c string, a *AttEntry)
		stillFor bool // still owed for P's missing
	}{
		"keptLeaving": {func(_ *testing.T, _ *rotFx, m *Manager, c string, _ *AttEntry) {
			p := m.peer(c)
			m.keptLeaving(p, &p.Keep.Entries[0], m.now())
		}, true},
		"keepReceipt": {func(_ *testing.T, _ *rotFx, m *Manager, c string, _ *AttEntry) {
			m.keepReceipt(m.peer(c), []byte(`{"message_id":"`+att9bMsg+`","receipt":"read"}`))
		}, true},
		"redepositWithoutUpload": {func(_ *testing.T, _ *rotFx, m *Manager, _ string, a *AttEntry) {
			m.redepositWithoutUpload(a, m.now())
		}, true},
		"attSet delivered": {func(_ *testing.T, _ *rotFx, m *Manager, _ string, a *AttEntry) {
			m.attSet(a, AttDelivered, "", m.now())
		}, false},
		"erase": {func(_ *testing.T, _ *rotFx, m *Manager, _ string, _ *AttEntry) {
			(managerHost{m}).AttachErase(nil, att9bID)
		}, false},
	}
	for name, tc := range endings {
		t.Run(name, func(t *testing.T) {
			fx, c := att9bFx(t, nil)
			fx.do(func(m *Manager) {
				a := m.st.Attach.Entries[att9bID]
				m.attMissing(c, att9bMsg, a, m.now())
				tc.end(t, fx, m, c, a)
				if a.Redeposit != "" || a.Owed != tc.stillFor || a.OwedMissing != tc.stillFor {
					t.Fatalf("owed %v / missing %v, want %v", a.Owed, a.OwedMissing, tc.stillFor)
				}
			})
		})
	}
	// The late end and success, through the delivery itself.
	for _, late := range []bool{true, false} {
		fx, c := att9bFx(t, nil)
		fx.do(func(m *Manager) { m.attMissing(c, att9bMsg, m.st.Attach.Entries[att9bID], m.now()) })
		if late {
			fx.setClk(att9b(fx).RedepositCutoff)
		}
		att9bRun(t, fx, nil)
		a := att9b(fx)
		if a.Redeposit != "" || a.Owed != late || a.OwedMissing != late {
			t.Fatalf("late=%v: owed %v / missing %v", late, a.Owed, a.OwedMissing)
		}
	}
}

// (Item 6) The budget by bytes, and per connection.
func TestRedepositBudgetBytesAndScope(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		a.Redeposit = "" // as before the telling
		lim := DefaultAttachLimits
		lim.PeerReuploadBytes = 15 // room for one of 10 bytes
		m.opt.AttachLimits = &lim
		other := &AttEntry{ID: att9bID2, Conn: c, Msg: att9bMsg2, Dir: DirOut, State: AttSending, CW: true, Size: 10, Owed: true}
		m.st.attach().Entries[att9bID2] = other
		if m.redepositBudget(a, m.now()) {
			t.Fatal("the bytes of an owed upload not counted")
		}
		other.Conn = "someone-else"
		if !m.redepositBudget(a, m.now()) {
			t.Fatal("another connection's owed upload counted")
		}
	})
}

// (Item 6) A re-deposit's upload with budget left is scheduled.
func TestRedepositSchedulerWithBudgetRuns(t *testing.T) {
	fx, _ := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		if jobs := m.attSchedule(m.now()); len(jobs) != 1 {
			t.Fatalf("%d jobs, want the upload", len(jobs))
		}
		if a := m.st.Attach.Entries[att9bID]; a.Redeposit == "" {
			t.Fatal("not still owed while it runs")
		}
	})
}

// (Item 5) The kept entry's own delete mark at the cutoff tick: not told.
func TestRedepositCutoffKeptEntryDeleted(t *testing.T) {
	fx, c := att9bFx(t, nil)
	cut := att9b(fx).RedepositCutoff
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries[0].Deleted = true
		p.Keep.Deleted = nil
		m.redepositUploadTicks(cut)
	})
	if told9b(fx) {
		t.Fatal("a deleted message was told at the cutoff")
	}
}

// --- (GC #22034) ---

// (Item 1) A missing upload to X when P tells X and no re-deposit begins
// (no budget): the upload is made again to Y, never a deliver naming X.
func TestMissingUploadToAMovedPeerWithoutARedeposit(t *testing.T) {
	fx, c := att9bKept(t)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			// (GC #22057) The budget spent before the telling: no re-deposit begins.
			for i := 0; i < m.attLim().PeerReuploads; i++ {
				m.st.attach().Reuploads[c] = append(m.st.attach().Reuploads[c], AttStamp{At: m.now(), Bytes: 1})
			}
			p := m.peer(c)
			old := p.Relay.Mailbox
			k := rkKey(0xe5)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
			m.keepPin(p, []string{old}, m.now())
			m.tellingReceived(p, &peerwire.MailboxClosed{Mailbox: old}, m.now(), m.now())
			if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" {
				t.Errorf("a re-deposit began: %+v", a)
			}
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil, func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done && o.Type == TypeAttDeliver && o.Cutoff.IsZero() {
				t.Fatalf("a deliver naming the old mailbox's blob: %+v", o)
			}
		}
	})
	if a := att9b(fx); !a.Owed || a.Stopped {
		t.Fatalf("not made again: %+v", a)
	}
}

// (Item 1, Fable N2) A mailbox_unknown from X after P moved: retried to Y,
// never stopped.
func TestMailboxUnknownFromAMovedPeerIsRetried(t *testing.T) {
	fx, c := att9bKept(t)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			p := m.peer(c)
			k := rkKey(0xe6)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, relayErr(404, CodeMailboxUnknown))
	if a := att9b(fx); a.Stopped || !a.Owed {
		t.Fatalf("stopped without trying the new mailbox: %+v", a)
	}
}

// (Item 3) Ended in flight and the mailbox changed: nothing names X.
func TestEndedInFlightAndMovedNamesNothing(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) { m.attMissing(c, att9bMsg, m.st.Attach.Entries[att9bID], m.now()) })
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			p := m.peer(c)
			m.keepReceipt(p, []byte(`{"message_id":"`+att9bMsg+`","receipt":"delivered"}`))
			k := rkKey(0xe7)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
		})
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil, func(m *Manager) {
		for _, o := range m.st.Outbox {
			if !o.Done && o.Type == TypeAttDeliver {
				t.Fatalf("a deliver naming the old mailbox's blob: %+v", o)
			}
		}
	})
}

// (Item 3) A first delivery (step 7, not a re-upload) is no re-offer.
func TestFirstDeliveryIsNotAReoffer(t *testing.T) {
	fx, c := att9bFx(t, func(_ *Manager, a *AttEntry) { a.State = AttDelivered }) // no upload owed
	var r *attRunner
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		a.State, a.Owed, a.DeliverID = AttSending, false, ""
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		r = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		m.att = r
	})
	fx.m.deliver(context.Background(), r, att9bID, []byte("0123456789"), false, false)
	fx.do(func(m *Manager) {
		m.att = nil
		a := m.st.Attach.Entries[att9bID]
		if a.Reoffers != 0 || len(m.st.attach().Reuploads[c]) != 0 {
			t.Fatalf("a first delivery counted: %+v", a)
		}
	})
}

// (Item 3) At the cutoff tick, another kept entry's delete mark does not
// count: the re-deposit's own message is told.
func TestCutoffAnotherKeptEntryDeletedDoesNotCount(t *testing.T) {
	fx, c := att9bFx(t, nil)
	cut := att9b(fx).RedepositCutoff
	fx.do(func(m *Manager) {
		p := m.peer(c)
		p.Keep.Entries = append(p.Keep.Entries, KeptEntry{InnerID: "01JB2Z6V9K3M4N5P6Q7R8S9TE0", Deleted: true})
		m.redepositUploadTicks(cut)
	})
	if !told9b(fx) {
		t.Fatal("another entry's delete mark kept this one untold")
	}
}

// (Item 2) The scheduler at attachment_reoffers: no upload; the re-deposit
// goes without blob, and P's missing is withdrawn{limit}.
func TestSchedulerAtTheReofferLimit(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		a := m.st.Attach.Entries[att9bID]
		m.attMissing(c, att9bMsg, a, m.now())
		a.Reoffers = m.attLim().Reoffers
		if jobs := m.attSchedule(m.now()); len(jobs) != 0 {
			t.Fatalf("%d uploads at the limit", len(jobs))
		}
		if a.Redeposit != "" || a.Owed || a.State != AttFailed || a.Reason != ReasonMissing || !queuedWithoutBlob(t, m, first) {
			t.Fatalf("at the limit: %+v", a)
		}
	})
}

// (Item 2) The scheduler at attachment_reoffers with only the re-deposit
// owed (no missing): its message goes without blob at once.
func TestSchedulerAtTheReofferLimitRedepositOnly(t *testing.T) {
	fx, c := att9bFx(t, nil)
	first, _ := keptBody(t, fx, c)
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		a := m.st.Attach.Entries[att9bID]
		a.Reoffers = m.attLim().Reoffers
		if jobs := m.attSchedule(m.now()); len(jobs) != 0 {
			t.Fatalf("%d uploads at the limit", len(jobs))
		}
		if a.Redeposit != "" || a.Owed || !queuedWithoutBlob(t, m, first) {
			t.Fatalf("at the limit: %+v", a)
		}
	})
}

// --- (GC #22057) ---

// withdrawnLimitSent reports whether message.attachment.status
// withdrawn{limit} was sent to c for the attachment.
func withdrawnLimitSent(t *testing.T, fx *rotFx, c string) bool {
	t.Helper()
	for _, k := range kept(fx, c) {
		if k.Type != TypeAttStatus {
			continue
		}
		in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		b := string(in.Body)
		if strings.Contains(b, `"withdrawn"`) && strings.Contains(b, `"limit"`) && strings.Contains(b, att9bMsg) {
			return true
		}
	}
	return false
}

// (Item 1) withdrawn{limit} is sent at the limit: after a move, and from
// the scheduler.
func TestWithdrawnLimitSentAtTheLimit(t *testing.T) {
	fx, c := att9bKept(t)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].Reoffers = m.attLim().Reoffers - 1 })
	tellWhileUploading(fx, c, 0xe8)
	att9bRun(t, fx, nil)
	fx.drain()
	if !withdrawnLimitSent(t, fx, c) {
		t.Fatal("no withdrawn{limit} after the move at the limit")
	}
	fx2, c2 := att9bFx(t, nil)
	fx2.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		a := m.st.Attach.Entries[att9bID]
		m.attMissing(c2, att9bMsg, a, m.now())
		a.Reoffers = m.attLim().Reoffers
		m.attSchedule(m.now())
	})
	fx2.drain()
	if !withdrawnLimitSent(t, fx2, c2) {
		t.Fatal("no withdrawn{limit} from the scheduler at the limit")
	}
}

// (Item 1) A first delivery (step 7) whose peer moved during its upload:
// neither counted nor stamped, retried after the backoff (GC #22136 item
// 2), whatever the old mailbox answered; then made to the new mailbox, and
// the deliver names that upload.
func TestFirstDeliveryToAMovedPeer(t *testing.T) {
	for name, err := range map[string]error{"stored": nil, "mailbox_unknown": relayErr(404, CodeMailboxUnknown)} {
		t.Run(name, func(t *testing.T) {
			fx, c := firstDeliveryFx(t)
			r := testAttRunner(t)
			var newMailbox string
			fx.w.mu.Lock()
			fx.w.blobErr = err
			fx.w.onBlob = func() {
				fx.do(func(m *Manager) {
					p := m.peer(c)
					k := rkKey(0xe9)
					newMailbox = relayauth.MailboxID(rkPub(k))
					p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: newMailbox, PK: rkPub(k)}
				})
			}
			fx.w.mu.Unlock()
			deliverOnce(t, fx, r, []byte("0123456789"), false)
			fx.do(func(m *Manager) {
				a := m.st.Attach.Entries[att9bID]
				if a.DeliverID != "" || a.Stopped || a.Reoffers != 0 || len(m.st.attach().Reuploads[c]) != 0 {
					t.Fatalf("not made again, or counted: %+v", a)
				}
				if a.Attempts != 1 || !a.NotBefore.After(m.now().Add(-time.Second)) || a.NotBefore.After(m.now().Add(outboxMaxBackoff)) {
					t.Fatalf("not backed off: %+v", a)
				}
				for _, o := range m.st.Outbox {
					if !o.Done && o.Type == TypeAttDeliver {
						t.Fatalf("a deliver naming the old mailbox: %+v", o)
					}
				}
			})
			fx.w.mu.Lock()
			fx.w.blobErr, fx.w.onBlob = nil, nil
			fx.w.mu.Unlock()
			deliverOnce(t, fx, r, []byte("0123456789"), false)
			fx.drain()
			fx.w.mu.Lock()
			to := fx.w.blobTo[len(fx.w.blobTo)-1]
			fx.w.mu.Unlock()
			if a := att9b(fx); to != newMailbox || a.DeliverID == "" || a.Reoffers != 0 {
				t.Fatalf("not made to the new mailbox (%s): %+v", to, a)
			}
			if !keptDeliverNaming(t, fx, c, newBlob, newMailbox) {
				t.Fatal("no deliver naming the new upload")
			}
		})
	}
}

// (Item 3) An upload made whose deliver could not go is no re-offer: the
// limit is not brought early.
func TestUnofferedUploadIsNoReoffer(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) { m.peer(c).Standing.Token = "" }) // the peer not ready when the upload is back
	}
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil)
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		if a.Reoffers != 0 {
			t.Fatalf("an upload not offered counted as a re-offer: %+v", a)
		}
		if n := len(m.st.attach().Reuploads[c]); n != 1 {
			t.Fatalf("%d re-uploads stamped, want the one made", n)
		}
	})
}

// (Item 1) The scheduler's limit is for an upload: a deliver without one
// (the token tried) still goes at the limit.
func TestSchedulerLimitIsForUploadsOnly(t *testing.T) {
	fx, _ := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		m.att = &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
		defer func() { m.att = nil }()
		a := m.st.Attach.Entries[att9bID]
		a.Reoffers = m.attLim().Reoffers
		a.TokenTried = true // no token came: delivered without blob (attNoUpload)
		if jobs := m.attSchedule(m.now()); len(jobs) != 1 {
			t.Fatalf("%d jobs: a deliver without upload is not held by the limit", len(jobs))
		}
	})
}

// testAttRunner is a runner without its loop, for attSchedule and deliver.
func testAttRunner(t *testing.T) *attRunner {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return &attRunner{ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), running: map[string]bool{}, fetching: map[string]int{}, lastRun: map[string]time.Time{}}
}

// keptDeliverNaming reports a kept message.attachment.deliver to c naming
// the blob id, deposited to mailbox.
func keptDeliverNaming(t *testing.T, fx *rotFx, c, blobID, mailbox string) bool {
	t.Helper()
	for _, k := range kept(fx, c) {
		if k.Type != TypeAttDeliver {
			continue
		}
		in, err := envelope.ParseInner(k.Inner, envelope.ModeSealed)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(in.Body), blobID) && k.Mailbox == mailbox {
			return true
		}
	}
	return false
}

// deliverOnce runs one deliver with r as the manager's runner.
func deliverOnce(t *testing.T, fx *rotFx, r *attRunner, content []byte, noUpload bool) {
	t.Helper()
	fx.do(func(m *Manager) { m.att = r })
	fx.m.deliver(context.Background(), r, att9bID, content, false, noUpload)
	fx.do(func(m *Manager) { m.att = nil })
}

func uploads(fx *rotFx) int {
	fx.w.mu.Lock()
	defer fx.w.mu.Unlock()
	return len(fx.w.blobTo)
}

// (GC #22136 item 1) Toward a connection that is sent nothing (suspended
// on a rotation conflict or fork evidence, two relay successors) or no
// deliver (a service), an owed
// upload is never made, from the scheduler or the runner, for P's missing
// or a first delivery: it stays owed, and goes on once the hold lifts.
func TestNoUploadTowardAHeldPeer(t *testing.T) {
	holds := map[string]func(p *Peer, on bool){
		"conflict": func(p *Peer, on bool) {
			p.Conflict = nil
			if on {
				p.Conflict = &RotationConflict{}
			}
		},
		"fork": func(p *Peer, on bool) {
			p.Fork = nil
			if on {
				p.Fork = &ForkSuspension{}
			}
		},
		"relay conflict": func(p *Peer, on bool) {
			p.RelayConflict = nil
			if on {
				p.RelayConflict = &RelayConflict{}
			}
		},
		"service": func(p *Peer, on bool) { // sent no deliver (§6.4)
			p.PeerKind = ""
			if on {
				p.PeerKind = "service"
			}
		},
	}
	for name, hold := range holds {
		for _, first := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s first=%v", name, first), func(t *testing.T) {
				fx, c := att9bKept(t)
				fx.do(func(m *Manager) {
					if first {
						a := m.st.Attach.Entries[att9bID]
						a.Owed, a.OwedMissing, a.DeliverID = false, false, ""
					}
					hold(m.peer(c), true)
				})
				for i := 0; i < 5; i++ {
					fx.do(func(m *Manager) {
						m.att = testAttRunner(t)
						defer func() { m.att = nil }()
						if jobs := m.attSchedule(m.now()); len(jobs) != 0 {
							t.Fatalf("%d jobs toward a held peer", len(jobs))
						}
					})
					att9bRun(t, fx, nil)
				}
				if n := uploads(fx); n != 0 {
					t.Fatalf("%d uploads toward a held peer", n)
				}
				a := att9b(fx)
				if a.Reoffers != 0 || a.DeliverID != "" && first || a.State != AttSending || a.Owed == first {
					t.Fatalf("not left owed: %+v", a)
				}
				fx.do(func(m *Manager) { hold(m.peer(c), false) })
				att9bRun(t, fx, nil)
				if a := att9b(fx); uploads(fx) != 1 || a.Owed || a.DeliverID == "" {
					t.Fatalf("not made once the hold lifted (%d uploads): %+v", uploads(fx), a)
				}
			})
		}
	}
}

// (GC #22136 item 1) A re-deposit toward a connection held since it was
// owed ends from the scheduler too (told or audited), with no upload.
func TestRedepositTowardAHeldPeerEndsFromTheScheduler(t *testing.T) {
	fx, c := att9bFx(t, nil)
	fx.do(func(m *Manager) {
		if m.st.Attach.Entries[att9bID].Redeposit == "" {
			t.Fatal("no re-deposit owed")
		}
		m.peer(c).RelayConflict = &RelayConflict{}
		m.att = testAttRunner(t)
		defer func() { m.att = nil }()
		if jobs := m.attSchedule(m.now()); len(jobs) != 0 {
			t.Fatalf("%d jobs", len(jobs))
		}
		if a := m.st.Attach.Entries[att9bID]; a.Redeposit != "" || a.Owed {
			t.Fatalf("the re-deposit not ended: %+v", a)
		}
	})
	if n := uploads(fx); n != 0 {
		t.Fatalf("%d uploads", n)
	}
}

// moveDuringUpload has P's mailbox change (no telling) during each upload.
func moveDuringUpload(fx *rotFx, c string) {
	seed := byte(0xa0)
	fx.w.mu.Lock()
	fx.w.onBlob = func() {
		seed++
		fx.do(func(m *Manager) {
			p := m.peer(c)
			k := rkKey(seed)
			p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: relayauth.MailboxID(rkPub(k)), PK: rkPub(k)}
		})
	}
	fx.w.mu.Unlock()
}

// firstDeliveryFx is an attachment sending to c, never delivered.
func firstDeliveryFx(t *testing.T) (*rotFx, string) {
	fx, c := att9bFx(t, func(_ *Manager, a *AttEntry) { a.State = AttDelivered })
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		a.State, a.Owed, a.DeliverID = AttSending, false, ""
	})
	return fx, c
}

// (GC #22136 item 2) A peer moving during every upload: each retry is
// backed off (its attempts counted, at most 30 s), never at once.
func TestMovingPeerIsBackedOff(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	moveDuringUpload(fx, c)
	r := testAttRunner(t)
	for i := 1; i <= 9; i++ {
		var before time.Time
		fx.do(func(m *Manager) { before = m.now() })
		deliverOnce(t, fx, r, []byte("0123456789"), false)
		fx.do(func(m *Manager) {
			a := m.st.Attach.Entries[att9bID]
			if a.Attempts != i || !a.NotBefore.After(before) || a.NotBefore.After(m.now().Add(outboxMaxBackoff)) || a.DeliverID != "" {
				t.Fatalf("try %d not backed off: %+v", i, a)
			}
		})
	}
}

// (GC #22136 item 3) A transient failure while P moved keeps the relay's
// retry_after.
func TestMovedTransientKeepsRetryAfter(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	moveDuringUpload(fx, c)
	var before time.Time
	fx.do(func(m *Manager) { before = m.now() })
	fx.w.mu.Lock()
	fx.w.blobErr = &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 120}
	fx.w.mu.Unlock()
	deliverOnce(t, fx, testAttRunner(t), []byte("0123456789"), false)
	if a := att9b(fx); a.NotBefore.Before(before.Add(120*time.Second)) || a.DeliverID != "" {
		t.Fatalf("retry_after not kept: %+v", a)
	}
}

// (GC #22136 item 3) An upload made but not offered at the limit minus
// one: no withdrawn{limit}; the next, offered, reaches the limit and still
// goes, for P's missing and for a re-deposit.
func TestLimitAfterUnofferedUpload(t *testing.T) {
	for name, mk := range map[string]func(*testing.T) (*rotFx, string){"missing": att9bKept, "redeposit": func(t *testing.T) (*rotFx, string) { return att9bFx(t, nil) }} {
		t.Run(name, func(t *testing.T) {
			fx, c := mk(t)
			var tok, mailbox string
			fx.do(func(m *Manager) {
				m.st.Attach.Entries[att9bID].Reoffers = m.attLim().Reoffers - 1
				tok, mailbox = m.peer(c).Standing.Token, m.peer(c).Relay.Mailbox
			})
			fx.w.mu.Lock()
			fx.w.onBlob = func() { fx.do(func(m *Manager) { m.peer(c).Standing.Token = "" }) }
			fx.w.mu.Unlock()
			att9bRun(t, fx, nil)
			fx.do(func(m *Manager) {
				a := m.st.Attach.Entries[att9bID]
				if a.Reoffers != m.attLim().Reoffers-1 || !a.Owed || a.State != AttSending {
					t.Fatalf("not offered, yet counted or ended: %+v", a)
				}
				m.peer(c).Standing.Token = tok
			})
			fx.w.mu.Lock()
			fx.w.onBlob = nil
			fx.w.mu.Unlock()
			att9bRun(t, fx, nil)
			fx.do(func(m *Manager) {
				if a := m.st.Attach.Entries[att9bID]; a.Reoffers != m.attLim().Reoffers || a.Owed || a.State != AttSending {
					t.Fatalf("offered: %+v", a)
				}
			})
			if withdrawnLimitSent(t, fx, c) {
				t.Fatal("withdrawn{limit} for an offered upload")
			}
			if !keptDeliverNaming(t, fx, c, newBlob, mailbox) {
				t.Fatal("no deliver naming the new blob")
			}
		})
	}
}

// moveOnGet has P's mailbox change while the vault reads an object.
type moveOnGet struct {
	store.Store
	move func()
}

func (s *moveOnGet) Get(ctx context.Context, key string) ([]byte, store.Version, error) {
	if s.move != nil {
		s.move()
		s.move = nil
	}
	return s.Store.Get(ctx, key)
}

// onThumbRead gives the attachment a stored thumbnail and runs hook (under
// the manager's lock) once, while the vault reads it.
func onThumbRead(t *testing.T, fx *rotFx, hook func(m *Manager)) {
	t.Helper()
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		a.Key = make([]byte, 32)
		obj, err := attwire.SealObject(a.Key, m.st.VaultID, att9bID, attwire.PartThumb, []byte("thumb"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.opt.Store.Put(context.Background(), attwire.ThumbKey(m.st.VaultID, att9bID), obj, ""); err != nil {
			t.Fatal(err)
		}
		a.TW = true
		w := &moveOnGet{Store: m.opt.Store}
		w.move = func() { fx.do(hook) }
		m.opt.Store = w
	})
}

// (GC #22136 item 3) A deliver without an upload (the token tried) whose
// peer moves meanwhile (during the thumbnail's read): nothing of the old
// mailbox was made, so it goes to the new one, without blob.
func TestUploadSkippedMovedPeer(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	k := rkKey(0xb1)
	newMailbox := relayauth.MailboxID(rkPub(k))
	onThumbRead(t, fx, func(m *Manager) {
		p := m.peer(c)
		p.Relay = PeerRelay{URL: p.Relay.URL, Mailbox: newMailbox, PK: rkPub(k)}
	})
	deliverOnce(t, fx, testAttRunner(t), nil, true)
	fx.drain()
	if a := att9b(fx); a.DeliverID == "" || a.Attempts != 0 {
		t.Fatalf("not delivered: %+v", a)
	}
	if n := uploads(fx); n != 0 {
		t.Fatalf("%d uploads", n)
	}
	for _, k := range kept(fx, c) {
		if k.Type == TypeAttDeliver && k.Mailbox == newMailbox {
			return
		}
	}
	t.Fatal("no deliver to the new mailbox")
}

// (GC #22215 item 1) sendTo sends nothing (no session) for an upload made at
// the limit minus one: not counted, still owed, no withdrawn{limit}; the next
// upload, offered, reaches the limit and goes.
func TestSendToEmptyAtLimitMinusOne(t *testing.T) {
	fx, c := att9bKept(t)
	var kr *handshake.Keyring
	fx.do(func(m *Manager) {
		m.st.Attach.Entries[att9bID].Reoffers = m.attLim().Reoffers - 1
		kr = m.sessions[c]
	})
	fx.w.mu.Lock()
	fx.w.onBlob = func() { fx.do(func(m *Manager) { delete(m.sessions, c) }) }
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil)
	fx.do(func(m *Manager) {
		a := m.st.Attach.Entries[att9bID]
		if a.Reoffers != m.attLim().Reoffers-1 || !a.Owed || a.State != AttSending || a.DeliverID != "01JB2Z6V9K3M4N5P6Q7R8S9TF1" {
			t.Fatalf("not offered (no session), yet counted or ended: %+v", a)
		}
	})
	if withdrawnLimitSent(t, fx, c) {
		t.Fatal("withdrawn{limit} for an upload not offered")
	}
	fx.do(func(m *Manager) { m.sessions[c] = kr })
	fx.w.mu.Lock()
	fx.w.onBlob = nil
	fx.w.mu.Unlock()
	att9bRun(t, fx, nil)
	fx.do(func(m *Manager) {
		if a := m.st.Attach.Entries[att9bID]; a.Reoffers != m.attLim().Reoffers || a.Owed {
			t.Fatalf("offered: %+v", a)
		}
	})
	if withdrawnLimitSent(t, fx, c) {
		t.Fatal("withdrawn{limit} for an offered upload")
	}
}

// (GC #22215 item 2) Past the first hour, a peer's move is still retried
// after the backoff (at most 30 s), not the hour's 10 minutes.
func TestMovedPastTheHour(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].SentAt = m.now().Add(-2 * time.Hour) })
	moveDuringUpload(fx, c)
	deliverOnce(t, fx, testAttRunner(t), []byte("0123456789"), false)
	fx.do(func(m *Manager) {
		if a := m.st.Attach.Entries[att9bID]; a.NotBefore.After(m.now().Add(outboxMaxBackoff)) || a.Attempts != 1 {
			t.Fatalf("not the backoff: %+v", a)
		}
	})
}

// (GC #22215 item 3) A peer held during each upload (flapping in and out of
// a hold): each upload made is backed off, its attempts counted; a deliver
// without an upload is not.
func TestFlappingHoldIsBackedOff(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	fx.w.mu.Lock()
	fx.w.onBlob = func() { fx.do(func(m *Manager) { m.peer(c).RelayConflict = &RelayConflict{} }) }
	fx.w.mu.Unlock()
	r := testAttRunner(t)
	for i := 1; i <= 5; i++ {
		fx.do(func(m *Manager) { m.peer(c).RelayConflict = nil }) // the hold lifts
		var before time.Time
		fx.do(func(m *Manager) { before = m.now() })
		deliverOnce(t, fx, r, []byte("0123456789"), false)
		fx.do(func(m *Manager) {
			a := m.st.Attach.Entries[att9bID]
			if a.Attempts != i || !a.NotBefore.After(before) || a.NotBefore.After(m.now().Add(outboxMaxBackoff)) || a.DeliverID != "" {
				t.Fatalf("try %d not backed off: %+v", i, a)
			}
		})
	}
	if n := uploads(fx); n != 5 {
		t.Fatalf("%d uploads", n)
	}

	// No upload tried (the token tried), the peer held during the thumbnail's
	// read: nothing to back off.
	fx2, c2 := firstDeliveryFx(t)
	onThumbRead(t, fx2, func(m *Manager) { m.peer(c2).RelayConflict = &RelayConflict{} })
	deliverOnce(t, fx2, testAttRunner(t), nil, true)
	if a := att9b(fx2); a.Attempts != 0 || !a.NotBefore.IsZero() {
		t.Fatalf("backed off without an upload: %+v", a)
	}
}

// A peer held during its upload past the first hour: the
// retry is backed off (at most 30 s), not the hour's 10 minutes.
func TestFlappingHoldPastTheHour(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].SentAt = m.now().Add(-2 * time.Hour) })
	fx.w.mu.Lock()
	fx.w.onBlob = func() { fx.do(func(m *Manager) { m.peer(c).RelayConflict = &RelayConflict{} }) }
	fx.w.mu.Unlock()
	deliverOnce(t, fx, testAttRunner(t), []byte("0123456789"), false)
	fx.do(func(m *Manager) {
		if a := m.st.Attach.Entries[att9bID]; a.NotBefore.After(m.now().Add(outboxMaxBackoff)) || a.NotBefore.IsZero() || a.DeliverID != "" {
			t.Fatalf("not the backoff: %+v", a)
		}
	})
}

// A peer held during an upload the relay refused for good (mailbox_unknown)
// past the first hour: anything but a transient refusal keeps the backoff (at
// most 30 s), not the hour's 10 minutes.
func TestFlappingHoldPastTheHourRefused(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	fx.do(func(m *Manager) { m.st.Attach.Entries[att9bID].SentAt = m.now().Add(-2 * time.Hour) })
	fx.w.mu.Lock()
	fx.w.blobErr = &relayclient.Error{Status: 404, Code: CodeMailboxUnknown}
	fx.w.onBlob = func() { fx.do(func(m *Manager) { m.peer(c).RelayConflict = &RelayConflict{} }) }
	fx.w.mu.Unlock()
	deliverOnce(t, fx, testAttRunner(t), []byte("0123456789"), false)
	fx.do(func(m *Manager) {
		if a := m.st.Attach.Entries[att9bID]; a.NotBefore.After(m.now().Add(outboxMaxBackoff)) || a.NotBefore.IsZero() || a.DeliverID != "" {
			t.Fatalf("not the backoff: %+v", a)
		}
	})
}

// A peer held during an upload the relay refused for now: the relay's retry_after is kept, and the attempt counted.
func TestFlappingHoldTransientKeepsRetryAfter(t *testing.T) {
	fx, c := firstDeliveryFx(t)
	fx.w.mu.Lock()
	fx.w.blobErr = &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 120}
	fx.w.onBlob = func() { fx.do(func(m *Manager) { m.peer(c).RelayConflict = &RelayConflict{} }) }
	fx.w.mu.Unlock()
	var before time.Time
	fx.do(func(m *Manager) { before = m.now() })
	deliverOnce(t, fx, testAttRunner(t), []byte("0123456789"), false)
	if a := att9b(fx); a.Attempts != 1 || a.NotBefore.Before(before.Add(120*time.Second)) || a.DeliverID != "" {
		t.Fatalf("retry_after not kept: %+v", a)
	}
}

// heldDuringRedeposit runs one re-deposit upload of att9bFx's attachment with
// hold applied to the peer during it (nil: two relay successors), and edit
// there too, the relay answering blobErr; it returns the entry before and
// after, and the audits of undelivered_cutoff and redeposit_upload_gone made
// by it.
func heldDuringRedeposit(t *testing.T, hold func(p *Peer), blobErr error, edit func(m *Manager, a *AttEntry)) (before, after AttEntry, told []string) {
	t.Helper()
	fx, c := att9bFx(t, nil)
	fx.w.mu.Lock()
	fx.w.blobErr = blobErr
	fx.w.onBlob = func() {
		fx.do(func(m *Manager) {
			if hold == nil {
				m.peer(c).RelayConflict = &RelayConflict{}
			} else {
				hold(m.peer(c))
			}
			if edit != nil {
				edit(m, m.st.Attach.Entries[att9bID])
			}
		})
	}
	fx.w.mu.Unlock()
	r := testAttRunner(t)
	var n0 int
	fx.do(func(m *Manager) {
		before = *m.st.Attach.Entries[att9bID]
		n0 = len(m.st.Audit)
		m.att = r
	})
	if before.Redeposit == "" {
		t.Fatal("no re-deposit to begin with")
	}
	fx.m.deliver(context.Background(), r, att9bID, []byte("0123456789"), true, false)
	fx.do(func(m *Manager) {
		m.att = nil
		after = *m.st.Attach.Entries[att9bID]
		for _, a := range m.st.Audit[n0:] {
			if a.Event == "undelivered_cutoff" || a.Event == "redeposit_upload_gone" {
				told = append(told, a.Event+":"+a.Ref)
			}
		}
	})
	if n := uploads(fx); n != 1 {
		t.Fatalf("%d uploads", n)
	}
	return before, after, told
}

// A re-deposit whose peer became held during its upload (a rotation
// conflict, fork evidence, two relay successors) ends without an upload, as
// before one: its kept message is told or audited (undelivered_cutoff), and
// the upload made counts as spent.
func TestRedepositHeldDuringItsUpload(t *testing.T) {
	holds := map[string]func(p *Peer){
		"conflict":       func(p *Peer) { p.Conflict = &RotationConflict{} },
		"fork":           func(p *Peer) { p.Fork = &ForkSuspension{} },
		"relay conflict": func(p *Peer) { p.RelayConflict = &RelayConflict{} },
	}
	for name, hold := range holds {
		t.Run(name, func(t *testing.T) {
			before, after, told := heldDuringRedeposit(t, hold, nil, nil)
			if after.Redeposit != "" || after.Reoffers != before.Reoffers+1 {
				t.Fatalf("the re-deposit did not end, or the upload was not spent: %+v", after)
			}
			if len(told) != 1 || told[0] != "undelivered_cutoff:"+before.Redeposit {
				t.Fatalf("not ended as it is before an upload: %v", told)
			}
		})
	}
}

// Only a held peer ends it: a peer that lost its standing token, or is no
// longer active, during the upload keeps the re-deposit, nothing told, and
// the next try is backed off (at most 30 s).
func TestRedepositNotReadyDuringItsUploadIsKept(t *testing.T) {
	notReady := map[string]func(p *Peer){
		"no standing token": func(p *Peer) { p.Standing.Token = "" },
		"not active":        func(p *Peer) { p.State = PeerPending },
	}
	for name, hold := range notReady {
		t.Run(name, func(t *testing.T) {
			var now time.Time
			before, after, told := heldDuringRedeposit(t, hold, nil, func(m *Manager, _ *AttEntry) { now = m.now() })
			if after.Redeposit == "" || after.Redeposit != before.Redeposit || len(told) != 0 ||
				after.Reoffers != before.Reoffers {
				t.Fatalf("the re-deposit did not stay: %+v, told %v", after, told)
			}
			if !after.NotBefore.After(now) || after.NotBefore.After(now.Add(outboxMaxBackoff)) {
				t.Fatalf("next try not backed off: %v (now %v)", after.NotBefore, now)
			}
		})
	}
}

// The same with the upload refused for now: no upload made, so none spent;
// the re-deposit still ends, and nothing is backed off.
func TestRedepositHeldDuringATransientRefusal(t *testing.T) {
	before, after, told := heldDuringRedeposit(t, nil, &relayclient.Error{Status: 429, Code: "rate_limited", RetryAfter: 120}, nil)
	if after.Redeposit != "" || after.Reoffers != before.Reoffers || !after.NotBefore.Equal(before.NotBefore) ||
		len(told) != 1 || told[0] != "undelivered_cutoff:"+before.Redeposit {
		t.Fatalf("after %+v, told %v", after, told)
	}
}

// The same with P's missing owed: the re-deposit ends as before, and the
// upload made is not counted, since a next try makes it again for the
// missing (and that one counts).
func TestRedepositHeldDuringItsUploadMissingOwed(t *testing.T) {
	before, after, told := heldDuringRedeposit(t, nil, nil, func(_ *Manager, a *AttEntry) { a.OwedMissing = true })
	if after.Redeposit != "" || after.Reoffers != before.Reoffers || !after.Owed || !after.OwedMissing {
		t.Fatalf("after %+v (before %+v)", after, before)
	}
	if len(told) != 1 || told[0] != "undelivered_cutoff:"+before.Redeposit {
		t.Fatalf("not ended as it is before an upload: %v", told)
	}
}

// A re-deposit replaced by a new one while its upload was in flight, the
// peer not ready by then (not held): the upload, made for the ended one, is
// spent; the new re-deposit stays, its upload still owed, nothing told, and
// its next try is backed off (it uploads again only within
// attachment_reoffers).
func TestRedepositReplacedDuringItsUploadPeerNotReady(t *testing.T) {
	var now time.Time
	before, after, told := heldDuringRedeposit(t, func(p *Peer) { p.Standing.Token = "" }, nil, func(m *Manager, a *AttEntry) {
		now = m.now()
		a.Redeposit = "inner-new"
	})
	if before.OwedMissing || before.Redeposit == "inner-new" {
		t.Fatalf("fixture: %+v", before)
	}
	if after.Redeposit != "inner-new" || after.Reoffers != before.Reoffers+1 || !after.Owed || len(told) != 0 {
		t.Fatalf("after %+v, told %v", after, told)
	}
	if !after.NotBefore.After(now) || after.NotBefore.After(now.Add(outboxMaxBackoff)) {
		t.Fatalf("next try not backed off: %v (now %v)", after.NotBefore, now)
	}
}

// A re-deposit that ended while its upload was in flight, the peer held by
// then, no missing owed: nothing more is told for it, the upload made is
// spent (no next try makes it again), and the next try is backed off as any
// other.
func TestRedepositEndedDuringItsHeldUpload(t *testing.T) {
	before, after, told := heldDuringRedeposit(t, nil, nil, func(_ *Manager, a *AttEntry) {
		// ended meanwhile, as its own path ends it (told there)
		a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
	})
	if before.OwedMissing || before.Reoffers != 0 {
		t.Fatalf("fixture: %+v", before)
	}
	if len(told) != 0 || after.Reoffers != 1 || after.Owed || after.NotBefore.IsZero() || after.DeliverID != before.DeliverID {
		t.Fatalf("after %+v, told %v", after, told)
	}
}

// The same with P's missing owed: the next try makes the upload again for
// it, so this one is not counted.
func TestRedepositEndedDuringItsHeldUploadMissingOwed(t *testing.T) {
	before, after, told := heldDuringRedeposit(t, nil, nil, func(_ *Manager, a *AttEntry) {
		a.OwedMissing = true
		a.Redeposit, a.RedepositCutoff, a.Owed = "", time.Time{}, a.OwedMissing
	})
	if len(told) != 0 || after.Reoffers != before.Reoffers || !after.Owed || after.NotBefore.IsZero() {
		t.Fatalf("after %+v, told %v", after, told)
	}
}
