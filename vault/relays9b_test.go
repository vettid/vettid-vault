package vault

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-relay/relayauth"
	"github.com/vettid/vettid-vault/vms/attwire"
	"github.com/vettid/vettid-vault/vms/envelope"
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
			Kind: "photo", Width: 4, Height: 4, SentAt: m.now().Add(-time.Hour)}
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
	if a := att9b(fx); a.Reoffers != 1 {
		t.Fatalf("the upload made was not counted: %+v", a)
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
