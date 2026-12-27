package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

func TestParseDeliver(t *testing.T) {
	ok := `{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","text":"hi","sent_at":"2026-10-01T12:00:00.000Z"}`
	if _, err := ParseDeliver([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		`{"message_id":"x","text":"hi","sent_at":"2026-10-01T12:00:00.000Z"}`,
		`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","text":"","sent_at":"2026-10-01T12:00:00.000Z"}`,
		`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","text":"hi","sent_at":"2026-10-01T12:00:00Z"}`,
		`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","text":"hi"}`,
		`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0W","text":"hi","sent_at":"2026-10-01T12:00:00.000Z"}`,
	} {
		if _, err := ParseDeliver([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
	long, _ := json.Marshal(map[string]string{"message_id": "01JB2Z6V9K3M4N5P6Q7R8S9T0V", "text": string(make([]byte, MaxText+1)), "sent_at": "2026-10-01T12:00:00.000Z"})
	if _, err := ParseDeliver(long); err == nil {
		t.Error("oversized text accepted")
	}
}

func TestParseReceipt(t *testing.T) {
	if _, err := ParseReceipt([]byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","receipt":"read","at":"2026-10-01T12:00:00.000Z"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReceipt([]byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","receipt":"seen","at":"2026-10-01T12:00:00.000Z"}`)); err == nil {
		t.Fatal("bad receipt kind accepted")
	}
}

func FuzzParseDeliver(f *testing.F) {
	f.Add([]byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","text":"hi","sent_at":"2026-10-01T12:00:00.000Z"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseDeliver(b)
		if err == nil && (d.Text == "" || len(d.Text) > MaxText) {
			t.Fatal("invalid deliver accepted")
		}
	})
}

func FuzzParseReceipt(f *testing.F) {
	f.Add([]byte(`{"message_id":"01JB2Z6V9K3M4N5P6Q7R8S9T0V","receipt":"delivered","at":"2026-10-01T12:00:00.000Z"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseReceipt(b)
		if err == nil && r.Kind != "delivered" && r.Kind != "read" {
			t.Fatal("invalid receipt accepted")
		}
	})
}

// conv fills a feature with n messages of text length size (ids m0000..).
func conv(n, size int) (*Feature, []string) {
	f := New()
	ids := make([]string, n)
	for i := range n {
		ids[i] = fmt.Sprintf("01JB2Z6V9K3M4N5P6Q7R8S%04d", i)
		f.convs["c1"] = append(f.convs["c1"], &Message{ID: ids[i], Dir: DirIn, Text: strings.Repeat("x", size),
			SentAt: time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)})
	}
	return f, ids
}

type page struct {
	Messages []struct {
		ID string `json:"message_id"`
	} `json:"messages"`
	NextBefore *string `json:"next_before"`
}

func listPage(t *testing.T, f *Feature, body string) (page, int, error) {
	t.Helper()
	o, err := strictjson.ParseObject([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.list(o)
	if err != nil {
		return page{}, 0, err
	}
	var p page
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	return p, len(raw), nil
}

// §10.5.2 (0.32.0): pages are at most PageBytes, newest first from the
// cursor, returned oldest first, and continue with next_before until the
// oldest message; the pages together are the conversation in arrival order.
func TestListPagesByBytes(t *testing.T) {
	f, ids := conv(300, MaxText) // ~4.9 MB of text: far beyond one response
	var got []string
	body := `{"connection_id":"c1","limit":500}`
	pages := 0
	for {
		p, n, err := listPage(t, f, body)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		if n > PageBytes {
			t.Fatalf("page of %d bytes", n)
		}
		if len(p.Messages) == 0 {
			t.Fatal("empty page")
		}
		var ps []string
		for _, m := range p.Messages {
			ps = append(ps, m.ID)
		}
		got = append(ps, got...)
		if p.NextBefore == nil {
			break
		}
		if *p.NextBefore != ps[0] {
			t.Fatalf("next_before %s, oldest %s", *p.NextBefore, ps[0])
		}
		// The next message would not have fitted.
		if n+len(f.msgJSON(nil, "c1", f.convs["c1"][0]))+1 <= PageBytes {
			t.Fatalf("page of %d bytes stopped early", n)
		}
		body = `{"connection_id":"c1","limit":500,"before":"` + *p.NextBefore + `"}`
	}
	if strings.Join(got, ",") != strings.Join(ids, ",") || pages < 30 {
		t.Fatalf("%d pages, %d messages", pages, len(got))
	}
	// The limit still applies, and small messages fill it.
	f, ids = conv(150, 10)
	p, _, _ := listPage(t, f, `{"connection_id":"c1"}`)
	if len(p.Messages) != DefaultLimit || p.Messages[0].ID != ids[50] || *p.NextBefore != ids[50] {
		t.Fatalf("default limit: %d", len(p.Messages))
	}
	p, _, _ = listPage(t, f, `{"connection_id":"c1","limit":3,"before":"`+ids[50]+`"}`)
	if len(p.Messages) != 3 || p.Messages[0].ID != ids[47] || p.Messages[2].ID != ids[49] || *p.NextBefore != ids[47] {
		t.Fatalf("before: %+v", p)
	}
	// The last page has no next_before; one before the oldest is empty.
	p, _, _ = listPage(t, f, `{"connection_id":"c1","before":"`+ids[3]+`"}`)
	if len(p.Messages) != 3 || p.NextBefore != nil {
		t.Fatalf("last page: %+v", p)
	}
	p, _, _ = listPage(t, f, `{"connection_id":"c1","before":"`+ids[0]+`"}`)
	if len(p.Messages) != 0 || p.NextBefore != nil {
		t.Fatalf("before the oldest: %+v", p)
	}
	if p, _, _ := listPage(t, f, `{"connection_id":"none"}`); len(p.Messages) != 0 || p.NextBefore != nil {
		t.Fatal("unknown conversation")
	}
}

// §10.5.2: a message is never too large for a page: the page holds at
// least one message when one is older than the cursor, even past the
// budget (which a real message cannot reach: the budget is lowered here).
func TestListAtLeastOne(t *testing.T) {
	defer func(b int) { pageBytes = b }(pageBytes)
	pageBytes = 1000
	f, ids := conv(3, 2000)
	p, n, err := listPage(t, f, `{"connection_id":"c1"}`)
	if err != nil || len(p.Messages) != 1 || p.Messages[0].ID != ids[2] || *p.NextBefore != ids[2] || n <= pageBytes {
		t.Fatalf("%+v %d %v", p, n, err)
	}
	p, _, _ = listPage(t, f, `{"connection_id":"c1","before":"`+ids[1]+`"}`)
	if len(p.Messages) != 1 || p.Messages[0].ID != ids[0] || p.NextBefore != nil {
		t.Fatalf("%+v", p)
	}
	// The largest possible message (every character escaped) fits the
	// real budget with room to spare.
	m := &Message{ID: ids[0], Dir: DirOut, Text: strings.Repeat("\x01", MaxText), SentAt: time.Now(), Delivered: true, Read: true}
	if n := len(msgView("c1", m, nil, "")) + len(`{"messages":[]}`) + nextBeforeLen(ids[0]); n > PageBytes {
		t.Fatalf("largest message: %d bytes", n)
	}
}

// §10.5.2: a cursor the vault does not hold (unknown, or deleted since) is
// not_found; a bad one is bad_request.
func TestListCursor(t *testing.T) {
	f, ids := conv(5, 10)
	o, _ := strictjson.ParseObject([]byte(`{"connection_id":"c1","message_id":"` + ids[2] + `"}`))
	if _, err := f.del(nil, o); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{ids[2], "01JB2Z6V9K3M4N5P6Q7R8S9999", ""} {
		if _, _, err := listPage(t, f, `{"connection_id":"c1","before":"`+c+`"}`); vaultCode(err) != "not_found" {
			t.Fatalf("cursor %q: %v", c, err)
		}
	}
	if _, _, err := listPage(t, f, `{"connection_id":"c1","before":5}`); vaultCode(err) != "bad_request" {
		t.Fatalf("numeric cursor: %v", err)
	}
	// A cursor of another conversation is unknown in this one.
	f.convs["c2"] = []*Message{{ID: "01JB2Z6V9K3M4N5P6Q7R8SAAAA", Dir: DirIn, Text: "y"}}
	if _, _, err := listPage(t, f, `{"connection_id":"c1","before":"01JB2Z6V9K3M4N5P6Q7R8SAAAA"}`); vaultCode(err) != "not_found" {
		t.Fatalf("other conversation's cursor: %v", err)
	}
	// After a deletion the pages skip the deleted message.
	p, _, _ := listPage(t, f, `{"connection_id":"c1","before":"`+ids[3]+`"}`)
	if len(p.Messages) != 2 || p.Messages[0].ID != ids[0] || p.Messages[1].ID != ids[1] {
		t.Fatalf("%+v", p)
	}
}

// §8.2 (0.32.0): message.list and message.get are volatile, the other
// messaging types are not.
func TestListGetVolatile(t *testing.T) {
	for _, ts := range New().Types() {
		want := ts.Type == "message.list" || ts.Type == "message.get" || ts.Type == "message.attachment.get"
		if ts.Volatile != want {
			t.Errorf("%s volatile %v", ts.Type, ts.Volatile)
		}
	}
}

func vaultCode(err error) string {
	var he *vault.HandlerError
	if errors.As(err, &he) {
		return he.Code
	}
	return ""
}

// agentCall runs a messaging request as an agent whose grant covers it.
func agentCall(t *testing.T, f *Feature, typ, body string) (json.RawMessage, error) {
	t.Helper()
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: typ, TS: time.Now(), Body: []byte(body)}
	s := vault.NewSession(context.Background(), &featuretest.Host{}, vault.PeerInfo{ID: "ag1", Kind: vault.KindAgent}, time.Now(), in)
	return f.Handle(context.Background(), s, in)
}

// §10.5.1 "Agents": to an agent a message with an attachment is its
// caption alone, and one without a caption does not exist: list leaves
// it out (paging counts only what the agent sees), get, read and a before
// naming it are not_found.
func TestAgentsDoNotSeeAttachments(t *testing.T) {
	f := New()
	at := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	f.convs["c1"] = []*Message{
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0001", Dir: DirIn, Text: "plain", SentAt: at},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0002", Dir: DirIn, Text: "", SentAt: at, AttID: "01JB2Z6V9K3M4N5P6Q7R8SAAA1"},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0003", Dir: DirIn, Text: "caption", SentAt: at, AttID: "01JB2Z6V9K3M4N5P6Q7R8SAAA2"},
		{ID: "01JB2Z6V9K3M4N5P6Q7R8S0004", Dir: DirIn, Text: "", SentAt: at, Refused: &RefusedAtt{AttID: "01JB2Z6V9K3M4N5P6Q7R8SAAA3", Kind: "photo", Size: 1, Width: 1, Height: 1, Reason: "full"}},
	}
	raw, err := agentCall(t, f, "message.list", `{"connection_id":"c1"}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "0002") || strings.Contains(string(raw), "0004") || strings.Contains(string(raw), "attachment") ||
		!strings.Contains(string(raw), "caption") || !strings.Contains(string(raw), "plain") {
		t.Fatalf("agent's list: %s", raw)
	}
	raw, _ = agentCall(t, f, "message.list", `{"connection_id":"c1","limit":1}`)
	var p page
	_ = json.Unmarshal(raw, &p)
	if len(p.Messages) != 1 || p.Messages[0].ID != "01JB2Z6V9K3M4N5P6Q7R8S0003" || p.NextBefore == nil || *p.NextBefore != "01JB2Z6V9K3M4N5P6Q7R8S0003" {
		t.Fatalf("agent's page: %s", raw)
	}
	for _, c := range []struct{ typ, body string }{
		{"message.get", `{"connection_id":"c1","message_id":"01JB2Z6V9K3M4N5P6Q7R8S0002"}`},
		{"message.read", `{"connection_id":"c1","message_id":"01JB2Z6V9K3M4N5P6Q7R8S0002"}`},
		{"message.list", `{"connection_id":"c1","before":"01JB2Z6V9K3M4N5P6Q7R8S0004"}`},
	} {
		if _, err := agentCall(t, f, c.typ, c.body); vaultCode(err) != "not_found" {
			t.Errorf("%s: %v", c.typ, err)
		}
	}
	raw, err = agentCall(t, f, "message.get", `{"connection_id":"c1","message_id":"01JB2Z6V9K3M4N5P6Q7R8S0003"}`)
	if err != nil || strings.Contains(string(raw), "attachment") || !strings.Contains(string(raw), "caption") {
		t.Fatalf("captioned message to an agent: %s %v", raw, err)
	}
	// message.send with an attachment is the app's alone (§10.5.1).
	if !f.AppOnly("message.send", json.RawMessage(`{"connection_id":"c1","attachment":{}}`)) || f.AppOnly("message.send", json.RawMessage(`{"connection_id":"c1","text":"x"}`)) {
		t.Fatal("AppOnly")
	}
}

// §10.5.1 "Compatibility": message.attachment.get's shape is checked
// before the hold: {} is bad_request.
func TestAttachmentGetShape(t *testing.T) {
	for body, ok := range map[string]bool{`{}`: false, `{"connection_id":"c","message_id":"m"}`: true,
		`{"connection_id":"c","message_id":"m","part":"thumb"}`: true, `{"connection_id":"c","message_id":"m","part":"x"}`: false,
		`{"connection_id":"c"}`: false, `{"connection_id":1,"message_id":"m"}`: false} {
		if getShapeOK([]byte(body)) != ok {
			t.Errorf("%s: %v", body, !ok)
		}
	}
}

// keptHost records the vault's KeptDeleted calls.
type keptHost struct {
	featuretest.Host
	deleted []string
}

func (h *keptHost) KeptDeleted(conn, id string) { h.deleted = append(h.deleted, conn+"/"+id) }

// §8.3 "A local delete": deleting an outgoing message tells the vault (a
// copy kept for a relay-key rotation's telling stays, audited only); an
// incoming one does not (its id is the peer's).
func TestDeleteTellsTheKeepOutgoingOnly(t *testing.T) {
	f := New()
	f.convs["c1"] = []*Message{{ID: "out-1", Dir: DirOut}, {ID: "in-1", Dir: DirIn}}
	h := &keptHost{}
	for _, id := range []string{"out-1", "in-1"} {
		in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: time.Now(), Body: []byte(`{"connection_id":"c1","message_id":"` + id + `"}`)}
		s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, time.Now(), in)
		if _, err := f.Handle(context.Background(), s, in); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.deleted) != 1 || h.deleted[0] != "c1/out-1" {
		t.Fatalf("KeptDeleted calls: %v", h.deleted)
	}
}

// §7.5: Save encodes the conversations exactly as json.Marshal does, and
// each conversation's size is what it adds to that encoding.
func TestSaveSizesMatchTheEncoder(t *testing.T) {
	f := New()
	f.convs["c2"] = []*Message{{ID: "m1", Dir: DirIn, Text: "<&> " + strings.Repeat("x", 300)}}
	f.convs["c1"] = []*Message{{ID: "m2", Dir: DirOut, Text: "hi"}, {ID: "m3", Dir: DirIn, Text: "\x01"}}
	f.convs["c3"] = nil
	got, err := f.Save()
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(stored{V: storedV, Convs: f.convs, Confirmed: f.confirmed, Told: f.told, Upgrade: f.upgrade})
	if string(got) != string(want) {
		t.Fatalf("Save %s\nwant %s", got, want)
	}
	convs, _ := json.Marshal(f.convs) // the conversations, within the stored form
	sum := 2 + len(f.convs) - 1       // braces and commas
	for c, n := range f.ConnSizes() {
		one, _ := json.Marshal(map[string][]*Message{c: f.convs[c]})
		if n != len(one)-2 {
			t.Fatalf("%s: size %d, encoded %d", c, n, len(one)-2)
		}
		sum += n
	}
	if sum != len(convs) {
		t.Fatalf("sizes sum to %d, the conversations' encoding is %d", sum, len(convs))
	}
}

// §7.5 "Deleting": message.delete without a message_id deletes the whole
// conversation, also one with a connection already removed, telling the
// vault of each sent message's delete; not for an agent; an unknown one is
// not_found.
func TestDeleteWholeConversation(t *testing.T) {
	f := New()
	f.convs["gone"] = []*Message{{ID: "out-1", Dir: DirOut}, {ID: "in-1", Dir: DirIn}, {ID: "out-2", Dir: DirOut}}
	f.convs["kept"] = []*Message{{ID: "k", Dir: DirIn}}
	h := &keptHost{}
	del := func(conn, kind string) error {
		in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: time.Now(), Body: []byte(`{"connection_id":"` + conn + `","through":"out-2"}`)}
		s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: kind}, time.Now(), in)
		_, err := f.Handle(context.Background(), s, in)
		return err
	}
	if err := del("gone", vault.KindAgent); err == nil || f.convs["gone"] == nil {
		t.Fatal("an agent deleted a whole conversation")
	}
	if err := del("gone", vault.KindApp); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.convs["gone"]; ok || len(f.convs["kept"]) != 1 {
		t.Fatal("the conversation not deleted, or another one touched")
	}
	if strings.Join(h.deleted, ",") != "gone/out-1,gone/out-2" {
		t.Fatalf("KeptDeleted calls: %v", h.deleted)
	}
	if err := del("gone", vault.KindApp); err == nil {
		t.Fatal("a conversation that is not there deleted")
	}
}

// attHost records the vault's AttachErase calls (the rest of the
// attachment host is not used here).
type attHost struct {
	keptHost
	vault.AttachmentHost
	erased []string
}

func (h *attHost) AttachErase(_ *vault.Session, attID string) { h.erased = append(h.erased, attID) }

// §7.5: deleting a whole conversation erases its stored attachments.
func TestDeleteWholeConversationErasesAttachments(t *testing.T) {
	f := New()
	f.convs["c1"] = []*Message{{ID: "m1", Dir: DirIn, AttID: "a1"}, {ID: "m2", Dir: DirOut}, {ID: "m3", Dir: DirOut, AttID: "a3"}}
	h := &attHost{}
	in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: "message.delete", TS: time.Now(), Body: []byte(`{"connection_id":"c1","through":"m3"}`)}
	s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, time.Now(), in)
	if _, err := f.Handle(context.Background(), s, in); err != nil {
		t.Fatal(err)
	}
	if strings.Join(h.erased, ",") != "a1,a3" {
		t.Fatalf("erased %v", h.erased)
	}
}

// A deleted message is gone at once for message.get and message.read,
// whatever deleted it: the whole conversation, part of it (through), or
// the one message. The index by message id is built before the delete.
func TestDeletedGoneFromTheIndex(t *testing.T) {
	ids := []string{"01JB2Z6V9K3M4N5P6Q7R8S0A01", "01JB2Z6V9K3M4N5P6Q7R8S0A02", "01JB2Z6V9K3M4N5P6Q7R8S0A03"}
	call := func(f *Feature, h *keptHost, typ, body string) error {
		in := &envelope.Inner{ID: "01JB2Z6V9K3M4N5P6Q7R8S9T0V", Type: typ, TS: time.Now(), Body: []byte(body)}
		s := vault.NewSession(context.Background(), h, vault.PeerInfo{ID: "dev1", Kind: vault.KindApp}, time.Now(), in)
		_, err := f.Handle(context.Background(), s, in)
		return err
	}
	cases := []struct {
		name string
		body string
		gone []string
	}{
		{"the whole conversation", `{"connection_id":"c1","through":"` + ids[2] + `"}`, ids},
		{"part of it", `{"connection_id":"c1","through":"` + ids[1] + `"}`, ids[:2]},
		{"one message", `{"connection_id":"c1","message_id":"` + ids[1] + `"}`, ids[1:2]},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, h := New(), &keptHost{}
			f.convs["c1"] = []*Message{{ID: ids[0], Dir: DirIn}, {ID: ids[1], Dir: DirIn}, {ID: ids[2], Dir: DirIn}}
			for _, id := range ids {
				if f.find("c1", id) == nil {
					t.Fatal("setup: not indexed")
				}
			}
			if err := call(f, h, "message.delete", c.body); err != nil {
				t.Fatal(err)
			}
			gone := map[string]bool{}
			for _, id := range c.gone {
				gone[id] = true
			}
			for _, id := range ids {
				body := `{"connection_id":"c1","message_id":"` + id + `"}`
				for _, typ := range []string{"message.get", "message.read"} {
					err := call(f, h, typ, body)
					if gone[id] && err == nil {
						t.Fatalf("%s found the deleted %s", typ, id)
					}
					if !gone[id] && err != nil {
						t.Fatalf("%s lost the kept %s: %v", typ, id, err)
					}
				}
			}
		})
	}
}
