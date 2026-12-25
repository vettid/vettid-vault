package parent

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/enclave"
	"github.com/vettid/vettid-vault/internal/hostproto"
	"github.com/vettid/vettid-vault/vault"
)

// The alarm id is a ULID the member API's mailer accepts
// (^[0-9A-HJKMNP-TV-Z]{26}$), time-ordered (§11.5).
func TestAlarmULID(t *testing.T) {
	re := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)
	a, err := newULID(time.UnixMilli(1790000000000))
	if err != nil || !re.MatchString(a) {
		t.Fatalf("%q %v", a, err)
	}
	b, _ := newULID(time.UnixMilli(1790000000001))
	if a[:10] >= b[:10] || a[0] > '7' {
		t.Fatalf("not time-ordered: %s %s", a, b)
	}
}

// parseLifecycle accepts the one alarm kind and nothing else.
func TestParseAlarmEvent(t *testing.T) {
	pcr := ""
	for i := 0; i < 96; i++ {
		pcr += "a"
	}
	f := func(ev string) bool {
		_, ok := parseLifecycle(&hostproto.Frame{Fields: [][]byte{[]byte(ev), []byte("v1"), []byte(pcr), []byte(pcr), []byte("1")}})
		return ok
	}
	if !f(EventAlarmCredentialClone) || !f(EventAlarmStateUnsaved) || f("alarm.other") || f("alarm") {
		t.Fatal("alarm parsing")
	}
}

// VAULT-HOST-PROTOCOL §7.2 (0.1.17): the vault's alarm.state_unsaved, as the enclave
// frames it, is accepted; the parent counts it and logs it, and writes
// nothing to the vault row.
func TestStateUnsavedAlarm(t *testing.T) {
	pcr := strings.Repeat("a", 96)
	ev, ok := parseLifecycle(&hostproto.Frame{Fields: enclave.LifecycleFields(vault.LifecycleEvent{
		Event: "alarm.state_unsaved", VaultID: "v1", Release: pcr, VaultVersion: pcr, StateVersion: 1})})
	if !ok || ev.Event != EventAlarmStateUnsaved {
		t.Fatalf("the vault's frame: %+v %v", ev, ok)
	}
	tb := &countTables{}
	var logged strings.Builder
	p := &Parent{cfg: Config{Tables: tb}, log: slog.New(slog.NewTextHandler(&logged, nil)), now: time.Now,
		running: map[string]*lease{}, taking: map[string]int{}, events: make(chan func(context.Context), 8)}
	p.onLifecycle(ev)
	if p.stats.stateUnsaved != 1 || len(p.events) != 0 || tb.calls != 0 {
		t.Fatalf("counted %d, %d events queued, %d table writes", p.stats.stateUnsaved, len(p.events), tb.calls)
	}
	if !strings.Contains(logged.String(), "vault state write refused") || !strings.Contains(logged.String(), "vault_id=v1") {
		t.Fatalf("log: %s", logged.String())
	}
}

// countTables counts the lifecycle writes.
type countTables struct {
	Tables
	calls int
}

func (c *countTables) Lifecycle(context.Context, Lifecycle, string, time.Time) error {
	c.calls++
	return nil
}

// §11.5 (0.15.0): lifecycle frames carry the app key and its sequence
// (seven fields; five from an enclave before 0.15.0); the event app_key
// needs a key; a malformed sequence is refused.
func TestParseLifecycleAppKey(t *testing.T) {
	pcr := strings.Repeat("a", 96)
	frame := func(fs ...string) *hostproto.Frame {
		f := &hostproto.Frame{}
		for _, s := range fs {
			f.Fields = append(f.Fields, []byte(s))
		}
		return f
	}
	ev, ok := parseLifecycle(frame("unlocked", "v1", pcr, pcr, "1", "\x30\x59key", "3"))
	if !ok || string(ev.AppKey) != "\x30\x59key" || ev.AppKeySeq != 3 {
		t.Fatalf("%+v %v", ev, ok)
	}
	if ev, ok := parseLifecycle(frame("locked", "v1", pcr, pcr, "1", "", "0")); !ok || ev.AppKey != nil {
		t.Fatal("no key")
	}
	if _, ok := parseLifecycle(frame("locked", "v1", pcr, pcr, "1")); !ok {
		t.Fatal("five fields")
	}
	if _, ok := parseLifecycle(frame(EventAppKey, "v1", pcr, pcr, "1", "k", "2")); !ok {
		t.Fatal("app_key event")
	}
	for _, f := range []*hostproto.Frame{
		frame(EventAppKey, "v1", pcr, pcr, "1", "", "0"),
		frame("unlocked", "v1", pcr, pcr, "1", "k", "0"),
		frame("unlocked", "v1", pcr, pcr, "1", "k", "02"),
		frame("unlocked", "v1", pcr, pcr, "1", "k"),
		frame("unlocked", "v1", pcr, pcr, "1", strings.Repeat("k", 257), "1"),
	} {
		if _, ok := parseLifecycle(f); ok {
			t.Fatalf("accepted %q", f.Fields)
		}
	}
}

// §11.5 (0.16.0): the backup bit as the eighth field; the event
// credential_backup needs it.
func TestParseLifecycleBackup(t *testing.T) {
	pcr := strings.Repeat("a", 96)
	frame := func(fs ...string) *hostproto.Frame {
		f := &hostproto.Frame{}
		for _, s := range fs {
			f.Fields = append(f.Fields, []byte(s))
		}
		return f
	}
	ev, ok := parseLifecycle(frame("locked", "v1", pcr, pcr, "1", "", "0", "0"))
	if !ok || ev.CredentialBackup == nil || *ev.CredentialBackup {
		t.Fatalf("%+v %v", ev, ok)
	}
	if ev, ok := parseLifecycle(frame("unlocked", "v1", pcr, pcr, "1", "k", "2", "1")); !ok || string(ev.AppKey) != "k" || ev.AppKeySeq != 2 || !*ev.CredentialBackup {
		t.Fatalf("app key with the bit: %+v", ev)
	}
	if ev, ok := parseLifecycle(frame(EventCredentialBackup, "v1", pcr, pcr, "1", "", "0", "1")); !ok || !*ev.CredentialBackup {
		t.Fatal("credential_backup event")
	}
	if ev, ok := parseLifecycle(frame("unlocked", "v1", pcr, pcr, "1", "", "0", "")); !ok || ev.CredentialBackup != nil {
		t.Fatal("unreported bit")
	}
	for _, f := range []*hostproto.Frame{frame(EventCredentialBackup, "v1", pcr, pcr, "1", "", "0", ""), frame("locked", "v1", pcr, pcr, "1", "", "0", "yes")} {
		if _, ok := parseLifecycle(f); ok {
			t.Fatalf("accepted %q", f.Fields)
		}
	}
}

// §11.5 (0.18.0): the name request as the last three fields; the event
// account_name needs it, and no other event may carry one.
func TestParseLifecycleName(t *testing.T) {
	pcr := strings.Repeat("a", 96)
	frame := func(fs ...string) *hostproto.Frame {
		f := &hostproto.Frame{}
		for _, s := range fs {
			f.Fields = append(f.Fields, []byte(s))
		}
		return f
	}
	ev, ok := parseLifecycle(frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "3", "Ada", "O’Brien"))
	if !ok || ev.Name == nil || *ev.Name != (NameChange{Seq: 3, FirstName: "Ada", LastName: "O’Brien"}) {
		t.Fatalf("%+v %v", ev, ok)
	}
	if ev, ok := parseLifecycle(frame("unlocked", "v1", pcr, pcr, "1", "k", "2", "1", "0", "", "")); !ok || ev.Name != nil || !*ev.CredentialBackup {
		t.Fatalf("11 fields without a request: %+v", ev)
	}
	for _, f := range []*hostproto.Frame{
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "0", "", ""),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", ""),
		frame("unlocked", "v1", pcr, pcr, "1", "", "0", "", "3", "Ada", "King"),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "03", "Ada", "King"),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "3", "", "King"),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "3", "Ada", "K "),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "3", "Ada", strings.Repeat("x", 161)),
		frame(EventAccountName, "v1", pcr, pcr, "1", "", "0", "", "3", "Ada"),
	} {
		if _, ok := parseLifecycle(f); ok {
			t.Fatalf("accepted %q", f.Fields)
		}
	}
}

// VAULT-HOST-PROTOCOL 0.1.13 §7.2: the fifteenth field,
// cancelled_recovery_id, a ULID on unlocked or moved only; fourteen
// fields (an enclave before 0.49.0) still parse.
func TestParseLifecycleCancelledRecoveryID(t *testing.T) {
	pcr := strings.Repeat("a", 96)
	const rid = "01JB2Z6V9K3M4N5P6Q7R8S9T32"
	frame := func(ev, id string) *hostproto.Frame {
		return &hostproto.Frame{Fields: hostproto.Strings(ev, "v1", pcr, pcr, "1", "", "0", "", "0", "", "", "", "0", "", id)}
	}
	for _, e := range []string{"unlocked", "moved"} {
		if ev, ok := parseLifecycle(frame(e, rid)); !ok || ev.CancelledRecoveryID != rid {
			t.Fatalf("%s: %+v %v", e, ev, ok)
		}
	}
	if ev, ok := parseLifecycle(frame("locked", "")); !ok || ev.CancelledRecoveryID != "" {
		t.Fatalf("empty: %+v %v", ev, ok)
	}
	f14 := frame("unlocked", "")
	f14.Fields = f14.Fields[:14]
	if _, ok := parseLifecycle(f14); !ok {
		t.Fatal("fourteen fields refused")
	}
	for _, f := range []*hostproto.Frame{frame("locked", rid), frame("enrolled", rid), frame("deleted", rid), frame("unlocked", "not-a-ulid"),
		frame("unlocked", strings.ToLower(rid))} {
		if _, ok := parseLifecycle(f); ok {
			t.Errorf("accepted %q", f.Fields)
		}
	}
}
