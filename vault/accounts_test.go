package vault

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The accounts add up to the encoded state, byte for byte; a field
// accounts.go does not place is an error.
func TestAccountsAddUp(t *testing.T) {
	a, b, _ := sbPair(t, 0)
	if err := sbSendText(t, a, b, 5, 300, "acct"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*devFixture{a, b} {
		d.m.mu.Lock()
		d.m.exportLive()
		pt, err := json.Marshal(d.m.st)
		if err != nil {
			d.m.mu.Unlock()
			t.Fatal(err)
		}
		acc, err := d.m.measureAccounts(pt)
		d.m.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if acc.sum() != len(pt) {
			t.Fatalf("accounts %d, state %d: %v", acc.sum(), len(pt), acc.total)
		}
		if len(acc.contact) == 0 {
			t.Fatal("no contact's part found")
		}
	}
	// A field with no account fails.
	a.m.mu.Lock()
	defer a.m.mu.Unlock()
	pt, _ := json.Marshal(a.m.st)
	pt = bytes.Replace(pt, []byte(`{"v":`), []byte(`{"unplaced_field":1,"v":`), 1)
	if _, err := a.m.measureAccounts(pt); err == nil {
		t.Fatal("an unplaced field was accepted")
	}
}

// initAnsweredAny reports whether th1 is marked answered for any contact.
func (m *Manager) initAnsweredAny(th1 [32]byte) bool {
	k := initKey(th1)
	for key := range m.st.SeenInit {
		if key == k || strings.HasSuffix(key, "|"+k) {
			return true
		}
	}
	return false
}
