package piecewire

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func mustRand(t *testing.T, f func() ([]byte, error)) []byte {
	t.Helper()
	b, err := f()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpenRoundTrip(t *testing.T) {
	key, pid, name := mustRand(t, NewKey), mustRand(t, NewPID), mustRand(t, NewName)
	content := []byte(`[{"id":"m1","text":"hello"}]`)
	obj, sum, err := Seal(key, "v1", pid, name, content)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, "v1", pid, name, sum, obj)
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("open: %q, %v", got, err)
	}
}

// Every binding fails: the hash first (checked before any decryption),
// then the vault, the piece, the name and the key; and an older object of
// the same piece under another name and key (a rollback) fails too.
func TestOpenRefusesEveryMismatch(t *testing.T) {
	key, pid, name := mustRand(t, NewKey), mustRand(t, NewPID), mustRand(t, NewName)
	obj, sum, err := Seal(key, "v1", pid, name, []byte("current"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldName := mustRand(t, NewKey), mustRand(t, NewName)
	old, oldSum, err := Seal(oldKey, "v1", pid, oldName, []byte("older"))
	if err != nil {
		t.Fatal(err)
	}
	other := mustRand(t, NewName)
	flipped := bytes.Clone(obj)
	flipped[len(flipped)-1] ^= 1
	for _, c := range []struct {
		name          string
		key           []byte
		vault         string
		pid, nm, s, o []byte
		want          error
	}{
		{"an older object in its place", key, "v1", pid, name, sum, old, ErrHash},
		{"a changed byte", key, "v1", pid, name, sum, flipped, ErrHash},
		{"another vault", key, "v2", pid, name, sum, obj, nil},
		{"another piece", key, "v1", other, name, sum, obj, nil},
		{"another name", key, "v1", pid, other, sum, obj, nil},
		{"another key", oldKey, "v1", pid, name, sum, obj, nil},
		{"the old object with its own hash but the current key and name", key, "v1", pid, name, oldSum, old, nil},
	} {
		_, err := Open(c.key, c.vault, c.pid, c.nm, c.s, c.o)
		if err == nil {
			t.Fatalf("%s: opened", c.name)
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestObjectKeyNeverAnAttachmentKey(t *testing.T) {
	name := mustRand(t, NewName)
	k := ObjectKey("v1", name)
	rest := strings.TrimPrefix(k, "vaults/v1/att/")
	if len(rest) != 33 || rest[0] != 'p' || strings.HasSuffix(rest, ".t") {
		t.Fatalf("key %q: want att/p + 32 hex characters", k)
	}
}

func TestSealRefusesBadInput(t *testing.T) {
	key, pid, name := mustRand(t, NewKey), mustRand(t, NewPID), mustRand(t, NewName)
	for _, c := range []struct {
		key, pid, name []byte
		vault          string
	}{{key[:31], pid, name, "v1"}, {key, pid[:15], name, "v1"}, {key, pid, name[:15], "v1"}, {key, pid, name, ""}} {
		if _, _, err := Seal(c.key, c.vault, c.pid, c.name, []byte("x")); !errors.Is(err, ErrMalformed) {
			t.Fatalf("seal %v", err)
		}
	}
}
