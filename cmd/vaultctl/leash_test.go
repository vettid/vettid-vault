package main

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/vettid/vettid-vault/client"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// The client's Device has every call the item-ways commands use.
var _ leashItems = (*client.Device)(nil)

// fakeItems records the calls of the item-ways commands.
type fakeItems struct {
	calls []string
	set   map[string]any
	ver   uint64
	err   error
}

func (f *fakeItems) LeashReveal(_ context.Context, agent, item string) error {
	f.calls = append(f.calls, "reveal "+agent+" "+item)
	return f.err
}

func (f *fakeItems) LeashItemSet(_ context.Context, agent, item string, version uint64, ways map[string]any) (strictjson.Object, error) {
	f.calls = append(f.calls, "set "+agent+" "+item)
	f.set, f.ver = ways, version
	return strictjson.Object{"version": json.RawMessage("3")}, f.err
}

func (f *fakeItems) LeashItemList(_ context.Context, agent, item string) ([]json.RawMessage, error) {
	f.calls = append(f.calls, "list "+agent+" "+item)
	return []json.RawMessage{json.RawMessage(`{"item_id":"i"}`)}, f.err
}

// TestLeashReveal: reveal sends the client's LeashReveal for that agent and
// item (ways use and reveal, §10.11 "Migration"), and passes its error on.
func TestLeashReveal(t *testing.T) {
	f := &fakeItems{}
	out, err := leashItemOp(context.Background(), f, "reveal", "agent1", "item1", "", 0)
	if err != nil || out != nil || !reflect.DeepEqual(f.calls, []string{"reveal agent1 item1"}) {
		t.Fatalf("reveal: %v %v %v", out, err, f.calls)
	}
	f = &fakeItems{err: &client.OpError{Type: "leash.item.set", Code: "not_found"}}
	if _, err := leashItemOp(context.Background(), f, "reveal", "agent1", "item1", "", 0); client.Code(err) != "not_found" {
		t.Fatalf("reveal's error: %v", err)
	}
}

// TestLeashItemSet: item-set sends the ways as a list, in order, with the
// version given, and returns the vault's answer.
func TestLeashItemSet(t *testing.T) {
	f := &fakeItems{}
	out, err := leashItemOp(context.Background(), f, "item-set", "agent1", "item1", "use,reveal,run", 2)
	if err != nil || !reflect.DeepEqual(f.calls, []string{"set agent1 item1"}) || f.ver != 2 ||
		!reflect.DeepEqual(f.set, map[string]any{"ways": []string{"use", "reveal", "run"}}) {
		t.Fatalf("item-set: %v %v %v %v %d", out, err, f.calls, f.set, f.ver)
	}
	if o, ok := out.(strictjson.Object); !ok || string(o["version"]) != "3" {
		t.Fatalf("item-set's answer: %#v", out)
	}
	f = &fakeItems{}
	out, err = leashItemOp(context.Background(), f, "item-list", "agent1", "item1", "", 0)
	if m, ok := out.(map[string][]json.RawMessage); err != nil || !ok || len(m["items"]) != 1 || !reflect.DeepEqual(f.calls, []string{"list agent1 item1"}) {
		t.Fatalf("item-list: %#v %v %v", out, err, f.calls)
	}
	// The vault's error is passed on by each.
	for _, op := range []string{"item-set", "item-list"} {
		f = &fakeItems{err: &client.OpError{Type: "leash.item.set", Code: "conflict"}}
		if _, err := leashItemOp(context.Background(), f, op, "agent1", "item1", "use", 0); client.Code(err) != "conflict" {
			t.Errorf("%s's error: %v", op, err)
		}
	}
}

// TestLeashItemArgs: the flags are checked before anything is loaded or
// sent.
func TestLeashItemArgs(t *testing.T) {
	for _, c := range []struct {
		op, agent, item, ways string
		version               int
		ok                    bool
	}{
		{"reveal", "a", "i", "", 0, true},
		{"reveal", "", "i", "", 0, false},
		{"reveal", "a", "", "", 0, false},
		{"reveal", "a", "i", "use", 0, false},
		{"reveal", "a", "i", "", 1, false},
		{"item-set", "a", "i", "use,reveal", 0, true},
		{"item-set", "a", "i", "use,reveal", 4, true},
		{"item-set", "a", "i", "use", 0, true},
		{"item-set", "a", "i", "use,run", 0, false},
		{"item-set", "a", "i", "use,proxy", 0, false},
		{"item-set", "a", "i", "use, reveal", 0, false},
		{"item-set", "a", "i", "", 0, false},
		{"item-set", "a", "i", "use,,reveal", 0, false},
		{"item-set", "a", "i", "use,use", 0, false},
		{"item-set", "a", "i", "use", -1, false},
		{"item-set", "a", "", "use", 0, false},
		{"item-list", "a", "", "", 0, true},
		{"item-list", "a", "i", "", 0, true},
		{"item-list", "", "", "", 0, false},
		{"item-list", "a", "", "use", 0, false},
	} {
		err := leashItemArgs(c.op, c.agent, c.item, c.ways, c.version)
		if (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, err := leashItemOp(context.Background(), &fakeItems{}, "other", "a", "i", "", 0); err == nil {
		t.Error("an unknown op is not refused")
	}
}
