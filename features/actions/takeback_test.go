package actions

import (
	"strings"
	"testing"

	"github.com/vettid/vettid-vault/internal/featuretest"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// VAULT-MESSAGING §8.4 (0.101.10): a grant an items.share result gives,
// whose data.revoked came first (its mark left), is not stored, and the
// devices' action.result does not show it: it was never live.
func TestTakeBackGrantInAnActionResult(t *testing.T) {
	a, b := pair()
	r := a.call(vault.KindApp, "item.put", `{"name":"Phone","sensitivity":"data",`+
		`"fields":[{"label":"Value","kind":"text","value":"phone-555"}]}`)
	phone, _ := r.Obj(t).String("item_id")
	a.h.Reset()
	configure(t, a, b, `{"action_id":"items.share","mode":"allowlist","connections":["`+cB+`"],"items":["`+phone+`"]}`)
	invoke(t, a, b, ItemsShare, `{"item_id":"`+phone+`"}`)
	res := last(t, a.h, "action.result").Body
	o, _ := strictjson.ParseObject(res)
	rr, _ := o.Object("result")
	gs, _ := rr.Array("grants")
	if len(gs) != 1 {
		t.Fatalf("setup: %s", res)
	}
	gid := str(t, gs[0], "grant_id")
	b.h.MarkTakenBack(cA, "data.revoked", gid, b.now)
	got := answer(t, a, b)
	if str(t, got, "status") != StatusOK || strings.Contains(string(got), gid) || !strings.Contains(string(got), `"result":{"grants":[]}`) {
		t.Fatalf("the devices were shown a grant taken back: %s", got)
	}
	if l := b.call(vault.KindApp, "grant.list", `{}`); !l.OK() || strings.Contains(string(l.Body), gid) {
		t.Fatal("a grant taken back was stored")
	}
}

// §10.14: two lists sent in one millisecond still go up (seq is
// max(last+1, clock)); seq 0 is malformed; a removed connection's seqs go
// with it.
func TestOffersSeqEdges(t *testing.T) {
	a, b := pair()
	for _, id := range []string{"audit.recent", "items.share"} {
		r := featuretest.Call(a.f, a.h, a.now, vault.KindApp, "action.configure", `{"action_id":"`+id+`","mode":"allowlist","connections":["`+cB+`"]}`)
		if !r.OK() {
			t.Fatal(r.Code)
		}
	}
	offs := a.h.SentOfType("action.offered")
	s1, _, err1 := ParseOffered(offs[0].Body)
	s2, _, err2 := ParseOffered(offs[1].Body)
	if err1 != nil || err2 != nil || s2 <= s1 {
		t.Fatalf("two lists in one millisecond: seq %d then %d", s1, s2)
	}
	if _, _, err := ParseOffered([]byte(`{"seq":0,"actions":[]}`)); err == nil {
		t.Fatal("seq 0 accepted")
	}
	if r := b.call("connection:"+cA, "action.offered", string(offs[1].Body)); !r.OK() || b.f.d.OffersSeq[cA] != s2 {
		t.Fatal("setup: the list was not kept")
	}
	b.f.ConnectionRemoved(nil, cA)
	a.f.ConnectionRemoved(nil, cB)
	if _, ok := b.f.d.OffersSeq[cA]; ok {
		t.Fatal("the kept seq outlived its connection")
	}
	if _, ok := a.f.d.SentSeq[cB]; ok {
		t.Fatal("the sent seq outlived its connection")
	}
}
