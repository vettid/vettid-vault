package vault

// The reference split: the accounts as json.Unmarshal finds them, kept to
// check the raw split against (TestAccountsRawMatchesReference).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
)

func (m *Manager) measureAccountsRef(pt []byte) (*accountsOf, error) {
	a := &accountsOf{total: map[Account]int{}, contact: map[string]int{}, reserved: map[string]int{}, answers: map[string]int{}}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(pt, &top); err != nil {
		return nil, err
	}
	// The object's own framing: braces, keys, colons and commas. Each
	// value's bytes are placed below.
	frame := len(pt)
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for i, k := range keys {
		v := top[k]
		// A field's key, its quotes and colon, and the comma before it go
		// with the field: a field that appears is charged in full.
		own := len(k) + 3
		if i > 0 {
			own++
		}
		frame -= len(v) + own
		if splitFields[k] {
			a.add(AcctContent, "", own)
			if err := m.accountsSplitRef(a, k, v); err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			continue
		}
		acct, ok := fieldAccount[k]
		if !ok {
			return nil, fmt.Errorf("vault: state field %q has no account", k)
		}
		a.add(acct, "", len(v)+own)
	}
	a.add(AcctContent, "", frame)
	return a, nil
}
func (m *Manager) accountsSplitRef(a *accountsOf, field string, v json.RawMessage) error {
	if bytes.Equal(v, []byte("null")) {
		a.add(AcctContent, "", len(v))
		return nil
	}
	used := 0
	place := func(acct Account, peer string, n int) {
		a.add(acct, peer, n)
		used += n
	}
	switch v[0] {
	case '{':
		var mm map[string]json.RawMessage
		if err := json.Unmarshal(v, &mm); err != nil {
			return err
		}
		first := true
		mkeys := make([]string, 0, len(mm))
		for k := range mm {
			mkeys = append(mkeys, k)
		}
		sort.Strings(mkeys) // json.Marshal's order, as the raw split's
		for _, key := range mkeys {
			e := mm[key]
			acct, peer := m.entryAccountRef(field, key, e)
			n := len(e) + len(key) + 3 // its key, quotes and colon
			if !first {
				n++ // the comma before it
			}
			first = false
			frame := n - len(e) // its key, quotes, colon and comma
			if field == "connections" {
				if t := linkTermBytesRef(e); t > 0 {
					place(AcctLinks, "", t) // §7.5: its links held in the term
					n -= t
				}
			}
			place(acct, peer, n)
			r := reservedPartRef(field, acct, peer, e)
			if r > 0 {
				r += frame // its framing with it
			}
			if field == "seen_init" && acct == AcctContent && peer != "" {
				r = n // a mark is its answer's
			}
			a.reserved[peer] += r
			if field == "awaiting" || field == "outbox" || field == "seen_init" {
				a.answers[peer] += r
			}
		}
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(v, &arr); err != nil {
			return err
		}
		for i, e := range arr {
			acct, peer := m.entryAccountRef(field, "", e)
			n := len(e)
			if i > 0 {
				n++ // the comma before it
			}
			place(acct, peer, n)
			r := reservedPartRef(field, acct, peer, e)
			if r > 0 {
				r += n - len(e) // its framing with it
			}
			a.reserved[peer] += r
			if field == "awaiting" || field == "outbox" {
				a.answers[peer] += r
			}
		}
	default:
		return fmt.Errorf("vault: %s is neither an object nor an array", field)
	}
	a.add(AcctContent, "", len(v)-used) // keys, brackets and commas
	return nil
}
func (m *Manager) entryAccountRef(field, key string, e json.RawMessage) (Account, string) {
	var stamp struct {
		Acct   Account `json:"acct"`
		For    string  `json:"for"`
		PeerID string  `json:"peer_id"`
		New    *struct {
			ID string `json:"id"`
		} `json:"new"`
	}
	switch field {
	case "connections":
		return AcctContent, key // the contact's record: its quarter
	case "features":
		if key == "feed" {
			return AcctFeed, ""
		}
		return AcctContent, "" // a feature's part (a conversation is the contact's: §7.5's ConnSizer)
	case "issued", "outbox", "outgoing", "awaiting":
		_ = json.Unmarshal(e, &stamp)
		if stamp.Acct != "" {
			return stamp.Acct, stamp.For
		}
		if stamp.New != nil {
			return AcctRequests, "" // a stranger's handshake
		}
		if field == "outgoing" && stamp.PeerID != "" {
			return AcctOwn, "" // the vault's own handshake with a known peer
		}
		if _, ok := m.st.Connections[stamp.PeerID]; ok {
			return AcctContent, stamp.PeerID
		}
		if _, ok := m.st.Devices[stamp.PeerID]; ok {
			return AcctCopies, "" // a device's: with its record (stateDeviceRecord)
		}
		return AcctContent, ""
	}
	// An answered hs.init's mark is in its answer's account (markInit).
	if field == "seen_init" {
		for _, t := range []Account{AcctSpare, AcctEvidence} {
			if strings.HasPrefix(key, string(t)+"|") {
				return t, ""
			}
		}
	}
	// Marks keyed "<peer>|...": the peer's.
	if i := bytes.IndexByte([]byte(key), '|'); i > 0 {
		if _, ok := m.st.Connections[key[:i]]; ok {
			return AcctContent, key[:i]
		}
	}
	return AcctContent, ""
}
func reservedPartRef(field string, acct Account, peer string, e json.RawMessage) int {
	if acct != AcctContent || peer == "" {
		return 0
	}
	switch field {
	case "issued", "awaiting":
		return len(e)
	case "outbox":
		var ob struct {
			Handshake bool `json:"handshake"`
			Confirm   bool `json:"confirm"`
		}
		if json.Unmarshal(e, &ob) == nil && (ob.Handshake || ob.Confirm) {
			return len(e) // a contact's answer, queued: in its reservation
		}
		return 0
	case "connections":
		// The contact's record is its upkeep, all but what the contact
		// supplies (its name and profile, content in its quarter): its
		// bookkeeping (times, marks, the protocol's records) is set without
		// a door, so its reservation holds it.
		// A service's epoch history is content in its quarter too, at
		// its own door (historyRoom).
		// So are its identity links but the newest and the compact ones
		// before it in its reservation, and its seen links but the newest.
		var rec struct {
			Name    json.RawMessage   `json:"name"`
			Profile json.RawMessage   `json:"profile"`
			History json.RawMessage   `json:"epoch_history"`
			Chain   []json.RawMessage `json:"chain"`
			Seen    []json.RawMessage `json:"seen_links"`
			Kept    json.RawMessage   `json:"dedupe_kept"`
		}
		if json.Unmarshal(e, &rec) != nil {
			return 0
		}
		links := 0
		for i, ls := range [][]json.RawMessage{rec.Chain, rec.Seen} {
			keep := 1 // the newest; of the chain, the compact ones before it too
			if i == 0 {
				keep += reserveCompactLinks
			}
			if n := len(ls); n > keep {
				for _, l := range ls[:n-keep] {
					links += len(l) + 1
				}
			}
		}
		// Its kept ids of content are in its quarter; those of its upkeep
		// (a class) stay in the reservation, each with key, colon and comma.
		kept := len(rec.Kept)
		var ids map[string]json.RawMessage
		if len(rec.Kept) > 0 && json.Unmarshal(rec.Kept, &ids) == nil {
			for id, v := range ids {
				var k struct {
					Class int `json:"class"`
				}
				if json.Unmarshal(v, &k) == nil && k.Class != 0 {
					kept -= len(id) + 2 + 1 + len(v) + 1
				}
			}
		}
		return len(e) - len(rec.Name) - len(rec.Profile) - len(rec.History) - links - kept
	}
	return 0
}
func linkTermBytesRef(e json.RawMessage) int {
	var rec struct {
		Chain    []json.RawMessage `json:"chain"`
		Seen     []json.RawMessage `json:"seen_links"`
		LinkTerm int               `json:"link_term"`
		SeenTerm int               `json:"seen_term"`
	}
	if json.Unmarshal(e, &rec) != nil {
		return 0
	}
	return termOf(rec.Chain, rec.LinkTerm, reserveCompactLinks) + termOf(rec.Seen, rec.SeenTerm, 0)
}

// compareRaw checks one write: the raw split places each byte where
// json.Unmarshal's split did, and the records' sizes read from the
// encoding are those of each record encoded alone.
func compareRaw(t *testing.T, m *Manager, pt []byte, err error, w int64) {
	ref, rerr := m.measureAccountsRef(pt)
	if (err == nil) != (rerr == nil) {
		t.Errorf("write %d: raw error %v, reference error %v", w, err, rerr)
		return
	}
	if err == nil {
		// §3.4.2 RK14 step 2: a connection's kept ids count at their
		// largest, as if stored: in its part, and those of its upkeep in
		// its reservation too.
		mbs := m.keptMailboxNames()
		for c, p := range m.st.Connections {
			cg, ug := keptGrowths(p, mbs)
			ref.contact[c] += cg + ug
			if ug > 0 {
				ref.reserved[c] += ug
			}
		}
	}
	if err == nil && !reflect.DeepEqual(m.acct.measured, ref) {
		t.Errorf("write %d: raw %+v\nreference %+v", w, m.acct.measured, ref)
	}
	rs, ok := m.stateRecordSizes(pt)
	conn := map[string]int{}
	residue := m.stateRecordSizesMarshal(conn)
	agents := map[string]int{}
	for id, n := range conn {
		if _, c := m.st.Connections[id]; !c {
			agents[id] = n
			delete(conn, id)
		}
	}
	if !ok || !reflect.DeepEqual(rs.conns, conn) || !reflect.DeepEqual(rs.agents, agents) || rs.residue != residue {
		t.Errorf("write %d: record sizes %v %+v, encoded alone %v %v %d", w, ok, rs, conn, agents, residue)
	}
}

// checkRawSplit makes every write's measure a compareRaw; it returns the
// count of writes compared.
func checkRawSplit(t *testing.T) *atomic.Int64 {
	var writes atomic.Int64
	testAfterMeasure = func(m *Manager, pt []byte, err error) {
		compareRaw(t, m, pt, err, writes.Add(1))
	}
	t.Cleanup(func() { testAfterMeasure = nil })
	return &writes
}

// rawCheckAlso makes checkEveryWrite's checks compareRaw too.
var rawCheckAlso atomic.Bool

// TestAccountsRawMatchesReference: the raw split matches the reference on
// every write of scenarios with an agent, handshakes on many lines and
// links in the link term (the random producers check it on every write
// too: TestStateRandomProducers).
func TestAccountsRawMatchesReference(t *testing.T) {
	writes := checkRawSplit(t)
	t.Run("agent", func(t *testing.T) {
		d := newDevFixture(t)
		ag := d.addDevice(t, "agent1", KindAgent, 0x82)
		c := d.asConnection(t, "c1", 0x83)
		d.m.mu.Lock()
		// Links in the link term, of both kinds (unequal, so each counts).
		c.peer.Chain = []json.RawMessage{json.RawMessage(`{"l":1}`), json.RawMessage(`{"l":22}`), json.RawMessage(`{"l":3}`)}
		c.peer.Seen = []json.RawMessage{json.RawMessage(`{"s":4444}`), json.RawMessage(`{"s":5}`)}
		c.peer.LinkTerm, c.peer.SeenTerm = 2, 1
		d.m.dirty = true
		err := d.m.persist(context.Background(), false)
		agents := len(d.m.acct.measured.total) > 0 && d.m.size.conn[ag.peer.ID] > 0 &&
			d.m.acct.measured.total[AcctLinks] == termLinkBytes(c.peer)
		d.m.mu.Unlock()
		if err != nil || !agents {
			t.Fatalf("the agent's record not measured: %v", err)
		}
	})
	t.Run("lines", TestStateRekeyLinesBounded)
	if writes.Load() < 50 {
		t.Fatalf("only %d writes compared", writes.Load())
	}
	// Last: its checkEveryWrite takes the hook.
	rawCheckAlso.Store(true)
	defer rawCheckAlso.Store(false)
	t.Run("links", TestStateLinksFollowedWhenFull)
}

// TestRawSplitMatchesUnmarshal: the splitter's pieces are json.Unmarshal's,
// and it refuses what json refuses, on values of every shape.
func TestRawSplitMatchesUnmarshal(t *testing.T) {
	good := []string{
		`{}`, `[]`, `null`, `{"a":1}`, `{"a":"x\"y}","b":[1,{"c":"]"}],"d":null,"e":true,"f":-1.5e3}`,
		`[1,"two",{"t":[3]},[],{}]`, ` { "a" : [ 1 , 2 ] , "b\` + "u0041" + `" : {} } `, `{"k\\":"\\"}`,
	}
	for _, s := range good {
		b := []byte(s)
		switch bytes.TrimSpace(b)[0] {
		case '{':
			var want map[string]json.RawMessage
			if err := json.Unmarshal(b, &want); err != nil {
				t.Fatal(err)
			}
			kvs, err := rawObject(b)
			if err != nil {
				t.Fatalf("%s: %v", s, err)
			}
			if len(kvs) != len(want) {
				t.Fatalf("%s: %d members, want %d", s, len(kvs), len(want))
			}
			for _, kv := range kvs {
				if w, ok := want[rawKey(kv.key)]; !ok || !bytes.Equal(w, kv.val) {
					t.Fatalf("%s: %s = %s, want %s", s, kv.key, kv.val, w)
				}
			}
		default:
			var want []json.RawMessage
			if err := json.Unmarshal(b, &want); err != nil {
				t.Fatal(err)
			}
			got, err := rawArray(b)
			if err != nil || len(got) != len(want) {
				t.Fatalf("%s: %d elements (%v), want %d", s, len(got), err, len(want))
			}
			for i := range got {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatalf("%s: [%d] = %s, want %s", s, i, got[i], want[i])
				}
			}
		}
	}
	for _, s := range []string{`{`, `{"a"}`, `{"a":}`, `{"a":1,}`, `{"a":1}x`, `[1,]`, `[1 2]`, `{"a":"x}`, `{"a":[}`, `[`} {
		_, eo := rawObject([]byte(s))
		_, ea := rawArray([]byte(s))
		if eo == nil && ea == nil {
			t.Errorf("%s: accepted", s)
		}
	}
	f, err := rawFields([]byte(`{"Acct":"own","acct":"spare","For":"p1","n":3}`), "acct", "for", "n", "absent")
	if err != nil || string(f[0]) != `"spare"` || string(f[1]) != `"p1"` || rawInt(f[2]) != 3 || f[3] != nil {
		t.Fatalf("rawFields: %q %v", f, err)
	}
}
