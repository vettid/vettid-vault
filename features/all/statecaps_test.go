package all_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/features/actions"
	"github.com/vettid/vettid-vault/features/all"
	"github.com/vettid/vettid-vault/features/audit"
	"github.com/vettid/vettid-vault/features/calls"
	"github.com/vettid/vettid-vault/features/connauth"
	"github.com/vettid/vettid-vault/features/credential"
	"github.com/vettid/vettid-vault/features/critical"
	"github.com/vettid/vettid-vault/features/grants"
	"github.com/vettid/vettid-vault/features/intro"
	"github.com/vettid/vettid-vault/features/leash"
	"github.com/vettid/vettid-vault/features/location"
	"github.com/vettid/vettid-vault/features/presence"
	"github.com/vettid/vettid-vault/features/wallet"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/attwire"
)

// VAULT-MESSAGING 0.101.3 §7.5: the parent stores the state only up to
// objectLimit bytes of JSON. The parts with caps of their own were once
// thought to fit beside a limit on the rest; at their caps, with the
// worst escapes, they hold far more than the object (this test's table),
// so the whole state counts against vault.StateLimit instead. The test
// builds each capped part at its caps, with the worst escapes its
// validation lets in ('<' is written as \u003c: six bytes for one), loads
// it into the feature, saves it and measures it: the numbers for card
// GC #34239.
const (
	objectLimit = 67108526
	// capConns is the number of connections the per-connection parts are
	// filled for. The vault has no cap on its connections, so these parts
	// have none in total: the table also gives each part's cost per
	// connection.
	capConns = 16
	// capDevices is the number of owner devices (credential's LTK pools
	// hold at most 64; nothing caps the devices themselves).
	capDevices = 64
	// capAgents is the number of paired agents the leash part is filled
	// for: the vault has no cap on its paired devices either.
	capAgents = 4
)

var capNow = time.Date(2026, 12, 25, 10, 11, 12, 123456789, time.UTC)

// now is the time the builders stamp: recent, so that nothing is pruned.
var now = capNow

// ulid is a distinct valid ULID for i (26 Crockford characters).
func ulid(i int) string { return fmt.Sprintf("01J%023d", i) }

// lt is n '<': one byte that json.Marshal writes as six.
func lt(n int) string { return strings.Repeat("<", n) }

// safe is n characters json.Marshal writes as they are.
func safe(n int) string { return strings.Repeat("a", n) }

type capPart struct {
	name  string
	caps  string
	size  int // at capConns connections
	per   int // its cost per connection (per agent for leash, per device for credential; 0: none)
	unit  string
	inUse bool
}

func TestStateCappedPartsAtTheirCaps(t *testing.T) {
	set := all.NewSet(all.DevOptions())
	byName := map[string]vault.Feature{}
	for _, f := range set.List() {
		byName[f.Name()] = f
	}
	// load loads raw into the named feature and measures its Save. A
	// saved state much smaller than what was loaded means the builder's
	// shape is wrong (unknown members dropped) or Load pruned it: either
	// way the measure would be too low, so it fails.
	load := func(name string, raw json.RawMessage) int {
		t.Helper()
		f := byName[name]
		if f == nil {
			t.Fatalf("%s: not in the development set", name)
		}
		if err := f.Load(raw); err != nil {
			t.Fatalf("%s: load: %v", name, err)
		}
		out, err := f.Save()
		if err != nil {
			t.Fatalf("%s: save: %v", name, err)
		}
		if name == "feed" {
			// §7.5 (0.101.3): the feed keeps its whole part within its
			// term, dropping items past it at Save: its size at its caps
			// is the term.
			if len(out) > vault.FeedTerm {
				t.Fatalf("feed: saved %d bytes, past its term %d", len(out), vault.FeedTerm)
			}
			return len(out) + len(name) + 4
		}
		if len(out)*100 < len(raw)*95 {
			t.Fatalf("%s: saved %d bytes of the %d loaded: the builder's shape is wrong or Load pruned it", name, len(out), len(raw))
		}
		return len(out) + len(name) + 4 // "name":raw, in features
	}
	var parts []capPart
	// feature measures a part filled for n connections (or agents), and
	// its cost per one of them.
	feature := func(name, caps string, n int, build func(n int) json.RawMessage) {
		full := load(name, build(n))
		one := load(name, build(1))
		per := 0
		if n > 1 {
			per = (full - one) / (n - 1)
		}
		parts = append(parts, capPart{name: "features." + name, caps: caps, size: full, per: per, unit: map[string]string{"leash": "agent", "credential": "device"}[name]})
	}
	vaultPart := func(name, caps string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		parts = append(parts, capPart{name: name, caps: caps, size: len(b) + len(name) + 4})
	}

	feature("feed", "1000 items (guide items: title 256, message 4096), guides, batches", capConns, capFeed)
	feature("audit", "10000 entries", capConns, capAudit)
	feature("presence", "1024 except entries × 64 bytes", capConns, capPresence)
	feature("calls", "201 calls, 200 withdrawn; per connection off/unanswered/limited", capConns, capCalls)
	feature("leash", fmt.Sprintf("32 grants × 64 connections an agent, %d agents", capAgents), capAgents, capLeash)
	feature("grants", "1000 given/received/requested, 16 pending a connection, 64 fetches/catalogs; ended grants sampled", capConns, capGrants)
	feature("intro", "16 open made, 16 open received (4 an introducer), closed ones kept 30 days", capConns, capIntro)
	feature("critical", "8 in a connection, 64 out, done ids kept 25 h at the peer rate", capConns, capCritical)
	feature("actions", "4 configs, 64 offers + 8 pending a connection, 256 outgoing, seen/hits at the peer rate", capConns,
		func(n int) json.RawMessage { return capActions(n, true) })
	feature("connauth", fmt.Sprintf("8 out + 4 in + 32 ended a connection (documents 64 KiB), chain 32; %d devices", capDevices), capConns,
		func(n int) json.RawMessage { return capConnAuth(n, capDevices) })
	feature("credential", "blob 132,287 bytes, 64 devices × 20 LTKs", capDevices, capCredential)
	feature("wallet", "16 wallets × 2000 addresses, 200 history (64 payees), 200 ledger", capConns, capWallet)
	feature("location", "64 out, 256 in (trail 1000, snapshot 500), 16 requests, log 5000; ended ids for 1 connection at the peer rate", capConns, capLocation)

	vaultPart("audit (vault)", "1000 entries (AuditMax)", capVaultAudit())

	// The vault-level records below are not left out of the count by
	// vault.measureState: they are inside vault.StateLimit already. They
	// are added here all the same, as the conservative sum.
	inLimit := 0
	for _, p := range []struct {
		name, caps string
		v          any
	}{
		{"settings", "64 app settings × 4096 bytes", capSettings()},
		{"blocks", "1000 blocks, note 256, name 128", capBlocks()},
		{"attach", "4096 index entries (stored), 64 stamps a connection", capAttach(capConns)},
		{"push", "a registration, a pending one, 20 registrations a day", capPush()},
	} {
		vaultPart(p.name, p.caps, p.v)
		parts[len(parts)-1].inUse = true
		inLimit += parts[len(parts)-1].size
	}

	sum, perConn := 0, 0
	t.Logf("%-26s %12s %10s  %s", "part", "bytes", "per unit", "caps")
	for _, p := range parts {
		sum += p.size
		if p.unit == "" {
			perConn += p.per
		}
		mark := ""
		if p.inUse {
			mark = " (inside StateLimit)"
		}
		unit := ""
		if p.unit != "" {
			unit = " (per " + p.unit + ")"
		}
		t.Logf("%-26s %12d %10d  %s%s%s", p.name, p.size, p.per, p.caps, unit, mark)
	}
	strict := sum - inLimit
	t.Logf("capped parts, as measureState counts them: %d bytes (%.2f MiB)", strict, float64(strict)/(1<<20))
	t.Logf("with the vault-level records:              %d bytes (%.2f MiB)", sum, float64(sum)/(1<<20))
	t.Logf("per connection (capped parts):             %d bytes, filled for %d connections", perConn, capConns)
	// §7.5 (0.101.3): these parts' own caps do not keep the state under
	// the object's limit (they hold far more), so the whole state counts
	// against StateLimit instead; this test records their sizes, for card
	// GC #34239. It fails only if a part reads back less than it was given.
	t.Logf("the capped parts at their caps: %d bytes, against the object's limit %d", sum, objectLimit)
}

// §7.5: every type a feature registers has a gate entry for every kind of
// sender that may send it.
func TestStateGateCoversFeatures(t *testing.T) {
	for _, f := range all.Dev() {
		for _, ts := range f.Types() {
			for _, kind := range ts.From {
				req := ts.Request || ts.DeviceRequest && kind != vault.KindConnection
				if !vault.StateGateHasEntry(kind, ts.Type, req) {
					t.Errorf("%s from a %s (%s) has no gate entry", ts.Type, kind, f.Name())
				}
			}
		}
	}
}

// §7.5: every request type a feature registers is on the state limit's
// list, passing or refused, so that none is forgotten.
func TestStateLimitListCoversFeatures(t *testing.T) {
	for _, f := range all.Dev() {
		for _, ts := range f.Types() {
			if (ts.Request || ts.DeviceRequest) && !vault.StateLimitListed(ts.Type) {
				t.Errorf("%s (%s) is not on the state limit's list", ts.Type, f.Name())
			}
		}
	}
}

// capFeed: features/feed/feed.go. MaxItems 1000 items (prune); a guide
// item carries the guide's title (MaxGuideTitle 256 bytes) and message
// (MaxGuideMessage 4096 bytes), any text (ParseGuides), from guide.sync of
// an owner device: the largest item. Guides (guide_id → version) has no
// count cap of its own (a guide.sync adds up to 64 new ids each time and
// nothing removes them): filled with one id for each item here. Batches
// are open batches, one per connection (or kind and connection), ended
// by their window.
func capFeed(conns int) json.RawMessage {
	items := make([]map[string]any, 0, 1000)
	guides := map[string]uint64{}
	for i := 0; i < 1000; i++ {
		gid := fmt.Sprintf("%064d", i) // ^[a-z0-9_.-]{1,64}$
		guides[gid] = 1 << 31
		items = append(items, map[string]any{
			"id": ulid(i), "seq": uint64(9007199254740991 - 1000 + i), "kind": "guide", "at": now,
			"status": "archived", "priority": "urgent", "ref": gid, "title": lt(256), "body": lt(4096),
		})
	}
	batches := map[string]any{}
	for c := 0; c < conns; c++ {
		batches["connection.attachment_full|"+ulid(c)] = map[string]any{
			"item_id": ulid(c), "start": now, "window": int64(24 * time.Hour), "while_active": true,
		}
	}
	b, _ := json.Marshal(map[string]any{"seq": uint64(9007199254740991), "items": items, "guides": guides, "batches": batches})
	return b
}

// capAudit: features/audit/audit.go. MaxEntries 10000 (prune). Every
// member is the vault's own: ids are ULIDs, kind is clipped to
// MaxKindLen 64, and ref is an id or a short code (at most a connection
// id, a space and a type, 91 bytes: 128 here); prev and hash are 32 bytes.
func capAudit(int) json.RawMessage {
	h := make([]byte, 32)
	es := make([]map[string]any, 0, 10000)
	for i := 0; i < 10000; i++ {
		es = append(es, map[string]any{
			"id": ulid(i), "seq": uint64(9007199254740991 - 10000 + i), "at": now, "kind": safe(64),
			"connection_id": ulid(i + 1), "device_id": ulid(i + 2), "ref": safe(128), "direction": "out",
			"prev": h, "hash": h,
		})
	}
	// The drop shares (§10.9, shares.go): a mark for each daily line kept in
	// the log (the quarter's 2,500 and 731 shared ones at most) and a day
	// for each held sender's kind (at most one a held line, so 2,500).
	lines := make([]map[string]any, 0, audit.AllDrops+731)
	for i := 0; i < audit.AllDrops+731; i++ {
		lines = append(lines, map[string]any{"s": uint64(9007199254740991 - i), "f": true})
	}
	days := make(map[string]string, audit.AllDrops)
	for i := 0; i < audit.AllDrops; i++ {
		days["c:"+ulid(i)+"|"+safe(64)[:60]+fmt.Sprint(i)] = "2026-12-31"
	}
	b, _ := json.Marshal(map[string]any{"seq": uint64(9007199254740991), "head": h, "entries": es,
		"lines": lines, "line_days": days, "full_day": "2026-12-31"})
	return b
}

// capVaultAudit: vault/inbound.go AuditMax 1000 entries of AuditEntry
// (vault/state.go): an event name of the vault's own (64 here), a peer id
// and an inner id.
func capVaultAudit() []vault.AuditEntry {
	out := make([]vault.AuditEntry, 0, vault.AuditMax)
	for i := 0; i < vault.AuditMax; i++ {
		out = append(out, vault.AuditEntry{At: now, Event: safe(64), PeerID: ulid(i), Ref: ulid(i + 1)})
	}
	return out
}

// capSettings: vault/settings.go, MaxAppSettings 64 app settings, keys
// ^app\.[a-z0-9_.-]{1,48}$, values any string of MaxAppSettingBytes 4096.
func capSettings() vault.Settings {
	until := now
	s := vault.Settings{Version: 9007199254740991, AutoApproveInPerson: true, CredentialUnlockTTL: 1 << 40,
		FeedRetentionDays: 1 << 40, App: map[string]string{}, NoBackup: true, LocationHistory: true,
		LocationHistoryDays: 1 << 40, LocationHistorySeconds: 1 << 40, OwnerCheckSeconds: 1 << 40, HoldOff: true,
		HoldOffUntil: &until, IdleLockSeconds: 1 << 40}
	for i := 0; i < vault.MaxAppSettings; i++ {
		s.App[fmt.Sprintf("app.%048d", i)] = lt(vault.MaxAppSettingBytes)
	}
	return s
}

// capBlocks: vault/connections.go MaxBlocks 1000; the note is the
// member's text (maxBlockNote 256), the name the peer's profile name
// (truncated to 128 bytes, vault/handshakes.go profileName).
func capBlocks() map[string]*vault.Block {
	out := map[string]*vault.Block{}
	k := make([]byte, 32)
	for i := 0; i < vault.MaxBlocks; i++ {
		out[ulid(i)] = &vault.Block{ID: ulid(i), IK: k, RelayPK: k, Name: lt(128), Note: lt(256),
			ConnectionID: ulid(i + 1), CreatedAt: now}
	}
	return out
}

// capAttach: the attachments' index (vault/attach.go AttachState),
// §10.5.1 `attachments` 4096 stored attachments; a name of
// attwire.NameMaxBytes, the peer's text. Stored entries hold no
// thumbnail and no caption (both are held only until written or queued,
// so not measured here); per connection, peer_attachments and
// peer_reuploads stamps (64 a day each) and its turn and times.
func capAttach(conns int) *vault.AttachState {
	a := &vault.AttachState{Entries: map[string]*vault.AttEntry{}, Accepted: map[string][]vault.AttStamp{},
		Reuploads: map[string][]vault.AttStamp{}, Turns: map[string]*vault.AttTurn{}, Refreshed: map[string]time.Time{},
		Renewed: map[string]time.Time{}, FullFed: map[string]time.Time{}, PurgedAt: now}
	k := make([]byte, 32)
	ver := store.Version(`"` + strings.Repeat("0", 32) + `"`)
	for i := 0; i < 4096; i++ {
		a.Entries[ulid(i)] = &vault.AttEntry{ID: ulid(i), Conn: ulid(i + 1), Msg: ulid(i + 2), Dir: "out", Kind: "photo",
			Mime: "image/webp", Size: attwire.PeerStorageMax, ThumbLen: 32768, Width: 8192, Height: 8192,
			Name: lt(attwire.NameMaxBytes), HasName: true, Key: k, State: vault.AttFailed, Reason: vault.ReasonUnconfirmed,
			CW: true, CVer: ver, TW: true, TVer: ver, SentAt: now, Uploader: ulid(i + 3), DeliverID: ulid(i + 4),
			DeliverAt: now, Reoffers: 3, Owed: true, Redeposit: ulid(i + 5), RedepositCutoff: now, OwedMissing: true,
			TokenAsked: now, TokenExp: now, TokenTried: true, LatePending: true, Fetches: 4, Asked: true, AskedAt: now,
			Backoff: 24 * time.Hour, NotBefore: now, Attempts: 99, Stopped: true}
		a.Gone = append(a.Gone, vault.AttGone{Conn: ulid(i), Msg: ulid(i + 1), Until: now})
	}
	for c := 0; c < conns; c++ {
		var st []vault.AttStamp
		for j := 0; j < 64; j++ {
			st = append(st, vault.AttStamp{At: now, Bytes: attwire.PeerStorageMax, Att: ulid(j)})
		}
		a.Accepted[ulid(c)], a.Reuploads[ulid(c)] = st, st
		a.Turns[ulid(c)] = &vault.AttTurn{Att: ulid(c), Since: now}
		a.Refreshed[ulid(c)], a.Renewed[ulid(c)], a.FullFed[ulid(c)] = now, now, now
	}
	return a
}

// capPush: vault/push.go, one registration, one pending, and
// MaxPushRegistrations 20 times a day.
func capPush() any {
	k := make([]byte, 32)
	regs := make([]time.Time, vault.MaxPushRegistrations)
	for i := range regs {
		regs[i] = now
	}
	return map[string]any{
		"push": &vault.PushRegistration{DeviceID: ulid(0), WakeSeed: k, WakeBlob: safe(512), TokenHash: k, Platform: "android",
			Environment: "production", AppID: safe(128), RegisteredAt: now, State: "active", LastWakeAt: now},
		"push_pending": &vault.PushPending{DeviceID: ulid(0), WakeSeed: k, Pending: safe(512), TokenHash: k, Platform: "android",
			Environment: "production", AppID: safe(128), StartedAt: now},
		"push_regs": regs,
	}
}

// capPresence returns the presence feature's saved state at its caps
// (features/presence/presence.go). The state is one Policy object
// (presence.go:48-53), marshalled as is by Save (presence.go:136-140) and
// read back by Load with no validation or pruning (presence.go:124-133).
//
// Nothing in it grows with connections: `except` holds any strings, not
// connection ids (ParseSet only checks 1..64 bytes, presence.go:175-187),
// so the parameter is unused. Bound type (a): MaxExcept = 1024
// (presence.go:42, enforced presence.go:175).
//
// Worst content: each except entry is member text of up to 64 bytes
// (presence.go:181), deduplicated and sorted (presence.go:184-189). To keep
// them distinct and all at 6 bytes per character after json.Marshal, each
// entry is 64 characters from {'<','>','&'} spelling i in base 3.
func capPresence(conns int) json.RawMessage {
	_ = conns
	const maxExcept = 1024       // presence.MaxExcept, presence.go:42
	const maxLen = 64            // presence.go:181
	esc := []byte{'<', '&', '>'} // digit 0 is the padding '<', so entries are distinct (Load does not sort or dedupe)
	except := make([]string, 0, maxExcept)
	for i := 0; i < maxExcept; i++ {
		b := []byte(lt(maxLen))
		n := i
		for k := maxLen - 1; k >= 0 && n > 0; k-- {
			b[k] = esc[n%3]
			n /= 3
		}
		except = append(except, string(b))
	}
	// version: presence.set needs version == current and adds 1
	// (presence.go:303-319), ConnectionRemoved adds 1 more (presence.go:430);
	// a uint64 in the state. The largest a request can name is
	// MaxSafeInteger (presence.go:166); used as the worst plausible value.
	st := map[string]any{
		"version": uint64(9007199254740991),
		"state":   presence.Invisible, // 9 bytes, the longest state (presence.go:27-31)
		"share":   presence.ShareNone, // "none" (presence.go:35-38)
		"except":  except,
	}
	out, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return out
}

// capLeash returns the leash feature's saved state at its caps
// (features/leash/leash.go). Save marshals `data` (leash.go:143-159) with
// json.Marshal (leash.go:322-327); Load unmarshals it and only fills nil
// maps and raises Seq to the largest GrantSeq (leash.go:268-293): no
// expiry, no validation. (Expired grants are dropped only by expire() in
// Handle/AgentDecision/AgentRules, leash.go:926-933, and cooldowns older
// than 1 h only in agent(), leash.go:663-667; neither runs on Load/Save.)
//
// The parameter is the number of PAIRED AGENTS, not connections: nothing in
// the leash state is per connection (a grant's `connections` are ULIDs
// checked only for form, leash.go:340-357). Grants are capped per agent
// (MaxGrants = 32, leash.go:45, enforced leash.go:1204-1206, 1650-1652 via
// dropReason, 1776-1778), and the number of paired agents has no cap in the
// vault (no device limit found in vault/handshakes.go:1430-1435 or
// vault/paircode.go): type (b), per agent.
//
// No field can hold member or peer text: ids are ULIDs (envelope.ValidULID
// / s.NewID), scopes and kinds are fixed names, tags (not used here) are
// [a-z0-9 _-]{1,32} (itemspec.go:80). So no '<' content anywhere.
//
// Worst grant per agent: a connection-scoped auto grant with 64
// connections (MaxList, leash.go:46, idList leash.go:344-346). It is larger
// than an items.read share rule (16 tags of 32 chars, itemspec.go:61-62),
// since the 64 ULIDs appear twice: in `connections` and inside the signed
// delegation (leashwire.go:182-184), which is stored base64 ([]byte).
func capLeash(agents int) json.RawMessage {
	// t returns a time with 9 non-zero fractional digits in UTC, the longest
	// RFC 3339 form a UTC clock gives (30 bytes + quotes).
	t := func(d time.Duration) time.Time {
		x := now.Add(d).UTC()
		return time.Date(x.Year(), x.Month(), x.Day(), x.Hour(), x.Minute(), x.Second(), 123456789, time.UTC)
	}
	b64 := func(nbytes int) string { // a std-base64 text of nbytes bytes (leashwire.go:145-147)
		n := (nbytes + 2) / 3 * 4
		pad := (3 - nbytes%3) % 3
		return strings.Repeat("A", n-pad) + strings.Repeat("=", pad)
	}
	const (
		maxGrants = 32                   // leash.MaxGrants, leash.go:45
		maxList   = 64                   // leash.MaxList, leash.go:46
		maxSafe   = 9007199254740991     // version: OptUint(1, MaxSafeInteger) leash.go:1186, then ++
		perHour   = 3600                 // leash.MaxPerHour, leash.go:48
		perDay    = 86400                // leash.MaxPerDay, leash.go:49
		statusTTL = time.Hour            // leashwire.MaxStatusTTL (ParseSpec leash.go:413-417)
		expiry    = 364 * 24 * time.Hour // < leash.MaxExpiry (365 d), leash.go:47, 421
		maxUint64 = ^uint64(0)
	)
	// Cooldown keys (AgentState.Cool, leash.go:213, set in coolDown
	// leash.go:889-905): the scope of a refused request, which is a delegable
	// type, "items.read", or the type itself for any type an agent may be
	// referred for (vault/access.go:589-598: AgentPolicy types and types
	// desktops may send). Upper bound: every registered non-app-only type
	// name found in the tree, plus the delegable scopes. Bounded (a) by the
	// number of registered types; pruned 1 h after the last refusal only
	// in agent(), not on Load.
	coolKeys := []string{"items.read", "connection.list", "connection.get", "profile.get",
		"action.configure", "action.invocation", "action.invoke", "action.list", "action.offered", "action.respond",
		"action.result", "agent.request", "audit.export", "audit.list", "call.answer", "call.end", "call.ice",
		"call.keepalive", "call.list", "call.offer", "call.permission.list", "call.permission.set", "call.ringing",
		"call.start", "call.update", "connection.audit.list", "connection.authenticate.approve",
		"connection.authenticate.deny", "connection.authenticate.document", "connection.authenticate.list",
		"connection.authenticate.request", "feed.delete", "feed.get", "feed.list", "feed.update", "guide.sync",
		"intro.accept", "intro.answer", "intro.cancel", "intro.closed", "intro.connect", "intro.create",
		"intro.decline", "intro.invite", "intro.link", "intro.list", "intro.offer", "leash.agent.resume",
		"leash.grant.issue", "leash.grant.list", "leash.grant.revoke", "leash.item.list", "leash.item.set",
		"leash.status.get", "location.get", "location.history.delete", "location.history.list",
		"location.history.share", "location.request", "location.requested", "location.shared",
		"location.share.list", "location.share.start", "location.share.stop", "location.snapshot",
		"location.stopped", "location.update", "message.delete", "message.deliver", "message.get", "message.list",
		"message.read", "message.receipt", "message.send", "pending.list", "presence.get", "presence.ping",
		"presence.pong", "presence.query", "presence.set", "profile.update", "push.confirm", "push.register",
		"push.unregister", "vote.closed", "vote.extended", "vote.proposal", "wallet.address.list",
		"wallet.address.new", "wallet.address.used", "wallet.balance", "wallet.caps.raise", "wallet.caps.set",
		"wallet.create", "wallet.get", "wallet.history", "wallet.list", "wallet.psbt.inspect", "wallet.sign",
		"wallet.update"}
	// Counts / Unlogged keys: the audit kinds note() counts (leash.go:691-700).
	kinds := []string{leash.KindAllowed, leash.KindRefused, leash.KindThrottled, leash.KindRead, leash.KindUsed,
		leash.KindRun, leash.KindProxy}

	conns := make([]string, maxList)
	for k := range conns {
		conns[k] = ulid(30_000_000 + k)
	}
	connsJSON, _ := json.Marshal(conns)

	grants := map[string]any{}
	agentsM := map[string]any{}
	grantSeq := map[string]uint64{}
	for a := 0; a < agents; a++ {
		agentID := ulid(20_000_000 + a) // a paired device id (s.NewID)
		for g := 0; g < maxGrants; g++ {
			id := ulid(10_000_000 + a*maxGrants + g)
			exp := t(expiry)
			iat := t(-time.Minute)
			// The signed delegation (leashwire.go:179-203): JCS, keys sorted;
			// iss/sub/status_issuer are 32-byte keys, nonce 16 bytes
			// (leashwire.go:47), iat/exp whole seconds.
			del := fmt.Sprintf(`{"approval":"auto","exp":%d,"grant_id":%q,"iat":%d,"iss":%q,"limits":{"per_day":%d,"per_hour":%d},"nonce":%q,"scope":{"connections":%s,"op":"connection.get"},"status_issuer":%q,"status_ttl":%d,"sub":%q,"v":1,"version":%d}`,
				exp.Unix(), id, iat.Unix(), b64(32), perDay, perHour, b64(16), connsJSON, b64(32),
				int64(statusTTL/time.Second), b64(32), uint64(maxSafe))
			grants[id] = map[string]any{
				"id":             id,
				"agent_id":       agentID,
				"version":        uint64(maxSafe),
				"scope":          "connection.get", // longest connScoped scope, leash.go:73-74
				"approval":       leash.Auto,
				"connections":    conns,
				"created":        t(-time.Hour), // set only for share rules (leash.go:1779); always emitted (time.Time ignores omitempty)
				"per_hour":       uint64(perHour),
				"per_day":        uint64(perDay),
				"expires":        exp,
				"issued_at":      iat,
				"status_ttl":     statusTTL, // time.Duration: nanoseconds as a number
				"delegation":     []byte(del),
				"delegation_sig": make([]byte, 64), // ed25519 signature
				"hour_start":     t(-30 * time.Minute),
				"hour_n":         uint64(perHour), // counted up to per_hour (leash.go:827-835)
				"day_start":      t(-12 * time.Hour),
				"day_n":          uint64(perDay),
				"limited_at":     t(-12 * time.Hour),
			}
		}
		cool := map[string]any{}
		for _, k := range coolKeys {
			// Step grows by one per refusal (leash.go:903); 9 digits is a
			// generous bound for refusals within the 1 h reset.
			cool[k] = map[string]any{"step": 999999999, "until": t(5 * time.Minute), "last": t(-time.Second)}
		}
		counts := map[string]uint64{}
		unlogged := map[string]uint64{}
		for _, k := range kinds {
			counts[k] = maxUint64
			unlogged[k] = maxUint64
		}
		agentsM[agentID] = map[string]any{
			"suspended":   true,
			"cool":        cool,
			"window":      t(-10 * time.Minute),
			"counts":      counts,
			"unlogged":    unlogged,
			"referred":    uint64(leash.MaxReferralsPerHour), // leash.go:179, 865-872
			"ref_limited": true,
		}
		grantSeq[agentID] = maxUint64 - 1 - uint64(agents) + uint64(a)
	}
	st := map[string]any{
		"grants":    grants,
		"agents":    agentsM,
		"seq":       maxUint64 - 1, // Load raises it to the largest grant_seq (leash.go:286-290)
		"grant_seq": grantSeq,
	}
	out, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return out
}

// capCalls returns the calls feature's saved state at its caps
// (features/calls). Save marshals `state` (permission.go:30-39) with
// json.Marshal (calls.go:284-289); Load reads it with loadState
// (permission.go:47-81, calls.go:255-281) and keeps everything: no pruning
// by time, no validation (prune() runs only when a call is added,
// calls.go:806, 954).
//
// No field holds member or peer text: call ids, connection ids and device
// ids are ULIDs (callID calls.go:467-473, offer calls.go:867, s.NewID),
// dir/media/state/reason are fixed names (calls.go:53-65, 649-655), the
// peer device ik is 32 bytes (base64), times and ints. So no '<' content.
//
// Bounds:
//
//	calls      (a) MaxHistory = 200 (calls.go:48), kept by prune
//	           (calls.go:370-382), which never drops a live call: one
//	           active call (live up to MaxCallDuration = 12 h, calls.go:43,
//	           105-113) older than 200 calls that ended busy while it ran
//	           (calls.go:973-977) is kept as a 201st.
//	withdrawn  (a) MaxHistory = 200 call ids (calls.go:350-359).
//	off        (b) one entry per connection (permission.go:183-188).
//	unanswered (b) per connection at most LimitLong = 10 times
//	           (permission.go:22, 102-118), within 24 h.
//	limited    (b) one entry per connection (permission.go announceLimited).
//
// The memory-only maps (alive, heard, updRate, updAudit, waiting) are not saved.
func capCalls(conns int) json.RawMessage {
	t := func(d time.Duration) time.Time { // UTC, 9 fractional digits: the longest form
		x := now.Add(d).UTC()
		return time.Date(x.Year(), x.Month(), x.Day(), x.Hour(), x.Minute(), x.Second(), 123456789, time.UTC)
	}
	const (
		maxHistory = calls.MaxHistory    // 200, calls.go:48
		maxICE     = calls.MaxICEPerCall // 256, calls.go:47 (c.ICE, calls.go:1426-1445)
		maxSeq     = 65535               // callwire.MaxUpdateSeq (update.go:123)
		limitLong  = 10                  // calls.LimitLong, permission.go:22
	)
	connID := func(i int) string { return ulid(30_000_000 + i) }
	nc := conns
	if nc < 1 {
		nc = 1
	}
	call := func(i int, state string, created time.Time) map[string]any {
		id := ulid(40_000_000 + i)
		c := map[string]any{
			"id":             id,
			"conn":           connID(i % nc),
			"dir":            calls.DirOut, // "out", 3 bytes
			"media":          "video",
			"state":          state,
			"device":         ulid(20_000_000 + i%8),
			"created":        created,
			"exp":            created.Add(2 * calls.OfferTTL), // offer exp <= 2*OfferTTL (calls.go:909)
			"answered":       created.Add(10 * time.Second),
			"rang":           true,
			"ice":            maxICE,
			"watched":        true,
			"offer2":         true,
			"form2":          true,
			"peer_device_ik": make([]byte, 32),
			// The update record (update.go:50-68); an open offer on every
			// call over-approximates (it is cleared at the end).
			"upd": map[string]any{
				"highest":       maxSeq,
				"prior_highest": maxSeq - 1,
				"open":          map[string]any{"seq": maxSeq, "own": true, "exp": created.Add(time.Minute)},
				"own_last":      maxSeq,
			},
		}
		if state == calls.StateEnded {
			c["reason"] = "answered_elsewhere" // the longest of calls.Reasons (calls.go:64-65)
			c["ended"] = created.Add(time.Minute)
		} else {
			c["ended"] = time.Time{} // zero, still emitted (time.Time ignores omitempty)
		}
		return c
	}
	cs := map[string]any{}
	// The 201st: an active call answered 11 h ago (live, calls.go:109-110).
	cs[ulid(40_000_000+maxHistory)] = call(maxHistory, calls.StateActive, t(-11*time.Hour))
	for i := 0; i < maxHistory; i++ {
		c := call(i, calls.StateEnded, t(-10*time.Hour+time.Duration(i)*time.Minute))
		cs[c["id"].(string)] = c
	}
	withdrawn := make([]string, maxHistory)
	for i := range withdrawn {
		withdrawn[i] = ulid(50_000_000 + i)
	}
	off := map[string]bool{}
	unanswered := map[string][]time.Time{}
	limited := map[string]bool{}
	for k := 0; k < conns; k++ {
		c := connID(k)
		off[c] = true
		limited[c] = true
		ts := make([]time.Time, limitLong)
		for j := range ts {
			ts[j] = t(-time.Duration(limitLong-j) * time.Hour) // within LimitLongWindow (24 h)
		}
		unanswered[c] = ts
	}
	st := map[string]any{
		"v":          3, // stateVersion, permission.go:45
		"calls":      cs,
		"off":        off,
		"unanswered": unanswered,
		"limited":    limited,
		"withdrawn":  withdrawn,
	}
	out, err := json.Marshal(st)
	if err != nil {
		panic(err)
	}
	return out
}

// capGrantsEndedPerConn is how many ended (revoked/expired/used) grants
// are synthesized per connection on EACH side (given and received). Ended
// grants are not counted by MaxGiven/MaxReceived (those count only
// state=active, grants.go:1013 countActive, enforced grants.go:1192,
// grants.go:1499, actions.go:26) and are kept EndedRetention = 30 days
// (grants.go:65, pruned only in expire() grants.go:1061, which Load does
// NOT run). They are only rate-bounded:
//   - received: a peer sends data.shared (up to MaxShared = 64 descriptors,
//     ~20 worst-size ones fit a 240 KiB padded envelope) with expires_at
//     just ahead; the next Handle's expire() ends them (Ended = Expires),
//     freeing the active slots. At vault.PeerRateLimit = 60 msgs/min
//     (vault/inbound.go:1748) that is ~1,200 worst-size (or 3,840 small)
//     grants/min/connection, ~52M (166M) in 30 days: effectively unbounded.
//   - given: actions items.share in auto mode, 60/h/connection
//     (actions.MaxPerHour, features/actions/actions.go:44), GrantTTL 10 min
//     then expired: 43,200 per connection in 30 days; member-approved
//     data.request: 5 asks/day (vault.AskRate) x 16 items x 30 days = 2,400.
//
// The true maxima are far beyond a test's memory, so this is a sample;
// the per-grant sizes let the caller extrapolate.
var capGrantsEndedPerConn = 16

// capGrants returns the grants feature's state (grants.go:194 data) at its
// caps, every string at max length with the worst JSON escapes.
// Load (grants.go:266) only unmarshals: it prunes and validates nothing.
func capGrants(conns int) json.RawMessage {
	nid := 1 << 30
	newID := func() string { nid++; return ulid(nid) }
	nc := conns
	if nc < 1 {
		nc = 1
	}
	conn := func(i int) string { return ulid(i % nc) } // global-capped parts spread over the connections
	// ts: a time d from now with 9 fractional digits (longest RFC 3339).
	ts := func(d time.Duration) time.Time {
		t := now.UTC().Add(d)
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 123456789, time.UTC)
	}
	// Field ids chosen by a peer (or naming a peer's item) are only checked
	// against ^[A-Za-z0-9_-]{1,32}$ (itemspec.go:79), up to
	// itemspec.MaxFields = 64 (grants.go:291 fieldList).
	peerFields := func() []string {
		out := make([]string, 64)
		for k := range out {
			out[k] = fmt.Sprintf("%032d", k)
		}
		return out
	}
	// The member's own items' field ids are "f"+uint64 (itemspec.go:820):
	// at most 21 chars. A given grant must be Readable (grants.go:1486).
	ownFields := func() []string {
		out := make([]string, 64)
		for k := range out {
			out[k] = fmt.Sprintf("f%d", ^uint64(0)-uint64(k))
		}
		return out
	}
	category := "a" + strings.Repeat("z", 31) // ^[a-z][a-z0-9_]{0,31}$ (itemspec.go:77)
	// Received-side labels: <= 64 per descriptor (itemspec.ParseLabels,
	// itemspec.go:634), label <= itemspec.MaxLabel = 64 bytes of text
	// (ValidLabel, itemspec.go:135: '<' allowed), kind an enum ("multiline"
	// is the longest).
	labels := func() []map[string]any {
		fs := peerFields()
		out := make([]map[string]any, 64)
		for k := range out {
			out[k] = map[string]any{"id": fs[k], "label": lt(64), "kind": "multiline"}
		}
		return out
	}
	fetched := func(n int) []string {
		out := make([]string, n)
		for k := range out {
			out[k] = newID()
		}
		return out
	}
	// grant mirrors grants.Grant's JSON (grants.go:135): omitempty on
	// fields/label/rule_id/labels/fetched; limits and ended are structs, so
	// always present.
	grant := func(id, c, dir, reqID string, fields []string, label, ruleID string, lbls []map[string]any,
		uses, used uint64, expires time.Time, limits map[string]any, state string, created, ended time.Time, fetch []string) map[string]any {
		g := map[string]any{
			"id": id, "conn": c, "direction": dir, "request_id": reqID, "kind": grants.KindItem, "ref": newID(),
			"name":     lt(grants.MaxLabel), // item name: itemspec.ValidName <= 128 bytes (== grants.MaxLabel), '<' allowed
			"category": category, "uses": uses, "used": used, "expires": expires, "limits": limits,
			"state": state, "created": created, "ended": ended,
		}
		if fields != nil {
			g["fields"] = fields
		}
		if label != "" {
			g["label"] = label
		}
		if ruleID != "" {
			g["rule_id"] = ruleID
		}
		if lbls != nil {
			g["labels"] = lbls
		}
		if fetch != nil {
			g["fetched"] = fetch
		}
		return g
	}
	given := map[string]any{}
	received := map[string]any{}
	// A decided grant (grants.go:1492) is the largest given shape: fields
	// (64 own ids), the request entry's label (peer text, ValidText <=
	// MaxLabel = 128, grants.go:346), up to MaxUses = 100 uses and
	// MaxFetched = 64 remembered fetch ids (grants.go:1598). A rule grant
	// (actions.go:32) has rule_id + limits but no fields/label: smaller.
	givenGrant := func(c, state string, ended time.Time) {
		id := newID()
		given[id] = grant(id, c, "given", newID(), ownFields(), lt(grants.MaxLabel), "", nil,
			grants.MaxUses, grants.MaxFetched, ts(time.Duration(grants.MaxExpiresIn)*time.Second), map[string]any{},
			state, ts(0), ended, fetched(grants.MaxFetched))
	}
	// A received grant (grants.go:1195) keeps the peer's descriptor:
	// fields (32-char ids), label, rule_id, name, category, 64 labels,
	// uses <= itemspec.MaxRuleUses = 10000, limits at their maxima
	// (per_hour 3600, per_day 86400, itemspec.go:955).
	receivedGrant := func(c, state string, ended time.Time) {
		id := newID()
		received[c+"|"+id] = grant(id, c, "received", newID(), peerFields(), lt(grants.MaxLabel), newID(), labels(),
			10000, 9999, ts(3650*24*time.Hour), map[string]any{"per_hour": 3600, "per_day": 86400},
			state, ts(0), ended, nil)
	}
	// Active: MaxGiven = 1000 (grants.go:49) and MaxReceived = 1000
	// (grants.go:50) in all, whatever the connection: (a).
	for i := 0; i < grants.MaxGiven; i++ {
		givenGrant(conn(i), grants.StateActive, time.Time{})
	}
	for i := 0; i < grants.MaxReceived; i++ {
		receivedGrant(conn(i), grants.StateActive, time.Time{})
	}
	// Ended, per connection, kept 30 days: (c), sampled (see
	// capGrantsEndedPerConn). Ended = now so that expire() keeps them.
	for c := 0; c < conns; c++ {
		for k := 0; k < capGrantsEndedPerConn; k++ {
			givenGrant(ulid(c), grants.StateRevoked, ts(0))
			receivedGrant(ulid(c), grants.StateExpired, ts(0))
		}
	}
	// Request entries: up to MaxItems = 16 (grants.go:39, parseItems
	// grants.go:314), each an item entry with 64 32-char field ids and a
	// label of MaxLabel = 128 bytes of text.
	items := func() []grants.Item {
		out := make([]grants.Item, grants.MaxItems)
		for k := range out {
			out[k] = grants.Item{Kind: grants.KindItem, Ref: newID(), Fields: peerFields(), Label: lt(grants.MaxLabel)}
		}
		return out
	}
	// Pending: MaxPendingPerConn = 16 per connection (grants.go:47, enforced
	// grants.go:1375): (b). A real vault's ask checks cap it lower
	// (vault.AskMaxPending = 8 across features, vault/asks.go:31, and
	// vault.AskRate = 5 per 24 h, vault/asks.go:29); 16 is the feature's own
	// cap. Reason: <= MaxReason = 256 bytes, length only (grants.go:357).
	// Exp in the future (PendingTTL) so expire() keeps them.
	pending := map[string]*grants.Pending{}
	for c := 0; c < conns; c++ {
		for k := 0; k < grants.MaxPendingPerConn; k++ {
			id := newID()
			pending[id] = &grants.Pending{ID: id, Conn: ulid(c), Items: items(), Uses: grants.MaxUses,
				ExpiresIn: grants.MaxExpiresIn, Reason: lt(grants.MaxReason), Exp: ts(grants.PendingTTL)}
		}
	}
	// Requested: MaxRequested = 1000 in all (grants.go:67, enforced on
	// len, decided ones included, grants.go:1142): (a). The member's own
	// entries, same shape limits as above.
	requested := map[string]*grants.Requested{}
	for i := 0; i < grants.MaxRequested; i++ {
		id := newID()
		requested[id] = &grants.Requested{ID: id, Conn: conn(i), Items: items(), State: "granted", Created: ts(0), Decided: ts(0)}
	}
	// Fetches and catalog requests: MaxFetches = 64 each (grants.go:51,
	// enforced grants.go:1245 and grants.go:1323): (a). Device ids are
	// ULIDs; a catalog request has no grant_id (omitempty).
	fetches := map[string]*grants.Outstanding{}
	catalogs := map[string]*grants.Outstanding{}
	for i := 0; i < grants.MaxFetches; i++ {
		id := newID()
		fetches[id] = &grants.Outstanding{ID: id, Conn: conn(i), GrantID: newID(), Device: newID(), Exp: ts(grants.FetchTTL)}
		id = newID()
		catalogs[id] = &grants.Outstanding{ID: id, Conn: conn(i), Device: newID(), Exp: ts(grants.FetchTTL)}
	}
	b, err := json.Marshal(map[string]any{
		"given": given, "received": received, "pending": pending, "requested": requested,
		"fetches": fetches, "catalogs": catalogs,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// capIntroClosedMade is how many closed introductions made are
// synthesized. Made records that are closed or linked are not counted by
// MaxOpen (intro.go:330 openMade counts offered|connecting only) and are
// kept Retention = 30 days after closed_at (intro.go:36, pruned only in
// expire() intro.go:413, which Load does not run). Only the member's app
// creates them (intro.create, app-only, intro.go:124), and a party can
// close one at once (intro.answer decline), so their number is bounded
// only by how fast the member creates introductions: no count cap.
var capIntroClosedMade = 64

// capIntro returns the intro feature's state (intro.go:89 data) at its
// caps, every string at max length with the worst JSON escapes.
// Load (intro.go:132) only unmarshals (and fills nil answers maps): it
// prunes and validates nothing.
func capIntro(conns int) json.RawMessage {
	nid := 1 << 30
	newID := func() string { nid++; return ulid(nid) }
	nc := conns
	if nc < 1 {
		nc = 1
	}
	conn := func(i int) string { return ulid(i % nc) }
	ts := func(d time.Duration) time.Time {
		t := now.UTC().Add(d)
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 123456789, time.UTC)
	}
	// What the introducer shows: name <= MaxName = 128 bytes, note <=
	// MaxNote = 256 bytes, length only, any characters (parsePeer,
	// intro.go:186 and intro.go:189). Member text on the Made side, peer
	// text on the Received side.
	peer := func() intro.Peer { return intro.Peer{Name: lt(intro.MaxName), Note: lt(intro.MaxNote)} }
	made := map[string]*intro.Made{}
	pair := func(i int) (string, string) {
		a, c := conn(2*i), conn(2*i+1)
		if a == c { // fewer than two connections: any other ULID (Load does not check)
			c = newID()
		}
		return a, c
	}
	// Open: MaxOpen = 16 in all (intro.go:30, enforced intro.go:507): (a).
	// "connecting" is the longest open state; both answers "accept".
	for i := 0; i < intro.MaxOpen; i++ {
		a, c := pair(i)
		id := newID()
		made[id] = &intro.Made{ID: id, A: a, C: c, ToA: peer(), ToC: peer(),
			Answers: map[string]string{a: "accept", c: "accept"}, State: intro.StateConnecting, Exp: ts(intro.TTL)}
	}
	// Closed, kept 30 days: member-rate only (see capIntroClosedMade); a
	// decline closes it ("decline" is the longer answer). closed_at = now.
	for i := 0; i < capIntroClosedMade; i++ {
		a, c := pair(intro.MaxOpen + i)
		id := newID()
		made[id] = &intro.Made{ID: id, A: a, C: c, ToA: peer(), ToC: peer(),
			Answers: map[string]string{a: "accept", c: "decline"}, State: intro.StateClosed, Exp: ts(intro.TTL), ClosedAt: ts(0)}
	}
	received := map[string]*intro.Received{}
	// Open offers: MaxOffers = 16 in all and MaxOffersPerIntroducer = 4 per
	// connection (intro.go:31-32, enforced intro.go:616, open = not closed,
	// intro.go:340): (a)+(b), so min(16, 4*conns). "connecting" with the
	// invitation id this vault made (a ULID, vault/handshakes.go:2215) is
	// the largest open record; it counts as open until pruned at exp+30 d.
	for i := 0; i < intro.MaxOffers; i++ {
		c := i / intro.MaxOffersPerIntroducer
		if c >= conns {
			break
		}
		id := newID()
		received[id] = &intro.Received{ID: id, Conn: ulid(c), Peer: peer(), State: intro.StateConnecting,
			Exp: ts(intro.TTL), InviteID: newID()}
	}
	// Closed offers, per connection, kept 30 days after closed_at
	// (intro.go:424): (c). Each stored offer passed the ask checks:
	// vault.AskRate = 5 per AskRateWindow = 24 h per connection
	// (vault/asks.go:29-30, intro.go:629). An offer lives <= TTL = 7 days
	// before it closes, so the offers closed in the last 30 days arrived
	// in the last 37 days: <= 38 windows x 5 = 190 per connection.
	// invite_id kept (an accepted party A whose offer then closed).
	const closedPerConn = 38 * 5
	for c := 0; c < conns; c++ {
		for k := 0; k < closedPerConn; k++ {
			id := newID()
			received[id] = &intro.Received{ID: id, Conn: ulid(c), Peer: peer(), State: intro.StateClosed,
				Exp: ts(intro.TTL), InviteID: newID(), ClosedAt: ts(0)}
		}
	}
	b, err := json.Marshal(map[string]any{"made": made, "received": received})
	if err != nil {
		panic(err)
	}
	return b
}

// capCriticalDoneOut is how many answered ("done") outgoing requests are
// synthesized. Out counts only state=pending against MaxOutgoing = 64
// (critical.go:404-412); done ones stay until exp = sent + OutgoingTTL
// = 25 h (critical.go:46, critical.go:425, pruned only in expire()
// critical.go:368, which Load does not run). Only the member's devices
// send requests (critical-secret-use.request, owners) and the peer can
// answer at once, so their number is bounded only by the member's
// request rate: no count cap.
var capCriticalDoneOut = 256

// capCritical returns the critical feature's state (critical.go:87 data)
// at its caps, every string at max length with the worst JSON escapes.
// Load (critical.go:157) only unmarshals: it prunes and validates
// nothing. (expire() would fill an empty kind via UsableField; kinds are
// set here.)
func capCritical(conns int) json.RawMessage {
	nid := 1 << 30
	newID := func() string { nid++; return ulid(nid) }
	nc := conns
	if nc < 1 {
		nc = 1
	}
	conn := func(i int) string { return ulid(i % nc) }
	ts := func(d time.Duration) time.Time {
		t := now.UTC().Add(d)
		return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 123456789, time.UTC)
	}
	// Payload: 1..MaxPayload = 4096 bytes (critical.go:217); []byte, so
	// base64 in JSON (5,464 safe chars) whatever its content.
	payload := func() []byte { return []byte(strings.Repeat("\xff", critical.MaxPayload)) }
	in := map[string]*critical.Incoming{}
	// Incoming: MaxPendingIn = 8 per connection (critical.go:43, enforced
	// critical.go:464; vault.AskMaxPending = 8 too): (b). Stored only if
	// UsableField finds the member's field, so field_id is an own field id
	// "f"+uint64 (<= 21 chars, itemspec.go:820); name is the member's item
	// name (itemspec.ValidName <= 128 bytes, '<' allowed), label the
	// field's label (itemspec.ValidLabel <= 64 bytes), kind "multiline"
	// (longest suitable kind). context <= MaxContext = 256 bytes, length
	// only, peer text (critical.go:221). exp = now + RequestTTL.
	for c := 0; c < conns; c++ {
		for k := 0; k < critical.MaxPendingIn; k++ {
			id := newID()
			in[id] = &critical.Incoming{ID: id, Conn: ulid(c), ItemID: newID(), FieldID: fmt.Sprintf("f%d", ^uint64(0)-uint64(k)),
				Name: lt(128), Label: lt(64), Kind: "multiline", Operation: critical.OperationSign, Payload: payload(),
				Context: lt(critical.MaxContext), Exp: ts(critical.RequestTTL)}
		}
	}
	out := map[string]*critical.Outgoing{}
	// Outgoing pending: MaxOutgoing = 64 in all (critical.go:44, enforced
	// critical.go:412): (a). field_id names the peer's field: only
	// ^[A-Za-z0-9_-]{1,32}$ (critical.go:212).
	for i := 0; i < critical.MaxOutgoing; i++ {
		id := newID()
		out[id] = &critical.Outgoing{ID: id, Conn: conn(i), ItemID: newID(), FieldID: fmt.Sprintf("%032d", i),
			Operation: critical.OperationSign, Payload: payload(), State: "pending", Exp: ts(critical.OutgoingTTL)}
	}
	// Outgoing done, kept until exp: member-rate only (see
	// capCriticalDoneOut). "unavailable" is the longest status.
	for i := 0; i < capCriticalDoneOut; i++ {
		id := newID()
		out[id] = &critical.Outgoing{ID: id, Conn: conn(i), ItemID: newID(), FieldID: fmt.Sprintf("%032d", i),
			Operation: critical.OperationSign, Payload: payload(), State: "done", Status: critical.StatusUnavailable,
			Exp: ts(critical.OutgoingTTL)}
	}
	// Done: answered/suppressed incoming request ids, kept until now +
	// OutgoingTTL = 25 h (critical.go:394, critical.go:478). Every
	// critical-secret.use with a fresh request_id adds one: a request for
	// an item no rule makes usable is answered `unavailable` at once
	// (critical.go:464), with no ask check. Only the per-peer durable rate
	// bounds it: vault.PeerRateLimit = 60/min (vault/inbound.go:1748) x
	// 25 h = 90,000 per connection: (c). Filled in full.
	done := map[string]time.Time{}
	perConn := 60 * 60 * 25 // vault.PeerRateLimit (60/min) x 60 min x 25 h
	for c := 0; c < conns; c++ {
		for k := 0; k < perConn; k++ {
			done[newID()] = ts(critical.OutgoingTTL)
		}
	}
	m := map[string]any{"in": in, "out": out}
	if len(done) > 0 {
		m["done"] = done // omitempty (critical.go:93)
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

// capActions: features/actions state at its caps (Save() marshals actions.data,
// features/actions/actions.go:179-188). Load (actions.go:252-262) is a plain
// json.Unmarshal + init: nothing is validated, pruned or expired at Load
// (expire() runs only at Handle, actions.go:780-811,819).
//
// conns: connections filled with their per-connection parts (no vault cap on
// connections). rateFill: Seen/Hits filled to what vault.PeerRateLimit
// (60 durable messages per peer per minute, vault/inbound.go:1747-1758,
// applied at inbound.go:1223 to every non-ephemeral message of a connection;
// the action types are not ephemeral, actions.go:235-248) allows within their
// retention: Seen 25 h (OutgoingTTL, actions.go:46,793-797) = 90,000 ids per
// connection, Hits 1 h (actions.go:798-810) = 3,600 per connection. With
// rateFill false: Seen 1,500 (MaxPerHour*25) and Hits MaxPerHour+1 per
// connection.
//
// Needs (provided by the test): ulid(i int) string, lt(n int) string,
// now time.Time. Imports: encoding/json, fmt, strings, time,
// github.com/vettid/vettid-vault/features/actions.

// actSafeInt is strictjson.MaxSafeInteger (versions: ParseConfigure's
// version ≤ MaxSafeInteger-1 then +1, actions.go:352-356; an offer's version
// ≤ MaxSafeInteger, actions.go:644).
const actSafeInt = uint64(9007199254740991)

// Id ranges for ulid(i), kept apart from the connection ids ulid(0..conns-1).
const (
	actPendingBase  = 2_000_000_000
	actOutgoingBase = 3_000_000_000
	actSeenBase     = 4_000_000_000
	actItemBase     = 5_000_000_000
)

// actWorst returns n bytes of '<', '>' and '&' (each 6 bytes once
// json.Marshal escapes it), distinct for each j < 3^n: the base-3 digits of j.
func actWorst(n, j int) string {
	b := make([]byte, n)
	for i := n - 1; i >= 0; i-- {
		b[i] = "<>&"[j%3]
		j /= 3
	}
	return string(b)
}

// actEsc writes every byte of s as a JSON six-byte escape (backslash, u, 4 hex).
// strictjson decodes escapes in names and values (vms/strictjson/strictjson.go:
// 299-302), and CompactObject keeps them as written (json.Compact,
// strictjson.go:756-765), as does json.Marshal of a json.RawMessage.
func actEsc(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%cu%04x", '\\', s[i])
	}
	return b.String()
}

// actWorstParams is the largest Pending.Params: exactly actions.MaxParams
// (4096) bytes of compact JSON (the cap, actions.go:387-389, checked on the
// compacted form) that ParseParams(items.share) accepts (actions.go:504-515):
// item_id a ULID, fields 1..64 (itemspec.MaxFields) unique ids of
// [A-Za-z0-9_-]{1,32} (features/itemspec/itemspec.go:50,40). No member text
// can reach items.share params, so nothing in them grows at json.Marshal; but
// escapes are kept, so 4096 is the stored size. (wallet.request-payment's
// memo, ≤280 bytes of '<', actions.go:548-551, gives at most ~2.4 KB after
// escaping: smaller.)
func actWorstParams(item string) json.RawMessage {
	const n = 64 // itemspec.MaxFields
	fields := make([]string, n)
	for j := range fields {
		fields[j] = fmt.Sprintf("%032d", j)
	}
	build := func(escaped int, cut int) string {
		var b strings.Builder
		b.WriteString(`{"` + actEsc("item_id") + `":"` + actEsc(item) + `","` + actEsc("fields") + `":[`)
		left := escaped
		for j, f := range fields {
			if j == n-1 && cut > 0 {
				f = f[:len(f)-cut]
			}
			if j > 0 {
				b.WriteByte(',')
			}
			b.WriteByte('"')
			for i := 0; i < len(f); i++ {
				if left > 0 {
					b.WriteString(actEsc(f[i : i+1]))
					left--
				} else {
					b.WriteByte(f[i])
				}
			}
			b.WriteByte('"')
		}
		b.WriteString(`]}`)
		return b.String()
	}
	slack := actions.MaxParams - len(build(0, 0))
	e, cut := slack/5, 0
	if r := slack % 5; r != 0 {
		e, cut = e+1, 5-r
	}
	s := build(e, cut)
	if len(s) != actions.MaxParams {
		panic(fmt.Sprintf("actWorstParams: %d bytes, want %d", len(s), actions.MaxParams))
	}
	return json.RawMessage(s)
}

// actTime returns now+d in UTC with a full nanosecond fraction (the longest
// RFC 3339 form json.Marshal writes for a time.Time; s.Now() is not truncated
// for Seen and Hits, actions.go:767,966-967).
func actTime(d time.Duration) time.Time {
	return now.UTC().Truncate(time.Second).Add(d.Truncate(time.Second) + 123456789)
}

func capActions(conns int, rateFill bool) json.RawMessage {
	// Configs: by action_id, only catalog ids (ParseConfigure looks the id up,
	// actions.go:332-335): 4 entries (actions.go:108-135). Mode: the longest
	// allowed for every action is prompt-each-time (actions.go:339-351).
	// Connections: ≤ MaxConnections 256 ULIDs (actions.go:39,357), not checked
	// against the vault's connections. Items: ≤ MaxItems 64 ULIDs for
	// items.share, exactly 1 for the wallet actions, none for audit.recent
	// (actions.go:40,361,369-377). Bound: (a).
	cfgConns := make([]string, actions.MaxConnections)
	for i := range cfgConns {
		cfgConns[i] = ulid(i)
	}
	shareItems := make([]string, actions.MaxItems)
	for i := range shareItems {
		shareItems[i] = ulid(actItemBase + i)
	}
	configs := map[string]any{}
	for _, d := range actions.Catalog() {
		c := &actions.Config{Version: actSafeInt, Mode: actions.ModePrompt, Connections: cfgConns}
		switch d.ID {
		case actions.ItemsShare:
			c.Items = shareItems
		case actions.WalletAddress, actions.WalletPayment:
			c.Items = []string{ulid(actItemBase)}
		}
		configs[d.ID] = c
	}

	offers := map[string]any{}
	pending := map[string]any{}
	outgoing := map[string]any{}
	seen := map[string]any{}
	hits := map[string]any{}
	// SentSeq, OffersSeq: per connection, the last action.offered seq sent
	// and kept (§10.14), ≤ MaxSafeInteger. Bound: (b) 1 each per
	// connection.
	sentSeq := map[string]uint64{}
	offersSeq := map[string]uint64{}
	var offerIDs [][]string
	for c := 0; c < conns; c++ {
		conn := ulid(c)
		// Offers: per connection (key = the sending connection,
		// actions.go:835), ≤ MaxOffers 64 (actions.go:47,630), action_id is
		// peer text of 1..64 bytes, unique (actions.go:641), version ≤
		// MaxSafeInteger (actions.go:644); prompt false is longer than true.
		// Bound: (b) 64 per connection.
		l := make([]actions.Offer, actions.MaxOffers)
		ids := make([]string, actions.MaxOffers)
		for j := range l {
			ids[j] = actWorst(64, j)
			l[j] = actions.Offer{ActionID: ids[j], Version: actSafeInt, Prompt: false}
		}
		offers[conn] = l
		offerIDs = append(offerIDs, ids)
		sentSeq[conn] = actSafeInt
		offersSeq[conn] = actSafeInt

		// Pending: ≤ MaxPendingPerConn 8 per connection (actions.go:43,989-998),
		// kept PendingTTL 24 h (actions.go:45,999, expired at Handle,
		// actions.go:782-787). ActionID is a catalog id (def.ID,
		// actions.go:1010); Params the worst ParseParams accepts
		// (actWorstParams). Bound: (b) 8 per connection.
		for k := 0; k < actions.MaxPendingPerConn; k++ {
			id := ulid(actPendingBase + c*actions.MaxPendingPerConn + k)
			pending[id] = &actions.Pending{ID: id, Conn: conn, ActionID: actions.ItemsShare,
				Params: actWorstParams(ulid(actItemBase + k)),
				Exp:    now.UTC().Add(actions.PendingTTL - time.Hour).Truncate(time.Second).Add(789 * time.Millisecond)}
		}

		// Seen: invocation id -> time, kept 25 h (actions.go:184-185,793-797).
		// Every incoming action.invocation whose id parses and is not a
		// duplicate gets an entry: sendResult (actions.go:765-768) on every
		// answered path, including over the hourly limit (actions.go:970-972),
		// and a suppressed ask (actions.go:1006-1008). Not capped by the
		// feature: only by vault.PeerRateLimit 60/min per connection
		// (vault/inbound.go:1748,1750-1758,1223) -> 60*60*25 = 90,000 per
		// connection (more across restarts: the rate windows are memory only,
		// vault/manager.go:452). Bound: (c), per connection.
		nSeen := actions.MaxPerHour * 25
		if rateFill {
			nSeen = 60 * 60 * 25
		}
		for k := 0; k < nSeen; k++ {
			// spread over the last 25 h, all kept (now - t < 25 h)
			seen[ulid(actSeenBase+c*100_000+k)] = actTime(-time.Duration(k) * (25*time.Hour - time.Minute) / time.Duration(nSeen))
		}

		// Hits: per connection, appended for every non-duplicate invocation
		// before the > MaxPerHour check (actions.go:967,970), so the list
		// grows past 60; pruned to the last hour at each Handle
		// (actions.go:798-810), dropped with the connection
		// (actions.go:1242). Only rate-bounded: 60/min -> 3,600 per hour.
		// Bound: (c), per connection.
		nHits := actions.MaxPerHour + 1
		if rateFill {
			nHits = 60 * 60
		}
		h := make([]time.Time, nHits)
		for k := range h {
			h[k] = actTime(-time.Duration(k) * (time.Hour - time.Minute) / time.Duration(nHits))
		}
		hits[conn] = h
	}

	// Outgoing: ≤ MaxOutgoing 256 in all (actions.go:48,939-941), kept
	// OutgoingTTL 25 h (actions.go:46,947,788-792). ID is s.NewID (ULID);
	// Conn a key of Offers (offerOf on f.d.Offers, actions.go:935); ActionID
	// an action id that connection offered: peer text ≤ 64 bytes
	// (actions.go:411,935). Bound: (a) 256 total.
	if conns > 0 {
		for k := 0; k < actions.MaxOutgoing; k++ {
			id := ulid(actOutgoingBase + k)
			c := k % conns
			outgoing[id] = &actions.Outgoing{ID: id, Conn: ulid(c), ActionID: offerIDs[c][k%actions.MaxOffers],
				Exp: now.UTC().Add(actions.OutgoingTTL - time.Hour).Truncate(time.Second).Add(789 * time.Millisecond)}
		}
	}

	b, err := json.Marshal(map[string]any{
		"configs":    configs,
		"offers":     offers,
		"pending":    pending,
		"outgoing":   outgoing,
		"seen":       seen,
		"hits":       hits,
		"sent_seq":   sentSeq,
		"offers_seq": offersSeq,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// capConnAuth: features/connauth state at its caps (Save() marshals
// connauth.data, features/connauth/connauth.go:96-112). Load
// (connauth.go:163-187) is a plain json.Unmarshal: nothing validated or
// dropped; closed challenges are expired only at Handle and BatchEnd
// (connauth.go:220-226,232,258-273).
//
// conns: connections filled with their per-connection parts (no vault cap on
// connections). devices: owner devices that fetched each approval document
// (Challenge.Fetched, connauth.go:467-469: one entry per distinct owner
// device; no device-count cap was found in the vault).
//
// Needs (provided by the test): ulid(i int) string, lt(n int) string,
// now time.Time. Imports: encoding/json, fmt, strings, time,
// github.com/vettid/vettid-vault/features/connauth.

const (
	caOutBase    = 6_000_000_000
	caInBase     = 7_000_000_000
	caDeviceBase = 8_000_000_000
	caEndedBase  = 8_500_000_000
)

// caBytes returns n bytes (content irrelevant: []byte is base64 in JSON).
func caBytes(n int, fill byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = fill + byte(i)
	}
	return b
}

// caDocument is a canonical approval document of exactly
// peerwire.MaxDocument = 65536 bytes (vms/peerwire/document.go:26,82-91):
// {action, payload, summary} (document.go:115-123). Its size in the state is
// base64: 87,384 bytes. (Load does not check it; approve re-checks it,
// connauth.go:632. The context ref, document.go:128-131, would need its
// SHA-256, so the context below ends with a placeholder ref.)
func caDocument() []byte {
	const max = 65536 // peerwire.MaxDocument
	head, tail := `{"action":"pay","payload":{"p":"`, `"},"summary":""}`
	return []byte(head + strings.Repeat("a", max-len(head)-len(tail)) + tail)
}

func caTime(d time.Duration) time.Time {
	// ms-truncated UTC, as connauth stores them (connauth.go:328,382,699)
	return now.UTC().Add(d).Truncate(time.Second).Add(789 * time.Millisecond)
}

func capConnAuth(conns, devices int) json.RawMessage {
	out := map[string]*connauth.Challenge{}
	in := map[string]*connauth.Challenge{}
	states := map[string]*connauth.State{}
	shown := map[string][]byte{}
	delivered := map[string][]byte{}
	ended := map[string]connauth.EndedIn{}
	doc := caDocument()
	fetched := make([]string, devices)
	for d := range fetched {
		fetched[d] = ulid(caDeviceBase + d)
	}
	for c := 0; c < conns; c++ {
		conn := ulid(c)
		// Out: ≤ MaxPendingOut 8 per connection (connauth.go:44,317-319).
		// ID s.NewID (ULID); nonce 32 bytes (peerwire.ConnAuthNonceSize,
		// vms/peerwire/connauth.go:28); context: owner-device text ≤ 256
		// bytes (ConnAuthMaxContext, peerwire/connauth.go:36;
		// connauth.go:285-291,303); purpose signin + a 3-digit match code
		// is longer than approval (peerwire/connauth.go:118-128,134-143);
		// exp = now + 10 min (ConnAuthChallengeTTL, connauth.go:328).
		// Bound: (b) 8 per connection.
		for k := 0; k < connauth.MaxPendingOut; k++ {
			id := ulid(caOutBase + c*connauth.MaxPendingOut + k)
			out[id] = &connauth.Challenge{ID: id, Conn: conn, Nonce: caBytes(32, byte(k)), Context: lt(256),
				Exp: caTime(9 * time.Minute), Purpose: "signin", MatchCode: "999"}
		}
		// In: ≤ MaxPendingIn 4 per connection (connauth.go:45,368-371); id
		// is the peer's request_id (a ULID, peerwire/connauth.go:221); the
		// largest is an approval from a service connection with a document
		// (connauth.go:357-364): Document ≤ 65536 bytes, DocumentRequired,
		// context peer text ≤ 256 bytes whose last 16 are the hex ref
		// (document.go:128-131), Fetched = the owner devices that fetched it.
		// At most MaxLongLivedIn 2 are Long (exp ≤ 24 h), the others
		// ≤ 10 min (connauth.go:49,378-386). Bound: (b) 4 per connection.
		for k := 0; k < connauth.MaxPendingIn; k++ {
			id := ulid(caInBase + c*connauth.MaxPendingIn + k)
			long := k < connauth.MaxLongLivedIn
			exp := caTime(9 * time.Minute)
			if long {
				exp = caTime(23 * time.Hour)
			}
			in[id] = &connauth.Challenge{ID: id, Conn: conn, Nonce: caBytes(32, byte(k)),
				Context: lt(256-16) + "0123456789abcdef", Exp: exp, Purpose: "approval", Long: long,
				Document: doc, DocumentRequired: true, Fetched: fetched}
		}
		// States: per connection (connauth.go:694-698): pinned key 32 bytes,
		// last_result "authenticated" or "bad_signature" (13, the longest;
		// connauth.go:701-719). Bound: (b) 1 per connection.
		states[conn] = &connauth.State{Key: caBytes(32, 1), VerifiedAt: caTime(0), LastResult: "authenticated", LastAt: caTime(0)}
		// Shown, Delivered: per connection, a 32-byte key each
		// (connauth.go:646,885). Bound: (b).
		shown[conn] = caBytes(32, 2)
		delivered[conn] = caBytes(32, 3)
		// Ended: received challenges that ended, kept 15 min
		// (vault.TakenBackMargin), ≤ endedMax 32 per connection, the
		// soonest forgotten dropped past it; id is the peer's request_id
		// (a ULID). Bound: (b) 32 per connection.
		for k := 0; k < 32; k++ {
			ended[ulid(caEndedBase+c*32+k)] = connauth.EndedIn{Conn: conn, Until: caTime(vault.TakenBackMargin - time.Minute)}
		}
	}
	// Chain: ≤ credwire.MaxKeyChain 32 statements (vms/credwire/rotation.go:17;
	// trimmed at connauth.go:871-873), each
	// {"v":1,"old_key","new_key" (32 B),"sig_old","sig_new" (64 B)} in base64
	// (rotation.go:58-61). Bound: (a) 32.
	b64 := func(b []byte) string {
		s, _ := json.Marshal(b)
		return string(s)
	}
	chain := make([]json.RawMessage, 32)
	for i := range chain {
		chain[i] = json.RawMessage(fmt.Sprintf(`{"v":1,"old_key":%s,"new_key":%s,"sig_old":%s,"sig_new":%s}`,
			b64(caBytes(32, byte(i))), b64(caBytes(32, byte(i+1))), b64(caBytes(64, byte(i))), b64(caBytes(64, byte(i+2)))))
	}
	b, err := json.Marshal(map[string]any{
		"out":       out,
		"in":        in,
		"states":    states,
		"chain":     chain,
		"shown":     shown,
		"delivered": delivered,
		"ended":     ended,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// capCredential: features/credential state at its caps (Save() marshals
// credential.state, features/credential/credential.go:64-86,327-331). Load
// (credential.go:312-324) is a plain json.Unmarshal: the blob is neither
// parsed nor opened, nothing is pruned (pruneUTKs runs at Handle,
// credential.go:1055-1071). No field holds member or peer text: everything is
// []byte (base64), ULIDs, hex, enums, numbers or times.
//
// devices: app devices with a UTK pool and a resync time (pools ≤ 64 devices,
// maxPoolDevices credential.go:51 enforced in issue, credential.go:1026-1028;
// Resynced has no cap of its own: one per app device that resynced,
// credential.go:1211-1229, removed with the device, credential.go:1660).
//
// Needs (provided by the test): ulid(i int) string, now time.Time.
// Imports: encoding/json, fmt, time,
// github.com/vettid/vettid-vault/features/credential.

const crDeviceBase = 9_000_000_000

func crBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7)
	}
	return b
}

func crTime(d time.Duration) time.Time {
	// ms-truncated UTC, as the feature stores them (credential.go:1030,1213,1349,1771)
	return now.UTC().Add(d).Truncate(time.Second).Add(789 * time.Millisecond)
}

func capCredential(devices int) json.RawMessage {
	// Blob: at most credential.MaxBlob = 17+1120+16+22+24+131072+16 = 132,287
	// bytes (blob.go:28-38; Seal refuses inner > MaxInner, blob.go:103,
	// seal() credential.go:1756-1761) -> 176,384 bytes of base64.
	// Bound: (a).
	blob := crBytes(credential.MaxBlob)
	blob[0] = credential.FormatV1
	mine := false
	pools := map[string][]credential.LTK{}
	resynced := map[string]time.Time{}
	for d := 0; d < devices; d++ {
		dev := ulid(crDeviceBase + d)
		// Pools: ≤ 64 devices (credential.go:51,1026-1028), ≤ PoolSize 20
		// LTKs each (utk.get tops up to 20, credential.go:1232; replenish adds
		// PoolRefill 10 only below PoolLow 10, credential.go:1236-1242).
		// LTK: id 16 hex (credential.go:1041-1046), seed 32 bytes
		// (suite.SeedSize, vms/suite/suite.go:38), expires now+30 d
		// (UTKLifetime, credential.go:50,1030). Bound: (a) 64 x 20.
		if d < 64 {
			l := make([]credential.LTK, credential.PoolSize)
			for k := range l {
				l[k] = credential.LTK{ID: fmt.Sprintf("%016x", uint64(d)<<32|uint64(k)|1<<63), Seed: crBytes(32),
					Expires: crTime(credential.UTKLifetime - time.Hour)}
			}
			pools[dev] = l
		}
		// Resynced: one time per device that resynced (credential.go:1226-1229).
		// Bound: (d) by the number of app devices only.
		resynced[dev] = crTime(-time.Minute)
	}
	b, err := json.Marshal(map[string]any{
		"cek_seed":   crBytes(32),              // suite.SeedSize 32 (credential.go:1734)
		"version":    uint64(1<<64 - 1),        // uint64; +1 per rotation (credential.go:1726,1771)
		"hash":       crBytes(32),              // SHA-256 of the blob (credential.go:1770)
		"blob":       blob,                     // see above
		"acked":      true,                     // credential.go:69,1772
		"key":        crBytes(32),              // ed25519 public key (credential.go:1803)
		"updated_at": crTime(0),                // credential.go:1771
		"failures":   2147483647,               // int, +1 per wrong password, no cap (credential.go:1312); backoff-paced
		"not_before": crTime(60 * time.Minute), // backoffDelays max 60 min (credential.go:43,1313-1315)
		"pools":      pools,
		"holder":     ulid(crDeviceBase), // a device id (credential.go:77,1652)
		// Alarm: one at most (credential.go:79,1344-1350): id ULID, kind
		// "clone", state rotation_required (the longest), presenter the
		// presenting device's id, version from the presented blob's header
		// (any uint64, blob.go:85-95), mine set at confirm (credential.go:1401).
		"alarm": &credential.Alarm{ID: ulid(crDeviceBase + 1000), Kind: "clone", State: credential.AlarmRotationRequired,
			At: crTime(0), Presenter: ulid(crDeviceBase + 1001), Version: 1<<64 - 1, Mine: &mine},
		"no_backup_copy": true, // credential.go:83,1773
		"resynced":       resynced,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// capWallet: features/wallet (wallet.go, caps.go). Save marshals
// state{Wallets map[string]*Wallet `json:"wallets"`} (wallet.go:185);
// Load (wallet.go:269) only unmarshals: no pruning, no validation (prune
// at wallet.go:318 runs at Handle time and drops only wallets whose
// critical item is gone; this measure loads the wallet state alone).
//
// Every count is a hard cap; nothing here grows per connection beyond
// them:
//   - 16 wallets: MaxWallets, wallet.go:52, enforced wallet.go:545.
//   - 2000 addresses a wallet: MaxAddresses, wallet.go:53, enforced in
//     issue, wallet.go:823 (addresses are never removed).
//   - an address carries a label (wallet.address.new, <= MaxLabel 128
//     bytes, printable runes, wallet.go:879) OR a connection id
//     (wallet.request-address, wallet.go:1361): never both. The label is
//     the larger (128 '<' = 768 bytes), so every address is labelled and
//     conn_addr is empty: conn_addr gets one entry per connection only
//     with a connection address, so it is bounded by the 2000 too.
//   - 200 transactions a wallet: MaxHistory, wallet.go:54, enforced
//     wallet.go:1207; each up to 64 payees (btc.MaxOutputs,
//     vms/btc/psbt.go:20, enforced psbt.go:183). A payment request (Pay,
//     wallet.go:1389) may pay one address in all 64 outputs (PayCheck,
//     psbt.go:353) and adds conn + invocation (ULIDs, actions.go:440).
//   - 200 ledger entries a wallet: MaxLedger, caps.go:32, enforced in
//     record, caps.go:85.
//
// Strings: name <= 128 bytes printable (ParseCreate, wallet.go:468, member
// text: '<'); labels as above; everything else is safe: ULIDs, field ids
// "f1"/"f2" (itemspec.go:393), network names, "p2tr"/"p2wpkh", 8 hex
// fingerprint, 111-char base58 tpubs, 64-char txids, bech32m addresses.
// Regtest (allowed by DevOptions, all.go:282) has the longest addresses:
// P2TR/P2WSH "bcrt1..." 64 characters. The tpubs here have the right
// length and alphabet but no valid checksum (Load does not parse them).
//
// conns: connection i is ulid(i). It only names the conn of the payment
// request transactions (same size for any conns >= 1); with conns == 0 no
// payment request can exist and the history has plain wallet.sign
// transactions (no conn, no invocation).
func capWallet(conns int) json.RawMessage {
	const (
		nWallets  = wallet.MaxWallets     // wallet.go:52
		nAddrs    = wallet.MaxAddresses   // wallet.go:53
		nHistory  = wallet.MaxHistory     // wallet.go:54
		nLedger   = wallet.MaxLedger      // caps.go:32
		nPayees   = 64                    // btc.MaxOutputs, vms/btc/psbt.go:20
		maxIndex  = 1 << 20               // btc.MaxIndex, vms/btc/account.go:78
		maxSat    = 2_100_000_000_000_000 // btcutil.MaxSatoshi: total in
		fee       = 6_000_000             // <= MaxFeeRate 1000 sat/vB (psbt.go:23) x ~6,459 vB (64 P2TR in, 64 out)
		payAmount = (maxSat - fee) / nPayees
	)
	base := now.UTC().Truncate(time.Second).Add(-time.Hour + 123*time.Millisecond) // three-digit ms: the longest form
	ws := map[string]*wallet.Wallet{}
	for wi := 0; wi < nWallets; wi++ {
		id := ulid(10_000_000 + wi)
		w := &wallet.Wallet{
			ID:          id,
			Version:     9007199254740991, // strictjson.MaxSafeInteger: the largest version a request can name
			Name:        lt(128),          // wallet.go:468
			Network:     "regtest",
			Fingerprint: fmt.Sprintf("%08x", 0xf0000000+wi),
			XPubs: map[string]string{
				"p2tr":   walTpub(2 * wi),
				"p2wpkh": walTpub(2*wi + 1),
			},
			AddressType: "p2wpkh",
			PhraseField: "f1",
			PassField:   "f2",
			// wallet.update moves these forward up to btc.MaxIndex (wallet.go:736).
			Next:    map[string][2]uint32{"p2tr": {maxIndex - 1, maxIndex - 1}, "p2wpkh": {maxIndex - 1, maxIndex - 1}},
			Created: base.Add(-time.Duration(wi) * time.Second),
			Caps:    wallet.Caps{PerTx: wallet.MaxCapSats, PerPeriod: wallet.MaxCapSats}, // caps.go:28
		}
		w.Addrs = make([]wallet.Addr, nAddrs)
		for i := range w.Addrs {
			w.Addrs[i] = wallet.Addr{
				Type:    "p2tr", // longer address than p2wpkh (64 vs 44 characters on regtest)
				Chain:   uint32(i % 2),
				Index:   uint32(maxIndex - nAddrs + i/2), // < btc.MaxIndex (wallet.go:823), 7 digits
				Address: walP2TR(wi*nAddrs + i),
				Label:   lt(wallet.MaxLabel), // wallet.go:879
				Issued:  base.Add(-time.Duration(i) * time.Second),
				Used:    true,
			}
		}
		w.History = make([]wallet.Tx, nHistory)
		for i := range w.History {
			tx := wallet.Tx{
				TxID:    fmt.Sprintf("%064x", wi*nHistory+i+1),
				At:      base.Add(-time.Duration(nHistory-i) * time.Minute),
				Sending: payAmount * nPayees,
				Change:  0, // no change output: all 64 outputs are payees
				Fee:     fee,
				Payees:  make([]wallet.Payee, nPayees),
			}
			pay := walP2TR(1_000_000 + wi*nHistory + i) // a payment request pays one address (PayCheck)
			for k := range tx.Payees {
				tx.Payees[k] = wallet.Payee{Address: pay, Amount: payAmount}
			}
			if conns > 0 {
				tx.Conn = ulid(i % conns)
				tx.Invocation = ulid(20_000_000 + wi*nHistory + i)
			}
			w.History[i] = tx
		}
		// The ledger keeps entries within the period (caps.go:80); Load
		// keeps all, but recent times are used all the same.
		w.Ledger = make([]wallet.LedgerEntry, nLedger)
		for i := range w.Ledger {
			w.Ledger[i] = wallet.LedgerEntry{AtMS: base.Add(-time.Duration(nLedger-i) * time.Second).UnixMilli(), Sats: wallet.MaxCapSats + 1}
		}
		ws[id] = w
	}
	b, err := json.Marshal(map[string]any{"wallets": ws})
	if err != nil {
		panic(err)
	}
	return b
}

// walTpub is a 111-character base58 string shaped like a regtest account
// key (tpub...); distinct per i. Not checksummed (Load does not parse it).
func walTpub(i int) string {
	const alpha = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	s := []byte("tpub" + strings.Repeat("D", 107))
	for k := 0; k < 8; k++ {
		s[len(s)-1-k] = alpha[i%58]
		i /= 58
	}
	return string(s)
}

// walP2TR is a valid bech32m regtest P2TR address (64 characters) for a
// 32-byte program made from i; distinct per i. (Its key is not derived
// from the wallet's account key: Load does not check that.)
func walP2TR(i int) string {
	prog := make([]byte, 32)
	for k := 0; k < 8; k++ {
		prog[31-k] = byte(i >> (8 * k))
	}
	prog[0] = 0x80
	// 8-bit to 5-bit groups.
	data := []byte{1} // witness version 1
	acc, bits := 0, 0
	for _, v := range prog {
		acc = acc<<8 | int(v)
		bits += 8
		for bits >= 5 {
			bits -= 5
			data = append(data, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		data = append(data, byte(acc<<(5-bits)&31))
	}
	const hrp = "bcrt"
	polymod := func(vs []byte) uint32 {
		gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
		chk := uint32(1)
		for _, v := range vs {
			top := chk >> 25
			chk = (chk&0x1ffffff)<<5 ^ uint32(v)
			for k := 0; k < 5; k++ {
				if top>>k&1 == 1 {
					chk ^= gen[k]
				}
			}
		}
		return chk
	}
	var vs []byte
	for k := 0; k < len(hrp); k++ {
		vs = append(vs, hrp[k]>>5)
	}
	vs = append(vs, 0)
	for k := 0; k < len(hrp); k++ {
		vs = append(vs, hrp[k]&31)
	}
	vs = append(vs, data...)
	vs = append(vs, 0, 0, 0, 0, 0, 0)
	mod := polymod(vs) ^ 0x2bc830a3 // bech32m constant
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	var sb strings.Builder
	sb.WriteString(hrp + "1")
	for _, d := range data {
		sb.WriteByte(charset[d])
	}
	for k := 0; k < 6; k++ {
		sb.WriteByte(charset[mod>>(5*(5-k))&31])
	}
	return sb.String()
}

// capLocation: features/location (location.go, history.go, parse.go).
// Save marshals data (location.go:71); Load (location.go:156) only
// unmarshals: no pruning, no validation. Expired shares, requests, ended
// ids and request stamps are swept at Handle time (sweep, location.go:243),
// and the log is compacted only when a device records (history.go:67) or
// the settings change (history.go:116), so every time below is one those
// would keep: shares, requests and ended ids expire in the future, request
// stamps are under 10 minutes old, log points are within retention.
//
// Parts and bounds:
//   - out: one per connection (replaced, location.go:298), at most
//     MaxOutgoing 64 (parse.go:227, location.go:304). No text.
//   - in: one per connection (replaced, location.go:625), at most
//     MaxIncoming 256 (parse.go:228, location.go:631); each with last, a
//     trail of up to MaxHistory 1000 samples (parse.go:229,
//     location.go:401; one per max(5 s, interval/2), location.go:391) and
//     a snapshot of up to MaxSnapshotRecv 500 samples (history.go:33,
//     history.go:319). Samples are numbers only, kept as the peer sent
//     them (not reduced): the longest float64 a range allows is
//     -0.0000012345678901234567 (25 bytes, 24 unsigned). `at` is ms
//     precision (envelope.TSLayout), so times are written with 3 ms digits.
//   - requests: at most MaxRequestsIn 16 (parse.go:231, location.go:549);
//     a request is an ask: at most AskRate 5 a connection a day
//     (vault/asks.go:29) and RequestTTL 24 h (parse.go:232), so a
//     connection holds at most 5. note <= MaxNote 256 bytes with no
//     control characters (parse.go:404): peer text, '<'.
//   - sent_req, recv_req: one stamp a connection, kept 10 minutes
//     (RequestEvery, parse.go:233; location.go:267-276).
//   - ended: RATE-BOUNDED ONLY (no count cap). Every location.shared that
//     replaces a connection's incoming share puts the old id here until
//     the old share's expiry (location.go:626-628), which may be up to
//     MaxDuration 7 d + MaxFuture 5 min ahead (location.go:615). A peer
//     may send 60 durable messages a minute (vault.PeerRateLimit,
//     vault/inbound.go:1748), so one connection can hold
//     60 x (7 x 24 x 60 + 5) = 605,100 ids, about 34 MB of JSON, and the
//     total grows with the connections without a limit. It is filled at
//     that rate for the first locEndedConns connections only (memory).
//   - log: at most MaxLogPoints 5000 (history.go:25, history.go:100;
//     record compacts whenever it would exceed it, history.go:67).
//     Settings allow retention_days 1..365 and interval_seconds
//     60..3600 (vault/settings.go:154,158); a point is kept every
//     interval x 9/10 = 54 s (history.go:58), and thinning keeps one per
//     15 min from 1 to 7 days and one per 3 h after (history.go:84-97):
//     about 1,600 + 576 + 358 x 8 = 5,040 > 5000, so the cap binds. Numbers
//     only: lat/lon rounded to 5 decimals, the accuracy not rounded.
//
// conns: connection i is ulid(i).
func capLocation(conns int) json.RawMessage {
	t := func(d time.Duration) time.Time { // ms precision, three digits
		return now.UTC().Truncate(time.Second).Add(123*time.Millisecond + d)
	}
	neg, pos := -0.0000012345678901234567, 0.0000012345678901234567 // json.Marshal: 25 and 24 bytes
	sample := func(at, recv time.Time) location.Sample {
		return location.Sample{Lat: neg, Lon: neg, Accuracy: pos, Altitude: &neg, Speed: &pos, Heading: &pos, At: at, Received: recv}
	}

	out := map[string]*location.Outgoing{}
	for c := 0; c < min(conns, location.MaxOutgoing); c++ { // parse.go:227
		id := ulid(30_000_000 + c)
		out[id] = &location.Outgoing{ID: id, Conn: ulid(c), Mode: location.Continuous, Precision: location.Approximate,
			Interval: location.MaxInterval, History: true, Device: ulid(39_999_999),
			Started: t(-time.Hour), Expires: t(-time.Hour + location.MaxDuration*time.Second), LastSent: t(-time.Second)}
	}

	in := map[string]*location.Incoming{}
	const iv = 1200 // interval/2 = 600 s between trail samples: 1000 of them fit in a 7-day share
	started := -location.MaxDuration*time.Second + time.Hour
	for c := 0; c < min(conns, location.MaxIncoming); c++ { // parse.go:228
		id := ulid(31_000_000 + c)
		sh := &location.Incoming{ID: id, Conn: ulid(c), Mode: location.Continuous, Precision: location.Approximate,
			Interval: iv, History: true, Started: t(started), Expires: t(started + location.MaxDuration*time.Second + location.MaxFuture)}
		sh.Trail = make([]location.Sample, location.MaxHistory) // parse.go:229
		for k := range sh.Trail {
			recv := t(started + time.Duration(k+1)*iv/2*time.Second)
			sh.Trail[k] = sample(recv.Add(-30*time.Minute), recv) // at within MaxAge of receipt
		}
		last := sh.Trail[len(sh.Trail)-1]
		sh.Last = &last
		sh.Snapshot = make([]location.Sample, location.MaxSnapshotRecv) // history.go:33
		for k := range sh.Snapshot {
			sh.Snapshot[k] = sample(t(-time.Duration(1000-k)*time.Hour), t(-2*time.Hour))
		}
		in[id] = sh
	}

	requests := map[string]*location.InRequest{}
	for r := 0; r < min(location.MaxRequestsIn, 5*conns); r++ { // parse.go:231; 5 a connection (AskRate)
		id := ulid(32_000_000 + r)
		requests[id] = &location.InRequest{ID: id, Conn: ulid(r / 5), Note: lt(location.MaxNote), // parse.go:230, parse.go:404
			Exp: t(location.RequestTTL - time.Duration(r+1)*time.Minute)}
	}

	sentReq, recvReq := map[string]time.Time{}, map[string]time.Time{}
	for c := 0; c < conns; c++ { // one each a connection, under RequestEvery old
		sentReq[ulid(c)] = t(-time.Minute)
		recvReq[ulid(c)] = t(-time.Minute)
	}

	// ended: rate-bounded only (see above). locEndedPerConn ids for each of
	// the first locEndedConns connections, expiring over the next
	// 7 d 5 min as the shares they replaced would.
	ended := map[string]time.Time{}
	span := location.MaxDuration*time.Second + location.MaxFuture
	for c := 0; c < min(conns, locEndedConns); c++ {
		for k := 0; k < locEndedPerConn; k++ {
			ended[ulid(100_000_000+c*1_000_000+k)] = t(time.Minute + span/time.Duration(locEndedPerConn)*time.Duration(k))
		}
	}

	// log: 5000 points, oldest first: thinned at 3 h beyond 7 days (up to
	// 360 days, within the 365 a setting allows), at 15 min from 1 to 7
	// days, every 54 s in the last day.
	const fine, medium = 1600, 576 // 86,346 s / 54 s; 6 days x 96
	coarse := location.MaxLogPoints - fine - medium
	lp := func(d time.Duration) location.LogPoint {
		return location.LogPoint{At: t(d), Lat: -89.12345, Lon: -179.12345, Accuracy: pos}
	}
	log := make([]location.LogPoint, 0, location.MaxLogPoints) // history.go:25
	for k := coarse; k >= 1; k-- {
		log = append(log, lp(-location.MediumWindow-time.Duration(k)*location.CoarseBucket))
	}
	for k := medium; k >= 1; k-- {
		log = append(log, lp(-location.FineWindow-time.Duration(k)*location.MediumBucket+time.Minute))
	}
	for k := fine - 1; k >= 0; k-- {
		log = append(log, lp(-time.Duration(k)*54*time.Second-time.Second))
	}

	b, err := json.Marshal(map[string]any{
		"out": out, "in": in, "requests": requests, "sent_req": sentReq, "recv_req": recvReq, "ended": ended,
		"log": log, "log_compacted": t(-time.Minute),
	})
	if err != nil {
		panic(err)
	}
	return b
}

// locEndedConns is how many connections get a full "ended" part
// (605,100 ids, about 34 MB each); the part has no cap of its own, so the
// real total is that times the number of connections that share.
var locEndedConns = 1

// locEndedPerConn: PeerRateLimit 60/min x (MaxDuration 7 d + MaxFuture
// 5 min) in minutes.
var locEndedPerConn = 60 * (7*24*60 + 5)
