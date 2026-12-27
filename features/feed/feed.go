// Package feed is the owner's activity feed and the app's guides
// (VAULT-MESSAGING §10.9). Items are created from vault activity and from
// guide.sync; read and archive state is shared by the owner's devices
// through sync.event.
//
// Ported from vettid.dev's event handler (events.go, events_types.go) and
// guide handler: the same statuses, priorities and guide versioning; items
// carry a kind and references instead of vault-composed titles (apps
// render them), and feed.sync is feed.list with after_seq.
package feed

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Limits (§10.9).
const (
	MaxItems        = 1000
	DefaultLimit    = 100
	MaxLimit        = 500
	MaxGuides       = 64
	MaxGuideTitle   = 256
	MaxGuideMessage = 4096
	MaxGuideVersion = 1 << 31
	// MaxGuideIDs bounds the guide versions kept (state.Guides): past it,
	// those of guides no longer in the feed go first.
	MaxGuideIDs = 256
	// feedSlack is kept free below vault.FeedTerm for the part's key and
	// the state's own fields.
	feedSlack = 1 << 10
	// feedLowWater: a size prune drops this much below the term, so that
	// the adds after it are not each measured again.
	feedLowWater = 128 << 10
	// addMargin bounds what an added item adds besides itself (its comma,
	// a guide version, a batch); changeMargin what any other change adds
	// (a status, a count, a ref of the same kind).
	addMargin    = 512
	changeMargin = 128
)

// Statuses.
const (
	StatusActive   = "active"
	StatusRead     = "read"
	StatusArchived = "archived"
	StatusDeleted  = "deleted"
)

var priorities = map[string]bool{"low": true, "normal": true, "high": true, "urgent": true}

// Item is one feed item.
type Item struct {
	ID           string    `json:"id"`
	Seq          uint64    `json:"seq"`
	Kind         string    `json:"kind"`
	At           time.Time `json:"at"`
	Status       string    `json:"status"`
	Priority     string    `json:"priority"`
	ConnectionID string    `json:"connection_id,omitempty"`
	// Name is the connection's display name, else its first and last name,
	// when the item was made (card GC #6875, owner a on #7862: the
	// connection may be gone when it is shown).
	Name     string `json:"name,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	Ref      string `json:"ref,omitempty"`
	// Reason is a connection.stale item's reason (relay_moved, §3.4.2
	// RK14), else empty.
	Reason string `json:"reason,omitempty"`
	Title  string `json:"title,omitempty"`
	Body   string `json:"body,omitempty"`
	// Count is the number of asks a batch's item stands for (§10.4.1,
	// 0.23.0); 0 or 1 is not sent.
	Count int `json:"count,omitempty"`
	// Key is the item's internal match key (vault.Activity.Key): kept in
	// the state, never sent to a device.
	Key string `json:"key,omitempty"`
}

// Batch is a connection's open batch of asks (§10.4.1): the feed item
// that stands for it and when its first ask reached the member.
type Batch struct {
	ItemID string    `json:"item_id"`
	Start  time.Time `json:"start"`
	// Window is the batch's length (0: an ask's, vault.AskBatchWindow).
	// Batches are keyed by connection id for asks, and by kind and
	// connection id for another batched kind (card GC #6875).
	Window time.Duration `json:"window,omitempty"`
	// WhileActive: the batch ends once its item is no longer active, and
	// each item it stands for takes the item's ref (missed calls, §10.10).
	WhileActive bool `json:"while_active,omitempty"`
}

type state struct {
	Seq    uint64            `json:"seq"`
	Items  []*Item           `json:"items"`
	Guides map[string]uint64 `json:"guides,omitempty"` // guide_id -> version seen
	// Batches are the open batches of asks, by connection id.
	Batches map[string]*Batch `json:"batches,omitempty"`
}

// Feature implements vault.Feature and vault.ActivitySink.
type Feature struct {
	mu sync.Mutex
	st state
	// measured is the part's size as stored at its last full measure, -1
	// for none yet; grown bounds from above what changed since (an added
	// item as stored and a margin, a small change's margin). A full
	// measure is taken only when the two could reach the term.
	measured, grown int
}

// New returns an empty feed.
func New() *Feature { return &Feature{st: state{Guides: map[string]uint64{}}, measured: -1} }

var owners = []string{vault.KindApp, vault.KindDesktop}

// Name implements vault.Feature.
func (f *Feature) Name() string { return "feed" }

// Types implements vault.Feature.
func (f *Feature) Types() []vault.TypeSpec {
	return []vault.TypeSpec{
		{Type: "feed.list", Request: true, From: owners},
		{Type: "feed.get", Request: true, From: owners},
		{Type: "feed.update", Request: true, From: owners},
		{Type: "feed.delete", Request: true, From: owners},
		{Type: "guide.sync", Request: true, From: owners},
	}
}

// RequiredAtUnlock implements vault.Required: every feature and the vault
// itself write their notices to the feed, some of them once only, so a
// state of it that does not read refuses the unlock rather than drop them
// (VAULT-MESSAGING §3.3, 0.88.17; owner decision 2026-11-11).
func (f *Feature) RequiredAtUnlock() bool { return true }

// Load implements vault.Feature.
func (f *Feature) Load(data json.RawMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var st state
	if err := json.Unmarshal(data, &st); err != nil {
		return err
	}
	if st.Guides == nil {
		st.Guides = map[string]uint64{}
	}
	f.st = st
	f.measured, f.grown = -1, 0
	return nil
}

// Save implements vault.Feature. What it returns is what the vault
// measures against the feed's term (§7.5), so it is measured exactly here,
// whatever changed it (an update, a batch, a load): past the term, items
// are dropped first (fit).
func (f *Feature) Save() (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// What is kept besides the items is bounded first (an older part may
	// hold more guide versions than kept), whatever the size: it never
	// costs an item.
	f.pruneBatches(time.Time{})
	f.pruneGuides()
	b, err := json.Marshal(f.st)
	if err != nil || len(b) <= vault.FeedTerm-feedSlack {
		if err == nil {
			f.measured, f.grown = len(b), 0
		}
		return b, err
	}
	f.fit(len(b))
	return json.Marshal(f.st)
}

// RecordActivity implements vault.ActivitySink.
func (f *Feature) RecordActivity(s *vault.Session, a vault.Activity) {
	if !a.Feed {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := a.Priority
	if !priorities[p] {
		p = "normal"
	}
	// The batch key: asks share one per connection (as before); another
	// batched kind has its own per connection.
	key := ""
	switch {
	case a.ConnectionID == "":
	case a.AskBatch:
		key = a.ConnectionID
	case a.Batch > 0:
		key = a.Kind + "|" + a.ConnectionID
	}
	if key != "" && f.batched(s, key, a.Ref, a.Count) {
		return
	}
	if a.Replace != "" && a.Key != "" && a.ConnectionID != "" && f.replaced(s, a, p) {
		return
	}
	it := &Item{Kind: a.Kind, Priority: p, ConnectionID: a.ConnectionID, Name: a.Name, DeviceID: a.DeviceID, Ref: a.Ref, Reason: a.Reason, Key: a.Key}
	if a.Count > 1 {
		it.Count = a.Count // (0.101.4) one activity for several messages
	}
	f.add(s, it)
	if key != "" {
		if f.st.Batches == nil {
			f.st.Batches = map[string]*Batch{}
		}
		w := time.Duration(0)
		if !a.AskBatch {
			w = a.Batch
		}
		f.st.Batches[key] = &Batch{ItemID: it.ID, Start: it.At, Window: w, WhileActive: a.BatchWhileActive}
		f.grown += len(key) + 256 // stored after add's measure
	}
}

// batched counts an ask into its connection's open batch (§10.4.1): an
// ask within 10 minutes of the batch's first updates the batch's item (a
// new seq, the same item_id, count) instead of creating one; it reports
// false when no batch is open (none, ended, or its item deleted).
func (f *Feature) batched(s *vault.Session, conn, ref string, n int) bool {
	now := s.Now()
	for c, b := range f.st.Batches {
		w := b.Window
		if w <= 0 {
			w = vault.AskBatchWindow
		}
		if !now.Before(b.Start.Add(w)) {
			delete(f.st.Batches, c)
		}
	}
	b := f.st.Batches[conn]
	if b == nil {
		return false
	}
	it := f.find(b.ItemID)
	if it == nil || it.Status == StatusDeleted || b.WhileActive && it.Status != StatusActive {
		delete(f.st.Batches, conn)
		return false
	}
	if b.WhileActive && ref != "" {
		it.Ref = ref // the latest item it stands for (a missed call's call_id)
	}
	if it.Count < 1 {
		it.Count = 1
	}
	it.Count += max(n, 1)
	f.st.Seq++
	f.grown += changeMargin
	it.Seq = f.st.Seq
	s.NotifyAllDevices("sync.event", strictjson.NewBuilder().String("kind", "feed.updated").String("item_id", it.ID).
		Uint("seq", it.Seq).Bytes())
	return true
}

// replaced replaces in place the connection's latest item (not deleted)
// with key a.Key, of a kind a.Replace names or a.Kind: the same item id,
// active again, with a's kind, priority and ref, the time now and a new
// seq, moved to the end (the items stay in time order) and sent again as a
// feed.event, so the member is shown it as a new item would be. It reports
// false when there is none.
func (f *Feature) replaced(s *vault.Session, a vault.Activity, priority string) bool {
	at := -1
	for i, x := range f.st.Items {
		if x.ConnectionID != a.ConnectionID || x.Status == StatusDeleted || x.Key != a.Key ||
			x.Kind != a.Kind && !slices.Contains(strings.Fields(a.Replace), x.Kind) {
			continue
		}
		if at < 0 || x.Seq > f.st.Items[at].Seq {
			at = i
		}
	}
	if at < 0 {
		return false
	}
	it := f.st.Items[at]
	f.st.Items = append(append(f.st.Items[:at:at], f.st.Items[at+1:]...), it)
	f.endWhileActive(it.ID)
	f.st.Seq++
	f.grown += changeMargin
	it.Kind, it.Priority, it.Ref = a.Kind, priority, a.Ref
	f.grown += len(a.Kind) + len(priority) + len(a.Ref) + 64 // its fields as replaced, whatever their length
	it.Seq, it.At, it.Status = f.st.Seq, s.Now().UTC().Truncate(time.Millisecond), StatusActive
	s.NotifyAllDevices("feed.event", ItemJSON(it))
	return true
}

// endWhileActive ends a WhileActive batch whose item left the active state.
func (f *Feature) endWhileActive(itemID string) {
	for k, b := range f.st.Batches {
		if b.WhileActive && b.ItemID == itemID {
			delete(f.st.Batches, k)
		}
	}
}

// add stores a new item and sends feed.event to every owner device.
func (f *Feature) add(s *vault.Session, it *Item) {
	now := s.Now().UTC().Truncate(time.Millisecond)
	f.st.Seq++
	f.grown += changeMargin
	it.ID, it.Seq, it.At, it.Status = s.NewID(), f.st.Seq, now, StatusActive
	f.st.Items = append(f.st.Items, it)
	if b, err := json.Marshal(it); err == nil {
		f.grown += len(b) + addMargin // its comma, a guide version, a batch
	}
	f.prune(now, s.Settings().FeedRetention())
	s.NotifyAllDevices("feed.event", ItemJSON(it))
}

// prune drops items past MaxItems or the retention, then bounds what is
// kept besides them, then drops items until the feed's part, as stored,
// fits vault.FeedTerm (§7.5): the least needed first (deleted, then read
// or archived, then guides, then the rest, and active high or urgent
// items last), the oldest first within each. The newest item is never
// dropped for size: one item always fits. Once over, it drops to
// feedLowWater below the term.
func (f *Feature) prune(now time.Time, keep time.Duration) {
	i := 0
	for i < len(f.st.Items) && (len(f.st.Items)-i > MaxItems || now.Sub(f.st.Items[i].At) > keep) {
		i++
	}
	if i > 0 {
		f.st.Items = append([]*Item(nil), f.st.Items[i:]...)
	}
	f.pruneBatches(now)
	f.pruneGuides()
	if f.measured >= 0 && f.measured+f.grown <= vault.FeedTerm-feedSlack {
		return // cannot have reached the term since the last measure
	}
	f.fit(f.size())
}

// fit drops items, when the part measured n bytes as stored and that is
// past the term, until it is feedLowWater below the term (§7.5).
func (f *Feature) fit(n int) {
	if n <= vault.FeedTerm-feedSlack {
		return
	}
	for f.size() > vault.FeedTerm-feedSlack-feedLowWater && len(f.st.Items) > 1 {
		f.dropForSize()
	}
}

// size is the feed's part as stored.
// It also records the measure (measured, grown).
func (f *Feature) size() int {
	b, err := json.Marshal(f.st)
	if err != nil {
		return 0
	}
	f.measured, f.grown = len(b), 0
	return len(b)
}

// dropRank orders items for dropping by size: lower goes first.
func dropRank(it *Item) int {
	switch {
	case it.Status == StatusDeleted:
		return 0
	case it.Status != StatusActive:
		return 1
	case it.Kind == "guide":
		return 2
	case it.Priority == "high" || it.Priority == "urgent":
		return 4
	}
	return 3
}

// dropForSize drops items, the least needed and oldest first, never the
// newest, until the feed fits its term or one item is left. Sizes are
// counted per item, so a large feed is not encoded once per item dropped.
func (f *Feature) dropForSize() {
	over := f.size() - (vault.FeedTerm - feedSlack - feedLowWater)
	last := len(f.st.Items) - 1
	drop := map[*Item]bool{}
	for rank := 0; rank <= 4 && over > 0; rank++ {
		for _, it := range f.st.Items[:last] {
			if over <= 0 {
				break
			}
			if dropRank(it) != rank {
				continue
			}
			if b, err := json.Marshal(it); err == nil {
				over -= len(b) + 1 // its comma
			}
			drop[it] = true
		}
	}
	kept := f.st.Items[:0]
	for _, it := range f.st.Items {
		if !drop[it] {
			kept = append(kept, it)
		}
	}
	f.st.Items = kept
	f.pruneBatches(time.Time{})
}

// pruneBatches drops open batches whose item is gone, deleted or (with
// now) past its window, so that there are never more batches than items.
func (f *Feature) pruneBatches(now time.Time) {
	for k, b := range f.st.Batches {
		w := b.Window
		if w <= 0 {
			w = vault.AskBatchWindow
		}
		it := f.find(b.ItemID)
		if it == nil || it.Status == StatusDeleted || !now.IsZero() && !now.Before(b.Start.Add(w)) {
			delete(f.st.Batches, k)
		}
	}
}

// pruneGuides bounds the guide versions kept to MaxGuideIDs: past it,
// those of guides with no item in the feed go first, in id order. A
// guide forgotten so is shown again if a device syncs it again.
func (f *Feature) pruneGuides() {
	if len(f.st.Guides) <= MaxGuideIDs {
		return
	}
	shown := map[string]bool{}
	for _, it := range f.st.Items {
		if it.Kind == "guide" && it.Status != StatusDeleted {
			shown[it.Ref] = true
		}
	}
	ids := make([]string, 0, len(f.st.Guides))
	for id := range f.st.Guides {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int {
		if shown[a] != shown[b] {
			if shown[a] {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	})
	for _, id := range ids[:len(ids)-MaxGuideIDs] {
		delete(f.st.Guides, id)
	}
}

// ItemJSON is an item's wire form (§10.9).
func ItemJSON(it *Item) []byte {
	b := strictjson.NewBuilder().String("item_id", it.ID).Uint("seq", it.Seq).String("kind", it.Kind).
		String("at", envelope.FormatTS(it.At)).String("status", it.Status).String("priority", it.Priority)
	if it.ConnectionID != "" {
		b.String("connection_id", it.ConnectionID)
	}
	if it.Name != "" {
		b.String("connection_name", it.Name)
	}
	if it.DeviceID != "" {
		b.String("device_id", it.DeviceID)
	}
	if it.Ref != "" {
		b.String("ref", it.Ref)
	}
	if it.Count >= 2 {
		b.Uint("count", uint64(it.Count))
	}
	if it.Reason != "" {
		b.String("reason", it.Reason)
	}
	if it.Status != StatusDeleted {
		if it.Title != "" {
			b.String("title", it.Title)
		}
		if it.Body != "" {
			b.String("body", it.Body)
		}
	}
	return b.Bytes()
}

var (
	errBad      = vault.NewError("bad_request", "")
	errNotFound = vault.NewError("not_found", "")
)

// Handle implements vault.Handler.
func (f *Feature) Handle(_ context.Context, s *vault.Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch in.Type {
	case "feed.list":
		q, err := ParseList(in.Body)
		if err != nil {
			return nil, err
		}
		return f.list(q), nil
	case "feed.get":
		id, err := itemID(in.Body)
		if err != nil {
			return nil, err
		}
		it := f.find(id)
		if it == nil || it.Status == StatusDeleted {
			return nil, errNotFound
		}
		return ItemJSON(it), nil
	case "feed.update":
		u, err := ParseUpdate(in.Body)
		if err != nil {
			return nil, err
		}
		it := f.find(u.ItemID)
		if it == nil || it.Status == StatusDeleted {
			return nil, errNotFound
		}
		if u.Status != "" {
			it.Status = u.Status
			if u.Status != StatusActive {
				f.endWhileActive(it.ID) // set active again later, it doesn't merge again
			}
		}
		if u.Priority != "" {
			it.Priority = u.Priority
		}
		f.st.Seq++
		f.grown += changeMargin
		it.Seq = f.st.Seq
		s.SyncEvent("feed.updated", strictjson.NewBuilder().String("item_id", it.ID).Uint("seq", it.Seq).Bytes())
		return ItemJSON(it), nil
	case "feed.delete":
		id, err := itemID(in.Body)
		if err != nil {
			return nil, err
		}
		it := f.find(id)
		if it == nil || it.Status == StatusDeleted {
			return nil, errNotFound
		}
		f.st.Seq++
		f.grown += changeMargin
		it.Status, it.Seq, it.Title, it.Body = StatusDeleted, f.st.Seq, "", ""
		s.SyncEvent("feed.deleted", strictjson.NewBuilder().String("item_id", it.ID).Uint("seq", it.Seq).Bytes())
		return nil, nil
	case "guide.sync":
		gs, err := ParseGuides(in.Body)
		if err != nil {
			return nil, err
		}
		var created, updated uint64
		for _, g := range gs {
			seen, ok := f.st.Guides[g.ID]
			if ok && g.Version <= seen {
				continue
			}
			if ok {
				updated++
			} else {
				created++
			}
			f.st.Guides[g.ID] = g.Version
			f.add(s, &Item{Kind: "guide", Priority: g.Priority, Ref: g.ID, Title: g.Title, Body: g.Message})
		}
		return strictjson.NewBuilder().Uint("created", created).Uint("updated", updated).Bytes(), nil
	}
	return nil, vault.NewError("unsupported_type", "")
}

func (f *Feature) find(id string) *Item {
	for _, it := range f.st.Items {
		if it.ID == id {
			return it
		}
	}
	return nil
}

func itemID(body []byte) (string, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return "", errBad
	}
	id, err := o.String("item_id")
	if err != nil || !envelope.ValidULID(id) {
		return "", errBad
	}
	return id, nil
}

// ListQuery is a parsed feed.list request.
type ListQuery struct {
	Status   string // "all" or a status
	AfterSeq uint64
	After    bool
	Limit    int
}

// ParseList parses a feed.list body strictly.
func ParseList(body []byte) (*ListQuery, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	q := &ListQuery{Status: "all", Limit: DefaultLimit}
	if st, present, err := o.OptString("status"); err != nil {
		return nil, errBad
	} else if present {
		if st != "all" && st != StatusActive && st != StatusRead && st != StatusArchived {
			return nil, errBad
		}
		q.Status = st
	}
	if a, present, err := o.OptUint("after_seq", 0, strictjson.MaxSafeInteger); err != nil {
		return nil, errBad
	} else if present {
		q.AfterSeq, q.After = a, true
	}
	if l, present, err := o.OptUint("limit", 1, MaxLimit); err != nil {
		return nil, errBad
	} else if present {
		q.Limit = int(l)
	}
	return q, nil
}

func (f *Feature) list(q *ListQuery) []byte {
	var sel []*Item
	if q.After {
		for _, it := range f.st.Items {
			if it.Seq > q.AfterSeq && (q.Status == "all" || it.Status == q.Status || it.Status == StatusDeleted) {
				sel = append(sel, it)
			}
		}
		sort.Slice(sel, func(i, j int) bool { return sel[i].Seq < sel[j].Seq })
	} else {
		for i := len(f.st.Items) - 1; i >= 0; i-- {
			it := f.st.Items[i]
			if it.Status != StatusDeleted && (q.Status == "all" || it.Status == q.Status) {
				sel = append(sel, it)
			}
		}
	}
	if len(sel) > q.Limit {
		sel = sel[:q.Limit]
	}
	arr := []byte{'['}
	for i, it := range sel {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, ItemJSON(it)...)
	}
	return strictjson.NewBuilder().Raw("items", append(arr, ']')).Uint("seq", f.st.Seq).Bytes()
}

// Update is a parsed feed.update request.
type Update struct {
	ItemID   string
	Status   string
	Priority string
}

// ParseUpdate parses a feed.update body strictly.
func ParseUpdate(body []byte) (*Update, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	u := &Update{}
	if u.ItemID, err = o.String("item_id"); err != nil || !envelope.ValidULID(u.ItemID) {
		return nil, errBad
	}
	st, sp, err := o.OptString("status")
	if err != nil || (sp && st != StatusActive && st != StatusRead && st != StatusArchived) {
		return nil, errBad
	}
	pr, pp, err := o.OptString("priority")
	if err != nil || (pp && !priorities[pr]) || (!sp && !pp) {
		return nil, errBad
	}
	u.Status, u.Priority = st, pr
	return u, nil
}

// Guide is one guide of a guide.sync request.
type Guide struct {
	ID       string
	Version  uint64
	Title    string
	Message  string
	Priority string
}

var guideIDRE = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// ParseGuides parses a guide.sync body strictly.
func ParseGuides(body []byte) ([]Guide, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	arr, err := o.Array("guides")
	if err != nil || len(arr) > MaxGuides {
		return nil, errBad
	}
	seen := map[string]bool{}
	out := make([]Guide, 0, len(arr))
	for _, raw := range arr {
		g, err := strictjson.AsObject(raw)
		if err != nil {
			return nil, errBad
		}
		var x Guide
		if x.ID, err = g.String("guide_id"); err != nil || !guideIDRE.MatchString(x.ID) || seen[x.ID] {
			return nil, errBad
		}
		seen[x.ID] = true
		if x.Version, err = g.Uint("version", 1, MaxGuideVersion); err != nil {
			return nil, errBad
		}
		if x.Title, err = g.String("title"); err != nil || x.Title == "" || len(x.Title) > MaxGuideTitle {
			return nil, errBad
		}
		if x.Message, err = g.String("message"); err != nil || len(x.Message) > MaxGuideMessage {
			return nil, errBad
		}
		x.Priority = "normal"
		if p, present, err := g.OptString("priority"); err != nil || (present && !priorities[p]) {
			return nil, errBad
		} else if present {
			x.Priority = p
		}
		out = append(out, x)
	}
	return out, nil
}

// Items returns a copy of the feed (tests, tools).
func (f *Feature) Items() []Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Item, len(f.st.Items))
	for i, it := range f.st.Items {
		out[i] = *it
	}
	return out
}
