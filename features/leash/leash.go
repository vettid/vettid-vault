// Package leash is LEASH for the member's agents (VAULT-MESSAGING
// §10.11): grants that give a paired agent one scope each, the decision
// behind the runtime's AgentPolicy hook (allow, refer to an app, refuse),
// agent.request for the catalog, retrieval and use of the items the
// agent's share rules include, initial grants at pairing, and delegations
// signed with the member's credential key. An agent's share rule (§10.12)
// is its grant of scope items.read: the items feature manages it through
// the AgentRules methods, and decides which items it includes.
//
// Ported from vettid.dev's leash_handler.go and agent_handler.go: the
// per-user "attestation key" and its JWTs published to a public table are
// replaced by delegations signed with the credential key (the member's
// own key, usable only in an unlock window) that never leave the E2E
// sessions; the agent's Connection Contract (scope tokens, approval mode)
// becomes the agent's grants, enforced by the vault; secret requests,
// use-in-enclave actions and the catalog become agent.request operations
// on the items the agent's share rules include (0.7.0; 0.6.0 used
// cataloged secrets). The HTTP action (a stub returning 501 in
// vettid.dev) is not offered: the enclave has no egress beyond the relay.
package leash

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"io"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/vettid/vettid-vault/features/itemspec"
	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/leashwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// Limits (§10.11).
const (
	MaxGrants      = 32
	MaxList        = 64
	MaxExpiry      = 365 * 24 * time.Hour
	MaxPerHour     = 3600
	MaxPerDay      = 86400
	DefaultPerHour = 60
	DefaultPerDay  = 1000
	MaxUseData     = 16384
)

// Approval modes.
const (
	Ask  = "ask"
	Auto = "auto"
)

// ScopeItems is the scope of the LEASH operations (agent.request): an
// agent's share rule (§10.11, §10.12).
const ScopeItems = leashwire.ScopeItems

// opScope maps agent.request operations to their scope.
var opScope = map[string]string{"catalog": ScopeItems, "item.get": ScopeItems, "item.use": ScopeItems, "item.run": ScopeItems,
	"item.proxy": ScopeItems}

// Delegable are the owner types a grant may give an agent (§10.11).
// connScoped are those whose body carries connection_id, which a grant's
// `connections` may restrict.
var (
	delegable = map[string]bool{"connection.list": true, "connection.get": true, "message.send": true, "message.list": true,
		"message.get": true, "message.read": true, "profile.get": true, "action.list": true, "action.invoke": true}
	connScoped = map[string]bool{"connection.get": true, "message.send": true, "message.list": true, "message.get": true,
		"message.read": true, "action.invoke": true}
)

// ValidScope reports whether s is a scope leash.grant.issue accepts (an
// items.read grant is a share rule, §10.12).
func ValidScope(s string) bool { return delegable[s] }

// AgentItems is the items feature: what an agent's share rules include
// (§10.11). Its methods are called with this feature's lock held and must
// not call back; rules are the agent's items.read grants in force.
type AgentItems interface {
	// AgentIncluding returns the ids of the rules that include the item
	// (none if one of them has no use left; 0.23.0).
	AgentIncluding(agent string, rules []itemspec.AgentRule, itemID string) []string
	// AgentAskCovers reports whether an ask rule of rules matches the item
	// now, included, pending or declined (0.100.0).
	AgentAskCovers(agent string, rules []itemspec.AgentRule, itemID string, now time.Time) bool
	AgentCatalog(agent string, rules []itemspec.AgentRule) []itemspec.AgentEntry
	AgentRead(agent string, rules []itemspec.AgentRule, itemID string, fields []string) ([]byte, bool)
	AgentFieldValue(agent string, rules []itemspec.AgentRule, itemID, fieldID string) (string, bool)
	// The ways to use a secret (0.42.0): the settings of an item the rules
	// include (nil: absent, ["use"]; ok false if none includes it), for the
	// agent's requests (an item with no use left is not included) and for
	// the member (it is), stored on every inclusion of it, and listed per
	// included item (with or without a use left).
	AgentWays(agent string, rules []itemspec.AgentRule, itemID string) (*itemspec.ItemWays, bool)
	AgentMemberWays(agent string, rules []itemspec.AgentRule, itemID string) (*itemspec.ItemWays, bool)
	AgentSetWays(agent string, rules []itemspec.AgentRule, itemID string, w *itemspec.ItemWays) bool
	AgentWaysList(agent string, rules []itemspec.AgentRule) []itemspec.AgentItemWays
}

// KeyUser gives access to the credential key during the unlock window
// (credential.Feature.UseKey, §3.5.3).
type KeyUser interface {
	UseKey(now time.Time, ttl time.Duration) (ed25519.PrivateKey, bool)
}

// Grant is one agent's grant of one scope.
type Grant struct {
	ID          string   `json:"id"`
	AgentID     string   `json:"agent_id"`
	Version     uint64   `json:"version"`
	Scope       string   `json:"scope"`
	Approval    string   `json:"approval"`
	Connections []string `json:"connections,omitempty"`
	// Rule is the share rule of an items.read grant (§10.12).
	Rule     *itemspec.Terms `json:"rule,omitempty"`
	Created  time.Time       `json:"created,omitempty"`
	PerHour  uint64          `json:"per_hour,omitempty"`
	PerDay   uint64          `json:"per_day,omitempty"`
	Expires  time.Time       `json:"expires,omitempty"`
	IssuedAt time.Time       `json:"issued_at"`
	// StatusTTL is the lifetime of the delegation's status statements.
	StatusTTL time.Duration `json:"status_ttl"`
	// A signed delegation (§10.11), if any, and the credential key's
	// signature over it (the grant object's "sig"). A stored delegation in
	// the 0.6.0 format is not served (owner decision 8 of 0.12.0); the
	// member re-issues the grant.
	Delegation    []byte `json:"delegation,omitempty"`
	DelegationSig []byte `json:"delegation_sig,omitempty"`
	// Rate windows of the requests allowed without approval.
	HourStart time.Time `json:"hour_start,omitempty"`
	HourN     uint64    `json:"hour_n,omitempty"`
	DayStart  time.Time `json:"day_start,omitempty"`
	DayN      uint64    `json:"day_n,omitempty"`
	// LimitedAt is the start of the window in which leash.rate_limited
	// was last recorded (once per window).
	LimitedAt time.Time `json:"limited_at,omitempty"`
}

type data struct {
	Grants map[string]*Grant `json:"grants"`
	// Agents is the anti-spam and audit-summary state per agent (§10.11).
	Agents map[string]*AgentState `json:"agents,omitempty"`
	// Seq is the vault's one grant-set counter (§10.11 "Grant-set
	// sequence", 0.41.0): the last number it gave out, 0 before the first.
	// It only grows, is never reset, and no number is used twice.
	Seq uint64 `json:"seq,omitempty"`
	// GrantSeq is each agent's current grant_seq: the number its set took
	// at its last change. Kept apart from Agents, which a resumption and an
	// unlink delete; an unlinked agent's entry goes with it, the counter
	// goes on.
	GrantSeq map[string]uint64 `json:"grant_seq,omitempty"`
}

// Anti-spam limits and audit summaries (§10.11).
const (
	// CooldownBase and CooldownMax: after a refusal, the agent's further
	// requests of that scope are refused unexamined for 1 s, then 2, 4,
	// ... up to 5 min after each further refusal.
	CooldownBase = time.Second
	CooldownMax  = 5 * time.Minute
	// CooldownReset: a scope's cooldown is forgotten after an hour
	// without a refusal.
	CooldownReset = time.Hour
	// MaxReferralsPerHour bounds the requests an agent can refer to the
	// member's apps per hour.
	MaxReferralsPerHour = 20
	// SuspendAfter refusals (examined or throttled) within an hour
	// suspend the agent until an app resumes it.
	SuspendAfter = 30
	// SummaryWindow is the audit summary window per agent.
	SummaryWindow = time.Hour
)

// Audit kinds that are summarised per agent and window: the first entry
// of a window is written, the rest are counted into "<kind>.summary".
const (
	KindAllowed   = "leash.allowed"
	KindRefused   = "leash.refused"
	KindThrottled = "leash.throttled" // never written singly
	KindRead      = "leash.item.read"
	KindUsed      = "leash.item.used"
	KindRun       = "leash.item.run"   // (0.42.0)
	KindProxy     = "leash.item.proxy" // (0.42.0)
)

// Cooldown is one scope's refusal backoff.
type Cooldown struct {
	Step  int       `json:"step"`
	Until time.Time `json:"until"`
	Last  time.Time `json:"last"`
}

// AgentState is an agent's anti-spam state and its open audit window.
type AgentState struct {
	Suspended bool                 `json:"suspended,omitempty"`
	Cool      map[string]*Cooldown `json:"cool,omitempty"`
	Window    time.Time            `json:"window,omitempty"`
	// Counts are this window's events per kind; Unlogged those not
	// written singly (they go into the summary).
	Counts   map[string]uint64 `json:"counts,omitempty"`
	Unlogged map[string]uint64 `json:"unlogged,omitempty"`
	// Referred counts this window's referrals; RefLimited is set once the
	// owner was told the cap was reached.
	Referred   uint64 `json:"referred,omitempty"`
	RefLimited bool   `json:"ref_limited,omitempty"`
}

// Feature implements vault.Feature, vault.AgentPolicy, vault.AgentGrantor,
// vault.DeviceRemovedObserver and vault.ConnectionRemovedObserver.
type Feature struct {
	mu    sync.Mutex
	keys  KeyUser
	items AgentItems
	d     data
	// referCounted: per agent, the grants its last referral counted
	// (memory only; ReferralNotHeld gives them back).
	referCounted map[string]referCount
	// answerFor, when set (by this package's tests only), answers in place
	// of answer, so a test can answer a value op without a cached copy
	// and see request's backstop cache {}.
	answerFor func(*vault.Session, *Request) (json.RawMessage, error)
	// gitTransfers: git transfers are on (§10.11 "Git transfers",
	// 0.101.16). Off in every build until the owner switches them on.
	gitTransfers bool
}

// SetGitTransfers switches git transfers on or off (0.101.16).
func (f *Feature) SetGitTransfers(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gitTransfers = on
}

// New returns the feature; keys is the credential feature, items the
// items feature.
func New(keys KeyUser, items AgentItems) *Feature {
	return &Feature{keys: keys, items: items, d: data{Grants: map[string]*Grant{}, Agents: map[string]*AgentState{},
		GrantSeq: map[string]uint64{}}}
}

var (
	apps   = []string{vault.KindApp}
	owners = []string{vault.KindApp, vault.KindDesktop}
	all    = []string{vault.KindApp, vault.KindDesktop, vault.KindAgent}
	agents = []string{vault.KindAgent}
)

// Name implements vault.Feature.
func (f *Feature) Name() string { return "leash" }

// Types implements vault.Feature.
func (f *Feature) Types() []vault.TypeSpec {
	return []vault.TypeSpec{
		{Type: "leash.grant.issue", Request: true, From: apps},
		{Type: "leash.grant.revoke", Request: true, From: owners},
		// leash.grant.list must stay a queued, non-volatile answer: an
		// agent's list can take a new grant_seq (seqOf), and the state
		// holding it is written before the answer goes out (§10.11).
		{Type: "leash.grant.list", Request: true, From: all},
		{Type: "leash.agent.resume", Request: true, From: apps},
		{Type: "leash.status.get", Request: true, From: agents},
		{Type: "agent.request", Request: true, From: agents, AgentPolicy: true},
		// The ways to use a secret (0.42.0, §10.11).
		{Type: "leash.item.set", Request: true, From: apps},
		{Type: "leash.item.list", Request: true, From: owners},
	}
}

// RequiredAtUnlock implements vault.Required: other features call this one
// directly, so a state of it that does not read refuses the unlock
// (VAULT-MESSAGING §3.3, 0.88.17).
func (f *Feature) RequiredAtUnlock() bool { return true }

// Load implements vault.Feature.
func (f *Feature) Load(raw json.RawMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := data{}
	if err := json.Unmarshal(raw, &d); err != nil {
		return err
	}
	if d.Grants == nil {
		d.Grants = map[string]*Grant{}
	}
	if d.Agents == nil {
		d.Agents = map[string]*AgentState{}
	}
	if d.GrantSeq == nil {
		d.GrantSeq = map[string]uint64{}
	}
	// The counter is never below a number it gave out (a damaged state
	// would otherwise hand an agent a lower one).
	for _, n := range d.GrantSeq {
		if n > d.Seq {
			d.Seq = n
		}
	}
	f.d = d
	return nil
}

// changed gives the agent's grant set the counter's next value (§10.11
// "Grant-set sequence"): called once for each change to the set, before the
// agent is told. The state carrying the new number is stored before
// anything that names it is sent (a send is queued only after the write
// that holds it, vault/outbox.go).
func (f *Feature) changed(agent string) uint64 {
	f.d.Seq++
	f.d.GrantSeq[agent] = f.d.Seq
	return f.d.Seq
}

// seqOf is the agent's current grant_seq. Every agent pairing takes one in
// AgentPaired (with or without initial grants), so a set with none yet is
// an agent of a vault that ran before 0.41.0 (or paired before this build):
// it takes the counter's next value the first time it is described, so its
// numbers start from the vault's current value, never from 0. Such a number
// is taken in a read path (leash.grant.list), which is safe only because
// that answer is queued and not volatile: the state holding it is written
// before the answer goes out (see Types).
func (f *Feature) seqOf(agent string) uint64 {
	if n := f.d.GrantSeq[agent]; n > 0 {
		return n
	}
	return f.changed(agent)
}

// Save implements vault.Feature.
func (f *Feature) Save() (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return json.Marshal(f.d)
}

var (
	errBad       = vault.NewError("bad_request", "")
	errNotFound  = vault.NewError("not_found", "")
	errForbidden = vault.NewError("forbidden", "")
	errConflict  = vault.NewError("conflict", "")
	errLocked    = vault.NewError("credential_locked", "")
	// errMoveUnfinished: a grant signed while a transfer's credential key
	// statement is held (§11.14.10), before the new phone's first unlock.
	errMoveUnfinished = vault.NewError("transfer_incomplete", "")
	errInternal       = vault.NewError("internal", "")
)

// Spec is a parsed grant specification (leash.grant.issue, or one entry of
// device.pair.approve{grants}).
type Spec struct {
	Scope       string
	Approval    string
	Connections []string
	PerHour     uint64
	PerDay      uint64
	Expires     time.Time
	StatusTTL   time.Duration
}

func idList(o strictjson.Object, name string) ([]string, error) {
	raw, present, err := o.OptArray(name)
	if err != nil {
		return nil, errBad
	}
	if !present {
		return nil, nil
	}
	if len(raw) == 0 || len(raw) > MaxList {
		return nil, errBad
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s, err := strictjson.AsString(r)
		if err != nil || !envelope.ValidULID(s) || seen[s] {
			return nil, errBad
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// ParseSpec parses a grant specification strictly (§10.11).
func ParseSpec(o strictjson.Object, now time.Time) (*Spec, error) {
	sp := &Spec{Approval: Ask}
	var err error
	if sp.Scope, err = o.String("scope"); err != nil || !ValidScope(sp.Scope) {
		return nil, errBad
	}
	if a, present, err := o.OptString("approval"); err != nil || present && a != Ask && a != Auto {
		return nil, errBad
	} else if present {
		sp.Approval = a
	}
	if sp.Connections, err = idList(o, "connections"); err != nil || sp.Connections != nil && !connScoped[sp.Scope] {
		return nil, errBad
	}
	ph, phSet, err := o.OptUint("per_hour", 1, MaxPerHour)
	if err != nil {
		return nil, errBad
	}
	pd, pdSet, err := o.OptUint("per_day", 1, MaxPerDay)
	if err != nil {
		return nil, errBad
	}
	if sp.Approval == Ask && (phSet || pdSet) {
		return nil, errBad // limits bound only what is allowed without approval
	}
	if sp.Approval == Auto {
		sp.PerHour, sp.PerDay = DefaultPerHour, DefaultPerDay
		if phSet {
			sp.PerHour = ph
		}
		if pdSet {
			sp.PerDay = pd
		}
	}
	sp.StatusTTL = leashwire.DefaultStatusTTL
	if v, present, err := o.OptUint("status_ttl", uint64(leashwire.MinStatusTTL/time.Second), uint64(leashwire.MaxStatusTTL/time.Second)); err != nil {
		return nil, errBad
	} else if present {
		sp.StatusTTL = time.Duration(v) * time.Second
	}
	if s, present, err := o.OptString("expires_at"); err != nil {
		return nil, errBad
	} else if present {
		t, err := envelope.ParseTS(s)
		if err != nil || !t.After(now) || t.Sub(now) > MaxExpiry {
			return nil, errBad
		}
		sp.Expires = t.UTC()
	}
	return sp, nil
}

// ParseInitialGrants parses device.pair.approve's grants (1–MaxGrants
// specifications).
func ParseInitialGrants(raw json.RawMessage, now time.Time) ([]*Spec, error) {
	arr, err := strictjson.AsArray(raw)
	if err != nil || len(arr) == 0 || len(arr) > MaxGrants {
		return nil, errBad
	}
	out := make([]*Spec, 0, len(arr))
	for _, r := range arr {
		o, err := strictjson.AsObject(r)
		if err != nil {
			return nil, errBad
		}
		sp, err := ParseSpec(o, now)
		if err != nil {
			return nil, err
		}
		out = append(out, sp)
	}
	return out, nil
}

// Request is a parsed agent.request body.
type Request struct {
	Op      string
	ItemID  string
	Fields  []string
	FieldID string
	Action  string
	Data    []byte
	// Run is an item.run's request (0.42.0, §10.11); FieldID is its field.
	Run *itemspec.Run
	// Proxy is an item.proxy's request (0.42.0, §10.11); FieldID is its
	// field.
	Proxy *itemspec.ProxyRequest
}

// ParseRequest parses an agent.request body strictly.
func ParseRequest(body []byte) (*Request, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	r := &Request{}
	if r.Op, err = o.String("op"); err != nil || opScope[r.Op] == "" {
		return nil, errBad
	}
	if r.Op == "catalog" {
		return r, nil
	}
	if r.ItemID, err = o.String("item_id"); err != nil || !envelope.ValidULID(r.ItemID) {
		return nil, errBad
	}
	if r.Op == "item.get" {
		arr, present, err := o.OptArray("fields")
		if err != nil || present && (len(arr) == 0 || len(arr) > itemspec.MaxFields) {
			return nil, errBad
		}
		seen := map[string]bool{}
		for _, raw := range arr {
			v, err := strictjson.AsString(raw)
			if err != nil || !itemspec.ValidFieldID(v) || seen[v] {
				return nil, errBad
			}
			seen[v] = true
			r.Fields = append(r.Fields, v)
		}
	}
	if r.Op == "item.use" {
		if r.FieldID, err = o.String("field_id"); err != nil || !itemspec.ValidFieldID(r.FieldID) {
			return nil, errBad
		}
		if r.Action, err = o.String("action"); err != nil || r.Action != "hmac-sha256" {
			return nil, errBad
		}
		if r.Data, err = o.Base64("data", -1); err != nil || len(r.Data) == 0 || len(r.Data) > MaxUseData {
			return nil, errBad
		}
	}
	if r.Op == "item.run" {
		if r.Run, err = itemspec.ParseRun(o); err != nil {
			return nil, errBad
		}
		r.FieldID = r.Run.FieldID
	}
	if r.Op == "item.proxy" {
		if r.Proxy, err = itemspec.ParseProxyRequest(o); err != nil {
			return nil, errBad
		}
		r.FieldID = r.Proxy.FieldID
	}
	return r, nil
}

// --- the policy (§6.8, §10.11) ---

// scopeOf returns the scope a request needs and the members its grants'
// restrictions apply to (item: the item an items.read request is about).
// ok is false for a type no grant can cover.
func scopeOf(typ string, body json.RawMessage) (scope, conn, item string, parsed, ok bool) {
	if typ == "agent.request" {
		r, err := ParseRequest(body)
		if err != nil {
			return "", "", "", false, true
		}
		return opScope[r.Op], "", r.ItemID, true, true
	}
	if !delegable[typ] {
		return "", "", "", true, false
	}
	if connScoped[typ] {
		if o, err := strictjson.ParseObject(body); err == nil {
			conn, _, _ = o.OptString("connection_id")
		}
	}
	return typ, conn, "", true, true
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// matches reports whether g covers a request of scope with the member
// conn (an items.read grant is narrowed to the item by matching).
func (g *Grant) matches(scope, conn string, now time.Time) bool {
	if g.Scope != scope || !g.Expires.IsZero() && !now.Before(g.Expires) {
		return false
	}
	if g.Connections != nil && (conn == "" || !contains(g.Connections, conn)) {
		return false
	}
	return true
}

// matching returns the agent's grants covering a request, sorted by id.
// For an items.read request about an item, they are the rules that
// include the item (none if one of them has no use left; since 0.23.0
// every one of them, §10.11, §10.12 Overlapping rules).
func (f *Feature) matching(agent, scope, conn, item string, now time.Time) []*Grant {
	var out []*Grant
	for _, g := range f.d.Grants {
		if g.AgentID == agent && g.matches(scope, conn, now) {
			out = append(out, g)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if scope == ScopeItems && item != "" {
		if f.items == nil {
			return nil
		}
		ids := f.items.AgentIncluding(agent, rulesOf(out), item)
		var incl []*Grant
		for _, g := range out {
			if contains(ids, g.ID) {
				incl = append(incl, g)
			}
		}
		return incl
	}
	return out
}

// askCovers reports whether an item.get, item.use, item.run or item.proxy
// is covered by an ask rule of the agent (0.100.0, owner decision of
// 2026-12-04, replacing that of 2026-10-03 for ask rules): every such use
// of the item is then referred to the member, not only its inclusion; the
// rules' per_hour and per_day count it (the referral cap bounds it). Covered means an ask rule
// among gs (those that include the item) or, decision (a), any ask rule of
// the agent in force that matches the item, its inclusion pending or
// declined: an ask rule that covers an item wins over an auto one
// (§10.12 Overlapping rules).
// judgeRun judges an agent's item.run with git transfers as they are set
// (0.101.16): off, a transfer is bad_request and every other run is judged
// as before; on, whether every run asks (an ask rule) is part of it.
func (f *Feature) judgeRun(w *itemspec.ItemWays, r *itemspec.Run, agent, scope, item string, gs []*Grant, now time.Time) itemspec.RunJudgement {
	if !f.gitTransfers {
		return itemspec.JudgeRun(w, r) // a transfer is bad_request there
	}
	return itemspec.JudgeRunGit(w, r, itemspec.GitOpts{On: true, EveryAsks: f.askCovers(agent, scope, item, gs, now)})
}

func (f *Feature) askCovers(agent, scope, item string, gs []*Grant, now time.Time) bool {
	if scope != ScopeItems || item == "" {
		return false
	}
	for _, g := range gs {
		if g.Rule != nil && g.Approval != Auto {
			return true
		}
	}
	if f.items == nil {
		return true // fail secure: no items feature to ask
	}
	return f.items.AgentAskCovers(agent, f.itemRules(agent, now), item, now)
}

// rulesOf returns the share rules of items.read grants.
func rulesOf(gs []*Grant) []itemspec.AgentRule {
	var out []itemspec.AgentRule
	for _, g := range gs {
		if g.Rule != nil {
			out = append(out, g.agentRule())
		}
	}
	return out
}

// roll starts new rate windows when they have run out.
func (g *Grant) roll(now time.Time) {
	if g.HourStart.IsZero() || now.Sub(g.HourStart) >= time.Hour {
		g.HourStart, g.HourN = now, 0
	}
	if g.DayStart.IsZero() || now.Sub(g.DayStart) >= 24*time.Hour {
		g.DayStart, g.DayN = now, 0
	}
}

// agent returns an agent's state, starting a new audit window (and
// writing the last one's summaries) when it has run out.
func (f *Feature) agent(s *vault.Session, id string) *AgentState {
	st := f.d.Agents[id]
	if st == nil {
		st = &AgentState{}
		f.d.Agents[id] = st
	}
	now := s.Now()
	if st.Window.IsZero() || now.Sub(st.Window) >= SummaryWindow {
		f.flush(s, id, st)
		st.Window = now
		st.Counts, st.Unlogged = map[string]uint64{}, map[string]uint64{}
		st.Referred, st.RefLimited = 0, false
	}
	// Each map on its own: an empty one is not stored (omitempty), so a
	// state read back after a lock has counts and no unlogged when the
	// window's only events were written singly.
	if st.Counts == nil {
		st.Counts = map[string]uint64{}
	}
	if st.Unlogged == nil {
		st.Unlogged = map[string]uint64{}
	}
	for sc, c := range st.Cool {
		if now.Sub(c.Last) >= CooldownReset {
			delete(st.Cool, sc)
		}
	}
	return st
}

// flush writes the window's summaries: "<kind>.summary" with ref = the
// number of events of that kind not written singly (§10.11).
func (f *Feature) flush(s *vault.Session, id string, st *AgentState) {
	kinds := make([]string, 0, len(st.Unlogged))
	for k, n := range st.Unlogged {
		if n > 0 {
			kinds = append(kinds, k)
		}
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		s.Record(vault.Activity{Kind: k + ".summary", DeviceID: id, Ref: strconv.FormatUint(st.Unlogged[k], 10), Audit: true})
	}
	st.Unlogged = map[string]uint64{}
}

// note counts an agent event; the first of its kind in a window is
// written singly (throttled events never are).
func (f *Feature) note(s *vault.Session, id string, st *AgentState, a vault.Activity) {
	st.Counts[a.Kind]++
	if st.Counts[a.Kind] == 1 && a.Kind != KindThrottled {
		a.DeviceID, a.Audit = id, true
		s.Record(a)
		return
	}
	st.Unlogged[a.Kind]++
}

// refusals counts this window's refusals, examined and throttled.
func (st *AgentState) refusals() uint64 { return st.Counts[KindRefused] + st.Counts[KindThrottled] }

// suspend pauses all of the agent's grants until an app resumes it.
func (f *Feature) suspend(s *vault.Session, id string, st *AgentState) {
	st.Suspended = true
	f.flush(s, id, st)
	s.Record(vault.Activity{Kind: "leash.agent.suspended", DeviceID: id, Audit: true, Feed: true, Priority: "high"})
	s.SyncEvent("leash.agent.suspended", strictjson.NewBuilder().String("agent_id", id).Bool("suspended", true).Bytes())
	f.changed(id) // suspension takes a new number (§10.11)
	f.tell(s, id)
}

// refuse records a refusal (examined or throttled), and suspends the
// agent past SuspendAfter in the window.
func (f *Feature) refuse(s *vault.Session, id string, st *AgentState, kind, scope string) vault.AgentDecision {
	f.note(s, id, st, vault.Activity{Kind: kind, Ref: scope})
	if !st.Suspended && st.refusals() >= SuspendAfter {
		f.suspend(s, id, st)
	}
	return vault.AgentDeny
}

// AgentDecision implements vault.AgentPolicy (§6.8, §10.11): suspension,
// the scope's cooldown, the grants, the rate limits and the referral cap.
// ReferralNotHeld implements vault.ReferralReturner: a referral this
// policy counted for a request the vault then did not hold (no room for
// it, VAULT-MESSAGING §7.5) is given back, so that a copy coming again
// does not use up the agent's referrals.
func (f *Feature) ReferralNotHeld(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	agent := s.From().ID
	if st := f.d.Agents[agent]; st != nil && st.Referred > 0 {
		st.Referred--
	}
	// The grants' windows it counted, too.
	if rc, ok := f.referCounted[agent]; ok && rc.inner == s.InnerID() {
		for _, g := range rc.grants {
			if g.HourN > 0 {
				g.HourN--
			}
			if g.DayN > 0 {
				g.DayN--
			}
		}
		delete(f.referCounted, agent)
	}
}

// referCount: the grants whose windows an agent's last referral counted,
// in memory, for ReferralNotHeld.
type referCount struct {
	inner  string
	grants []*Grant
}

func (f *Feature) AgentDecision(s *vault.Session, typ string, body json.RawMessage) vault.AgentDecision {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := s.Now()
	f.expire(now)
	agent := s.From().ID
	st := f.agent(s, agent)
	scope, conn, item, parsed, ok := scopeOf(typ, body)
	if st.Suspended {
		return f.refuse(s, agent, st, KindThrottled, scope)
	}
	if !parsed {
		return vault.AgentAllow // agent.request answers bad_request itself; nothing runs
	}
	if !ok {
		scope = typ
	}
	if c := st.Cool[scope]; c != nil && now.Before(c.Until) {
		return f.refuse(s, agent, st, KindThrottled, scope)
	}
	var gs []*Grant
	if ok {
		gs = f.matching(agent, scope, conn, item, now)
	}
	if len(gs) == 0 {
		coolDown(st, scope, now)
		return f.refuse(s, agent, st, KindRefused, scope)
	}
	// (0.42.0) Ways to use a secret: an item.get of an item whose settings
	// do not hold reveal is answered way_not_allowed {ways} and counted as
	// refused, with its cooldown; one that does is decided as an items.read
	// request and then always referred, flagged history (§10.11).
	//
	// An item.run is judged by the item's settings (0.42.0, 0.85.3,
	// 0.93.0): way_not_allowed, program_not_allowed, env_not_allowed and
	// cwd_not_allowed are counted as refused, with the cooldown; otherwise
	// it is decided as an items.read request and referred when the
	// settings say so (each, unbound, no pin match, a shell or an
	// interpreter) and always when it has a cwd, inputs or an output, with
	// its flags and, then, the folders entries it matched.
	//
	// An item.proxy (0.42.0) for an item whose settings do not hold proxy
	// is answered way_not_allowed, and one for a host the item does not
	// bind bad_request, each counted as refused with the cooldown;
	// otherwise it is decided as an items.read request and always
	// referred, held with a note of the header and prefix.
	reveal := false
	var proxy *proxyNote
	var run *itemspec.RunJudgement
	var runVersion uint64
	if typ == "agent.request" && scope == ScopeItems && item != "" {
		if r, err := ParseRequest(body); err == nil && r.Op == "item.get" {
			w, _ := f.items.AgentWays(agent, rulesOf(gs), item)
			if !w.Has(itemspec.WayReveal) {
				coolDown(st, scope, now)
				s.RefuseAgentWith(wayNotAllowed(w))
				return f.refuse(s, agent, st, KindRefused, scope)
			}
			reveal = true
		} else if err == nil && r.Op == "item.run" {
			w, _ := f.items.AgentWays(agent, rulesOf(gs), item)
			j := f.judgeRun(w, r.Run, agent, scope, item, gs, now)
			if j.Refusal != "" {
				coolDown(st, scope, now)
				s.RefuseAgentWith(runRefusal(j, w))
				return f.refuse(s, agent, st, KindRefused, scope)
			}
			run, runVersion = &j, w.Version
		} else if err == nil && r.Op == "item.proxy" {
			w, _ := f.items.AgentWays(agent, rulesOf(gs), item)
			j := itemspec.JudgeProxy(w, r.Proxy)
			if j.Refusal != "" {
				coolDown(st, scope, now)
				s.RefuseAgentWith(proxyRefusal(j, w))
				return f.refuse(s, agent, st, KindRefused, scope)
			}
			n := proxyNoteOf(j)
			proxy = &n
		}
	}
	refer := reveal || run != nil && run.Refer || proxy != nil || f.askCovers(agent, scope, item, gs, now)
	delete(st.Cool, scope)
	if refer && st.Referred >= MaxReferralsPerHour {
		gs = nil // past the referral cap it is throttled below: nothing counted in the windows
	} else if scope == ScopeItems && item != "" {
		// item.get and item.use (0.23.0, §10.11 decision step 2): allowed
		// only if every items.read grant whose rule includes the item is
		// within both of its windows, and counted on each (the strictest
		// applies, §10.12 Overlapping rules).
		within := true
		for _, g := range gs {
			g.roll(now)
			if g.HourN < g.PerHour && g.DayN < g.PerDay {
				continue
			}
			within = false
			window := g.HourStart
			if g.DayN >= g.PerDay {
				window = g.DayStart
			}
			if !g.LimitedAt.Equal(window) {
				g.LimitedAt = window
				s.Record(vault.Activity{Kind: "leash.rate_limited", DeviceID: agent, Ref: g.ID, Audit: true, Feed: true, Priority: "high"})
			}
		}
		if within {
			for _, g := range gs {
				g.HourN++
				g.DayN++
			}
			if refer {
				// Kept until the vault holds the request or gives the
				// referral back (ReferralNotHeld).
				if f.referCounted == nil {
					f.referCounted = map[string]referCount{}
				}
				f.referCounted[agent] = referCount{inner: s.InnerID(), grants: append([]*Grant(nil), gs...)}
			}
			if !refer {
				f.note(s, agent, st, vault.Activity{Kind: KindAllowed, Ref: gs[0].ID})
				return vault.AgentAllow
			}
		}
		gs = nil // referred
	}
	for _, g := range gs {
		// An auto grant, or an items.read grant whose rule includes the
		// item (inclusion was the member's decision, §10.11), within its
		// rate limits.
		if g.Approval != Auto && g.Scope != ScopeItems {
			continue
		}
		g.roll(now)
		if g.HourN < g.PerHour && g.DayN < g.PerDay {
			g.HourN++
			g.DayN++
			f.note(s, agent, st, vault.Activity{Kind: KindAllowed, Ref: g.ID})
			return vault.AgentAllow
		}
		window := g.HourStart
		if g.DayN >= g.PerDay {
			window = g.DayStart
		}
		if !g.LimitedAt.Equal(window) {
			g.LimitedAt = window
			s.Record(vault.Activity{Kind: "leash.rate_limited", DeviceID: agent, Ref: g.ID, Audit: true, Feed: true, Priority: "high"})
		}
	}
	if st.Referred >= MaxReferralsPerHour {
		if !st.RefLimited {
			st.RefLimited = true
			s.Record(vault.Activity{Kind: "leash.referrals_limited", DeviceID: agent, Audit: true, Feed: true, Priority: "high"})
		}
		return f.refuse(s, agent, st, KindThrottled, scope)
	}
	st.Referred++
	if reveal {
		s.FlagApproval([]string{FlagHistory})
	}
	if run != nil {
		holdRun(s, *run, runVersion)
	}
	if proxy != nil {
		s.NoteApproval(proxy.raw())
		s.ProxyApproval(*proxy.shown())
	}
	return vault.AgentAsk
}

// coolDown starts or extends a scope's refusal cooldown (§10.11): 1 s,
// then doubling after each further refusal, up to CooldownMax.
func coolDown(st *AgentState, scope string, now time.Time) {
	if st.Cool == nil {
		st.Cool = map[string]*Cooldown{}
	}
	c := st.Cool[scope]
	if c == nil {
		c = &Cooldown{}
		st.Cool[scope] = c
	}
	d := CooldownBase << min(c.Step, 16)
	if d > CooldownMax {
		d = CooldownMax
	}
	c.Step++
	c.Until, c.Last = now.Add(d), now
}

// AgentCovered implements vault.AgentCoverage: whether a grant still
// covers a referred request an app approved (no counting, §6.8).
func (f *Feature) AgentCovered(s *vault.Session, typ string, body json.RawMessage) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire(s.Now())
	agent := s.From().ID
	if st := f.d.Agents[agent]; st != nil && st.Suspended {
		return false
	}
	scope, conn, item, parsed, ok := scopeOf(typ, body)
	if !parsed {
		return true // the handler answers bad_request
	}
	return ok && len(f.matching(agent, scope, conn, item, s.Now())) > 0
}

// --- grants ---

// expire drops expired grants (they match nothing, §10.11).
func (f *Feature) expire(now time.Time) {
	for id, g := range f.d.Grants {
		if !g.Expires.IsZero() && !now.Before(g.Expires) {
			delete(f.d.Grants, id)
		}
	}
}

func (f *Feature) count(agent string) int {
	n := 0
	for _, g := range f.d.Grants {
		if g.AgentID == agent {
			n++
		}
	}
	return n
}

func strList(l []string) []byte {
	out := []byte{'['}
	for i, s := range l {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, strictjson.MarshalString(s)...)
	}
	return append(out, ']')
}

// JSON is a grant's wire form (§10.11).
func (g *Grant) JSON() []byte {
	b := strictjson.NewBuilder().String("grant_id", g.ID).String("agent_id", g.AgentID).Uint("version", g.Version).
		String("scope", g.Scope).String("approval", g.Approval)
	if g.Connections != nil {
		b.Raw("connections", strList(g.Connections))
	}
	if g.Rule != nil {
		b.Raw("tags", strList(g.Rule.Tags)).String("match", g.Rule.Match).String("access", g.Rule.Access)
		if g.Rule.Uses > 0 {
			b.Uint("uses", g.Rule.Uses)
		}
	}
	if g.PerHour > 0 {
		b.Uint("per_hour", g.PerHour).Uint("per_day", g.PerDay)
	}
	if !g.Expires.IsZero() {
		b.String("expires_at", envelope.FormatTS(g.Expires))
	}
	b.Uint("status_ttl", uint64(g.StatusTTL/time.Second)).String("issued_at", envelope.FormatTS(g.IssuedAt))
	if g.served() {
		b.Base64("delegation", g.Delegation).Base64("sig", g.DelegationSig)
	}
	return b.Bytes()
}

// served reports whether g's delegation is served: one in the 0.12.0
// format (owner decision 8: a stored 0.6.0 delegation is not served and
// gets no status statement; the member re-issues the grant).
func (g *Grant) served() bool {
	if g.Delegation == nil {
		return false
	}
	_, err := leashwire.ParseCanonical(g.Delegation)
	return err == nil
}

// statusJSON adds a fresh status statement for g (§10.11): only for a
// grant in force for an agent that is not suspended.
func (f *Feature) status(s *vault.Session, g *Grant) (stmt, sig []byte, chain []json.RawMessage, err error) {
	if st := f.d.Agents[g.AgentID]; st != nil && st.Suspended {
		return nil, nil, nil, errForbidden
	}
	if s.OwnerHeld() {
		// A held vault issues and renews no status statement: agents are
		// paused from the deadline (§3.6.3, §10.11).
		return nil, nil, nil, errOwnerCheck
	}
	if !g.Expires.IsZero() && !s.Now().Before(g.Expires) || !g.served() {
		return nil, nil, nil, errNotFound
	}
	d, err := leashwire.ParseCanonical(g.Delegation)
	if err != nil {
		return nil, nil, nil, errInternal
	}
	chain, ok := s.RotationsFrom(d.StatusIssuer)
	if !ok || len(chain) > leashwire.MaxRotations {
		return nil, nil, nil, errInternal
	}
	st, err := leashwire.NewStatus(g.Delegation, s.Now())
	if err != nil {
		return nil, nil, nil, errNotFound
	}
	stmt = st.Marshal()
	if sig, err = s.SignLeashStatus(stmt); err != nil {
		return nil, nil, nil, errInternal
	}
	return stmt, sig, chain, nil
}

func statusMembers(b *strictjson.Builder, stmt, sig []byte, chain []json.RawMessage) {
	b.Base64("status", stmt).Base64("status_sig", sig)
	if len(chain) > 0 {
		arr := []byte{'['}
		for i, r := range chain {
			if i > 0 {
				arr = append(arr, ',')
			}
			arr = append(arr, r...)
		}
		b.Raw("rotations", append(arr, ']'))
	}
}

// grantWithStatus is g's JSON with a fresh status statement, if one can be
// issued.
func (f *Feature) grantWithStatus(s *vault.Session, g *Grant) []byte {
	raw := g.JSON()
	stmt, sig, chain, err := f.status(s, g)
	if err != nil {
		return raw
	}
	b := strictjson.NewBuilder()
	statusMembers(b, stmt, sig, chain)
	extra := b.Bytes()
	return append(append(raw[:len(raw)-1], ','), extra[1:]...)
}

// agentList is an agent's own grants, each with a fresh status statement,
// and the set's grant_seq (§10.11, 0.41.0): the body of the agent's
// leash.grant.list answer and of every leash.grant.updated. Fresh
// statements are not a change: describing the same set again keeps its
// number.
func (f *Feature) agentList(s *vault.Session, agent string) []byte {
	var gs []*Grant
	for _, g := range f.d.Grants {
		if g.AgentID == agent {
			gs = append(gs, g)
		}
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].ID < gs[j].ID })
	arr := []byte{'['}
	for i, g := range gs {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, f.grantWithStatus(s, g)...)
	}
	st := f.d.Agents[agent]
	return strictjson.NewBuilder().Raw("grants", append(arr, ']')).Bool("suspended", st != nil && st.Suspended).
		Uint("grant_seq", f.seqOf(agent)).Bytes()
}

func (f *Feature) listJSON(agent string) []byte {
	var gs []*Grant
	for _, g := range f.d.Grants {
		if agent == "" || g.AgentID == agent {
			gs = append(gs, g)
		}
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].ID < gs[j].ID })
	arr := []byte{'['}
	for i, g := range gs {
		if i > 0 {
			arr = append(arr, ',')
		}
		arr = append(arr, g.JSON()...)
	}
	b := strictjson.NewBuilder().Raw("grants", append(arr, ']'))
	if agent != "" {
		st := f.d.Agents[agent]
		return b.Bool("suspended", st != nil && st.Suspended).Bytes()
	}
	var sus []string
	for id, st := range f.d.Agents {
		if st.Suspended {
			sus = append(sus, id)
		}
	}
	sort.Strings(sus)
	if sus == nil {
		sus = []string{}
	}
	return b.Raw("suspended", strList(sus)).Bytes()
}

var errOwnerCheck = vault.NewError("owner_check_required", "")

// OwnerHoldStarted implements vault.OwnerHoldObserver.
func (f *Feature) OwnerHoldStarted(*vault.Session) {}

// OwnerHoldEnded implements vault.OwnerHoldObserver: after a check, agents
// with a session receive leash.grant.updated with fresh status statements
// (§3.6.3, §10.11). Agents whose set has a number are told too, even with
// no grant left: an update dropped during the hold (a revocation of the
// agent's last grant) is not queued, so this is how the agent learns its
// set is now empty, with the higher number (§10.11).
func (f *Feature) OwnerHoldEnded(s *vault.Session) {
	f.mu.Lock()
	defer f.mu.Unlock()
	seen := map[string]bool{}
	var agents []string
	for _, g := range f.sorted() {
		if !seen[g.AgentID] {
			seen[g.AgentID] = true
			agents = append(agents, g.AgentID)
		}
	}
	for id := range f.d.GrantSeq {
		if !seen[id] {
			seen[id] = true
			agents = append(agents, id)
		}
	}
	sort.Strings(agents)
	for _, id := range agents {
		f.tell(s, id) // only within its access session (§6.8)
	}
}

// tell sends the agent its grants (within its access session, §6.8).
func (f *Feature) tell(s *vault.Session, agent string) {
	_ = s.Send(agent, "leash.grant.updated", f.agentList(s, agent), vault.SendOptions{})
}

func syncChanged(s *vault.Session, g *Grant) {
	s.SyncEvent("leash.grant.changed", strictjson.NewBuilder().String("grant_id", g.ID).String("agent_id", g.AgentID).
		Uint("version", g.Version).Bytes())
}

func syncRevoked(s *vault.Session, g *Grant) {
	s.SyncEvent("leash.grant.revoked", strictjson.NewBuilder().String("grant_id", g.ID).String("agent_id", g.AgentID).Bytes())
}

func (sp *Spec) apply(g *Grant) {
	g.Scope, g.Approval, g.Connections, g.Rule = sp.Scope, sp.Approval, sp.Connections, nil
	g.PerHour, g.PerDay, g.Expires, g.StatusTTL = sp.PerHour, sp.PerDay, sp.Expires, sp.StatusTTL
	g.Delegation, g.DelegationSig = nil, nil
	g.HourStart, g.HourN, g.DayStart, g.DayN, g.LimitedAt = time.Time{}, 0, time.Time{}, 0, time.Time{}
}

// issue handles leash.grant.issue.
func (f *Feature) issue(s *vault.Session, body []byte) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	now := s.Now().UTC().Truncate(time.Millisecond)
	agentID, err := o.String("agent_id")
	if err != nil || agentID == "" {
		return nil, errBad
	}
	sp, err := ParseSpec(o, now)
	if err != nil {
		return nil, err
	}
	gid, hasID, err := o.OptString("grant_id")
	if err != nil || hasID && !envelope.ValidULID(gid) {
		return nil, errBad
	}
	ver, hasVer, err := o.OptUint("version", 1, strictjson.MaxSafeInteger)
	if err != nil || hasID != hasVer {
		return nil, errBad
	}
	agent, ok := s.PairedDevice(agentID)
	if !ok || agent.Kind != vault.KindAgent {
		return nil, errNotFound
	}
	var g *Grant
	if hasID {
		cur := f.d.Grants[gid]
		if cur == nil || cur.AgentID != agentID || cur.Scope == ScopeItems {
			return nil, errNotFound // an items.read grant is replaced as a share rule
		}
		if cur.Version != ver {
			return nil, errConflict
		}
		c := *cur
		g = &c
	} else {
		if f.count(agentID) >= MaxGrants {
			return nil, vault.LimitError("agent_grants", MaxGrants)
		}
		g = &Grant{ID: s.NewID(), AgentID: agentID}
	}
	sp.apply(g)
	g.Version++
	g.IssuedAt = now
	if err := f.sign(s, g, agent.IK); err != nil {
		return nil, err // every grant is a signed delegation (§10.11)
	}
	f.d.Grants[g.ID] = g
	if st := f.d.Agents[agentID]; st != nil {
		delete(st.Cool, g.Scope) // the member just gave this scope: no backoff on it
	}
	kind := "leash.grant.issued"
	if hasID {
		kind = "leash.grant.updated"
	}
	s.Record(vault.Activity{Kind: kind, DeviceID: agentID, Ref: g.ID, Audit: true})
	syncChanged(s, g)
	f.changed(agentID) // a grant issued or replaced
	f.tell(s, agentID)
	return g.JSON(), nil
}

// sign makes the grant's delegation with the credential key, which the
// unlock window holds (§10.11).
func (f *Feature) sign(s *vault.Session, g *Grant, agentIK []byte) error {
	if s.KeyRotationHeld() {
		// The delegation's iss would be the new credential key, which no
		// connection can follow before the held statement goes out at the
		// new phone's first unlock from storage (§11.14.10).
		return errMoveUnfinished
	}
	if f.keys == nil {
		return errLocked
	}
	key, ok := f.keys.UseKey(s.Now(), s.Settings().UnlockTTL())
	if !ok {
		return errLocked
	}
	iat := s.Now().UTC().Truncate(time.Second)
	nonce, err := leashwire.NewNonce() // new for each signature, a replacement's included
	if err != nil {
		return errInternal
	}
	stmt := delegationOf(g, key.Public().(ed25519.PublicKey), agentIK, s.IdentityKey(), nonce, iat).Marshal()
	sig, err := leashwire.Sign(key, stmt)
	if err != nil {
		return errInternal
	}
	g.Delegation, g.DelegationSig = stmt, sig
	return nil
}

// delegationOf is the delegation statement for g's fields (§10.11), with
// the values fixed when it is signed: the credential key iss, the agent's
// ik sub, the vault's ik as status issuer, the nonce and iat (whole
// seconds). sign makes it; matchesDelegation rebuilds it to compare.
func delegationOf(g *Grant, iss, sub, statusIssuer ed25519.PublicKey, nonce []byte, iat time.Time) *leashwire.Delegation {
	var exp time.Time // LEASH §3.2: the contract's expiry, if any
	if !g.Expires.IsZero() {
		exp = g.Expires.Truncate(time.Second)
		if !exp.After(iat) {
			exp = iat.Add(time.Second)
		}
	}
	d := &leashwire.Delegation{Iss: iss, Sub: sub, StatusIssuer: statusIssuer,
		GrantID: g.ID, Version: g.Version, Approval: g.Approval, Scope: leashwire.Scope{Op: g.Scope, Connections: g.Connections},
		StatusTTL: g.StatusTTL, Nonce: nonce, IssuedAt: iat, Expires: exp}
	if g.Rule != nil {
		d.Scope.Tags, d.Scope.Match, d.Scope.Access, d.Scope.Uses = g.Rule.Tags, g.Rule.Match, g.Rule.Access, g.Rule.Uses
	}
	if g.PerHour > 0 { // every auto and items.read grant (§10.11)
		d.Limits = &leashwire.Limits{PerHour: g.PerHour, PerDay: g.PerDay}
	}
	return d
}

// matchesDelegation reports whether g's stored fields are the ones its
// delegation signed, for the agent with identity key agentIK: the
// delegation is in canonical form, and rebuilding it from g with its own
// iss, status issuer, nonce and iat, and agentIK as sub, gives the same
// bytes. So a stored copy that lost a field (its connections, a limit,
// its expiry), or a delegation whose sub is not the pairing agent's ik,
// does not match (§10.11 "Initial grants at pairing", 0.88.5). The
// signature itself is not checked: the vault made it, and both are
// sealed with the pending pairing.
func matchesDelegation(g *Grant, agentIK []byte) bool {
	d, err := leashwire.ParseCanonical(g.Delegation)
	if err != nil {
		return false
	}
	// The rebuild alone would let two stored values pass: an expiry within
	// the signing second (sign moves exp to iat+1s), and a per_day without
	// limits (limits follow per_hour). The spec compares them directly: the
	// stored expires_at, rounded down to whole seconds, is exp; with no
	// limits, both rates are 0.
	if !g.Expires.Truncate(time.Second).Equal(d.Expires) || d.Limits == nil && (g.PerHour != 0 || g.PerDay != 0) {
		return false
	}
	// Stored values the delegation's form cannot carry: a share rule (an
	// initial grant is never items.read), a scope this build does not
	// delegate, a status_ttl with a fraction of a second, and an empty
	// (rather than absent) connection list.
	if g.Rule != nil || !delegable[g.Scope] || g.Scope == ScopeItems || g.StatusTTL%time.Second != 0 ||
		g.Connections != nil && len(g.Connections) == 0 {
		return false
	}
	want := delegationOf(g, d.Iss, agentIK, d.StatusIssuer, d.Nonce, d.IssuedAt).Marshal()
	return bytes.Equal(want, g.Delegation)
}

func grantID(body []byte) (string, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return "", errBad
	}
	id, err := o.String("grant_id")
	if err != nil || !envelope.ValidULID(id) {
		return "", errBad
	}
	return id, nil
}

// revoke deletes a grant and tells everyone concerned. With notifyAgent,
// the agent's set takes a new number and the agent is told; without it,
// the caller does both (once per agent) or, for an unlinked agent, ends the
// set.
func (f *Feature) revoke(s *vault.Session, g *Grant, notifyAgent bool) {
	delete(f.d.Grants, g.ID)
	s.Record(vault.Activity{Kind: "leash.grant.revoked", DeviceID: g.AgentID, Ref: g.ID, Audit: true})
	syncRevoked(s, g)
	if notifyAgent {
		f.changed(g.AgentID)
		f.tell(s, g.AgentID)
	}
}

// Handle implements vault.Handler.
func (f *Feature) Handle(_ context.Context, s *vault.Session, in *envelope.Inner) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire(s.Now())
	switch in.Type {
	case "leash.grant.issue":
		return f.issue(s, in.Body)
	case "leash.grant.revoke":
		id, err := grantID(in.Body)
		if err != nil {
			return nil, err
		}
		g := f.d.Grants[id]
		if g == nil {
			return nil, errNotFound
		}
		f.revoke(s, g, true)
		return nil, nil
	case "leash.grant.list":
		o, err := strictjson.ParseObject(in.Body)
		if err != nil {
			return nil, errBad
		}
		if s.From().Kind == vault.KindAgent {
			return f.agentList(s, s.From().ID), nil // its own grants only, with status statements
		}
		agent, _, err := o.OptString("agent_id")
		if err != nil {
			return nil, errBad
		}
		return f.listJSON(agent), nil
	case "agent.request":
		return f.request(s, in.Body)
	case "leash.item.set":
		return f.itemSet(s, in.Body)
	case "leash.item.list":
		return f.itemList(s, in.Body)
	case "leash.status.get":
		// A fresh status statement for one of the agent's own grants
		// (§10.11): none for a revoked, expired or suspended one.
		id, err := grantID(in.Body)
		if err != nil {
			return nil, err
		}
		g := f.d.Grants[id]
		if g == nil || g.AgentID != s.From().ID {
			return nil, errNotFound
		}
		stmt, sig, chain, err := f.status(s, g)
		if err != nil {
			return nil, err
		}
		b := strictjson.NewBuilder().String("grant_id", g.ID)
		statusMembers(b, stmt, sig, chain)
		return b.Bytes(), nil
	case "leash.agent.resume":
		o, err := strictjson.ParseObject(in.Body)
		if err != nil {
			return nil, errBad
		}
		id, err := o.String("agent_id")
		if err != nil || id == "" {
			return nil, errBad
		}
		st := f.d.Agents[id]
		if st == nil || !st.Suspended {
			return nil, errNotFound
		}
		f.flush(s, id, st)
		delete(f.d.Agents, id) // a fresh start: no cooldowns, counts or window
		s.Record(vault.Activity{Kind: "leash.agent.resumed", DeviceID: id, Audit: true})
		s.SyncEvent("leash.agent.suspended", strictjson.NewBuilder().String("agent_id", id).Bool("suspended", false).Bytes())
		f.changed(id) // resumption takes a new number; it never resets it (§10.11)
		f.tell(s, id)
		return nil, nil
	}
	return nil, vault.NewError("unsupported_type", "")
}

// request handles agent.request (§10.11). The policy already decided; the
// grants are checked again (a referred request runs only while covered).
func (f *Feature) request(s *vault.Session, body []byte) (json.RawMessage, error) {
	r, err := ParseRequest(body)
	if err != nil {
		return nil, err
	}
	answerFor := f.answer
	if f.answerFor != nil {
		answerFor = f.answerFor
	}
	answer, err := answerFor(s, r)
	if err == nil {
		cacheNoValue(s, r.Op) // TestCacheNoValueThroughHandle
	}
	return answer, err
}

// cacheNoValue: an op whose answer carries a secret value is never cached
// with it (#14595), and (0.97.0 §8.2 "Sent once from memory") never
// written to the stored outbox: the answer is deposited once from memory
// and its body wiped once sealed. Each handler sets its copy without the
// value; one that did not is cached as {"withheld":true} rather than as
// the answer.
func cacheNoValue(s *vault.Session, op string) {
	if !valueOps[op] {
		return
	}
	cached := s.CachedResponseBody()
	if cached == nil {
		cached = withheldOnly()
	}
	s.CacheResponseAsSentOnce(cached)
}

// valueOps are the ops whose answers carry a secret value (§8.2 Exception).
var valueOps = map[string]bool{"item.get": true, "item.run": true, "item.proxy": true}

// answer answers a parsed agent.request (request).
func (f *Feature) answer(s *vault.Session, r *Request) (json.RawMessage, error) {
	agent := s.From().ID
	gs := f.matching(agent, opScope[r.Op], "", r.ItemID, s.Now())
	if len(gs) == 0 || f.items == nil {
		return nil, errForbidden
	}
	rules := rulesOf(gs)
	// (0.100.0) Checked again for item.use and item.run, fail secure: a use
	// of an item an ask rule covers runs only from the member's approval
	// (§10.11). For item.run it comes before the run's own refusals, which
	// the decision already gave; item.proxy checks approval itself.
	unapprovedAsk := func() bool { return !s.Approved() && f.askCovers(agent, ScopeItems, r.ItemID, gs, s.Now()) }
	switch r.Op {
	case "catalog":
		arr := []byte{'['}
		for i, e := range f.items.AgentCatalog(agent, rules) {
			if i > 0 {
				arr = append(arr, ',')
			}
			arr = append(arr, catalogEntry(e)...)
		}
		return strictjson.NewBuilder().Raw("items", append(arr, ']')).Bytes(), nil
	case "item.get":
		// (0.42.0) Checked again here: the settings may have changed while
		// the request waited for the app (§10.11). Not counted again.
		if w, _ := f.items.AgentWays(agent, rules, r.ItemID); !w.Has(itemspec.WayReveal) {
			return nil, wayNotAllowed(w)
		}
		content, ok := f.items.AgentRead(agent, rules, r.ItemID, r.Fields)
		if !ok {
			return nil, errNotFound
		}
		f.note(s, agent, f.agent(s, agent), vault.Activity{Kind: KindRead, Ref: r.ItemID, Feed: true})
		answer := agentContent(content)
		suite.Wipe(content)                  // the item's values: answer is a copy of its own
		s.CacheResponseAs(getCached(answer)) // no value in the response cache (#14595)
		return answer, nil
	case "item.run":
		if unapprovedAsk() {
			return nil, errForbidden
		}
		return f.itemRun(s, agent, gs, rules, r)
	case "item.proxy":
		return f.itemProxy(s, agent, rules, r)
	case "item.use":
		if unapprovedAsk() {
			return nil, errForbidden
		}
		value, ok := f.items.AgentFieldValue(agent, rules, r.ItemID, r.FieldID)
		if !ok {
			return nil, errNotFound
		}
		mac := hmac.New(sha256.New, []byte(value))
		mac.Write(r.Data)
		f.note(s, agent, f.agent(s, agent), vault.Activity{Kind: KindUsed, Ref: r.ItemID})
		return strictjson.NewBuilder().String("item_id", r.ItemID).String("field_id", r.FieldID).String("action", r.Action).
			Base64("result", mac.Sum(nil)).Bytes(), nil
	}
	return nil, errBad
}

// agentContent is an item's content as item.get returns it to an agent
// (§10.11): the shared content without its version.
func agentContent(content []byte) []byte {
	o, err := strictjson.ParseObject(content)
	if err != nil {
		return append([]byte(nil), content...) // a copy: the caller wipes content
	}
	b := strictjson.NewBuilder()
	for _, k := range []string{"item_id", "name", "category", "fields", "notes"} {
		if v, ok := o[k]; ok {
			b.Raw(k, v)
		}
	}
	return b.Bytes()
}

// --- hooks ---

// PrepareAgentGrants implements vault.AgentGrantor: the initial grants
// are parsed and signed at the pairing approval, within the unlock window
// (credential_locked otherwise), for the agent's identity key.
func (f *Feature) PrepareAgentGrants(s *vault.Session, agentIK []byte, raw json.RawMessage) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := s.Now().UTC().Truncate(time.Millisecond)
	specs, err := ParseInitialGrants(raw, now)
	if err != nil {
		return nil, err
	}
	if len(agentIK) != ed25519.PublicKeySize {
		return nil, errBad
	}
	gs := make([]*Grant, 0, len(specs))
	for _, sp := range specs {
		g := &Grant{ID: s.NewID(), Version: 1, IssuedAt: now}
		sp.apply(g)
		if err := f.sign(s, g, agentIK); err != nil {
			return nil, err
		}
		gs = append(gs, g)
	}
	return json.Marshal(gs)
}

// AgentPaired implements vault.AgentGrantor: the signed initial grants
// take effect with the pairing (§6.7). The vault core calls it for every
// agent pairing; with no initial grants (prepared empty) the set the
// pairing completes with is the empty one, and it still takes its
// grant_seq (§10.11).
//
// §10.11 "Initial grants at pairing" (0.88.5): if the prepared set does
// not decode (today the approval and the completion run in one call, so
// this is defence in depth against damaged state), none of it is
// installed, not even what decoded before the error, and one
// leash.grant.dropped is recorded with ref damaged. Otherwise each grant
// is installed unless dropReason gives a reason, which is recorded as
// leash.grant.dropped. The pairing
// completes either way, with what was installed (possibly nothing): that
// set takes its grant_seq and the agent is told, so its view matches the
// vault's.
func (f *Feature) AgentPaired(s *vault.Session, agentID string, agentIK []byte, prepared json.RawMessage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	gs, ok := decodePairGrants(prepared)
	if !ok {
		f.dropped(s, agentID, DropDamaged)
	}
	now := s.Now()
	for _, g := range gs {
		if reason := f.dropReason(g, agentID, agentIK, now); reason != "" {
			f.dropped(s, agentID, reason)
			continue
		}
		g.AgentID = agentID
		f.d.Grants[g.ID] = g
		s.Record(vault.Activity{Kind: "leash.grant.issued", DeviceID: agentID, Ref: g.ID, Audit: true})
		syncChanged(s, g)
	}
	f.changed(agentID) // the set the pairing completes with
	f.tell(s, agentID)
}

// The reasons an approved initial grant is not installed at pairing, the
// ref of its leash.grant.dropped (§10.9, §10.11 "Initial grants at
// pairing", 0.88.5). They are fixed values; a new one is a spec change.
const (
	DropDamaged  = "damaged"  // the set does not decode, or a grant has no id or no signed delegation
	DropMismatch = "mismatch" // the grant differs from the delegation the member signed for it
	DropExpired  = "expired"  // its expires_at has passed
	DropIDTaken  = "id_taken" // its id is in use (another grant, or an earlier one of the set)
	DropCap      = "cap"      // the agent already has MaxGrants grants
)

// decodePairGrants decodes the sealed PairGrants strictly: an unknown
// field, trailing data or null (PrepareAgentGrants makes 1–MaxGrants
// grants) is damage, like a wrong type. Empty is the empty set: a pairing
// without initial grants.
func decodePairGrants(prepared json.RawMessage) ([]*Grant, bool) {
	if len(prepared) == 0 {
		return nil, true
	}
	dec := json.NewDecoder(bytes.NewReader(prepared))
	dec.DisallowUnknownFields()
	var gs []*Grant
	if dec.Decode(&gs) != nil || gs == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return gs, true
}

// dropReason is why initial grant g is not installed for the agent, or ""
// to install it: the first that applies, in the spec's order.
func (f *Feature) dropReason(g *Grant, agentID string, agentIK []byte, now time.Time) string {
	switch {
	case g == nil || g.ID == "" || len(g.Delegation) == 0 || len(g.DelegationSig) == 0:
		return DropDamaged
	case !matchesDelegation(g, agentIK):
		return DropMismatch
	case !g.Expires.IsZero() && !now.Before(g.Expires):
		return DropExpired
	}
	if _, taken := f.d.Grants[g.ID]; taken {
		return DropIDTaken // never replace another grant
	}
	if f.count(agentID) >= MaxGrants {
		return DropCap
	}
	return ""
}

// dropped records an initial grant the pairing did not install (§10.9).
func (f *Feature) dropped(s *vault.Session, agentID, reason string) {
	s.Record(vault.Activity{Kind: "leash.grant.dropped", DeviceID: agentID, Ref: reason, Audit: true})
}

// DeviceRemoved implements vault.DeviceRemovedObserver: unlinking an
// agent revokes all of its grants (§7.4); its open summaries are written.
func (f *Feature) DeviceRemoved(s *vault.Session, deviceID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st := f.d.Agents[deviceID]; st != nil {
		f.flush(s, deviceID, st)
		delete(f.d.Agents, deviceID)
	}
	for _, g := range f.sorted() {
		if g.AgentID == deviceID {
			f.revoke(s, g, false)
		}
	}
	// Unlinking ends the set; the counter goes on, so a re-paired agent (a
	// new device, §6.7) starts from the vault's current value (§10.11).
	delete(f.d.GrantSeq, deviceID)
}

// ConnectionRemoved implements vault.ConnectionRemovedObserver: every
// grant that names the connection is revoked, since its signed delegation
// names it and cannot be re-signed without the member (§10.11).
func (f *Feature) ConnectionRemoved(s *vault.Session, conn string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	touched := map[string]bool{}
	for _, g := range f.sorted() {
		if contains(g.Connections, conn) {
			touched[g.AgentID] = true
			f.revoke(s, g, false)
		}
	}
	for _, agent := range sortedKeys(touched) {
		f.changed(agent) // grants revoked with their connection
		f.tell(s, agent)
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (f *Feature) sorted() []*Grant {
	out := make([]*Grant, 0, len(f.d.Grants))
	for _, g := range f.d.Grants {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Grants returns a copy of every grant (tests and tools).
func (f *Feature) Grants() []Grant {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Grant
	for _, g := range f.sorted() {
		out = append(out, *g)
	}
	return out
}

// --- agent share rules (items.read, §10.11, §10.12) ---

// agentRule returns an items.read grant as its share rule.
func (g *Grant) agentRule() itemspec.AgentRule {
	r := itemspec.AgentRule{ID: g.ID, Version: g.Version, AgentID: g.AgentID, PerHour: g.PerHour, PerDay: g.PerDay,
		StatusTTL: g.StatusTTL, Created: g.Created, Updated: g.IssuedAt}
	if g.served() {
		r.Delegation, r.DelegationSig = g.Delegation, g.DelegationSig
	}
	if g.Rule != nil {
		r.Terms = *g.Rule
		r.Terms.Tags = append([]string(nil), g.Rule.Tags...)
	}
	return r
}

// AgentRules implements items.AgentRules: the agents' share rules in
// force, sorted by id.
func (f *Feature) AgentRules(now time.Time) []itemspec.AgentRule {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expire(now)
	var out []itemspec.AgentRule
	for _, g := range f.sorted() {
		if g.Scope == ScopeItems && g.Rule != nil {
			out = append(out, g.agentRule())
		}
	}
	return out
}

// SetAgentRule implements items.AgentRules: an agent's share rule is a
// grant of scope items.read, created (Version 0) or replaced, signed with
// the credential key within the unlock window (credential_locked
// otherwise), and sent to the agent.
func (f *Feature) SetAgentRule(s *vault.Session, r *itemspec.AgentRule) (*itemspec.AgentRule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := s.Now().UTC().Truncate(time.Millisecond)
	f.expire(now)
	agent, ok := s.PairedDevice(r.AgentID)
	if !ok || agent.Kind != vault.KindAgent || !envelope.ValidULID(r.ID) {
		return nil, errNotFound
	}
	var g *Grant
	if r.Version == 0 {
		if f.d.Grants[r.ID] != nil {
			return nil, errBad
		}
		if f.count(r.AgentID) >= MaxGrants {
			return nil, vault.LimitError("agent_grants", MaxGrants)
		}
		g = &Grant{ID: r.ID, AgentID: r.AgentID, Created: now}
	} else {
		cur := f.d.Grants[r.ID]
		if cur == nil || cur.AgentID != r.AgentID || cur.Scope != ScopeItems {
			return nil, errNotFound
		}
		if cur.Version != r.Version {
			return nil, errConflict
		}
		c := *cur
		g = &c
	}
	terms := r.Terms
	terms.Tags = append([]string(nil), r.Terms.Tags...)
	g.Scope, g.Approval, g.Connections, g.Rule = ScopeItems, terms.Mode, nil, &terms
	g.PerHour, g.PerDay, g.Expires, g.StatusTTL = r.PerHour, r.PerDay, terms.Expires, r.StatusTTL
	g.Delegation, g.DelegationSig = nil, nil
	g.HourStart, g.HourN, g.DayStart, g.DayN, g.LimitedAt = time.Time{}, 0, time.Time{}, 0, time.Time{}
	g.Version++
	g.IssuedAt = now
	if err := f.sign(s, g, agent.IK); err != nil {
		return nil, err
	}
	f.d.Grants[g.ID] = g
	if st := f.d.Agents[r.AgentID]; st != nil {
		delete(st.Cool, ScopeItems)
	}
	kind := "leash.grant.issued"
	if g.Version > 1 {
		kind = "leash.grant.updated"
	}
	s.Record(vault.Activity{Kind: kind, DeviceID: r.AgentID, Ref: g.ID, Audit: true})
	syncChanged(s, g)
	f.changed(r.AgentID) // an agent share rule set (§10.12)
	f.tell(s, r.AgentID)
	out := g.agentRule()
	return &out, nil
}

// DeleteAgentRule implements items.AgentRules: the rule's grant is
// revoked and the agent told.
func (f *Feature) DeleteAgentRule(s *vault.Session, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.d.Grants[id]
	if g == nil || g.Scope != ScopeItems {
		return false
	}
	f.revoke(s, g, true)
	return true
}
