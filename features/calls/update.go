package calls

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/vettid/vettid-vault/vault"
	"github.com/vettid/vettid-vault/vms/callwire"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/strictjson"
)

// Changing a call (VAULT-MESSAGING 0.98.0 §10.10 "Changing a call", C4,
// CALLS-PLAN V7): call.update carries a new SDP offer or answer inside an
// active form 2 call, for an ICE restart or to add or drop video. It changes
// nothing else: not the call's keys, devices or suite, and never its media
// in call.list. The vault checks it (the table of "What a vault checks
// before it relays", in that order) and relays it to the call's own device
// or the call's connection only.
const (
	// UpdateTTL: a device's accepted offer's exp is the vault's clock plus
	// 30 s.
	UpdateTTL = 30 * time.Second
	// UpdateGrace: an offer from the vault's own device stays this long past
	// its exp, only so that its answer can still be accepted.
	UpdateGrace = 5 * time.Second
	// MaxUpdateAhead: an offer's seq is at most this far above the highest.
	MaxUpdateAhead = 16
	// MaxPeerUpdateExp: a peer's offer's exp is at most this far ahead.
	MaxPeerUpdateExp = 90 * time.Second
	// UpdateRateMax offers from each side of a call in UpdateRateWindow
	// (in memory, gone at lock and unlock).
	UpdateRateMax    = 10
	UpdateRateWindow = 10 * time.Minute
	// UpdateAuditEvery: a peer vault's drops are audited once per call per
	// minute.
	UpdateAuditEvery = time.Minute
)

// The wire roles of call.update.
const (
	UpdateOffer  = "offer"
	UpdateAnswer = "answer"
)

// updateState is a call's update record, kept in the call's record so that
// an old update cannot be replayed after a restart. Never an SDP.
type updateState struct {
	// Highest is the highest seq accepted from either side (and the seq of a
	// signature-valid peer offer dropped after the signatures).
	Highest int `json:"highest,omitempty"`
	// PriorHighest is the highest before the vault's own open offer (glare).
	PriorHighest int `json:"prior_highest,omitempty"`
	// Open is the open offer, if any.
	Open *openUpdate `json:"open,omitempty"`
	// OwnLast is the seq of the vault's own device's last offer, while no
	// answer to it has been forwarded (the very late answer).
	OwnLast int `json:"own_last,omitempty"`
}

// openUpdate is the open offer: its seq, side and exp.
type openUpdate struct {
	Seq int       `json:"seq"`
	Own bool      `json:"own,omitempty"` // the vault's own device's; false: the peer's
	Exp time.Time `json:"exp"`
}

// limit is when the open offer stops being kept: exp + 5 s for an offer from
// the vault's own device (its answer may still come), exp for the peer's.
func (o *openUpdate) limit() time.Time {
	if o.Own {
		return o.Exp.Add(UpdateGrace)
	}
	return o.Exp
}

// upd is c's update record to check against: its own, or an empty one not
// yet attached to c: a refusal records nothing, and what is recorded
// attaches it.
func (c *Call) upd() *updateState {
	if c.Upd == nil {
		return &updateState{}
	}
	return c.Upd
}

// sweepUpdate clears c's open offer at its limit, at the first housekeeping
// at or after it (as the ring timer does).
func sweepUpdate(c *Call, now time.Time) {
	if c.Upd != nil && c.Upd.Open != nil && !now.Before(c.Upd.Open.limit()) {
		c.Upd.Open = nil
	}
}

// Update is a parsed call.update body: from a device it carries update_sig;
// from a peer vault the vouched signatures and, in an offer, exp.
type Update struct {
	CallID string
	Seq    int
	Role   string // UpdateOffer or UpdateAnswer
	Media  string
	SDP    string
	Sig    []byte    // update_sig, from a device
	Exp    time.Time // a peer's offer's exp
	Vouched
}

// ParseUpdate parses a call.update body strictly ("Fields"). A device's
// body has no exp. A peer's offer has exp; (chosen; not in the spec) a
// peer's answer with exp is malformed. Any other member (a share, suites,
// suite, confirm, now) is never read and never passed on.
func ParseUpdate(body []byte, fromPeer bool) (*Update, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	u := &Update{}
	if u.CallID, err = callID(o); err != nil {
		return nil, err
	}
	seq, err := o.Uint("seq", 1, callwire.MaxUpdateSeq)
	if err != nil {
		return nil, errBad
	}
	u.Seq = int(seq)
	if u.Role, err = o.String("role"); err != nil || u.Role != UpdateOffer && u.Role != UpdateAnswer {
		return nil, errBad
	}
	if u.Media, err = media(o); err != nil {
		return nil, err
	}
	if u.SDP, err = sdp(o); err != nil {
		return nil, err
	}
	_, hasExp := o["exp"]
	if !fromPeer {
		if hasExp {
			return nil, errBad // the accepting vault sets exp, not the device
		}
		if u.Sig, err = sig(o, "update_sig"); err != nil {
			return nil, err
		}
		return u, nil
	}
	if u.Vouched, err = vouched(o); err != nil {
		return nil, err
	}
	if hasExp != (u.Role == UpdateOffer) {
		return nil, errBad
	}
	if hasExp {
		e, err := o.String("exp")
		if err != nil {
			return nil, errBad
		}
		if u.Exp, err = envelope.ParseTS(e); err != nil {
			return nil, errBad
		}
	}
	return u, nil
}

// mu is the update's signed bytes, the parties from this vault's records.
func (u *Update) mu(p callwire.Parties) []byte {
	role := callwire.RoleUpdateOffer
	if u.Role == UpdateAnswer {
		role = callwire.RoleUpdateAnswer
	}
	return callwire.UpdateMessage(role, u.CallID, u.Seq, u.Media, p)
}

// wire is the update's body without its signatures: call_id, seq, role,
// media, sdp and, in an offer, exp (and toward a device now).
func (u *Update) wire(exp time.Time, now *time.Time) *strictjson.Builder {
	b := strictjson.NewBuilder().String("call_id", u.CallID).Uint("seq", uint64(u.Seq)).String("role", u.Role).
		String("media", u.Media).String("sdp", u.SDP)
	if u.Role == UpdateOffer {
		b.String("exp", envelope.FormatTS(exp))
		if now != nil {
			b.String("now", envelope.FormatTS(*now))
		}
	}
	return b
}

// updateFromDevice: the call's own device sends an offer or an answer
// (D→V, a request). Each check refuses as the table says, and nothing is
// forwarded or recorded on a refusal.
func (f *Feature) updateFromDevice(s *vault.Session, body []byte) (json.RawMessage, error) {
	o, err := strictjson.ParseObject(body)
	if err != nil {
		return nil, errBad
	}
	id, err := callID(o)
	if err != nil {
		return nil, errBad // (chosen; not in the spec) a body that names no call is malformed
	}
	now := s.Now()
	c := f.calls[id]
	// 1. The call exists, is active, and the sender is its call device;
	// another device, no such call and a call not active get the same
	// answer.
	if c == nil || c.State != StateActive || !c.live(now) || c.Device != s.From().ID {
		return nil, errNotFound
	}
	pp, ok := parties(s, c.Conn, c.Dir)
	if !ok {
		return nil, errNotFound // the call's connection is gone
	}
	// 2. Form 1 has no caller_ik and callee_ik to sign under.
	if !c.Form2 {
		return nil, errBad
	}
	// 3. The body.
	u, err := ParseUpdate(body, false)
	if err != nil {
		return nil, err
	}
	// 4. The signature: update_sig under the device's paired record, then
	// vouched (a refusal is audited drop.call_share there).
	v, err := vouch(s, u.mu(pp), u.Sig)
	if err != nil {
		return nil, err
	}
	st := c.upd()
	if u.Role == UpdateAnswer {
		// 5. An open offer of the peer has that seq, and its exp has not
		// passed: the answerer's vault is strict at exp.
		op := st.Open
		if op == nil || op.Own || op.Seq != u.Seq || !now.Before(op.Exp) {
			return nil, errBad
		}
		if err := s.SendToConnection(c.Conn, "call.update", v.add(u.wire(time.Time{}, nil)).Bytes()); err != nil {
			return nil, errConn
		}
		st.Open = nil
		return json.RawMessage(`{}`), nil
	}
	// 5. No offer is open (busy until its exp), then the seq: greater than
	// the highest and at most 16 above it. Busy comes first (chosen; not in
	// the spec): a caller whose vault accepted the callee's offer first gets
	// busy, as "Glare inside a call" says, whatever seq it chose.
	if st.Open != nil && now.Before(st.Open.Exp) {
		return nil, errBusy
	}
	if u.Seq <= st.Highest {
		return nil, &vault.HandlerError{Code: "bad_request", Body: strictjson.NewBuilder().Uint("highest", uint64(st.Highest)).Bytes()}
	}
	if u.Seq > st.Highest+MaxUpdateAhead {
		return nil, errBad
	}
	// 6. The rate cap.
	if !f.updateRateAllows(c.ID, true, now) {
		return nil, vault.LimitError("call_updates", UpdateRateMax)
	}
	exp := now.Add(UpdateTTL).UTC().Truncate(time.Millisecond)
	if err := s.SendToConnection(c.Conn, "call.update", v.add(u.wire(exp, nil)).Bytes()); err != nil {
		return nil, errConn
	}
	c.Upd = st
	st.PriorHighest, st.Highest = st.Highest, u.Seq
	st.Open = &openUpdate{Seq: u.Seq, Own: true, Exp: exp}
	st.OwnLast = u.Seq
	f.acceptedOffer(c, true, now)
	return strictjson.NewBuilder().String("exp", envelope.FormatTS(exp)).String("now", envelope.FormatTS(now)).Bytes(), nil
}

// acceptedOffer counts an accepted offer toward its side's rate cap and
// starts the call's 256 ICE count again (the restart gathers anew).
func (f *Feature) acceptedOffer(c *Call, own bool, now time.Time) {
	k := updateRateKey(c.ID, own)
	f.updRate[k] = append(f.updRate[k], now)
	c.ICE = 0
}

func updateRateKey(id string, own bool) string {
	if own {
		return id + "|own"
	}
	return id + "|peer"
}

// updateRateAllows reports whether one more offer from that side of the
// call is within the rate cap (UpdateRateMax in UpdateRateWindow).
func (f *Feature) updateRateAllows(id string, own bool, now time.Time) bool {
	k := updateRateKey(id, own)
	kept := f.updRate[k][:0]
	for _, t := range f.updRate[k] {
		if now.Sub(t) < UpdateRateWindow {
			kept = append(kept, t)
		}
	}
	f.updRate[k] = kept
	return len(kept) < UpdateRateMax
}

// forgetUpdates drops an ended call's rate counts. Its audit coalescing is
// kept until it lapses, so that a flood naming an ended call is coalesced
// too.
func (f *Feature) forgetUpdates(id string) {
	delete(f.updRate, updateRateKey(id, true))
	delete(f.updRate, updateRateKey(id, false))
}

// dropUpdate audits a peer vault's dropped update, coalesced to one audit
// of each kind (drop.call_update, drop.call_share) per call per minute
// (chosen; not in the spec: per kind, so that a signature failure is not
// hidden behind another drop). A drop that names no call of the connection
// is coalesced per connection (chosen; not in the spec), so that made-up
// call ids cannot fill the log either.
func (f *Feature) dropUpdate(s *vault.Session, kind, callID string, ofConn bool) {
	now := s.Now()
	conn := s.From().ID
	key := kind + "|call|" + callID
	if !ofConn {
		key, callID = kind+"|conn|"+conn, ""
	}
	if t, ok := f.updAudit[key]; ok && now.Sub(t) < UpdateAuditEvery && !now.Before(t) {
		return
	}
	if len(f.updAudit) >= 256 {
		for k, t := range f.updAudit {
			if now.Sub(t) >= UpdateAuditEvery || now.Before(t) {
				delete(f.updAudit, k)
			}
		}
	}
	f.updAudit[key] = now
	a := vault.Activity{Kind: kind, ConnectionID: conn, Audit: true}
	if kind == "drop.call_update" {
		a.Ref = callID // §10.9: ref = call_id
	}
	s.Record(a)
}

// updateFromPeer: the call's connection sends an offer or an answer (V↔V,
// never answered). Every failure drops it, audited as the table says.
func (f *Feature) updateFromPeer(s *vault.Session, body []byte) {
	conn := s.From().ID
	o, err := strictjson.ParseObject(body)
	if err != nil {
		f.dropUpdate(s, "drop.call_update", "", false)
		return
	}
	id, err := callID(o)
	if err != nil {
		f.dropUpdate(s, "drop.call_update", "", false)
		return
	}
	now := s.Now()
	c := f.calls[id]
	if c == nil || c.Conn != conn {
		f.dropUpdate(s, "drop.call_update", id, false)
		return
	}
	drop := func(kind string) { f.dropUpdate(s, kind, c.ID, true) }
	// 1. Active, with this connection, from the device that signed the
	// call's offer or answer (its device_ik, kept with the call). A
	// device_ik that is missing or malformed fails here too (chosen; not in
	// the spec: the check needs it before the body's).
	devIK, err := o.Base64("device_ik", ed25519.PublicKeySize)
	if c.State != StateActive || !c.live(now) || err != nil || len(c.PeerDeviceIK) != ed25519.PublicKeySize ||
		!bytes.Equal(devIK, c.PeerDeviceIK) {
		drop("drop.call_update")
		return
	}
	// 2. Form 2.
	if !c.Form2 {
		drop("drop.call_update")
		return
	}
	// 3. The body; a peer's offer has exp, not more than 90 s ahead.
	u, err := ParseUpdate(body, true)
	if err != nil || u.Role == UpdateOffer && u.Exp.Sub(now) > MaxPeerUpdateExp {
		drop("drop.call_update")
		return
	}
	// 4. The signatures: vault_sig under the connection's pinned ik,
	// device_sig under device_ik (checked equal to the kept one above).
	peer, okPeer := s.Connection(conn)
	pp, okP := parties(s, c.Conn, c.Dir)
	if !okPeer || !okP || callwire.VerifyShare(peer.IK, c.PeerDeviceIK, u.mu(pp), u.DeviceSig, u.VaultSig) != nil {
		drop("drop.call_share")
		return
	}
	st := c.upd()
	toDevice := func(exp time.Time, now *time.Time) {
		out := u.Vouched.add(u.wire(exp, now)).Base64("peer_ik", peer.IK).Bytes()
		_ = s.SendCallSignal(c.Device, "call.update", out, vault.SendOptions{})
	}
	if u.Role == UpdateAnswer {
		// 5. An open offer of this vault's device has that seq, and its exp
		// has not passed by 5 s or more (the offerer's vault).
		if op := st.Open; op != nil && op.Own && op.Seq == u.Seq && now.Before(op.limit()) {
			st.Open, st.OwnLast = nil, 0
			toDevice(time.Time{}, nil)
			return
		}
		// A very late answer: to the device's last offer, once its open offer
		// was cleared (or is past its limit), while no newer offer has been
		// accepted since (chosen; not in the spec): accepting a peer's offer
		// clears OwnLast and a new own offer replaces it; a peer offer only
		// recorded (dropped) does not count. (Chosen; not in the spec) at most
		// one answer per offer is forwarded: OwnLast is cleared by the first.
		if op := st.Open; (op == nil || op.Own && !now.Before(op.limit())) &&
			st.OwnLast != 0 && u.Seq == st.OwnLast {
			st.Open, st.OwnLast = nil, 0
			toDevice(time.Time{}, nil)
			return
		}
		drop("drop.call_update")
		return
	}
	// 5. An offer. Its seq is within 1 to 16 above the highest; while this
	// vault's own offer is open on the called side, above prior_highest
	// instead (glare: the peer's seq may equal or be below ours). Otherwise
	// it is dropped and not recorded.
	ownOpen := st.Open != nil && st.Open.Own && now.Before(st.Open.Exp)
	peerOpen := st.Open != nil && !st.Open.Own && now.Before(st.Open.Exp)
	base := st.Highest
	if ownOpen && c.Dir == DirIn {
		base = st.PriorHighest
	}
	if u.Seq <= base || u.Seq > base+MaxUpdateAhead {
		drop("drop.call_update")
		return
	}
	// One offer is open at a time: the peer's second offer while its first
	// is open fails check 5 (as busy) and is dropped with nothing recorded.
	if peerOpen {
		drop("drop.call_update")
		return
	}
	// Signature-valid and in range: its seq counts from here, whether or
	// not it is forwarded, so that a lagging side catches up.
	c.Upd = st
	st.Highest = max(st.Highest, u.Seq)
	switch {
	case ownOpen && c.Dir == DirOut:
		// Glare: the caller's offer wins; this vault placed the call.
		drop("drop.call_update")
		return
	case !now.Before(u.Exp):
		// Its exp has passed: recorded, not forwarded.
		drop("drop.call_update")
		return
	}
	// 6. The rate cap.
	if !f.updateRateAllows(c.ID, false, now) {
		drop("drop.call_update")
		return
	}
	// Accepted: the peer's exp is kept; on the called side its acceptance
	// closes this vault's own offer (and ends its grace), and a newer offer
	// has now been accepted than the device's last (no very late answer).
	st.Open, st.OwnLast = &openUpdate{Seq: u.Seq, Exp: u.Exp}, 0
	f.acceptedOffer(c, false, now)
	n := now
	toDevice(u.Exp, &n)
}
