package vault

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/vettid/vettid-vault/vms/altchan"
	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/invite"
	"github.com/vettid/vettid-vault/vms/peerwire"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error)

// Handle implements Handler.
func (f HandlerFunc) Handle(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	return f(ctx, s, in)
}

var (
	owners  = []string{KindApp, KindDesktop}
	apps    = []string{KindApp}
	devices = []string{KindApp, KindDesktop, KindAgent}
	all     = []string{KindApp, KindDesktop, KindAgent, KindConnection}
	conns   = []string{KindConnection}
)

// registerCore registers the core types the runtime implements itself
// (§10: lifecycle, sessions, connections, devices).
func (m *Manager) registerCore() {
	r := func(t string, req bool, from []string, h HandlerFunc) {
		m.register(TypeSpec{Type: t, Request: req, From: from}, h)
	}
	r("vault.status", true, devices, m.hStatus)
	r("vault.lock", true, owners, m.hLock)
	r("vault.enroll.confirm", true, apps, m.hEnrollConfirm)
	r("device.pair.create", true, apps, m.hPairCreate)
	r("device.pair.approve", true, apps, m.hPairApprove)
	r("device.pair.reject", true, apps, m.hPairReject)
	r("device.list", true, owners, m.hDeviceList)
	r("device.unlink", true, apps, m.hDeviceUnlink)
	// Only the member's phone creates or accepts connections (owner
	// decision 2026-10-13, §6.8): inviting, accepting an invitation and
	// approving an incoming request are app-only, refused to a desktop or
	// an agent at once with forbidden. (0.95.0) So is declining, an incoming
	// request or the member's own outgoing one (and the forms of block.add
	// and connection.remove that decline or withdraw one: appOnlyCore).
	// Cancelling and listing stay open to desktops.
	r("connection.invite.create", true, apps, m.hInviteCreate)
	r("connection.invite.list", true, owners, m.hInviteList)
	r("connection.invite.cancel", true, owners, m.hInviteCancel)
	r("connection.invite.accept", true, apps, m.hInviteAccept)
	r("connection.approve", true, apps, m.hConnApprove)
	r("connection.decline", true, apps, m.hConnDecline)
	r("connection.request.list", true, owners, m.hRequestList)
	// connection.approved is handled before activation (requests.go); a
	// copy that arrives once the connection is active is ignored.
	r(connectionApprovedType, false, conns, func(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) { return nil, nil })
	r("connection.list", true, owners, m.hConnList)
	r("connection.get", true, owners, m.hConnGet)
	r("connection.remove", true, owners, m.hConnRemove)
	r(peerwire.TypeConnectionRemoved, false, conns, m.hConnRemoved)
	r(tokenIssuedType, false, all, m.hTokenIssued)
	r(tokenRefreshType, true, all, m.hTokenRefresh)
	r("identity.rotate", false, conns, m.hIdentityRotate)
	r(TypeRotationResolve, true, []string{KindApp}, m.hRotationResolve) // release R (§3.4)
	r("relay.address.update", false, all, m.hAddressUpdate)
	r(peerwire.TypeRelayMailboxClosed, false, conns, m.hMailboxClosed) // §3.4.2 RK14 step 4
	r(unopenedType, false, conns, m.hDepositUnopened)                  // 0.100.4 §8.3 "Told when it cannot be opened"
	r(TypeDeviceFeatures, false, devices, m.hDeviceFeatures)           // 0.85.4, §10.2
	r("settings.get", true, owners, m.hSettingsGet)
	r("settings.set", true, owners, m.hSettingsSet)
	r("account.get", true, owners, m.hAccountGet)
	// §6.4 "Service connections": the upkeep a service connection may send
	// (hs.* rekey and reconnect are handled before the registry). Nothing
	// else of the core is accepted from a service.
	for _, t := range []string{connectionApprovedType, peerwire.TypeConnectionRemoved, tokenIssuedType, tokenRefreshType,
		"identity.rotate", "relay.address.update"} {
		m.registry[t].spec.Connections = PeersBoth
	}
	m.registerAccess()
	m.registerPending()
	m.registerConnections()
	m.registerAsks()
	m.registerPush()
}

func obj(in *envelope.Inner) (strictjson.Object, error) {
	o, err := strictjson.ParseObject(in.Body)
	if err != nil {
		return nil, errBadRequest
	}
	return o, nil
}

func str(o strictjson.Object, k string) (string, error) {
	v, err := o.String(k)
	if err != nil || v == "" || len(v) > 4096 {
		return "", errBadRequest
	}
	return v, nil
}

func (m *Manager) hStatus(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	if s.peer.Recovering {
		// 0.16.0 (§10.2, §11.11.5): nothing about the vault before the
		// credential password.
		return strictjson.NewBuilder().String("vault_id", m.st.VaultID).Uint("state_seq", m.st.StateSeq).
			Uint("header_seq", m.storedHeaderSeq).Bytes(), nil
	}
	b := strictjson.NewBuilder().String("vault_id", m.st.VaultID).Uint("state_seq", m.st.StateSeq).
		Uint("header_seq", m.storedHeaderSeq).Bool("provisional", m.hdr.Provisional).
		Uint("devices", uint64(len(m.st.Devices))).Uint("connections", uint64(len(m.st.Connections))).
		Raw("owner_check", m.ownerCheckStatus(s.peer, s.now))
	if s.peer.Kind == KindApp || s.peer.Kind == KindDesktop {
		// 0.29.0, release L (§10.2 "Locks"): the name of this unlock, to
		// the app and desktops (a desktop locks with it), not to agents.
		b.String("unlock_id", m.unlockID)
		b.Raw("attachments", m.attStatusJSON()) // §10.2 (0.32.0, release A)
		// 0.43.0 (§10.2, §11.10.8): the release's time scale, 1 in
		// production.
		b.Uint("time_scale", m.opt.timeScale())
	}
	// 0.41.0 (§6.8, §10.2): a desktop or agent gets its own current,
	// unexpired access session, or null; never another device's, and the
	// app gets no member.
	if needsAccess(s.peer.Kind) {
		if a := s.peer.Access; a != nil && s.now.Before(a.Expires) {
			b.Raw("session", strictjson.NewBuilder().String("session_id", a.ID).
				String("expires_at", envelope.FormatTS(a.Expires)).Bytes())
		} else {
			b.Raw("session", []byte("null"))
		}
	}
	// Release R (§11.14.11): the app gets the recovery state, attempts,
	// presence and counter; desktops the state alone; agents nothing.
	switch s.peer.Kind {
	case KindApp:
		b.Raw("recovery", m.recoveryStatus(true))
	case KindDesktop:
		b.Raw("recovery", m.recoveryStatus(false))
	}
	// §3.4 "What the member sees", §10.2: to the app only, while the
	// pending relay key is in the refused state.
	if s.peer.Kind == KindApp && m.relayRefusedState() {
		b.String("relay", "refused")
	}
	// §3.4.1 "What the member sees": to the app only, while the relay-key
	// rotation owed waits for some.
	if conns, devs, ok := m.relayWaiting(); ok && s.peer.Kind == KindApp {
		b.Raw("relay_waiting", relayWaitingJSON(conns, devs))
	}
	return b.Bytes(), nil
}

// hLock is vault.lock (§10.2, §12.3). 0.29.0, release L (§10.2 "Locks"):
// a lock that names an unlock is carried out only for the current one;
// one that names another answers stale_lock and does nothing (that unlock
// is over, the vault is open under a newer one); a malformed value is
// bad_request. A lock without unlock_id (a device from before release L)
// is carried out as before (VAULT-LOCK L2).
func (m *Manager) hLock(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	id, named, err := o.OptString("unlock_id")
	if err != nil || named && !altchan.ValidUnlockID(id) {
		return nil, errBadRequest
	}
	if named && subtle.ConstantTimeCompare([]byte(id), []byte(m.unlockID)) != 1 {
		return nil, NewError("stale_lock", "")
	}
	m.lockPending = true // after this batch: flush, vault.locking, zeroize (§12.3)
	m.lockBy = s.from.ID // audited on vault.locked (0.23.2)
	return nil, nil
}

func (m *Manager) hEnrollConfirm(_ context.Context, _ *Session, _ *envelope.Inner) (json.RawMessage, error) {
	m.hdr.Provisional = false // written with the batch's flush
	return nil, nil
}

// --- device pairing (§6.7) ---

func (m *Manager) hPairCreate(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	role, err := str(o, "role")
	if err != nil || (role != KindApp && role != KindDesktop && role != KindAgent) {
		return nil, errBadRequest
	}
	if role == KindAgent && !m.hasFeature(featureLeash) {
		// 0.26.0, §11.10.8: an agent acts only through LEASH grants, so
		// an image that does not register leash knows no agent role and
		// answers as for any unknown role.
		return nil, errBadRequest
	}
	if (role == KindApp || role == KindDesktop) && m.copyDevices() >= MaxCopyDevices {
		// §7.5: every message is copied to each app and desktop, so their
		// number bounds what one message adds to the state.
		return nil, LimitError("devices", MaxCopyDevices)
	}
	if role == KindApp {
		// One app per vault (§6.7, 0.9.0): a new phone takes over by a
		// direct transfer (§6.7.1), never as a second app.
		return nil, NewError("one_app", "")
	}
	// 0.94.0 §6.7.2: form "code" makes a code pairing; absent or "link",
	// a link pairing as before.
	form := "link"
	if _, has := o["form"]; has {
		if form, err = str(o, "form"); err != nil || form != "link" && form != "code" {
			return nil, errBadRequest
		}
	}
	if form == "code" {
		answer, cached, err := m.createCodePairing(ctx, role, s.peer.ID, s.now)
		if err != nil {
			return nil, err
		}
		s.CacheResponseAsSentOnce(cached) // no code in the response cache or the stored outbox (§6.7.2)
		return answer, nil
	}
	inv, link, err := m.createInvite(ctx, role, PairingApprovalTTL, s.peer.ID, s.now)
	if err != nil {
		return nil, NewError("relay_error", "")
	}
	return strictjson.NewBuilder().String("pairing_id", inv.ID).String("link", link).
		String("exp", inv.Exp.UTC().Format(time.RFC3339)).Bytes(), nil
}

func (m *Manager) hPairApprove(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	pid, err := str(o, "pairing_id")
	if err != nil {
		return nil, err
	}
	r, waiting := m.pairingRequest(pid)
	if r == nil {
		if waiting != "" && !m.isTransferRequest(waiting) {
			return nil, errBadRequest // the SAS is not known yet (0.10.3)
		}
		return nil, errNotFound
	}
	if m.isTransferRequest(r.ID) {
		return nil, errNotFound
	}
	if (r.Peer.Kind == KindApp || r.Peer.Kind == KindDesktop) && m.pairedCopyDevices() >= MaxCopyDevices {
		// §7.5: checked again when the pairing completes (another may
		// have completed meanwhile); a vault that has more already keeps
		// them, and takes no further one.
		return nil, LimitError("devices", MaxCopyDevices)
	}
	// An initial access session for a desktop or agent may come with the
	// pairing approval (§6.8), and an agent's initial LEASH grants
	// (§6.7, §10.11).
	secs, present, err := accessSeconds(o, "session_seconds")
	if err != nil || present && !needsAccess(r.Peer.Kind) {
		return nil, errBadRequest
	}
	grants, hasGrants := o["grants"]
	if hasGrants {
		g := m.agentGrantor()
		if r.Peer.Kind != KindAgent || g == nil {
			return nil, errBadRequest
		}
		// Every grant is a delegation signed by the member's credential
		// key (§10.11): it is signed now, within the unlock window, for
		// the agent's identity key from its hs.init.
		prepared, err := g.PrepareAgentGrants(s, r.Peer.IK, grants)
		if err != nil {
			var he *HandlerError
			if errors.As(err, &he) {
				return nil, he
			}
			return nil, errBadRequest
		}
		grants = prepared
	}
	// The approval activates the epoch and creates the device record,
	// which gets device.paired with its standing token (§6.7, 0.10.3).
	p := r.Peer
	if present && needsAccess(p.Kind) {
		m.grantAccess(p, secs, s.peer.ID, s.now)
	}
	if hasGrants {
		p.PairGrants = append(json.RawMessage(nil), grants...)
	}
	m.activateRequest(r, s.now)
	if present && needsAccess(p.Kind) {
		m.record(Activity{Kind: "device.session.granted", DeviceID: p.ID, Ref: p.Access.ID, Audit: true}, s.now)
		m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "device.session").String("device_id", p.ID).
			String("expires_at", envelope.FormatTS(p.Access.Expires)).Bytes(), s.peer.ID, s.now)
	}
	return nil, nil
}

func (m *Manager) hPairReject(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	pid, err := str(o, "pairing_id")
	if err != nil {
		return nil, err
	}
	r, waiting := m.pairingRequest(pid)
	switch {
	case r != nil && !m.isTransferRequest(r.ID):
		// After hs.fin the device is told first (§6.7, 0.10.5).
		pid = r.InviteID
		m.sendEnded(r, devicePairRejectedType, r.Expires, s.now)
		m.dropRequest(r, s.now)
	case waiting != "" && !m.isTransferRequest(waiting):
		pid = m.st.Awaiting[waiting].InviteID
		m.dropAwaiting(waiting, "rejected", s.now)
	case m.unopenedPairing(pid) != nil:
		// An invite no device has opened yet (owner decision 2026-11-02;
		// 0.94.0 §6.7.2: a code pairing rejected before it is redeemed):
		// its token denylisted and its claim deleted.
		m.endInvite(m.unopenedPairing(pid), s.now)
		return nil, nil
	default:
		return nil, errNotFound
	}
	if inv := m.st.Invites[pid]; inv != nil && inv.OpenJTI != "" {
		m.denyJTI(inv.OpenJTI, s.now)
	}
	return nil, nil
}

func (m *Manager) hDeviceList(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	return m.devicesJSON(s.now), nil
}

// hDeviceUnlink applies §7.4 "Device unlinked": device.unlinked (best
// effort), denylist sub, remove from the unlock keys (next flush), delete.
func (m *Manager) hDeviceUnlink(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	id, err := str(o, "device_id")
	if err != nil {
		return nil, err
	}
	p, ok := m.st.Devices[id]
	if !ok {
		return nil, errNotFound
	}
	if p.Kind == KindApp {
		// The one app leaves only by a transfer or a recovery (§6.7).
		return nil, errForbiddenH
	}
	m.endAccess(context.Background(), p, false, "", s.peer.ID, s.now) // its access session and held requests go with it
	m.removePeer(p, "device.unlinked", s.now)
	for _, f := range m.features {
		if ob, ok := f.(DeviceRemovedObserver); ok {
			ob.DeviceRemoved(m.session(s.now), id) // §7.4: an agent's grants go too
		}
	}
	m.record(Activity{Kind: "device.unlinked", DeviceID: id, Audit: true, Feed: true}, s.now)
	m.notifyDevices("sync.event", strictjson.NewBuilder().String("kind", "device.unlinked").String("device_id", id).Bytes(), s.peer.ID, s.now)
	return nil, nil
}

// removePeer sends a best-effort notice, denylists the peer's sub, and
// deletes its tokens, sessions and outbox entries (§7.4).
func (m *Manager) removePeer(p *Peer, notice string, now time.Time) bool {
	return m.removePeerWith(p, notice, json.RawMessage(`{}`), now)
}

// removePeerWith is removePeer with a notice body. It reports whether
// the notice was queued: it is sent only under a usable current epoch,
// not while that epoch is demoted or while the vault's own reconnect is
// pending (§3.4.1 "After a demotion", §6.3.1: only handshake messages go
// then); the caller audits a notice not sent.
func (m *Manager) removePeerWith(p *Peer, notice string, body json.RawMessage, now time.Time) (sent bool) {
	// §7.5: its open answers go first (their responder secrets with them),
	// so that its notice finds its reservation free, at any fill.
	for _, id := range sortedKeys(m.st.Awaiting) {
		if aw := m.st.Awaiting[id]; aw.New == nil && aw.PeerID == p.ID {
			m.freeAnswer(p, id, now)
		}
	}
	if kr := m.sessions[p.ID]; notice != "" && kr != nil && kr.Current() != nil && p.Standing.Token != "" && p.State == PeerActive &&
		!m.pendingReconnectHold(p.ID) {
		in := &envelope.Inner{ID: m.newID(now), Type: notice, TS: now, Body: body}
		if raw, err := m.sealFor(p, kr.Current(), in); err == nil {
			// §7.5: sealed before the keys go, into the removed contact's
			// reservation (its envelope, address and token), at any fill.
			// A connection's removal notice (a block's too) is tried as any
			// outbox entry, not once (§7.4): its envelope, address and token
			// are kept, no key of the old session.
			e := &OutboxEntry{RelayURL: p.Relay.URL, Mailbox: p.Relay.Mailbox, Token: p.Standing.Token,
				Payload: raw, BestEffort: p.Kind != KindConnection, Type: notice, Created: now, Acct: AcctContent, For: p.ID}
			if p.Kind == KindConnection {
				e.RemovedIK, e.RemovedRelayPK = append([]byte(nil), p.IK...), append([]byte(nil), p.Relay.PK...)
			}
			sent = m.queueReserved(p, e, now)
		}
	}
	if p.Kind == KindConnection {
		// §7.4: every token issued to the peer is denylisted by jti, so
		// none of them works again, while a later invitation can still
		// make a fresh connection with the same relay key.
		m.denyPeerTokens(p, now)
	} else {
		m.denySub(p, now) // §6.7: a re-paired device needs a new relay key
	}
	for _, e := range m.st.Outbox {
		if e.PeerID == p.ID && !e.Done && p.Kind == KindConnection && memberDeposit(e) {
			// 0.88.7 §8.3 "Not delivered": a removed or replaced connection's
			// waiting messages end, never silently.
			m.notDelivered(e, "undelivered_removed", now)
		} else if e.PeerID == p.ID {
			e.Done = true
		}
	}
	// §3.4.2 RK14 step 3: a removal (or a block) deletes the kept and pinned
	// entries; after the outbox's notices, which read them for a deleted
	// message's re-deposit (GC #21857 item 2).
	m.keepClear(p)
	if kr := m.sessions[p.ID]; kr != nil {
		kr.Destroy()
	}
	delete(m.sessions, p.ID)
	delete(m.buckets, p.ID)                             // §7.3: its buckets go with it
	m.forgetPeerMarks(p.ID)                             // §7.5: a removed peer's dedupe marks and kept answers go with it
	delete(m.st.attach().Renewed, deviceRenewKey(p.ID)) // a device's refresh bound (§7.2, 0.101.14)
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.PeerID == p.ID {
			m.dropOutgoing(id)
		}
	}
	p.Sessions.Wipe() // the peer's epoch keys, as stored
	delete(m.st.Devices, p.ID)
	delete(m.st.Connections, p.ID)
	m.dirty = true
	return sent
}

// --- connections and invitations (§6.4) ---

func (m *Manager) hInviteCreate(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	secs, err := o.Uint("ttl_seconds", 1, 30*24*3600)
	if err != nil {
		return nil, errBadRequest
	}
	if !m.roomForContact() {
		// §7.5: no room for another contact's reservation, so no
		// invitation whose answer could never come.
		return nil, LimitError("storage", m.stateLimit())
	}
	inv, link, err := m.createInvite(ctx, KindConnection, time.Duration(secs)*time.Second, s.peer.ID, s.now)
	if err != nil {
		var he *HandlerError
		switch {
		case errors.As(err, &he):
			return nil, he
		case errors.Is(err, invite.ErrTTL):
			// The TTL is not one of §6.4's or is above the relay's limits.
			return nil, NewError("ttl_not_allowed", "")
		default:
			// The relay refused or did not answer (a 429, a 5xx, the network), or minting the open token failed, or a local
			// step did (sealing the bundle, the link): the TTL was not the fault.
			return nil, NewError("relay_error", "")
		}
	}
	return strictjson.NewBuilder().String("invite_id", inv.ID).String("link", link).
		String("exp", inv.Exp.UTC().Format(time.RFC3339)).Bool("remote", inv.Remote).Bytes(), nil
}

func (m *Manager) hInviteList(context.Context, *Session, *envelope.Inner) (json.RawMessage, error) {
	var ids []string
	for _, id := range sortedKeys(m.st.Invites) {
		inv, sortedOK := m.st.Invites[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if !inv.Used && inv.Kind == KindConnection {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	arr := []byte{'['}
	for i, id := range ids {
		if i > 0 {
			arr = append(arr, ',')
		}
		inv := m.st.Invites[id]
		arr = append(arr, strictjson.NewBuilder().String("invite_id", id).String("exp", inv.Exp.UTC().Format(time.RFC3339)).
			Bool("remote", inv.Remote).Bytes()...)
	}
	return strictjson.NewBuilder().Raw("invites", append(arr, ']')).Bytes(), nil
}

// hInviteCancel: §6.4 revocation and §7.4: denylist the open token's jti and
// DELETE the claim.
func (m *Manager) hInviteCancel(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	id, err := str(o, "invite_id")
	if err != nil {
		return nil, err
	}
	inv := m.st.Invites[id]
	if inv == nil || inv.Kind != KindConnection {
		return nil, errNotFound
	}
	m.denyJTI(inv.OpenJTI, s.now)
	m.queueDeleteInviteClaim(inv, s.now)
	delete(m.st.Invites, id)
	return nil, nil
}

func (m *Manager) hInviteAccept(ctx context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	link, err := str(o, "link")
	if err != nil {
		return nil, err
	}
	if !m.roomForContact() {
		return nil, LimitError("storage", m.stateLimit()) // §7.5: before anything is kept
	}
	og, err := m.acceptInvite(ctx, link, "", s.now)
	if err != nil {
		if he, ok := err.(*HandlerError); ok {
			return nil, he
		}
		return nil, NewError("accept_failed", "")
	}
	// §10.4 (0.10.3): the SAS follows in connection.request.outgoing once
	// the handshake has run.
	b := strictjson.NewBuilder().String("connection_id", og.New.ID).String("state", requestStateWaiting).
		Bool("remote", og.Remote).String("exp", envelope.FormatTS(og.Expires))
	if og.Name != "" {
		b.String("name", og.Name)
	}
	if og.New.PeerKind != "" {
		b.String("peer_kind", og.New.PeerKind) // §10.4 (0.69.0): shown with the SAS before approval
	}
	return b.Bytes(), nil
}

func (m *Manager) hConnList(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	return peersJSON("connections", m.st.Connections, s.now), nil
}

func (m *Manager) hConnGet(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	id, err := str(o, "connection_id")
	if err != nil {
		return nil, err
	}
	p, ok := m.st.Connections[id]
	if !ok {
		return nil, errNotFound
	}
	return peerJSON(p, s.now), nil
}

// hConnRemove applies §7.4 "Connection removed".
func (m *Manager) hConnRemove(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	o, err := obj(in)
	if err != nil {
		return nil, err
	}
	id, err := str(o, "connection_id")
	if err != nil {
		return nil, err
	}
	p, ok := m.st.Connections[id]
	if !ok {
		// §6.4 "Who approves", §10.4: the member's outgoing request, not yet
		// a connection, is withdrawn exactly as connection.decline does (the
		// app's alone: appOnlyWithdrawal).
		r, ok := m.withdrawOutgoing(id, s.now)
		if !ok {
			return nil, errNotFound
		}
		m.requestDeclined(r, s)
		return nil, nil
	}
	m.removeConnection(p, "out", s.now)
	return nil, nil
}

func (m *Manager) hConnRemoved(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	m.removeConnection(s.peer, "in", s.now)
	return nil, nil
}

// --- tokens (§7.2) ---

func (m *Manager) hTokenIssued(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	m.storeIssuedTo(s.peer, in.Body, s.now)
	return nil, nil
}

// RenewEvery bounds a connection's refreshes near its token's end (§7.2).
const RenewEvery = peerwire.RenewEvery

// DeviceRenewLate is how often a device's refresh is answered in its
// token's last hour and after its end (§7.2, 0.101.14).
const DeviceRenewLate = 10 * time.Minute

// deviceRenewKey is a device's entry in Renewed for its refreshes, apart
// from the one rule U's answer to its update uses (its id).
func deviceRenewKey(id string) string { return "refresh/" + id }

// deviceRefreshEvery is how often a device's (or agent's) refresh is
// answered (§7.2, 0.101.14), judged by the standing token it came under
// (its collect jti), so that a fresh one it has not collected does not lift
// the bound; a jti the vault no longer has (pruned once ended) as one past
// its end; with no jti, or a jti of another kind or peer, by the one it
// holds (DepositJTI), else the latest issued. RenewEvery while more than
// RenewEvery is left, whatever is left (an honest device asks near the end,
// or at a launch); DeviceRenewLate in its last hour and after its end. Not
// bounded (false) with none issued. It also returns that token's exp (zero:
// none known). With m.mu held.
func (m *Manager) deviceRefreshEvery(p *Peer, now time.Time) (time.Duration, time.Time, bool) {
	var t *IssuedToken
	known := false
	for i := range m.st.Issued {
		x := &m.st.Issued[i]
		if m.msgJTI == "" || x.JTI != m.msgJTI {
			continue
		}
		known = true
		if x.PeerID == p.ID && x.Kind == TokStanding {
			t = x
		}
		break
	}
	if m.msgJTI != "" && !known {
		// A jti the vault no longer has: a token of its it pruned, once
		// ended (or denied and confirmed). Judged as one past its end.
		return DeviceRenewLate, time.Time{}, true
	}
	if t == nil && p.DepositJTI != "" {
		for i := range m.st.Issued {
			if x := &m.st.Issued[i]; x.JTI == p.DepositJTI && x.PeerID == p.ID && x.Kind == TokStanding && !x.Denied {
				t = x
				break
			}
		}
	}
	if t == nil {
		t = m.latestIssued(p.ID, TokStanding)
	}
	if t == nil {
		return 0, time.Time{}, false // none issued: nothing to judge by
	}
	if t.Exp.Sub(now) > RenewEvery {
		return RenewEvery, t.Exp, true
	}
	return DeviceRenewLate, t.Exp, true
}

func (m *Manager) hTokenRefresh(_ context.Context, s *Session, _ *envelope.Inner) (json.RawMessage, error) {
	// §7.2 (0.32.0, release A): a connection whose standing token still
	// has HolderRefreshBelow or more left asks after quota_exceeded. It is
	// granted a fresh token at most once in 24 hours, and the old one is
	// denylisted, so that a refresh never doubles what it may deposit.
	// Classified by the latest standing token issued to the peer, not by
	// the one the request came under: a refresh while that one still has
	// HolderRefreshBelow or more left is a quota refresh, so that no older
	// token can mint fresh ones beyond the daily one.
	quota := false
	if s.peer.Kind == KindConnection {
		if t := m.latestIssued(s.peer.ID, TokStanding); t != nil {
			quota = t.Exp.Sub(s.now) >= HolderRefreshBelow
		}
	}
	tooSoon := func(t time.Time) error {
		return &HandlerError{Code: peerwire.CodeTooSoon, Body: peerwire.TooSoonBody(t)}
	}
	if quota {
		if t, ok := m.st.attach().Refreshed[s.peer.ID]; ok && s.now.Sub(t) < peerwire.QuotaRefreshEvery {
			return nil, tooSoon(t.Add(peerwire.QuotaRefreshEvery))
		}
	} else if s.peer.Kind == KindConnection {
		// A refresh near the token's end is bounded too: one an hour.
		if t, ok := m.st.attach().Renewed[s.peer.ID]; ok && s.now.Sub(t) < RenewEvery {
			return nil, tooSoon(t.Add(RenewEvery))
		}
		m.st.attach().Renewed[s.peer.ID] = s.now
		m.dirty = true
	} else if every, end, ok := m.deviceRefreshEvery(s.peer, s.now); ok {
		// A device's (or agent's) refresh (§7.2, 0.101.14): one an hour,
		// one in 10 minutes in the token's last hour and after its end,
		// counted when the vault handles them, so
		// that refreshes piled up while it was locked bring one fresh
		// token, and a lost answer is answered again in time. Its own
		// entry, apart from rule U's answer (ruleUDuplicate).
		key := deviceRenewKey(s.peer.ID)
		if t, ok := m.st.attach().Renewed[key]; ok && s.now.Sub(t) < every {
			after := t.Add(every)
			if late := end.Add(-RenewEvery); every == RenewEvery && !end.IsZero() && after.After(late) {
				// In the token's last hour the bound is 10 minutes: not
				// asked to wait past that hour's start, or its 10 minutes.
				after = late
				if t10 := t.Add(DeviceRenewLate); t10.After(after) {
					after = t10
				}
			}
			return nil, tooSoon(after)
		}
		m.st.attach().Renewed[key] = s.now
		m.dirty = true
	}
	m.mintStrict = true
	tok, issued, err := m.mintStanding(s.peer, s.now, nil)
	m.mintStrict = false
	if errors.Is(err, errIssuedFull) {
		return nil, tooSoon(s.now.Add(RenewEvery)) // §7.5: every record still needed (the relay not reached)
	}
	if err != nil {
		return nil, NewError("relay_error", "")
	}
	if quota {
		// 0.88.2 §7.2, §6.3.1 "Revocation by the issuer": the standing
		// token of the newest token-carrying handshake is spared (the peer
		// may not yet have adopted it); a still-open handshake's tokens are
		// not in the registry yet.
		// The re-mint at that handshake's confirmation (the prompt to
		// adopt) is spared too: a refresh handled in the batch that
		// confirms would otherwise revoke the token the prompt delivers.
		var spare, prompt *IssuedToken
		for i := range m.st.Issued {
			t := &m.st.Issued[i]
			if t.PeerID != s.peer.ID || t.Kind != TokStanding || t.Denied {
				continue
			}
			if t.Handshake && (spare == nil || t.Exp.After(spare.Exp)) {
				spare = t
			}
			if t.Prompt && (prompt == nil || t.Exp.After(prompt.Exp)) {
				prompt = t
			}
		}
		// (owner decision a, GC 01M713PZNT77VVDSCY6DC00NWH, item 3, option A) Only the standing tokens no newer than the
		// one the refresh was deposited under (its collect jti) are denylisted: a newer one (a near-end re-mint, a
		// prompt, a handshake's) may still be on its way to the peer. Without a jti (a relay before 0.4), as before.
		// (Release 29 final review, item 4) "Newer" is a later exp (a standing token's exp is its issue second
		// plus its kind's TTL, so exp orders by issue to the second while the relay's token limit,
		// MaxTokenLifetimeSeconds, and the TTL option are unchanged), and for the same exp the later place in the
		// registry (appended as minted, pruned in place). Not the registry's order alone: a handshake's tokens are
		// minted at hs.init or hs.resp but enter the registry only at activation, after any minted meanwhile. The
		// token it came under is found by its jti whether or not it is denied already: it marks the place.
		under := -1
		for i := range m.st.Issued {
			if t := &m.st.Issued[i]; m.msgJTI != "" && t.JTI == m.msgJTI && t.PeerID == s.peer.ID && t.Kind == TokStanding {
				under = i
				break
			}
		}
		for i := range m.st.Issued {
			t := &m.st.Issued[i]
			if under >= 0 {
				if u := &m.st.Issued[under]; t.Exp.After(u.Exp) || t.Exp.Equal(u.Exp) && i > under {
					continue
				}
			}
			// The token it came under is denied whatever it is (a prompt's or a handshake's too): a deposit under it
			// shows the peer adopted it (re-check of c567317, Fable F1).
			if t.PeerID == s.peer.ID && t.Kind == TokStanding && !t.Denied && (i == under || t != spare && t != prompt) {
				t.Denied = true
				m.queueRevoke("jti", t.JTI, s.now)
			}
		}
		m.st.attach().Refreshed[s.peer.ID] = s.now
		m.dirty = true
	}
	m.st.Issued = append(m.st.Issued, issued...)
	return peerwire.TokenIssuedBody(TokStanding, tok), nil
}

// --- rotation (§3.4) ---

// hAddressUpdate refuses relay.address.update from every principal kind:
// a connection, a service, the member's app, a desktop and an agent (a
// desktop or agent also without an access session: the type is
// accessExempt). Release 29 rotates no relay key (§3.4.1 A5) and rule U is
// not built: an update would change the peer's address and tokens on
// session authentication alone. It is acked, dropped and audited
// drop.peer_key with ref relay_unlinked (§3.4.1 rule U: links that do not
// verify), whatever its body (a malformed one included); the peer's relay
// address, tokens and denylist are left as they are, and no token is
// issued in answer. A resend with the same inner id is a duplicate (§8.2)
// and is not audited again. The type stays registered so that it is
// refused here, not answered as unknown. With Options.RelayKeyRotation,
// dispatch first checks the update's relay links by rule C (acceptFrom
// step 3, or step 1 with §3.4.2 RK12), which can record a relay fork or
// refuse a device's second successor (conflict); the update itself is
// still refused here.
//
// With Options.RelayKeyRotation the update is handled by §3.4.1 rule U
// (ruleU) instead.
func (m *Manager) hAddressUpdate(_ context.Context, s *Session, in *envelope.Inner) (json.RawMessage, error) {
	if m.opt.RelayKeyRotation {
		return nil, m.ruleU(s, in)
	}
	m.refusePeerKey(s.peer, "relay_unlinked", s.now)
	return nil, nil
}

// RotateIdentity rotates the vault's identity and KEM keys (§3.4): an
// identity.rotate statement signed by both keys goes to every device and
// connection, the old KEM key is retired (kept 400 days for reconnects),
// and every session is rekeyed.
func (m *Manager) RotateIdentity(ctx context.Context) error {
	m.mu.Lock()
	defer m.unlockOnPanic()
	if m.locked {
		return ErrLocked
	}
	if err := m.rotateIdentity(m.now()); err != nil {
		return err
	}
	if err := m.persist(ctx, false); err != nil {
		return err
	}
	m.relayKeyStep(ctx, false) // §3.4: the relay's rotate, then the second write
	if m.locked {
		return ErrLocked
	}
	m.drainOutbox(ctx)
	return m.flushIfDirty(ctx)
}

// retryOwedRotation makes an owed rotation (§11.14.10 "Failure": audited
// identity.rotation_failed, kept, tried again). It never fails what calls
// it. While the recovered phone has not paired (its recovery invite is
// pending) it waits: the phone's first handshake verifies the vault's
// identity key as the open's vault_bundle gave it, and a key rotated in
// between would fail the pairing (vms/handshake/initiator.go); the pairing
// calls it (recoveredPhonePaired). A transfer's mark alone waits for the
// new phone's first unlock and the old phone's notice, up to day 7
// (transferRotationWaits); the notice's settlement calls it
// (unlinkOutcome).
func (m *Manager) retryOwedRotation(now time.Time) {
	o := m.st.RotationOwed
	if o == nil || (o.Recovery == "" && o.Transfer == "") || m.st.Deleting != nil {
		return // (a vault being deleted rotates nothing, §12.5)
	}
	if pr := m.st.Relay.Pending; m.relayRotation() && pr != nil && marksMade(o, pr) {
		// The rotation was made and its relay key is pending: the retry
		// the mark asks for is that key's completion (relayKeyStep), not
		// another rotation of ik, kem or the wake key (§3.4 "Owed marks").
		return
	}
	for _, sortedK := range sortedKeys(m.st.Invites) {
		inv, sortedOK := m.st.Invites[sortedK]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if inv.CreatedBy == inviteByRecovery {
			return
		}
	}
	if o.Recovery == "" && m.transferRotationWaits(o, now) {
		return
	}
	ref := "recovery"
	if o.Transfer != "" {
		ref = o.Transfer
	}
	if err := m.rotateIdentity(now); err != nil {
		m.record(Activity{Kind: "identity.rotation_failed", Ref: ref, Audit: true, Feed: true, Priority: "high"}, now)
	}
}

// rotateIdentity performs the rotation of the vault's keys in memory: ik
// and kem (identity.rotate to every device and connection) and the wake
// key (§3.4, §14.1). The caller persists it (in a batch, the batch's flush
// does). A credential key rotation statement a transfer's approval still
// holds goes first (§11.14.10 "The owed mark": a rotation that clears a
// transfer's mark sends it first; credential.rotate takes it before it
// calls this), then a transfer's notice to the old phone still held (as
// recovery step 6 does, §11.14.10).
//
// Without Options.RelayKeyRotation the relay key is not rotated here
// (§3.4.1 A5), for a recovery, a transfer or credential.rotate alike. With
// it, the relay key rotates in the same flush by §3.4 "The order of a
// relay-key rotation": this write stores the new key as pending
// (startRelayRotation), the relay's rotate follows the write
// (relayKeyStep), and the second write makes it current, audits
// identity.rotated and clears the owed marks (makePendingCurrent). Nothing
// is audited here then, and no mark clears.
func (m *Manager) rotateIdentity(now time.Time) error { return m.rotateKeys(now, false) }

// rotateKeys is rotateIdentity; byCredential: the member's
// credential.rotate, the only rotation that replaces a relay key in the
// refused state (§3.4 "The way out of the refused state").
func (m *Manager) rotateKeys(now time.Time, byCredential bool) error {
	m.sendHeldKeyRotations(now)
	m.sendPendingUnlink(now)
	draw := suite.RandomBytes
	if m.opt.KeyRand != nil {
		draw = m.opt.KeyRand
	}
	// A rotation that fails before it changes anything leaves nothing of
	// what it drew (the old keys stay in use).
	var ikSeed, kemSeed, relaySeed []byte
	var newIK ed25519.PrivateKey
	var newKEM *suite.PrivateKey
	made := false
	defer func() {
		if made {
			return
		}
		suite.Wipe(ikSeed)
		suite.Wipe(kemSeed)
		suite.Wipe(relaySeed)
		suite.Wipe(newIK)
		if newKEM != nil {
			newKEM.Destroy()
		}
		if testRotationCleanedHook != nil {
			testRotationCleanedHook(newIK, newKEM)
		}
	}()
	var err error
	if ikSeed, err = draw(32); err != nil {
		return err
	}
	if kemSeed, err = draw(32); err != nil {
		return err
	}
	relayMet := m.relayRotation() && m.relayMetAtOpen()
	if m.relayRotation() && !relayMet && m.relaySeedNeeded(byCredential) {
		if relaySeed, err = draw(32); err != nil {
			return err
		}
	}
	newIK = ed25519.NewKeyFromSeed(ikSeed)
	if newKEM, err = suite.NewPrivateKey(kemSeed); err != nil {
		return err
	}
	rot, err := handshake.NewRotation(m.keys.ik, newIK, newKEM.Public())
	if err != nil {
		return err
	}
	made = true
	m.st.Rotations = append(m.st.Rotations, rot.Marshal())
	m.st.RetiredKEMs = append(m.st.RetiredKEMs, RetiredKEM{Seed: m.st.KEMSeed, RetiredAt: now})
	m.keys.retired = append(m.keys.retired, m.keys.kem)
	// The old ik and its seed are wiped once this write is stored and no
	// handshake signs with the key (wipeOldIdentity).
	m.keys.oldIK = append(m.keys.oldIK, m.keys.ik)
	m.keys.oldIKSeed = append(m.keys.oldIKSeed, m.st.IdentitySeed)
	m.st.IdentitySeed, m.st.KEMSeed = ikSeed, kemSeed
	m.keys.ik, m.keys.kem = newIK, newKEM
	m.st.RotatedAt = now
	for _, p := range m.allPeers() {
		if p.State == PeerActive {
			// S5 (0.86.0): the vault's own open rekeys, reconnects and
			// pending epoch with p are abandoned; its answers awaiting
			// hs.fin are dropped.
			reconnect := m.s5(p, now)
			m.dropRekey(p.ID)
			m.tellRotation(p, reconnect, now)
		}
	}
	m.rotateWakeKey(now)
	m.dirty = true
	if m.relayRotation() {
		if !relayMet { // a recovery's fresh key is its relay key (§3.4 "A recovery's inherited key")
			m.startRelayRotation(relaySeed, byCredential, now)
		}
		if relayMet || m.st.Relay.Pending != nil {
			m.profileCoreChanged(now)
			return nil
		}
		// The gate is closed and no key is pending (§3.4.1 "The gate"): the
		// owed marks clear in this flush and identity.rotated is audited,
		// as release 28 does; the relay-key rotation stays owed.
	}
	defer func() { m.rk.carryNamed = nil }() // used here, or by no key
	// One rotation clears every owed mark (§11.14.10); its audit entry
	// says which: the transfer_id when it cleared a transfer's, ref
	// "recovery" when it cleared a recovery's only, none when nothing was
	// owed (0.69.2).
	ref := ""
	if o := m.st.RotationOwed; o != nil {
		switch {
		case o.Transfer != "":
			ref = o.Transfer // wins when one rotation clears both
		case o.Recovery != "":
			ref = "recovery"
		}
		if named := m.rk.carryNamed; named != nil {
			// The closed gate's flush (relay rotation only): the marks an
			// earlier audit already named are not named again (§3.4 "What
			// is audited").
			ref = markRef(o, named)
		}
		if o.RelayKey.IsZero() {
			m.st.RotationOwed = nil
		} else {
			o.Recovery, o.Transfer, o.DEKVersion, o.At = "", "", 0, time.Time{}
		}
	}
	m.record(Activity{Kind: "identity.rotated", Ref: ref, Audit: true}, now)
	// §10.8 (0.18.0): the core's ik changed; each connection gets the
	// update once its epoch under the new ik is active.
	m.profileCoreChanged(now)
	return nil
}

// dropRekey abandons p's outgoing rekey: its hs.init, if not yet
// deposited, is not sent; an hs.resp to it finds no handshake and is
// dropped.
func (m *Manager) dropRekey(peerID string) {
	for _, id := range sortedKeys(m.st.Outgoing) {
		og, sortedOK := m.st.Outgoing[id]
		if !sortedOK {
			continue // removed earlier in this loop
		}
		if og.PeerID != peerID || og.New != nil || og.Purpose != handshake.PurposeRekey || og.Replaced {
			continue
		}
		for _, e := range m.st.Outbox {
			if !e.Done && e.PeerID == peerID && bytes.Equal(e.Payload, og.Init.Env) {
				e.Done = true
			}
		}
		m.dropOutgoing(id)
		m.dirty = true
	}
}

// pruneRetiredKEMs drops retired KEM keys after 400 days (§6.6).
func (m *Manager) pruneRetiredKEMs(now time.Time) {
	var keep []RetiredKEM
	var keys []*suite.PrivateKey
	for i, r := range m.st.RetiredKEMs {
		if now.Sub(r.RetiredAt) < handshake.RetiredKEMRetention {
			keep = append(keep, r)
			keys = append(keys, m.keys.retired[i])
		} else {
			m.keys.retired[i].Destroy()
		}
	}
	m.st.RetiredKEMs, m.keys.retired = keep, keys
}

// testRotationCleanedHook, set by tests only, is handed what a failed
// rotation made (its new identity key and KEM key) once it has wiped them.
var testRotationCleanedHook func(newIK ed25519.PrivateKey, newKEM *suite.PrivateKey)
