package vault

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/vettid/vettid-relay/relayauth"

	"github.com/vettid/vettid-vault/vms/envelope"
	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/peerwire"
)

// Rule T, tokens (VAULT-MESSAGING 0.90.4 §3.4.1, with §7.1 "The holder's checks"). A token in a message the
// vault accepts, or takes tokens from, is kept only if it verifies, has not
// expired, names as sub the vault's relay key (the vault rotates no relay
// key of its own yet, so it keeps no earlier one for deposits), and names
// as iss the mailbox of the peer's current relay key: for an update being
// followed, relay.pk's; for a reconnect hs.init, the one its from.relay
// names, used only to deposit that handshake's answer. Any other token is
// ignored and is no reason to refuse the message, except an update's `token`
// (rule U: token_unusable), and except a relay.token.issued whose iss is a
// mailbox the vault does not yet know for the peer, which is deferred.
// Every rule T check goes through heldTokenFrom, which makes the holder's
// checks of §7.1 (0.90.4: signature and claims, the lifetime bounds per
// kind, exp after iat, iat not ahead of the clock, a revoked jti) and, with
// Options.RelayKeyRotation, rule T's "has not expired".

// errExpiredHeld is a token rule T does not keep: it has expired.
var errExpiredHeld = errors.New("vault: an expired token")

// heldTokenFrom is heldToken for a token of the given kind minted by the
// mailbox of relay r (the peer's relay key on record for heldToken): every
// holder's check of §7.1 (0.90.4) and, with relay-key rotation, rule T's
// "has not expired".
func (m *Manager) heldTokenFrom(tok string, p *Peer, r PeerRelay, kind string) (HeldToken, error) {
	return m.tokenFromFor(tok, p, r, kind, m.keys.relay.Public().(ed25519.PublicKey))
}

// carriedTokenFrom is heldTokenFrom for a token a reconnect hs.init
// carries, used only to deposit its answer (§6.3.1): with relay-key
// rotation its sub may name any relay key the vault still holds, which
// signs that deposit (§3.4.2 RK3; a peer in S1 toward the vault still
// names its earlier key). Such a token is never held: its adoption at the
// confirmation (adoptHeld) asks for the current key.
func (m *Manager) carriedTokenFrom(tok string, p *Peer, r PeerRelay, kind string) (HeldToken, error) {
	own := m.keys.relay.Public().(ed25519.PublicKey)
	if m.opt.RelayKeyRotation {
		if sub, ok := tokenSub(tok); ok {
			for _, k := range m.keys.oldRelay {
				if relayauth.EncodeKey(pubOf(k)) == sub {
					own = pubOf(k)
				}
			}
		}
	}
	return m.tokenFromFor(tok, p, r, kind, own)
}

// tokenFromFor is heldTokenFrom with the vault's key the token must name.
func (m *Manager) tokenFromFor(tok string, p *Peer, r PeerRelay, kind string, own ed25519.PublicKey) (HeldToken, error) {
	c, err := peerwire.VerifyHeldToken(tok, r.PK, r.Mailbox, r.URL, own)
	if err != nil {
		return HeldToken{}, err
	}
	life := StandingMax
	if kind == TokReconnect {
		life = handshake.ReconnectTokenMaxLifetime
	}
	// The own relay's limit is the one read when the vault registered with
	// it, so a raise of the relay's policy is seen only from the next unlock.
	if lim := time.Duration(m.limits.MaxTokenLifetimeSeconds) * time.Second; lim > 0 && lim < life && r.URL == m.st.Relay.URL {
		// The issuer's relay is this vault's own: its advertised
		// max_token_lifetime_seconds is known, and the relay refuses a
		// token over it (token_invalid).
		life = lim
	}
	if c.Exp.Sub(c.Iat) > life || !c.Exp.After(c.Iat) || c.Iat.After(m.now().Add(envelope.MaxClockSkewFuture)) {
		return HeldToken{}, errHeldLifetime
	}
	for _, rv := range p.RevokedHeld {
		if rv.JTI == c.Jti {
			return HeldToken{}, errRevokedHeld // 0.88.2 §8.6: never used again
		}
	}
	if m.opt.RelayKeyRotation && !m.now().Before(c.Exp) {
		return HeldToken{}, errExpiredHeld
	}
	return HeldToken{Token: tok, Exp: c.Exp}, nil
}

// relayOf is a relay address as a PeerRelay.
func relayOf(a handshake.RelayAddr) PeerRelay {
	return PeerRelay{URL: a.URL, Mailbox: a.Mailbox, PK: append([]byte(nil), a.PK...)}
}

// RuleTVisibility is the relay visibility timeout rule T's deferral is
// measured in (§3.4.1 "defer": at most two of the relay's visibility
// timeouts, RELAY-PROTOCOL §6.3, after the vault first saw the message).
// The vault does not read the relay's visibility_timeout_seconds; 60 s is
// the value §11.14.10 takes when it is absent. A relay with a longer one
// redelivers less often than this assumes, and the message is then
// refused sooner: fail closed (a reading of this release; the spec should
// confirm).
const RuleTVisibility = 60 * time.Second

// RuleTDeferMax bounds the messages deferred at once per peer and reason
// (§3.4.1 "defer": at most 8).
const RuleTDeferMax = 8

// deferUnknownIss is the reason a message is deferred under rule T: a
// relay.token.issued whose iss is a mailbox the vault does not yet know for
// the peer (internal: never audited).
const deferUnknownIss = "unknown_iss"

// DeferredMsg is a message rule T left unacked: its peer, the reason, and
// when the vault first saw it.
type DeferredMsg struct {
	PeerID string    `json:"peer_id"`
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

// ruleTDefers is rule T's deferral for a relay.token.issued from p whose
// iss is a mailbox the vault does not know for p (it may be p's next
// mailbox, from an update not processed yet): the message is left unacked
// and unprocessed, so that the relay delivers it again, for at most two
// visibility timeouts after it was first seen and for at most 8 such
// messages of p's at once. Past either bound it is processed, and rule T
// ignores its token (bad_issued_token) if its mailbox is still unknown
// then; one that became known meanwhile makes the normal rule run. During
// the vault's own rotation the hold for order keeps such a message back
// first (§3.4.1 "Order of processing", 0.101.12): rule T judges it only
// once the hold has released it, so its two visibility timeouts count from
// that first judgment, and "while another mailbox has not been collected
// past it" is the hold's, not a deferral of its own. It reports whether
// the message is deferred now.
func (m *Manager) ruleTDefers(p *Peer, in *envelope.Inner, now time.Time) bool {
	if !m.opt.RelayKeyRotation || in.Type != tokenIssuedType || m.msgID == "" {
		return false
	}
	_, tok, err := peerwire.ParseTokenIssued(in.Body)
	if err != nil {
		return false
	}
	iss := unverifiedIss(tok)
	d := m.st.Deferred[m.msgID]
	if iss == "" || m.knowsMailbox(p, iss) || m.openTooLong(m.collectedFrom()) {
		// Past "A mailbox held open"'s limit (§3.4.2 RK14 step 1) it is not
		// deferred: treated at once as after its two visibility timeouts.
		if d != nil {
			delete(m.st.Deferred, m.msgID)
			m.dirty = true
		}
		return false
	}
	if d == nil {
		// Every deferral of p's kept counts, whatever its age, so that
		// replays under fresh msg_ids cannot grow the state: past the cap
		// a message is processed at once. An entry stays until
		// DedupeRetention, so 8 deferrals that never come back stop further
		// deferral for this peer until then: a later relay.token.issued for
		// a mailbox not yet known is processed at once and its token ignored
		// (liveness only: P's resend recovers).
		n := 0
		for _, x := range m.st.Deferred {
			if x.PeerID == p.ID && x.Reason == deferUnknownIss {
				n++
			}
		}
		if n >= RuleTDeferMax {
			return false
		}
		if m.st.Deferred == nil {
			m.st.Deferred = map[string]*DeferredMsg{}
		}
		m.st.Deferred[m.msgID] = &DeferredMsg{PeerID: p.ID, Reason: deferUnknownIss, Since: now.UTC()}
		m.dirty = true
		return true
	}
	if now.Sub(d.Since) < 2*RuleTVisibility {
		return true
	}
	delete(m.st.Deferred, m.msgID)
	m.dirty = true
	return false
}

// pruneDeferred forgets deferrals whose message has not come back within
// the relay's message retention (it is gone).
func (m *Manager) pruneDeferred(now time.Time) {
	for id, d := range m.st.Deferred {
		if now.Sub(d.Since) > DedupeRetention {
			delete(m.st.Deferred, id)
			m.dirty = true
		}
	}
	if len(m.st.Deferred) == 0 && m.st.Deferred != nil {
		m.st.Deferred = nil
	}
}

// knowsMailbox reports whether mb is p's current mailbox or the mailbox of
// an earlier relay key the vault keeps for p.
func (m *Manager) knowsMailbox(p *Peer, mb string) bool {
	if mb == p.Relay.Mailbox {
		return true
	}
	for _, e := range p.EarlierRelays {
		if e.Relay.Mailbox == mb {
			return true
		}
	}
	return false
}

// unverifiedIss reads a token's iss without checking its signature (only
// to tell whether its mailbox is known; rule T then verifies it). "" when
// it does not parse.
func unverifiedIss(tok string) string {
	const header = "v4.public."
	if len(tok) > relayauth.MaxTokenLen || !strings.HasPrefix(tok, header) {
		return ""
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(tok[len(header):])
	if err != nil || len(raw) < ed25519.SignatureSize {
		return ""
	}
	c, err := relayauth.ParseClaims(raw[:len(raw)-ed25519.SignatureSize])
	if err != nil {
		return ""
	}
	return c.Iss
}

// keyForTokenFrom is heldTokenFrom for a token the vault is to hold, which
// with relay-key rotation may also name the vault's key for p while p is in
// its S1 (rec.KeyFor, a key the vault still holds), never an older one:
// rule T keeps a sub naming "Q's current relay key or an earlier one Q
// still keeps for deposits" (§3.4.1). A peer that has not yet followed the
// vault names that key in its update's tokens and in a reconnect's carried
// ones (lead's ruling, GC #20678); refusing them would leave both sides of
// a pair that rotated at once each refusing the other's update.
//
// (0.100.2, §3.4.2 RK17) Between two vaults, from an update, an RK8 follow
// or a carried adoption: a standing token is kept when it names the current
// key or a key the vault holds no older than its key for p; a reconnect
// token when it names the current key or the key for p, while held.
func (m *Manager) keyForTokenFrom(tok string, p *Peer, r PeerRelay, kind string) (HeldToken, error) {
	ht, err := m.heldTokenFrom(tok, p, r, kind)
	if err == nil || !m.opt.RelayKeyRotation {
		return ht, err
	}
	t, n, _, err2 := m.heldTokenAnyKey(tok, p, r, kind)
	if err2 != nil || n == m.ownKeyRank(m.ownRelaySub()) || !m.rk17Keeps(p, kind, n) {
		return ht, err
	}
	return t, nil
}

// rk17Keeps reports whether a kind token from p naming the vault's held
// relay key of age order n (ownKeyRank) may be kept from an update, an RK8
// follow or a carried adoption (§3.4.2 RK17): the current key; with a
// record for p, the key for p, and for a standing token between vaults any
// held key newer than it. Waiting for carried tokens (carriedAdoptable) and
// adopting them (keyForTokenFrom) both judge by it. The key for p is judged
// by its rotation number (keyForRank), held or deleted since: a key older
// than it is never kept, whatever was deleted in between.
func (m *Manager) rk17Keeps(p *Peer, kind string, n int) bool {
	if n < 0 {
		return false
	}
	if n == m.ownKeyRank(m.ownRelaySub()) {
		return true
	}
	if m.st.Relay.Recipients == nil {
		return false
	}
	rec := m.st.Relay.Recipients[p.ID]
	if rec == nil {
		return false
	}
	floor := m.keyForRank(rec)
	return n == floor || n > floor && kind == TokStanding && p.Kind == KindConnection
}

// heldTokenAnyKey is heldTokenFrom for a token whose sub may name any relay
// key the vault holds (its current key or an earlier one it keeps for
// deposits; never the pending key), with the age order (ownKeyRank) and sub
// of the key it names: §7.1's holder's checks, before RK17 judges the key.
func (m *Manager) heldTokenAnyKey(tok string, p *Peer, r PeerRelay, kind string) (HeldToken, int, string, error) {
	own := m.keys.relay.Public().(ed25519.PublicKey)
	if sub, ok := tokenSub(tok); ok {
		if i := m.ownKeyIndex(sub); i >= 0 {
			own = pubOf(m.keys.oldRelay[i])
		}
	}
	sub := relayauth.EncodeKey(own)
	ht, err := m.tokenFromFor(tok, p, r, kind, own)
	return ht, m.ownKeyRank(sub), sub, err
}

// rk17Floor is the age order (ownKeyRank) of the oldest key a token p gives
// in relay.token.issued may name (§3.4.2 RK17): the vault's key for p, by
// its rotation number, held or deleted since (keyForRank); its current key
// when it has no record for p.
func (m *Manager) rk17Floor(p *Peer) int {
	if m.st.Relay.Recipients != nil {
		if rec := m.st.Relay.Recipients[p.ID]; rec != nil {
			return m.keyForRank(rec)
		}
	}
	return m.ownKeyRank(m.ownRelaySub())
}
