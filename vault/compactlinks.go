package vault

import "github.com/vettid/vettid-vault/vms/handshake"

// Compact followed links (VAULT-MESSAGING §7.5): of a contact's followed
// identity links, all but the newest are kept as old_ik, new_ik and the
// SHA-256 of m (handshake.ParseKnown). That is all a followed link is
// still read for: recognising it again in a chain (KnownPrefix), the
// ancestors, rule C and the transitive rejection. The newest stays full,
// and seen links stay full: a resolve can make one the contact's key.

// compactChain makes every followed link of p but the newest compact.
func compactChain(p *Peer) {
	for i := 0; i+1 < len(p.Chain); i++ {
		raw := p.Chain[i]
		if len(raw) == 0 || raw[0] == '"' {
			continue // compact already
		}
		if r, err := handshake.ParseRotation(raw); err == nil {
			p.Chain[i] = r.CompactKnown()
		}
	}
}

// keptLinks is every link kept for p, followed (compact or full) and seen.
// A paused contact has no pending answer: the pause abandoned them, their
// links kept as seen.
func (m *Manager) keptLinks(p *Peer) []*handshake.Rotation {
	return append(parseRotations(p.Chain), parseRotations(p.Seen)...)
}
