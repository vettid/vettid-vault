package vault

import (
	"strings"
	"time"
)

// §7.3 (0.100.33): a connection's durable messages are limited by three
// buckets, not by 60 a minute: one for its member messages, one for its
// receipts and attachment statuses, one for its vault's upkeep. Each
// holds PeerBucketSize and refills at PeerBucketRefill a minute, at each
// batch's time; all are full whenever the vault starts (they live in
// memory only), so a backlog of up to 2,000 held while the vault was
// locked or the peer offline passes at once, and a flood is cut to the
// refill rate after its first 2,000.
const (
	PeerBucketSize   = 2000
	PeerBucketRefill = 60 // a minute
)

// peerBucket is one connection's two buckets and when they were last
// filled.
type peerBucket struct {
	msg, rcpt, upk float64
	at             time.Time
}

// rateBucket returns p's buckets, refilled up to now.
func (m *Manager) rateBucket(peer string, now time.Time) *peerBucket {
	if m.buckets == nil {
		m.buckets = map[string]*peerBucket{}
	}
	b := m.buckets[peer]
	if b == nil {
		b = &peerBucket{msg: PeerBucketSize, rcpt: PeerBucketSize, upk: PeerBucketSize, at: now}
		m.buckets[peer] = b
		return b
	}
	if d := now.Sub(b.at); d > 0 {
		add := d.Minutes() * PeerBucketRefill
		b.msg = min(PeerBucketSize, b.msg+add)
		b.rcpt = min(PeerBucketSize, b.rcpt+add)
		b.upk = min(PeerBucketSize, b.upk+add)
		b.at = now
	}
	return b
}

// bucketTake takes one from p's bucket for a message of type typ (upkeep:
// a registered upkeep type) and reports whether there was room.
func (m *Manager) bucketTake(peer, typ string, upkeep bool, now time.Time) bool {
	b := m.rateBucket(peer, now)
	n := &b.msg
	switch {
	case keepReceiptType(typ):
		n = &b.rcpt
	case upkeep:
		n = &b.upk
	}
	if *n < 1 {
		return false
	}
	*n--
	return true
}

// inboundUpkeep reports whether a registered message of type typ from a
// connection is its vault's upkeep (§8.3 "The member's notice": the relay
// token messages, relay.address.update, relay.mailbox.closed,
// relay.deposit.unopened, profile.update, identity.rotate, vault.held,
// call.update), which takes from the upkeep bucket, so that a flood of
// member messages cannot push it out. A type the vault does not know
// takes from the message bucket.
func inboundUpkeep(typ string, registered bool) bool {
	return registered && (upkeepTypes[typ] || strings.HasPrefix(typ, "relay."))
}
