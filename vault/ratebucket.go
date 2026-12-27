package vault

import (
	"strings"
	"time"
)

// §7.3 (0.101.1): a connection's durable messages are limited by three
// buckets, not by 60 a minute: one for its member messages, one for its
// receipts and attachment statuses, one for its vault's upkeep. Each
// holds PeerBucketSize and refills continuously at PeerBucketRefill a
// minute, at each batch's time; all are full whenever the vault starts
// (they live in memory only), so a backlog of up to 2,000 held while the
// vault was locked passes at once, and a flood is cut to the refill rate
// after its first 2,000. A bucket holds time, in whole nanoseconds: one
// message costs peerBucketCost, so that no rounding drops a message.
const (
	PeerBucketSize   = 2000
	PeerBucketRefill = 60 // a minute

	peerBucketCost = time.Minute / PeerBucketRefill
	peerBucketCap  = PeerBucketSize * peerBucketCost
)

// inboundUpkeepTypes are a connection's vault's upkeep types, besides the
// relay ones: messages that keep the connection working, or end it.
var inboundUpkeepTypes = map[string]bool{"profile.update": true, "identity.rotate": true, "call.update": true, "connection.removed": true}

// peerBucket is one connection's three buckets, as credit in time, and
// when they were last filled.
type peerBucket struct {
	msg, rcpt, upk time.Duration
	at             time.Time
}

// rateBucket returns p's buckets, refilled up to now.
func (m *Manager) rateBucket(peer string, now time.Time) *peerBucket {
	if m.buckets == nil {
		m.buckets = map[string]*peerBucket{}
	}
	b := m.buckets[peer]
	if b == nil {
		b = &peerBucket{msg: peerBucketCap, rcpt: peerBucketCap, upk: peerBucketCap, at: now}
		m.buckets[peer] = b
		return b
	}
	switch d := now.Sub(b.at); {
	case d > 0:
		d = min(d, peerBucketCap) // a clock far ahead: no more than a full bucket, never an overflow
		b.msg = min(peerBucketCap, b.msg+d)
		b.rcpt = min(peerBucketCap, b.rcpt+d)
		b.upk = min(peerBucketCap, b.upk+d)
		b.at = now
	case d < 0:
		b.at = now // a clock set back: refill from here, without credit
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
	if *n < peerBucketCost {
		return false
	}
	*n -= peerBucketCost
	return true
}

// bucketRefund gives back what bucketTake took for a message of type typ
// that the state's gate holds back to come again (§7.5): it takes from
// the bucket again when it comes.
func (m *Manager) bucketRefund(peer, typ string, upkeep bool) {
	b := m.buckets[peer]
	if b == nil {
		return
	}
	n := &b.msg
	switch {
	case keepReceiptType(typ):
		n = &b.rcpt
	case upkeep:
		n = &b.upk
	}
	*n = min(peerBucketCap, *n+peerBucketCost)
}

// inboundUpkeep reports whether a registered message of type typ from a
// connection is its vault's upkeep (the relay token messages,
// relay.address.update, relay.mailbox.closed, relay.deposit.unopened,
// profile.update, identity.rotate, call.update, connection.removed),
// which takes from the upkeep bucket, so that a flood of member messages
// cannot push it out. Receipts and attachment statuses take from their
// own bucket; every other type, and any the vault does not know, from
// the message bucket.
func inboundUpkeep(typ string, registered bool) bool {
	return registered && (inboundUpkeepTypes[typ] || strings.HasPrefix(typ, "relay."))
}
