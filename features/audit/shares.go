package audit

// The drop rows' shares (VAULT-MESSAGING §10.9, card GC #34571): one
// sender's refused messages can't push everything else out of History.
// No row leaves the middle of the log (the chain, §10.9): a sender at its
// share, or drop rows at the quarter, get their new rows held instead,
// with one line a day that says so.

import (
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vault"
)

const (
	// SenderDrops is the most drop.* rows one sender keeps in the log:
	// a connection, a device (an app, a desktop or an agent), or the one
	// shared sender of messages whose sender can't be told (unknown_kid).
	SenderDrops = 200
	// AllDrops is the most drop.* rows of all senders together: a quarter
	// of MaxEntries, so what the member did and what really happened in a
	// connection always keep at least about 6,700 places (with the shared
	// daily line's at most 730 outside it).
	AllDrops = MaxEntries / 4
	// heldKind is the daily line's kind; its ref is the held kind.
	heldKind = "drop.suppressed"
)

// rowClass says how a stored drop row counts.
type rowClass byte

const (
	rowNone     rowClass = iota // not a drop row
	rowCounted                  // counts for its sender and for all
	rowHeldLine                 // a held sender's daily line: counts for all, not for its sender
	rowFullLine                 // the daily line when all drop rows are at AllDrops: counts for neither
)

// shares is the memory-only bookkeeping of the stored drop rows, built
// from them at load and kept as rows are added and cut.
type shares struct {
	bySender map[string]int
	all      int
	class    map[uint64]rowClass
	heldDay  map[string]string // sender|held kind → the UTC day of its last daily line
	fullDay  string            // the UTC day of the last full line
}

func newShares() shares {
	return shares{bySender: map[string]int{}, class: map[uint64]rowClass{}, heldDay: map[string]string{}}
}

// senderKey is a drop row's sender: its connection, else its device, else
// the shared sender of rows whose sender can't be told.
func senderKey(conn, dev string) string {
	switch {
	case conn != "":
		return "c:" + conn
	case dev != "":
		return "d:" + dev
	}
	return ""
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// heldKey is a daily line's key: its sender and the held kind, so that
// each kind a held sender sends leaves a trace each day.
func heldKey(sender, kind string) string { return sender + "|" + kind }

// trimDays forgets the days before d: only the current day's lines are
// compared with (a clock that steps back keeps the later ones).
func (s *shares) trimDays(d string) {
	for k, v := range s.heldDay {
		if v < d {
			delete(s.heldDay, k)
		}
	}
}

// admit decides a new drop row (the caller holds f.mu): counted; held,
// with the daily line to write instead if one is due; or held silently.
// It returns the activity to append, or ok false.
func (s *shares) admit(a vault.Activity, now time.Time) (vault.Activity, rowClass, bool) {
	key := senderKey(a.ConnectionID, a.DeviceID)
	d := day(now)
	s.trimDays(d)
	kind := a.Kind
	if kind == heldKind {
		kind = a.Ref
	}
	switch {
	case s.all >= AllDrops:
		if d <= s.fullDay { // never again the same day, nor a day the clock stepped back to
			return a, rowNone, false
		}
		return vault.Activity{Kind: heldKind, Ref: kind, Audit: true}, rowFullLine, true
	case s.bySender[key] >= SenderDrops:
		if d <= s.heldDay[heldKey(key, kind)] {
			return a, rowNone, false
		}
		return vault.Activity{Kind: heldKind, ConnectionID: a.ConnectionID, DeviceID: a.DeviceID, Ref: kind, Audit: true}, rowHeldLine, true
	}
	return a, rowCounted, true
}

// add records a stored row's class (at append, and when replayed at load).
func (s *shares) add(e *Entry, c rowClass) {
	if c == rowNone {
		return
	}
	s.class[e.Seq] = c
	key := senderKey(e.ConnectionID, e.DeviceID)
	switch c {
	case rowCounted:
		s.bySender[key]++
		s.all++
	case rowHeldLine:
		s.all++
		d := day(e.At)
		s.trimDays(d)
		if k := heldKey(key, e.Ref); d > s.heldDay[k] {
			s.heldDay[k] = d
		}
	case rowFullLine:
		if d := day(e.At); d > s.fullDay {
			s.fullDay = d
		}
	}
}

// cut forgets a row that left the front of the log.
func (s *shares) cut(e *Entry) {
	c, ok := s.class[e.Seq]
	if !ok {
		return
	}
	delete(s.class, e.Seq)
	key := senderKey(e.ConnectionID, e.DeviceID)
	switch c {
	case rowCounted:
		if s.bySender[key]--; s.bySender[key] <= 0 {
			delete(s.bySender, key)
		}
		s.all--
	case rowHeldLine:
		s.all--
	}
}

// replay builds the bookkeeping from the stored rows, in order: an entry
// marked as a daily line (lines) is one, every other drop.* entry counts.
// A log from before the shares has no marks, so all its drop rows count.
func replay(entries []*Entry, lines []LineMark) shares {
	s := newShares()
	mark := make(map[uint64]bool, len(lines)) // seq → full
	for _, l := range lines {
		mark[l.Seq] = l.Full
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Kind, "drop.") {
			continue
		}
		c := rowCounted
		if full, ok := mark[e.Seq]; ok {
			c = rowHeldLine
			if full {
				c = rowFullLine
			}
		}
		s.add(e, c)
	}
	return s
}
