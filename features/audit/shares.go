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
	// daily line's at most 731 outside it).
	AllDrops = MaxEntries / 4
	// heldKind is the daily line's kind; its ref is the held kind.
	heldKind = "drop.suppressed"
	// SenderPerKind: a held sender gets a line per held kind and day only
	// while it has fewer than this many drop entries in the log (its 200
	// and its lines); from there one line a day for all its kinds. So one
	// sender takes at most about 1,130 places (400 and 731 days).
	SenderPerKind = 400
	// allKinds is the key of a sender's one line for all its kinds.
	allKinds = "*"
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
	lines    map[string]int // sender → its daily lines kept in the log
	all      int
	class    map[uint64]rowClass
	heldDay  map[string]string // sender|held kind → the UTC day of its last daily line
	nextKey  string            // the key admit chose for the held line add stores next
	fullDay  string            // the UTC day of the last full line
}

func newShares() shares {
	return shares{bySender: map[string]int{}, lines: map[string]int{}, class: map[uint64]rowClass{}, heldDay: map[string]string{}}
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

// trimDays forgets the days before yesterday (a clock set back by less
// than a day still finds yesterday's and today's).
func (s *shares) trimDays(d string) {
	y := shiftDay(d, -1)
	for k, v := range s.heldDay {
		if v < y {
			delete(s.heldDay, k)
		}
	}
}

// written reports whether a line stored on day v counts as already written
// on day d: only d itself or the day after (the clock set back by less
// than a day). A day further ahead (a jump forward, set back) doesn't
// silence the lines until that date.
func written(v, d string) bool { return v != "" && (v == d || v == shiftDay(d, 1)) }

func shiftDay(d string, n int) string {
	t, err := time.Parse("2006-01-02", d)
	if err != nil {
		return d
	}
	return t.AddDate(0, 0, n).Format("2006-01-02")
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
		if written(s.fullDay, d) {
			return a, rowNone, false
		}
		return vault.Activity{Kind: heldKind, Ref: kind, Audit: true}, rowFullLine, true
	case s.bySender[key] >= SenderDrops:
		hk := heldKey(key, kind)
		if s.bySender[key]+s.lines[key] >= SenderPerKind {
			hk = heldKey(key, allKinds) // one line a day for all its kinds now
		}
		if written(s.heldDay[hk], d) {
			return a, rowNone, false
		}
		s.nextKey = hk // stored under the key it was judged by, whatever append cuts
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
		k := s.nextKey
		if k == "" { // replayed at load: judged by the counts as they are
			k = heldKey(key, e.Ref)
			if s.bySender[key]+s.lines[key] >= SenderPerKind {
				k = heldKey(key, allKinds)
			}
		}
		s.nextKey = ""
		s.lines[key]++
		d := day(e.At)
		s.trimDays(d)
		s.heldDay[k] = d // the new day, always
	case rowFullLine:
		s.fullDay = day(e.At)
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
		if s.lines[key]--; s.lines[key] <= 0 {
			delete(s.lines, key)
		}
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
