package vault

// Conversation pieces (VAULT-MESSAGING 0.102 §7.6, card GC #39889): a
// connection's messages in objects of their own, with an index in the
// state. This is the store side only (§7.6.1–§7.6.2): the index, the pool
// of reserved names, writing before the state write, the drops, and the
// read check. It runs only for Options.PiecesTestConn, which no release
// build sets (TestPiecesSwitchOffInReleaseBuilds), and no release reads
// what it writes.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/vettid/vettid-vault/vault/store"
	"github.com/vettid/vettid-vault/vms/piecewire"
	"github.com/vettid/vettid-vault/vms/suite"
)

const (
	// PieceBurst is the pool's size: names reserved in the state before
	// any is used (§7.6.2).
	PieceBurst = 16
	// PieceNewMax is what new messages may take of the pool in one write;
	// the rest is kept for changes to closed pieces (§7.6.2).
	PieceNewMax = PieceBurst / 2
	// PiecePerConn is the most names one connection's new messages take
	// in one write (§7.6.2).
	PiecePerConn = 4
	// PieceTarget closes an open piece once its JSON passes it (§7.6.1).
	PieceTarget = 64 << 10
	// pieceNoVersionWait: a dropped name with no known version (a foreign
	// object found under it) is deleted this long after the write that
	// listed it (§7.6.2).
	pieceNoVersionWait = 24 * time.Hour
	// pieceRefusedAfter: puts failing this long count as refused for good
	// (§7.6.2).
	pieceRefusedAfter = 10 * time.Minute
	// pieceRefusedTries and pieceFailGap: the ten minutes count only with
	// this many failed tries, none more than pieceFailGap apart.
	pieceRefusedTries = 5
	pieceFailGap      = 5 * time.Minute
	// pieceFilterBits is the id filter's bits a message, and pieceHashes
	// its hashes (§7.6.1).
	pieceFilterBits = 10
	// pieceDropMax bounds piece_drop (§7.6.2): past it no piece changes
	// until deletes shorten it; an unlock's 16 always have room.
	pieceDropMax = 1024
	// pieceDropRoom is kept free on piece_drop when a change is taken: an
	// unlock's leftovers (at most the pool), one probe, and one write's
	// foreign objects (at most the pool).
	pieceDropRoom = 2*PieceBurst + 1
	// pieceConflictSpare names are kept back from new messages, for the
	// second names a foreign object makes a piece take (§7.6.2).
	pieceConflictSpare = 2
	// pieceDeletesPerWrite bounds the delete calls of one pass, and
	// pieceDeletePass its time (§7.6.2).
	pieceDeletesPerWrite = 32
	pieceDeletePass      = 5 * time.Second
	pieceHashes          = 7
)

// Piece errors.
var (
	errPiecesOff        = errors.New("vault: pieces are off")
	errPieceNoName      = errors.New("vault: no reserved name for the piece")
	errPieceBusy        = errors.New("vault: the piece's put is not settled")
	errPiecesWait       = errors.New("vault: a piece put is waiting")
	errPiecesForeign    = errors.New("vault: foreign objects used up the pool")
	errPiecesRefused    = errors.New("vault: piece puts refused for good")
	errPieceUnavailable = errors.New("vault: piece unavailable")
	errPieceBody        = errors.New("vault: a message body that isn't JSON")
)

// PieceState is the index (§7.6.1), in the state.
type PieceState struct {
	// IDsKey keys the id filters.
	IDsKey []byte `json:"ids_key,omitempty"`
	// Pool is the names reserved for objects, each with the state_seq of
	// the write that stored it; only a stored one is used.
	Pool []PoolName `json:"pool,omitempty"`
	// Drop is the objects to delete, each with the state_seq of the write
	// that listed it: deleted only once that write is stored.
	Drop []PieceDrop `json:"drop,omitempty"`
	// Conns is each connection's pieces.
	Conns map[string]*ConnPieces `json:"conns,omitempty"`
}

// PoolName is a reserved object name.
type PoolName struct {
	Name []byte `json:"n"`
	Seq  uint64 `json:"s"`
	// Checked: read at this unlock and found empty (memory only).
	Checked bool `json:"-"`
}

// PieceDrop is an object to delete. At is when the write that listed it
// was first seen stored (zero until then): a name with no version waits a
// day from it.
type PieceDrop struct {
	Name []byte        `json:"n"`
	Ver  store.Version `json:"v,omitempty"`
	Seq  uint64        `json:"s"`
	At   time.Time     `json:"at,omitzero"`
}

// ConnPieces is one connection's pieces, in n order.
type ConnPieces struct {
	NNext  uint64   `json:"n_next"`
	Pieces []*Piece `json:"pieces"`
}

// Piece is one piece's index entry.
type Piece struct {
	PID     []byte        `json:"pid"`
	First   uint64        `json:"first"`
	Last    uint64        `json:"last"`
	Count   int           `json:"count"`
	FirstAt time.Time     `json:"first_at"`
	LastAt  time.Time     `json:"last_at"`
	Own     [2]string     `json:"own,omitempty"`
	In      [2]string     `json:"in,omitempty"`
	Obj     []byte        `json:"obj,omitempty"`
	Key     []byte        `json:"key,omitempty"`
	Sum     []byte        `json:"sha256,omitempty"`
	Ver     store.Version `json:"ver,omitempty"`
	Size    int           `json:"size"`
	IDs     []byte        `json:"ids,omitempty"`
	Bad     bool          `json:"bad,omitempty"`
	Closed  bool          `json:"closed,omitempty"`

	msgs     []PieceMsg // the content, when read or written in this unlock
	promised bool       // a name is promised to it in this write (§7.6.2)
	loaded   bool
	dirty    bool
	pending  *piecePut // a put whose outcome isn't known: retried with the same bytes
}

// PieceMsg is one message in a piece: its arrival number, id, direction
// and the messaging feature's stored form.
type PieceMsg struct {
	N    uint64          `json:"n"`
	ID   string          `json:"id"`
	Dir  string          `json:"dir"`
	At   time.Time       `json:"at"`
	Body json.RawMessage `json:"body"`
}

// pieceContent is a piece's plaintext: its form's version and its
// messages.
type pieceContent struct {
	V    int        `json:"v"`
	Msgs []PieceMsg `json:"msgs"`
}

// pieceContentV is the form this build writes and reads.
const pieceContentV = 1

// piecePut is a sealed object waiting for its put's outcome.
type piecePut struct {
	name, key, obj, sum []byte
	since               time.Time
	size                int // the piece JSON's length (§7.6.1)
}

// piecesOn reports whether conn's new messages go into pieces: only the
// test connection, in a build that sets it.
func (m *Manager) piecesOn(conn string) bool {
	if m.opt.PiecesTestConn == "" || conn == "" {
		return false
	}
	return slices.Contains(strings.Split(m.opt.PiecesTestConn, ","), conn)
}

// pieces is the index, made when first needed. With m.mu held.
func (m *Manager) pieces() (*PieceState, error) {
	if m.st.Pieces == nil {
		k, err := piecewire.NewKey()
		if err != nil {
			return nil, err
		}
		m.st.Pieces = &PieceState{IDsKey: k, Conns: map[string]*ConnPieces{}}
	}
	if m.st.Pieces.Conns == nil {
		m.st.Pieces.Conns = map[string]*ConnPieces{} // a stored index with none yet loads without the map
	}
	return m.st.Pieces, nil
}

// usableNames is the pool's names stored by a write the store has
// confirmed, less those already promised in this write.
func (m *Manager) usableNames(ps *PieceState) int {
	if !m.pc.poolDone {
		return 0 // the unlock's own write drops the stored pool first
	}
	n := 0
	for _, p := range ps.Pool {
		if p.Seq != 0 && p.Seq <= m.writtenSeq {
			n++
		}
	}
	return n - m.pc.promised - pieceConflictSpare
}

// pieceAppend adds a new message to conn's open piece (§7.6.1). It is
// decided before the message is applied (§7.6.2): errPieceNoName when no
// reserved name is left for the piece it would change, errPieceBusy while
// that piece's put is unsettled. With m.mu held.
func (m *Manager) pieceAppend(conn, id, dir string, body json.RawMessage, now time.Time) error {
	if !m.piecesOn(conn) {
		return errPiecesOff
	}
	if !json.Valid(body) {
		return errPieceBody // it would make every later piece write fail
	}
	body = append(json.RawMessage(nil), body...) // the caller's slice is its own
	ps, err := m.pieces()
	if err != nil {
		return err
	}
	cp := ps.Conns[conn]
	if cp == nil {
		cp = &ConnPieces{NNext: 1}
		ps.Conns[conn] = cp
	}
	var open *Piece
	if k := len(cp.Pieces); k > 0 && !cp.Pieces[k-1].Closed {
		open = cp.Pieces[k-1]
	}
	if open != nil && open.pending != nil {
		return errPieceBusy
	}
	if open != nil && open.Bad {
		open.Closed = true // closed as it is (§7.6.4); a new open piece starts
		open = nil
	}
	if (open == nil || !open.dirty) && len(ps.Drop)+m.pc.promised+pieceDropRoom >= pieceDropMax {
		// The drop list at its bound: no change that would add to it (a
		// piece already dirty adds nothing more) until deletes shorten it,
		// with room kept for what else may add to it (pieceDropRoom). The
		// host hears of it once, and again only after the list has moved;
		// also right after an unlock, before the probe (which waits for
		// room too).
		if !m.pc.bound {
			m.pc.bound = true
			m.report("alarm.state_unsaved", m.st.VaultID, m.opt.Release.PCR0)
		}
		return errPieceNoName
	}
	if !m.pc.probed {
		return errPieceNoName // the probe goes first after each unlock (§7.6.2)
	}
	if open == nil || !open.dirty {
		if m.usableNames(ps) < 1 || m.pc.newUsed >= PieceNewMax || m.pc.perConn[conn] >= PiecePerConn {
			return errPieceNoName
		}
	}
	if open != nil && !open.loaded && open.Obj != nil {
		if _, err := m.pieceRead(open); err != nil {
			if !errors.Is(err, errPieceUnavailable) {
				return err // a passing fault: the piece stays open, tried again
			}
			open.Closed = true
			open = nil
			if m.usableNames(ps) < 1 || m.pc.newUsed >= PieceNewMax || m.pc.perConn[conn] >= PiecePerConn {
				return errPieceNoName
			}
		}
	}
	if open == nil {
		pid, err := piecewire.NewPID()
		if err != nil {
			return err
		}
		open = &Piece{PID: pid, First: cp.NNext, FirstAt: now, loaded: true}
		cp.Pieces = append(cp.Pieces, open)
	}
	if !open.dirty {
		open.dirty, open.promised = true, true
		m.pc.promised++
		m.pc.newUsed++
		if m.pc.perConn == nil {
			m.pc.perConn = map[string]int{}
		}
		m.pc.perConn[conn]++
	}
	open.msgs = append(open.msgs, PieceMsg{N: cp.NNext, ID: id, Dir: dir, At: now, Body: body})
	cp.NNext++
	m.pieceSummarize(ps, open)
	m.dirty = true
	return nil
}

// pieceSummarize brings an entry's summary up to its messages: positions,
// times, ranges, the filter, and closing past PieceTarget.
func (m *Manager) pieceSummarize(ps *PieceState, p *Piece) {
	p.Count = len(p.msgs)
	if p.Count == 0 {
		return
	}
	p.First, p.Last = p.msgs[0].N, p.msgs[p.Count-1].N
	p.FirstAt, p.LastAt = p.msgs[0].At, p.msgs[p.Count-1].At
	p.Own, p.In = [2]string{}, [2]string{}
	for _, x := range p.msgs {
		r := &p.In
		if x.Dir == "out" {
			r = &p.Own
		}
		if r[0] == "" || x.ID < r[0] {
			r[0] = x.ID
		}
		if x.ID > r[1] {
			r[1] = x.ID
		}
	}
	p.IDs = pieceFilter(ps.IDsKey, p.msgs)
	if b, err := json.Marshal(p.msgs); err == nil {
		p.Closed = len(b) > PieceTarget || p.Closed
		suite.Wipe(b) // a copy of the messages
	}
}

// pieceFilter is the Bloom filter of the messages' ids (§7.6.1).
func pieceFilter(key []byte, msgs []PieceMsg) []byte {
	bits := pieceFilterBits * len(msgs)
	if bits < 8 {
		bits = 8
	}
	f := make([]byte, (bits+7)/8)
	for _, x := range msgs {
		for _, b := range filterBits(key, x.ID, len(f)*8) {
			f[b/8] |= 1 << (b % 8)
		}
	}
	return f
}

func filterBits(key []byte, id string, n int) []int {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id))
	h := mac.Sum(nil)
	out := make([]int, pieceHashes)
	for i := range out {
		out[i] = int(binary.BigEndian.Uint32(h[i*4:]) % uint32(n))
	}
	return out
}

// pieceMayHold reports whether p's filter may hold id (never a false
// negative).
func pieceMayHold(key []byte, p *Piece, id string) bool {
	if len(p.IDs) == 0 {
		return false
	}
	for _, b := range filterBits(key, id, len(p.IDs)*8) {
		if p.IDs[b/8]&(1<<(b%8)) == 0 {
			return false
		}
	}
	return true
}

// pieceRead reads p's object and checks it (§7.6.4): the hash, then the
// key, the piece and the name. A failure is tried once more; then the
// piece is unavailable (bad), never empty. With m.mu held.
func (m *Manager) pieceRead(p *Piece) ([]PieceMsg, error) {
	if p.loaded {
		return p.msgs, nil
	}
	var msgs []PieceMsg
	var err error
	for try := 0; try < 2; try++ {
		var obj []byte
		obj, _, err = m.opt.Store.Get(context.Background(), piecewire.ObjectKey(m.st.VaultID, p.Obj))
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err // a passing fault: not a failed check
		}
		if err == nil {
			var pt []byte
			pt, err = piecewire.Open(p.Key, m.st.VaultID, p.PID, p.Obj, p.Sum, obj)
			if err == nil {
				var c pieceContent
				if err = json.Unmarshal(pt, &c); err == nil && c.V != pieceContentV {
					err = errPieceUnavailable // a form this build doesn't know
				}
				suite.Wipe(pt) // the opened plaintext: the messages are kept as parsed
				if err != nil {
					for _, x := range c.Msgs {
						suite.Wipe(x.Body)
					}
					c.Msgs = nil
				}
				msgs = c.Msgs
			}
		}
		if err == nil {
			break
		}
	}
	if err != nil {
		if !p.Bad {
			p.Bad, m.dirty = true, true
			m.note(m.now(), "piece_unavailable:"+hex.EncodeToString(p.Obj), "") // internal until reads are built (card 2)
		}
		return nil, errPieceUnavailable
	}
	if p.Bad {
		p.Bad, m.dirty = false, true
	}
	p.msgs, p.loaded = msgs, true
	return msgs, nil
}

// pieceCycle is the in-memory bookkeeping of one state write's pieces.
type pieceCycle struct {
	promised  int             // names promised to dirty pieces in this write
	newUsed   int             // of them, by new messages
	perConn   map[string]int  // of them, per connection
	poolDone  bool            // the unlock's own write has dropped the old pool
	failing   time.Time       // since when puts fail: the start of the run's first failed try
	probed    bool            // a put succeeded since the unlock (the probe, or a piece)
	probeNext time.Time       // the next probe, while it fails
	probeFail int             // the probe's failed tries since the unlock (its own back-off)
	probeFill []byte          // the probe's bytes, the same at every try of one name
	lastFail  time.Time       // the end of the last failed try
	fails     int             // failed tries in the run since failing
	deleted   map[string]bool // drops deleted, by name: leave the list at the next write
	delAfter  string          // the drop a pass failed on: the next pass starts behind it
	bound     bool            // the drop bound stopped the intake; alarmed once, until the list moves
}

// piecesBeforeWrite runs in the state write, before the state is sealed
// (§7.6.2): the unlock's pool drop, every dirty piece written under a
// reserved name, and the pool refilled, all for the write at seq. An error
// means the state write is not made. With m.mu held.
func (m *Manager) piecesBeforeWrite(ctx context.Context, seq uint64) error {
	ps := m.st.Pieces
	if ps == nil || m.opt.PiecesTestConn == "" {
		// A build without pieces writes the section back as it was loaded
		// (an approved move, §3.3): no pool drawn, no probe, no delete.
		return nil
	}
	now := m.now()
	// The drops a stored write listed (after that write's acks, §7.6.2);
	// those deleted leave the list in this write, whatever else it does.
	m.pieceDeletes(ctx, ps, now)
	kept := ps.Drop[:0]
	for _, d := range ps.Drop {
		if !m.pc.deleted[string(d.Name)] {
			kept = append(kept, d)
		}
	}
	ps.Drop, m.pc.deleted = kept, nil
	// A crash, a lock or a restore (§7.6.2): every object no stored index
	// names is under a name of the stored pool. The unlock reads each of
	// those names once: an object found there is dropped at its version; a
	// name with none stays in the pool. A put of an earlier session that
	// lands later can't replace anything: both are create-only, so the
	// second fails, and this vault's then reads the object, finds it
	// foreign and never uses the name.
	if !m.pc.poolDone {
		if !m.pieceUnlockCheck(ctx, ps, seq, now) {
			return nil // a read failed or the drop list is full: tried again at the next write; nothing is written into a piece before
		}
		m.pc.poolDone = true
		m.pc.promised = 0
	} else {
		// The probe (§7.6.2): after each unlock, a small object under a pool
		// name before any piece; while it fails nothing goes into a piece,
		// so no state write waits for it and the vault never locks for it.
		if !m.pc.probed && !now.Before(m.pc.probeNext) && m.usableNames(ps) > 0 {
			m.pieceProbe(ctx, ps, seq, now)
		}
		// An object written for a write that was not stored is already its
		// piece's object in memory, so this write names it; if the piece
		// changed again, its new object replaces it and it is dropped.
		for _, cp := range ps.Conns {
			for _, p := range cp.Pieces {
				if !p.dirty {
					continue
				}
				if err := m.pieceWrite(ctx, ps, p, seq, now); err != nil {
					return err
				}
			}
		}
	}
	// The pool is refilled for this write. The per-write caps start again: this write's pieces are written (the
	// pool's own count guards against drawing on names not stored).
	m.pc.newUsed, m.pc.perConn = 0, nil
	for len(ps.Pool) < PieceBurst {
		n, err := piecewire.NewName()
		if err != nil {
			return err
		}
		ps.Pool = append(ps.Pool, PoolName{Name: n, Seq: seq})
	}
	return nil
}

// pieceUnlockCheck reads the stored pool's names (the unlock, §7.6.2):
// a name with an object goes on the drop list at the object's version, a
// name with none stays. It reports whether every name was read. Names read
// are settled, so a later try reads only the rest; a failure stops it, and
// so does an object found with no room on the drop list (a name with none
// needs no room).
func (m *Manager) pieceUnlockCheck(ctx context.Context, ps *PieceState, seq uint64, now time.Time) bool {
	kept := ps.Pool[:0]
	ok := true
	for _, p := range ps.Pool {
		if !ok || p.Checked {
			kept = append(kept, p)
			continue
		}
		if ctx.Err() != nil {
			ok = false
			kept = append(kept, p)
			continue
		}
		start := m.now()
		_, v, err := m.opt.Store.Get(ctx, piecewire.ObjectKey(m.st.VaultID, p.Name))
		switch {
		case errors.Is(err, store.ErrNotFound):
			p.Checked = true
			kept = append(kept, p)
		case err != nil:
			m.pieceFailure(start, m.now())
			ok = false
			kept = append(kept, p)
		case len(ps.Drop) >= pieceDropMax:
			ok = false // an object found, no room to list it: read again once deletes shorten the list
			kept = append(kept, p)
		default:
			ps.Drop = append(ps.Drop, PieceDrop{Name: p.Name, Ver: v, Seq: seq}) // a leftover: deleted at its version
		}
	}
	ps.Pool = kept
	m.dirty = true
	if ok {
		for i := range ps.Pool {
			ps.Pool[i].Checked = false // a later unlock reads them again
		}
	}
	return ok
}

// takeName takes a usable name from the pool (stored by a confirmed
// write), or nil.
func (m *Manager) takeName(ps *PieceState) []byte {
	for i, p := range ps.Pool {
		if p.Seq != 0 && p.Seq <= m.writtenSeq {
			ps.Pool = append(ps.Pool[:i:i], ps.Pool[i+1:]...)
			return p.Name
		}
	}
	return nil
}

// pieceWrite puts p's new object (§7.6.2): a retry with the same bytes
// under the same name; a conflict compared by hash; a foreign object's
// name dropped. With m.mu held.
func (m *Manager) pieceWrite(ctx context.Context, ps *PieceState, p *Piece, seq uint64, now time.Time) error {
	for {
		put := p.pending
		if put == nil {
			content, err := json.Marshal(pieceContent{V: pieceContentV, Msgs: p.msgs})
			if err != nil {
				return err
			}
			name := m.takeName(ps)
			if name == nil {
				return errPiecesForeign // only foreign objects use names up
			}
			if p.promised && m.pc.promised > 0 {
				// Its promised name left the pool. A second name (after a
				// foreign object) comes from the spare, not another piece's
				// promise.
				m.pc.promised--
				p.promised = false
			}
			key, err := piecewire.NewKey()
			if err != nil {
				return err
			}
			obj, sum, err := piecewire.Seal(key, m.st.VaultID, p.PID, name, content)
			size := len(content)
			suite.Wipe(content)
			if err != nil {
				return err
			}
			put = &piecePut{name: name, key: key, obj: obj, sum: sum, since: now, size: size}
			p.pending = put
		}
		k := piecewire.ObjectKey(m.st.VaultID, put.name)
		start := m.now()
		v, err := m.opt.Store.Put(ctx, k, put.obj, "")
		if errors.Is(err, store.ErrConflict) {
			got, gv, gerr := m.opt.Store.Get(ctx, k)
			if gerr != nil {
				return m.piecePutFailed(gerr, start)
			}
			if subtle.ConstantTimeCompare(piecewire.Sum(got), put.sum) == 1 {
				v, err = gv, nil // this write's own earlier attempt, which landed
			} else {
				// Foreign: never overwritten, never used; its name is dropped
				// (no version: read before its delete, a day later).
				ps.Drop = append(ps.Drop, PieceDrop{Name: put.name, Seq: seq})
				suite.Wipe(put.key)
				p.pending = nil
				continue
			}
		}
		if err != nil {
			return m.piecePutFailed(err, start)
		}
		if p.Obj != nil {
			ps.Drop = append(ps.Drop, PieceDrop{Name: p.Obj, Ver: p.Ver, Seq: seq})
			suite.Wipe(p.Key) // the replaced object's key: it is only deleted now
		}
		p.Obj, p.Key, p.Sum, p.Ver, p.Size = put.name, put.key, put.sum, v, put.size
		p.pending, p.dirty = nil, false
		m.pc.probed = true
		if !m.piecesPending() {
			m.pc.failing = time.Time{} // the run ends once no put waits: another piece's success doesn't end it
		}
		return nil
	}
}

// piecePutFailed keeps the put for a retry with the same bytes, and says
// whether the state write waits or the puts count as refused for good. The
// try began at start; it ends now (a store that hangs ends it late).
func (m *Manager) piecePutFailed(err error, start time.Time) error {
	end := m.now()
	m.pieceFailure(start, end)
	if m.pc.probed && m.pc.fails >= pieceRefusedTries && end.Sub(m.pc.failing) >= pieceRefusedAfter {
		return errPiecesRefused
	}
	return errPiecesWait
}

// pieceFailure counts a failed try that began at start and ended at end.
// Puts count as refused for good only when the failures go on (§7.6.2):
// several tries, none beginning more than pieceFailGap after the end of
// the one before, over ten minutes from the first one's start. A gap, or a
// clock that steps back, starts the count again; so does the end of every
// waiting put (a success while another put still waits doesn't).
func (m *Manager) pieceFailure(start, end time.Time) {
	if m.pc.failing.IsZero() || start.Before(m.pc.lastFail) || start.Sub(m.pc.lastFail) > pieceFailGap {
		m.pc.failing, m.pc.fails = start, 0
	}
	m.pc.lastFail = end
	m.pc.fails++
}

// piecesPending reports whether any piece's put waits for a retry.
func (m *Manager) piecesPending() bool {
	for _, cp := range m.st.Pieces.Conns {
		for _, p := range cp.Pieces {
			if p.pending != nil {
				return true
			}
		}
	}
	return false
}

// pieceWaitedLong reports whether a waiting put was made pieceRefusedAfter
// ago or more, whatever the count says (§7.6.2: the alarm). Each put keeps
// its own time, so another piece's success doesn't reset it.
func (m *Manager) pieceWaitedLong() bool {
	if m.st == nil || m.st.Pieces == nil {
		return false
	}
	for _, cp := range m.st.Pieces.Conns {
		for _, p := range cp.Pieces {
			if p.pending != nil && m.now().Sub(p.pending.since) >= pieceRefusedAfter {
				return true
			}
		}
	}
	return false
}

// piecesStored runs once a state write is stored: the write's promises
// are settled (§7.6.2; its drops are deleted by a later write's pass). A
// piece's own promised flag is left: it is read only while this write's
// count is above zero, and only a new promise (pieceAppend, which sets the
// flag again) raises it. With m.mu held.
func (m *Manager) piecesStored() {
	m.pc.promised, m.pc.newUsed, m.pc.perConn = 0, 0, nil
}

// pieceDeletes deletes the drops that a stored write listed (§7.6.2). It
// runs at the start of the next state write, so never before the acks of
// the write that listed them; within one time limit; only real store calls
// count towards its bound; and it stops at the first failure that isn't a
// conflict. With m.mu held.
func (m *Manager) pieceDeletes(ctx context.Context, ps *PieceState, now time.Time) {
	ctx, cancel := context.WithTimeout(ctx, pieceDeletePass)
	defer cancel()
	// The store adapters don't stop a call at the context's end, so the
	// pass looks before each call: 5 seconds and the call under way.
	b := &pieceCalls{ctx: ctx, end: now.Add(pieceDeletePass), m: m}
	n := len(ps.Drop)
	first := 0
	if m.pc.delAfter != "" {
		// The next pass starts behind the entry the last one failed on, so
		// one that always fails doesn't hold back the others.
		for i := range ps.Drop {
			if string(ps.Drop[i].Name) == m.pc.delAfter {
				first = i + 1
				break
			}
		}
	}
	prev := ""
	for j := 0; j < n; j++ {
		d := &ps.Drop[(first+j)%n]
		if d.Seq == 0 || d.Seq > m.pieceListedSeq() || m.pc.deleted[string(d.Name)] {
			continue
		}
		if d.At.IsZero() {
			d.At, m.dirty = now, true // its listing write is stored: its day starts now
		}
		if d.Ver == "" && now.Sub(d.At) < pieceNoVersionWait {
			continue // waiting its day: no call, no count
		}
		if !b.more() {
			if prev != "" {
				// The budget is spent (by a slow call, or a conflict's
				// three): the next pass starts behind the last entry
				// tried, so that one that always needs more than the
				// budget holds back no other.
				m.pc.delAfter = prev
			}
			return
		}
		prev = string(d.Name)
		done, err := m.deletePiece(b, d)
		if done {
			if m.pc.deleted == nil {
				m.pc.deleted = map[string]bool{}
			}
			m.pc.deleted[string(d.Name)], m.dirty = true, true
			m.pc.bound = false // the list moves: a later stop is told again
		}
		if err != nil {
			m.pc.delAfter = string(d.Name) // a failure that isn't a conflict: the rest at a later write, from behind it
			return
		}
	}
	m.pc.delAfter = ""
}

// pieceListedSeq is the newest write whose drops may be deleted: stored,
// and named by a stored header too, so that the vault never deletes what a
// state one write ahead of its header listed (§7.6.2).
func (m *Manager) pieceListedSeq() uint64 {
	return min(m.writtenSeq, m.headerSeq)
}

// pieceCalls bounds one delete pass: pieceDeletesPerWrite store calls,
// and pieceDeletePass of time on the vault's clock and the context's.
type pieceCalls struct {
	ctx   context.Context
	end   time.Time
	m     *Manager
	calls int
}

// more reports whether another store call may be made, and counts it.
func (b *pieceCalls) more() bool {
	if b.spent() {
		return false
	}
	b.calls++
	return true
}

// spent reports whether the pass's budget is used up.
func (b *pieceCalls) spent() bool {
	return b.calls >= pieceDeletesPerWrite || b.ctx.Err() != nil || !b.m.now().Before(b.end)
}

// deletePiece deletes a dropped object at its version (a missing one
// counts as deleted; one with no version, or a conflict, is read first).
// Each store call counts towards the pass's bound; the first was counted
// by the caller.
func (m *Manager) deletePiece(b *pieceCalls, d *PieceDrop) (bool, error) {
	ctx := b.ctx
	k := piecewire.ObjectKey(m.st.VaultID, d.Name)
	ver := d.Ver
	first := true
	call := func() bool {
		if first {
			first = false
			return true
		}
		return b.more()
	}
	for try := 0; try < 2; try++ {
		if ver == "" {
			if !call() {
				return false, nil
			}
			_, v, err := m.opt.Store.Get(ctx, k)
			if errors.Is(err, store.ErrNotFound) {
				return true, nil
			}
			if err != nil {
				return false, err
			}
			ver = v
		}
		if !call() {
			return false, nil
		}
		err := m.opt.Store.Delete(ctx, k, ver)
		switch {
		case err == nil, errors.Is(err, store.ErrNotFound):
			return true, nil
		case errors.Is(err, store.ErrConflict):
			ver = "" // read the version, and delete that
		default:
			return false, err
		}
	}
	return false, nil
}

// pieceBackoff is a waiting put's back-off (§7.6.2): from 1 second,
// doubling to a minute; before any put has succeeded since the unlock (the
// probe), from a minute doubling to an hour, and never a lock.
func pieceBackoff(since, now time.Time, probed bool) time.Duration {
	lo, hi := time.Second, time.Minute
	if !probed {
		lo, hi = time.Minute, time.Hour
	}
	d := lo
	for el := now.Sub(since); el > d && d < hi; d *= 2 {
	}
	return min(d, hi)
}

// pieceProbe puts a small object under a pool name (§7.6.2). On success
// pieces may be written, and its name is dropped with its version; on a
// failure the next probe backs off from a minute to an hour.
//
// The probe's name stays in the pool until a try succeeds, and every try
// puts the same bytes under it: a try that landed unseen is found by the
// next one (a conflict with the same bytes), and one that never does is
// found by the next unlock's read. So a failing probe adds nothing to the
// drop list; only a probe that succeeded puts its name there, at its
// version.
func (m *Manager) pieceProbe(ctx context.Context, ps *PieceState, seq uint64, now time.Time) {
	i := slices.IndexFunc(ps.Pool, func(p PoolName) bool { return p.Seq != 0 && p.Seq <= m.writtenSeq })
	if i < 0 || len(ps.Drop) >= pieceDropMax {
		return
	}
	name := ps.Pool[i].Name
	k := piecewire.ObjectKey(m.st.VaultID, name)
	if m.pc.probeFill == nil {
		filler, err := suite.RandomBytes(32)
		if err != nil {
			return
		}
		m.pc.probeFill = filler
	}
	start := m.now()
	v, err := m.opt.Store.Put(ctx, k, m.pc.probeFill, "")
	if errors.Is(err, store.ErrConflict) {
		got, gv, gerr := m.opt.Store.Get(ctx, k)
		switch {
		case gerr != nil:
			err = gerr
		case subtle.ConstantTimeCompare(got, m.pc.probeFill) == 1:
			v, err = gv, nil // an earlier try, which landed
		default:
			// Foreign: the name is dropped (no version), the next try takes another.
			ps.Pool = slices.Delete(ps.Pool, i, i+1)
			ps.Drop = append(ps.Drop, PieceDrop{Name: name, Seq: seq})
			m.pc.probeNext = now
			return
		}
	}
	if err != nil {
		m.pieceFailure(start, m.now())
		m.pc.probeFail++
		m.pc.probeNext = now.Add(pieceProbeBackoff(m.pc.probeFail))
		return
	}
	ps.Pool = slices.Delete(ps.Pool, i, i+1)
	ps.Drop = append(ps.Drop, PieceDrop{Name: name, Ver: v, Seq: seq})
	m.pc.probed, m.pc.failing, m.pc.probeNext, m.pc.probeFill = true, time.Time{}, time.Time{}, nil
}

// pieceProbeBackoff is the probe's back-off after its n-th failed try
// (§7.6.2): a minute, doubling to an hour.
func pieceProbeBackoff(n int) time.Duration {
	d := time.Minute
	for i := 1; i < n && d < time.Hour; i++ {
		d *= 2
	}
	return min(d, time.Hour)
}

// wipe clears the pieces' secrets at a lock: each object's key, the filter
// key, content read or written in this unlock, and pending puts.
func (ps *PieceState) wipe() {
	if ps == nil {
		return
	}
	suite.Wipe(ps.IDsKey)
	for _, cp := range ps.Conns {
		if cp == nil {
			continue
		}
		for _, p := range cp.Pieces {
			if p == nil {
				continue
			}
			suite.Wipe(p.Key)
			for _, x := range p.msgs {
				suite.Wipe(x.Body)
			}
			p.msgs = nil
			if p.pending != nil {
				suite.Wipe(p.pending.key)
				p.pending = nil
			}
		}
	}
}
