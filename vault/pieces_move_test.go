package vault

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// fakePieces is an index with a stored pool and a drop waiting: what a
// build without pieces finds in a state from one with them.
func fakePieces(t *testing.T) *PieceState {
	t.Helper()
	ps := &PieceState{IDsKey: mustName(t), Conns: map[string]*ConnPieces{}}
	for range PieceBurst {
		ps.Pool = append(ps.Pool, PoolName{Name: mustName(t), Seq: 1})
	}
	ps.Drop = append(ps.Drop, PieceDrop{Name: mustName(t), Ver: "v1", Seq: 1})
	return ps
}

func piecesJSON(t *testing.T, ps *PieceState) string {
	t.Helper()
	b, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A build without pieces writes the section back unchanged on both
// approved moves (§3.3, §7.6.2): no pool drawn, no probe, no delete, no
// store call under a piece's name.
func TestPiecesCarriedUnchangedOnAMove(t *testing.T) {
	t.Run("approved move", func(t *testing.T) {
		const target = "c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4c4"
		d, dek, _ := unreadableFixture(t, func(m *Manager) { m.st.Pieces = fakePieces(t) })
		before := piecesJSON(t, storedState(t, d, dek).Pieces)
		ts := &timeStore{Store: d.store, clk: &pieceClock{}}
		opts := d.opts
		opts.Store = ts
		if m, out := altUnlockWith(d, opts, nil); m != nil || out.Code != CodeStateUnreadable {
			t.Fatalf("plain unlock: %+v", out)
		}
		m, out := altUnlockWith(d, opts, func(p *AltUnlockParams) {
			moveParams(d, p, target)
			p.Update = &UpdateRequest{To: target, ToRelease: testRelease.Number + 1,
				VerifyApproval: func(k *UnlockKey) (json.RawMessage, error) { return k.Attestation, nil }}
		})
		if m != nil || !out.OK || out.Update == nil || out.Update.Result != UpdateMoved {
			t.Fatalf("move: %+v %+v", out, out.Update)
		}
		if got := piecesJSON(t, storedState(t, d, dek).Pieces); got != before {
			t.Fatalf("the pieces changed on the move:\n%s\nwas\n%s", got, before)
		}
		if ts.puts+ts.gets+ts.dels != 0 {
			t.Fatalf("store calls under piece names: %d puts, %d reads, %d deletes", ts.puts, ts.gets, ts.dels)
		}
	})
	t.Run("move on from an unconfirmed release", func(t *testing.T) {
		old, target := strings.Repeat("e5", 48), strings.Repeat("e6", 48)
		var dek []byte
		d := credGateFixture(t, func(m *Manager) {
			m.st.ReleaseMove = &ReleaseMove{To: testRelease.PCR0, ToRelease: testRelease.Number, From: old, ApprovedBy: d0(m)}
			m.st.SealedRelease = old
			m.st.Pieces = fakePieces(t)
			dek = append([]byte(nil), m.dek...)
		})
		before := piecesJSON(t, storedState(t, d, dek).Pieces)
		ts := &timeStore{Store: d.store, clk: &pieceClock{}}
		opts := d.opts
		opts.Store = ts
		opts.Features = append(append([]Feature(nil), d.opts.Features...), &gatePart{}, &auditSink{})
		m, out := altUnlockWith(d, opts, func(p *AltUnlockParams) {
			moveParams(d, p, target)
			p.Update = &UpdateRequest{To: target, ToRelease: testRelease.Number + 1,
				VerifyApproval: func(k *UnlockKey) (json.RawMessage, error) { return k.Attestation, nil }}
		})
		if m != nil || !out.OK || out.Update == nil || out.Update.Result != UpdateMoved {
			t.Fatalf("move on: %+v %+v", out, out.Update)
		}
		st := storedState(t, d, dek)
		if mv := st.ReleaseMove; mv == nil || mv.To != target {
			t.Fatalf("setup: the move didn't go on: %+v", mv)
		}
		if got := piecesJSON(t, st.Pieces); got != before {
			t.Fatalf("the pieces changed on the move:\n%s\nwas\n%s", got, before)
		}
		if ts.puts+ts.gets+ts.dels != 0 {
			t.Fatalf("store calls under piece names: %d puts, %d reads, %d deletes", ts.puts, ts.gets, ts.dels)
		}
	})
	_ = context.Background
}
