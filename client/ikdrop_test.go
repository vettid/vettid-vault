package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vettid/vettid-vault/vms/handshake"
	"github.com/vettid/vettid-vault/vms/strictjson"
	"github.com/vettid/vettid-vault/vms/suite"
)

// newVaultKeys returns a fresh ik and kem for the vault, and the link to
// them from its current ik.
func newVaultKeys(t *testing.T, v *fakeVault) (ed25519.PrivateKey, *suite.PrivateKey, *handshake.Rotation) {
	t.Helper()
	s1, _ := suite.RandomBytes(32)
	s2, _ := suite.RandomBytes(32)
	kem, err := suite.NewPrivateKey(s2)
	if err != nil {
		t.Fatal(err)
	}
	ik := ed25519.NewKeyFromSeed(s1)
	rot, err := handshake.NewRotation(v.ik, ik, kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	return ik, kem, rot
}

func rotateBody(rot *handshake.Rotation) []byte {
	return strictjson.NewBuilder().Raw("rotation", rot.Marshal()).Bytes()
}

// rekeyWith starts a rekey under the vault's current ik carrying links.
func rekeyWith(t *testing.T, v *fakeVault, links []*handshake.Rotation) *handshake.Initiator {
	t.Helper()
	ini, err := handshake.NewInitiator(handshake.InitiatorConfig{
		Purpose: handshake.PurposeRekey, Identity: v.ik, StaticKEM: v.kem.Public(), Relay: v.addr(),
		ResponderIK: v.devIK, ResponderRelayKey: v.dev.PK, Current: v.kr.Current(), PinnedSuite: v.kr.Current().Suite(),
		Policy: handshake.PolicyVaultToDevice, Now: time.Now(), Rotations: links,
	})
	if err != nil {
		t.Fatal(err)
	}
	v.r.put(v.dev.Mailbox, v.relayPK(), ini.Envelope())
	return ini
}

// §3.4.1 "A device or agent and its vault's links", H5, by identity.rotate:
// the device answered a rekey under the vault's old ik; the vault's
// identity.rotate drops that answer, so its hs.fin, which an old copy of
// the vault could send, moves the device to no epoch. Also after a
// restart between the answer and the rotate.
func TestIdentityRotateDropsAnswersPinnedToOldIK(t *testing.T) {
	for _, restart := range []bool{false, true} {
		r, v, d := pair(t)
		ctx := context.Background()
		v.startRekey()
		if err := d.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if len(d.awaiting) != 1 {
			t.Fatalf("restart=%v: answers awaiting hs.fin: %d", restart, len(d.awaiting))
		}
		if restart {
			saved, err := d.Save()
			if err != nil {
				t.Fatal(err)
			}
			d = reload(t, r, saved, nil)
		}
		before := d.keyring.Current().ID()
		ik, _, rot := newVaultKeys(t, v)
		v.send("identity.rotate", rotateBody(rot))
		if err := d.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(d.st.Vault.IK, ik.Public().(ed25519.PublicKey)) {
			t.Fatalf("restart=%v: the device did not follow the link", restart)
		}
		if len(d.awaiting) != 0 || len(d.st.Awaiting) != 0 {
			t.Fatalf("restart=%v: an answer pinned to the old ik survived the rotate: %d in memory, %d stored", restart, len(d.awaiting), len(d.st.Awaiting))
		}
		v.process() // finishes the rekey on its side: hs.fin under the old ik
		if v.rekeyResps != 1 {
			t.Fatalf("restart=%v: the vault saw %d answers", restart, v.rekeyResps)
		}
		if err := d.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if got := d.keyring.Current().ID(); got != before || got == v.kr.Current().ID() {
			t.Fatalf("restart=%v: an hs.fin under the old ik moved the device to its epoch", restart)
		}
	}
}

// H5 by a rekey: the device answered rekey A under the vault's old ik,
// then rekey B under the new ik carrying the link. Following B's link
// drops A's answer and keeps B's; A's hs.fin then establishes nothing.
func TestRekeyLinksDropEarlierAnswer(t *testing.T) {
	_, v, d := pair(t)
	ctx := context.Background()
	a := rekeyWith(t, v, nil)
	if err := d.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	ik, kem, rot := newVaultKeys(t, v)
	oldIK := v.ik
	v.ik, v.kem = ik, kem
	rekeyWith(t, v, []*handshake.Rotation{rot})
	if err := d.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	newPub := ik.Public().(ed25519.PublicKey)
	if !bytes.Equal(d.st.Vault.IK, newPub) {
		t.Fatal("the device did not follow the rekey's link")
	}
	if len(d.awaiting) != 1 || !bytes.Equal(d.awaiting[0].PinnedIK(), newPub) {
		t.Fatalf("answers awaiting hs.fin: %d (want only the one under the new ik)", len(d.awaiting))
	}
	// A's hs.fin, as a copy still holding the old ik would send it.
	v.ik, v.rekey = oldIK, a
	v.process()
	if v.rekeyResps != 1 {
		t.Fatalf("the vault finished %d rekeys", v.rekeyResps)
	}
	before := d.keyring.Current().ID()
	if err := d.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	if got := d.keyring.Current().ID(); got != before || got == v.kr.Current().ID() {
		t.Fatal("the hs.fin of an answer pinned to the old ik moved the device to its epoch")
	}
	if len(d.awaiting) != 1 {
		t.Fatalf("the answer under the new ik was dropped: %d awaiting", len(d.awaiting))
	}
}

// H5 in one write: a batch saved before its acks holds a rekey under the
// old ik and then the vault's identity.rotate. The answer and its queued
// hs.resp are both gone from the state saved, and the hs.resp is never
// deposited.
func TestIKChangeDropsQueuedResp(t *testing.T) {
	r, v, d := pair(t)
	ctx := context.Background()
	var saved []byte
	d.cfg.Persist = keep(&saved, r)
	v.startRekey()
	_, _, rot := newVaultKeys(t, v)
	v.send("identity.rotate", rotateBody(rot))
	if err := d.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	st := loadState(t, saved)
	if len(st.Awaiting) != 0 {
		t.Fatalf("saved answers awaiting hs.fin: %d", len(st.Awaiting))
	}
	for _, o := range st.Outbox {
		if o.Kind == "hs.resp" {
			t.Fatal("the saved outbox still holds the hs.resp pinned to the old ik")
		}
	}
	v.process()
	if v.rekeyResps != 0 || v.droppedResps != 0 {
		t.Fatalf("hs.resp deposited after the ik changed: %d", v.rekeyResps+v.droppedResps)
	}
}

// At an ik change every hs.resp still in the outbox goes, and nothing of
// another kind.
func TestDropAnswersPinnedElsewhereOutbox(t *testing.T) {
	_, _, d := pair(t)
	ik := bytes.Repeat([]byte{1}, ed25519.PublicKeySize)
	now := time.Now()
	d.mu.Lock()
	d.st.Outbox = []OutboxEntry{
		{Kind: "hs.resp", Payload: []byte("a"), Created: now},
		{Kind: "hs.fin", Payload: []byte("b"), Created: now},
		{Kind: "hs.resp", Payload: []byte("c"), Created: now},
		{Kind: "token", Payload: []byte("d"), Created: now},
		{Kind: "", Payload: []byte("e"), Created: now},
	}
	d.dropAnswersPinnedElsewhere(ik)
	var got []string
	for _, o := range d.st.Outbox {
		got = append(got, string(o.Payload))
	}
	d.mu.Unlock()
	if len(got) != 3 || got[0] != "b" || got[1] != "d" || got[2] != "e" {
		t.Fatalf("outbox after the drop: %v, want [b d e]", got)
	}
}

// §3.4.1 Table B (ik_rollback): a rekey whose links return to a key the
// vault left (keys.json-like vault ik -> key 1 -> back to the vault ik) is
// refused before it is answered: no hs.resp, no answer awaiting hs.fin,
// and the vault's ik stays.
func TestRekeyBackToALeftKeyIsRefused(t *testing.T) {
	_, v, d := pair(t)
	ctx := context.Background()
	ik1, _, l1 := newVaultKeys(t, v)
	back, err := handshake.NewRotation(ik1, v.ik, v.kem.Public())
	if err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), d.st.Vault.IK...)
	v.rekey = rekeyWith(t, v, []*handshake.Rotation{l1, back}) // from.ik: the vault's ik again
	if err := d.Poll(ctx); err != nil {
		t.Fatal(err)
	}
	v.process()
	if v.rekeyResps != 0 || v.droppedResps != 0 || len(d.awaiting) != 0 {
		t.Fatalf("a rekey returning to a left key was answered (%d answers, %d awaiting)", v.rekeyResps+v.droppedResps, len(d.awaiting))
	}
	if !bytes.Equal(d.st.Vault.IK, before) {
		t.Fatal("the vault's ik moved")
	}
}

// H5 at a new vault record (setVaultFromPrincipal, a pairing again): no
// answer to the record it replaces stays waiting, nor its queued hs.resp.
func TestReplacedVaultRecordDropsAnswers(t *testing.T) {
	_, v, d := pair(t)
	v.startRekey()
	if err := d.Poll(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(d.awaiting) != 1 {
		t.Fatalf("setup: %d answers awaiting", len(d.awaiting))
	}
	d.mu.Lock()
	d.st.Outbox = append(d.st.Outbox, OutboxEntry{Kind: "hs.resp", Payload: []byte("x"), Created: time.Now()})
	d.setVaultFromPrincipal(handshake.Principal{IK: v.ik.Public().(ed25519.PublicKey), KEM: v.kem.Public(), Relay: v.addr()})
	n, stored, queued := len(d.awaiting), len(d.st.Awaiting), 0
	for _, o := range d.st.Outbox {
		if o.Kind == "hs.resp" {
			queued++
		}
	}
	d.mu.Unlock()
	if n != 0 || stored != 0 || queued != 0 {
		t.Fatalf("after a new vault record: %d answers, %d stored, %d hs.resp queued", n, stored, queued)
	}
}

// At load, an answer pinned to an ik that is no longer the vault's (a
// state saved before the drop) is not taken up; one pinned to it is.
func TestLoadDropsAnswersPinnedElsewhere(t *testing.T) {
	for _, stale := range []bool{false, true} {
		r, v, d := pair(t)
		v.startRekey()
		if err := d.Poll(context.Background()); err != nil {
			t.Fatal(err)
		}
		if stale {
			ik, _, _ := newVaultKeys(t, v)
			d.mu.Lock()
			d.st.Vault.IK = ik.Public().(ed25519.PublicKey) // moved without the drop
			d.mu.Unlock()
		}
		saved, err := d.Save()
		if err != nil {
			t.Fatal(err)
		}
		d2 := reload(t, r, saved, nil)
		want := 1
		if stale {
			want = 0
		}
		if len(d2.awaiting) != want || len(d2.st.Awaiting) != want {
			t.Fatalf("stale=%v: %d answers after load (%d stored), want %d", stale, len(d2.awaiting), len(d2.st.Awaiting), want)
		}
	}
}
