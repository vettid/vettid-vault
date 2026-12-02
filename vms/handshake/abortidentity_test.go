package handshake

import "testing"

// An aborted initiator keeps no reference to the identity key it was given
// (the caller's array): an ended handshake keeps nothing of it reachable.
func TestAnAbortedInitiatorHoldsNoIdentityKey(t *testing.T) {
	i, r := newParty(t, 0x10), newParty(t, 0x20)
	ei, _ := runHandshake(t, i, r, PurposeConnection)
	ini, err := NewInitiator(InitiatorConfig{Purpose: PurposeRekey, Identity: i.ik, StaticKEM: i.kem.Public(), Relay: i.addr,
		ResponderIK: r.pub(), ResponderRelayKey: r.relayPK(), Current: ei, Policy: PolicyVaultToVault, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	if !ini.SignsWith(i.ik) {
		t.Fatal("setup: a live initiator does not sign with its key")
	}
	ini.Abort()
	if ini.cfg.Identity != nil || ini.SignsWith(i.ik) {
		t.Fatal("an aborted initiator still holds the identity key")
	}
}
