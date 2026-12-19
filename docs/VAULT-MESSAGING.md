# VAULT-MESSAGING

The vault messaging specification is kept in one place:
[vettid.org `docs/VAULT-MESSAGING.md`](https://github.com/vettid/vettid.org/blob/master/docs/VAULT-MESSAGING.md).
This repository used to carry a copy (0.10.6, long out of date); it is gone
so that nobody reads a stale one.

The code cites the spec by section (`§3.4.1`). `scripts/vault-messaging.lock`
pins the vettid.org commit those citations are checked against, and CI
(`TestVaultMessagingCitations`) fails when a Go comment cites a VAULT-MESSAGING
section the pinned spec does not have. Citations already missing are listed in
`scripts/vault-messaging-cites.baseline`. A pull request bumps the pin when the
spec moves.
