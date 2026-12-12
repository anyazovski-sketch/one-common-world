# ONE Treasury Multi-Node Fault Injection & Recovery Test Harness

## Purpose

This test harness exercises failure boundaries in the Treasury reference
implementation without adding a production chaos daemon or changing monetary,
governance, validator-membership, or consensus parameters.

The harness is deterministic and runs as part of the ordinary Python test suite.
It complements the Ledger, persistence, BFT replication, snapshot, and P2P
integration tests.

## Fault scenarios covered

1. **Minority network partition:** a 2-of-4 validator partition cannot reach the
   configured 3-of-4 BFT quorum. No Treasury event is committed and no balance
   or journal changes on any replica.
2. **Forged validator message:** a message with an invalid Ed25519 signature is
   rejected before application state can change.
3. **Duplicate and reordered delivery:** already-finalized PROPOSE, PREPARE and
   COMMIT messages are replayed in reverse order and more than once. Treasury
   state remains unchanged and every replica retains the same journal hash.
4. **Crash after certificate archival and before Ledger append:** the BFT
   decision and quorum certificate are durable, but one replica's application
   callback is intentionally unavailable. A fresh Ledger and BFT engine recover
   from the same durable stores; certificate replay applies the command exactly
   once. A second recovery is an idempotent no-op.
5. **Torn journal tail:** an incomplete JSONL record causes startup recovery to
   fail closed with `PersistenceError`; no record is skipped or silently
   repaired.

Existing tests continue to cover write failures, corrupted records, invalid
snapshot anchors, hash-chain integrity, out-of-order Treasury consensus
positions, and P2P observer anti-entropy.

## Running

From the repository's `node` directory:

```bash
python -m pytest -q
```

GitHub Actions runs the same test suite for changes under `node/`.

## Interpretation and limitations

These are deterministic in-process fault simulations, not a proof of
production resilience. They do not emulate real packet loss across operating
systems, power loss on physical storage, multi-process file locking, provider or
operator collusion, malicious filesystem firmware, or hardware rollback.

The certificate archive and Treasury JSONL journal remain separate durable
stores. Archive-before-apply plus idempotent replay covers the tested crash
window, but it is not a cross-database atomic commit. Production deployment
still requires independently operated validators, authenticated and protected
key custody, encrypted off-site backups, rollback-resistant anchoring, real
network partition testing, and independent security review.

A passing test suite establishes only that the modeled scenarios behaved as
asserted in this reference implementation; it does not certify production
readiness or permissionless validator independence.
