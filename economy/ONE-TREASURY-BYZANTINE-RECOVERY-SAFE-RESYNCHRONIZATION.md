# ONE Treasury Byzantine Recovery & Safe Resynchronization

**Status:** Reference implementation added. Recovery is an explicit operator-
initiated library operation; it is not automatically triggered by monitoring.

## Safety model

A damaged local journal is not repaired in place and is never treated as a
source of truth. The recovery implementation rebuilds the Treasury Ledger from
a complete, contiguous BFT commit-certificate history beginning at epoch 0,
height 0.

Every certificate, including certificates for non-Treasury BFT commands, is
verified against the ValidatorSet for its historical epoch. Heights must be
contiguous within each epoch, and epoch transitions must be contiguous. Only
certified `treasury.ledger_event` commands are applied to the reconstructed
Ledger. This preserves the BFT positions used by Treasury event identifiers
and prevents replay of unfinalized or reordered commands.

Before any file is staged, an external rollback-anchor verifier must approve
the exact final (epoch, height, value_hash). A valid old quorum certificate is
not sufficient to prove that it represents the latest network state.

## Publication procedure

`recover_treasury_journal(...)` performs these steps:

1. Require an existing source journal, a non-empty recovery ID, a complete
   certificate list, historical ValidatorSets and a callable rollback anchor.
2. Verify each BFT certificate and the complete ordered height/epoch history.
3. Verify the exact final BFT tip against the external rollback anchor.
4. Replay Treasury commands into a new staging journal in the same directory.
5. Verify the reconstructed in-memory hash chain and complete durable journal.
6. Copy the original damaged journal to a unique, no-overwrite evidence file
   and fsync it.
7. Atomically replace the journal path with the validated staging journal and
   fsync the parent directory.
8. Reopen the published journal through the normal Ledger recovery path and
   compare its complete state and commitment with the staged state.

The damaged journal is preserved as
`<journal>.evidence.<recovery_id>`. If evidence already exists, recovery
refuses to proceed. If validation fails before publication, the source journal
is left untouched. If publication succeeds but the final reopen check fails,
the evidence copy remains available and the node must remain quarantined.

## Example

```python
from ocw_node.treasury_recovery import recover_treasury_journal

report = recover_treasury_journal(
    "./data/treasury-ledger.jsonl",
    ledger_id="ocw:treasury:one",
    certificates=complete_verified_bft_history,
    validator_sets=historical_validator_sets_by_epoch,
    rollback_anchor_verifier=external_latest_checkpoint_verifier,
    recovery_id="incident-2026-12-12-a",
)
```

The caller must keep Treasury writes disabled during this operation. After
publication, the node must run its normal full replica integrity audit
(`TreasuryIntegrityMonitor.run_once()`) and may leave quarantine only if that
independent quorum audit succeeds. This module does not itself change monitor
state or authorize the node to resume Treasury activity.

## Deliberate limitations

- This first implementation replays the complete certified BFT history from
  genesis. It does not yet accelerate recovery from a snapshot.
- Local snapshots are not accepted as a recovery source because the current
  journal format requires its prefix through the snapshot sequence. A future
  compacted-journal format must bind the prefix to a quorum certificate and
  external monotonic anchor before snapshot-only reconstruction is safe.
- The rollback-anchor verifier is an integration boundary. A mock callback
  returning `True` is suitable only for tests, not production.
- Historical ValidatorSets must be independently authenticated and supplied
  by the deployment. The function verifies certificates against those sets;
  it does not invent or retrieve validator history.
- The complete BFT certificate stream must be available. Missing heights,
  missing epochs, stale tips, invalid signatures and conflicting commands
  fail closed.
- The implementation is a reference recovery primitive, not a complete
  operator workflow, automatic peer-to-peer history downloader, HSM/KMS,
  remote backup service or production certification.
- The function must run with the node's Treasury write path stopped. It does
  not provide cross-process locking against a concurrently running writer.

## Tests

`node/tests/test_treasury_recovery.py` covers successful full-history rebuild,
external anchor requirement, tampered certificate rejection, missing/reordered
history and evidence-file collision. The tests use in-process BFT validators
and mock the external rollback anchor; they do not prove production anchor
security or physical crash behavior.


## P2P recovery history exchange

The P2P layer now exposes `treasury.recovery.history.get`. A requester asks a
pinned peer for a bounded page in a specific epoch. The serving node resolves
the requested historical ValidatorSet from its locally verified epoch chain,
checks every archived certificate against that set, and returns the epoch tip
alongside the page. A missing certificate inside the advertised range is an
error, not an empty success.

`P2PNode.recover_treasury_from_network(...)` is an explicit recovery operation.
It requires a durable local journal, an active continuous integrity monitor,
a real rollback-anchor callback and at least two distinct pinned peer sources.
It downloads each epoch's full history, checks page continuity and epoch tips,
verifies every BFT certificate against locally trusted historical ValidatorSets,
and compares the complete ordered (epoch, height, value hash) sequence from
the sources. Only matching complete histories are passed to the recovery
primitive. Peer count is a source-consistency check, not a substitute for BFT
quorum signatures: every command still needs its own valid BFT certificate.

After atomic journal publication, the in-memory Ledger is reopened from disk
and the existing continuous monitor performs a fresh independent replica
audit. Quarantine is cleared only if that audit reports quorum consistency and
an exact local-state match. Any download, verification, anchor, recovery or
post-recovery audit failure leaves the monitor quarantined.

The current network exchange is bounded to 100 certificates per page and
requires all peers to provide a complete history from the trusted genesis
epoch. This version does not yet support snapshot-only/compacted-history
transfer, automatic discovery of peers, a real anchor service, or authenticated
automatic acquisition of historical epoch-chain material from arbitrary
peers. Validator epoch history must already be locally trusted and verified.


## Snapshot-Based Fast Recovery

The implementation now provides
`ocw_node.treasury_fast_recovery.recover_treasury_from_snapshot(...)`.
Instead of replaying BFT history from genesis, it restores a snapshot whose
state and snapshot hashes are valid and whose embedded BFT certificate commits
to the exact Ledger ID, sequence, last event hash, state hash and snapshot hash.
It then verifies every subsequent BFT certificate from the checkpoint through
the externally anchored latest tip and replays only Treasury Ledger events.

The local JSONL file is compacted to the certified suffix after the snapshot.
Its first event must have sequence `snapshot.sequence + 1` and previous hash
equal to the snapshot's last event hash. The snapshot restores balances,
reservations, payment states, idempotency fingerprints, event IDs and Treasury
consensus positions. A compacted journal without its snapshot is rejected;
legacy full journals remain supported.

P2P adds bounded chunked snapshot transfer with
`treasury.snapshot.get` and the explicit operator-invoked method
`P2PNode.recover_treasury_from_snapshot_network(...)`. At least two distinct
pinned peers must provide the same snapshot and same complete certified BFT
suffix. Every certificate is independently verified against the requester's
trusted historical ValidatorSets. Peer agreement is not a replacement for
BFT quorum proof. The final BFT tip must pass the external rollback anchor,
and the node's continuous integrity monitor must pass a fresh quorum audit
before quarantine can clear.

Snapshots are accepted as compacted recovery bases only because the BFT
checkpoint certificate attests that validators accepted the exact snapshot
commitment. Production validators must independently recompute/validate the
snapshot against the journal prefix before signing that checkpoint. The
requesting node does not download or replay that prefix.

The snapshot and compacted journal are published using separate atomic
renames; there is no cross-file atomic transaction. Evidence copies are
preserved, and interrupted or inconsistent publication must remain quarantined.
The implementation is a reference layer, not a production object-store,
HSM/KMS, rollback-anchor service, multi-process lock or automatic scheduler.
