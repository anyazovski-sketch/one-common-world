# ONE Treasury Ledger Snapshot & Disaster Recovery Protocol

**Status:** Reference implementation and protocol specification  
**Version:** OCW Treasury Snapshot v1  
**Scope:** Treasury Ledger state checkpoints and recovery

## 1. Purpose

This protocol reduces recovery work after a restart while preserving the append-only
journal as the authoritative operation history. A snapshot is a checkpoint of
derived state; it is never permission to discard or rewrite journal history.

The snapshot includes:
- ledger identifier, journal sequence and last event hash;
- all chart-of-accounts balances in integer atomic-unit strings;
- complete reservation state (original, settled and released amounts);
- payment authorization and settlement state;
- the idempotency index required to prevent replayed operations.

## 2. Trust model

A SHA-256 digest detects accidental or unauthorized modification only when the
expected digest is trusted. It does not prove that the snapshot represents the
network-agreed state.

A node MUST verify the snapshot's quorum certificate using the active,
historically appropriate validator set before restoring snapshot state. The
reference implementation exposes this as the mandatory
`snapshot_verifier(snapshot_hash, certificate) -> True` callback. The callback
is an integration boundary: it MUST verify the actual validator signatures,
distinct signer identities, quorum threshold, validator epoch, ledger ID,
sequence, last journal hash and snapshot hash. Returning anything other than
literal `True`, or raising an exception, rejects the snapshot.

The reference library does not fabricate or silently accept validator
certificates. Test certificates are not production credentials.

## 3. Snapshot creation

A node MAY create a snapshot only when its local journal hash chain verifies.
The snapshot is canonicalized with RFC 8785, written to a temporary file with
restrictive permissions, flushed and fsynced, atomically renamed into place,
and followed by a parent-directory fsync.

The certificate is supplied by the deployment's consensus/certification layer.
It must bind the exact snapshot hash and checkpoint coordinates.

## 4. Recovery procedure

Given a journal and optional snapshot, a recovering node MUST:

1. Read the journal without modifying it. Truncated or malformed records cause
   immediate failure; no automatic tail truncation or repair is permitted.
2. Parse the snapshot with duplicate JSON keys rejected and validate its
   schema, state digest and snapshot digest.
3. Verify the snapshot quorum certificate against the correct validator epoch.
4. Verify every journal hash link from genesis through the snapshot sequence.
5. Require the computed prefix hash to equal the snapshot's last-event hash.
6. Restore balances, reservations, payments and idempotency state from the
   snapshot, validating account sets, atomic amount encodings and reservation
   equations.
7. Replay every journal event after the snapshot sequence in order, applying
   the same double-entry, non-negative asset, idempotency and state-transition
   checks as normal operation.
8. Verify the resulting hash chain and only then expose the recovered Ledger.

The snapshot prefix is hash-checked but not re-executed by the local fast path.
The quorum certificate is therefore a trust assertion that its signers
independently validated the complete snapshot state against the certified
journal prefix and protocol rules. A deployment that cannot establish this
trust MUST recover by full journal replay instead of using the snapshot.

If no snapshot is provided, the implementation performs full journal replay.
If a supplied snapshot is malformed, untrusted, stale beyond the available
journal, or anchored to a different prefix, recovery fails closed. It MUST NOT
silently fall back to a potentially inconsistent snapshot or mutate the source
journal.

## 5. Rollback and disaster handling

A snapshot with a valid signature can still be stale. Nodes MUST compare its
checkpoint coordinates with the quorum-agreed latest checkpoint and MUST
reject rollback to an older state when a newer finalized checkpoint is known.

If the journal is damaged after the snapshot anchor, recovery from that
snapshot is not sufficient to recover the missing suffix. The node MUST remain
quarantined and obtain the missing finalized journal segment from independently
verified peers or restore a trusted backup. It MUST never invent missing
payments, reservations or balances.

If the journal prefix is damaged, the snapshot alone is insufficient under
this protocol because its prefix anchor cannot be checked against the local
history. Recovery requires independently verified historical evidence and
quorum-certified state; otherwise the Treasury remains unavailable.

## 6. Independent-node verification

Each certifying validator MUST independently:
- verify the snapshot digest and exact ledger identity/checkpoint coordinates;
- validate the complete journal prefix and hash anchor;
- recompute balances and reservation/payment state from the prefix, or verify
  equivalent independently authenticated execution evidence;
- check double-entry balance, non-negative asset accounts, reservation
  equations, payment authorization bindings and idempotency uniqueness;
- sign at most one conflicting state for a given ledger/checkpoint coordinate.

The verifier callback used by the local Python reference code is not itself a
BFT implementation. Production deployments must connect it to the network's
validator certificate verification and epoch-history machinery.

## 7. Operational invariants

- The append-only journal remains the durable audit record.
- Snapshot files are replaceable derived artifacts; journal records are not.
- No recovery path may skip, reorder, rewrite or silently truncate events.
- All monetary values remain integer atomic units; no floating-point arithmetic.
- A restored payment remains settled and cannot be paid twice.
- A restored authorization remains bound to its reservation, amount,
  destination wallet and authorization digest.
- The node stays quarantined until certificate, anchor, replay and final state
  checks all succeed.

## 8. Reference implementation boundaries

The Python reference implementation provides atomic snapshot file creation,
canonical hashes, mandatory certificate-verifier callbacks, journal-prefix
hash verification, snapshot state restoration, and suffix replay. It also
journals payment authorizations so they survive restart and snapshot recovery.

It does not yet implement validator BFT certificate production, replicated
journal storage, multi-process file locking, anti-rollback hardware anchors,
encrypted off-site backups, automatic peer repair, or a full multi-node
disaster-recovery orchestrator. These remain production requirements.
