# OCW 0.1 — Validator Epoch Transitions

Status: proposed reference protocol and implementation. Validator admission remains permissioned; this specification does not itself implement constitutional or democratic selection.

## Trust root and transition authorization

Every node MUST start with an explicitly trusted genesis `ValidatorSet`. A later validator set is accepted only through a sequential transition certificate authorized by the previous set. A new set cannot appoint itself.

A transition binds:
- `from_epoch` and `to_epoch = from_epoch + 1`;
- activation height;
- hash of the old validator set;
- complete sorted new validator IDs and Ed25519 public keys;
- new fault-tolerance parameter and hash of the new set;
- hash of the previous transition (zero hash for the first transition).

The old set must provide at least `2f+1` distinct Ed25519 approvals. Every member of the new set must provide a proof of possession for its proposed key, bound to the exact transition hash. New-key proofs establish key possession only; they do not authorize the membership decision.

## Activation and chain rules

Transitions MUST be sequential, cannot skip or roll back epochs, and activation heights MUST increase strictly. The old set remains authoritative below the activation height; the new set is selected at and above that height. Old-epoch votes cannot be treated as new-epoch votes. A node MUST verify the complete transition chain from its locally trusted genesis set before accepting a later set.

A conflicting transition for an already stored epoch is a safety fault and MUST be rejected. Replaying the exact same certificate is idempotent. Transition history is persisted in SQLite and can be exported for independent verification.

## Implementation

- `node/src/ocw_node/epoch_transition.py`: canonical validator-set hashes, transition construction, old-set quorum approvals, new-key proof-of-possession, sequential persistent chain, activation-height lookup.
- `node/tests/test_epoch_transition.py`: quorum, key possession, tampering, epoch sequencing, replay, activation boundary, and restart tests.

## Important limits

This module does not yet replace the fixed `ValidatorSet` object inside a running BFT engine, prove that a proposed set was selected through OCW constitutional governance, provide open/Sybil-resistant admission, or exchange transition chains over P2P. The trusted genesis set remains an explicit trust anchor. Production integration must bind each commit certificate and checkpoint to the exact validator-set hash and enforce activation at the agreed height.
