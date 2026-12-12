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

## BFT commit anchor and P2P integration

A transition certificate is not sufficient by itself to activate an epoch. The old BFT epoch must commit the exact system command at height `activation_height - 1`:

```json
{"operation":"validator.epoch_transition","transition_hash":"<canonical transition hash>"}
```

The PREPARE and COMMIT quorum certificate for that command is stored as a normal commit certificate. The anchor is checked against the old epoch's validator set and bound to the transition in the persistent epoch store. The system command is deliberately not applied to the ONE ID Registry as an identity mutation.

P2P adds:
- `consensus.epoch.get` — serve the verified transition chain and any available BFT commit anchors;
- `consensus.epoch.publish` — receive a transition certificate plus its old-epoch commit certificate;
- `synchronize_epoch_from_peer(peer_id, host, port)` — retrieve and independently verify anchored transitions from a pinned peer. An existing validator advances one epoch at a time; a new node without a BFT engine can verify and store the complete available chain;
- `broadcast_epoch_transition(transition_certificate, commit_certificate)` — publish an anchored transition to configured validator peers;
- `activate_validator_epoch(next_height)` — activate only at the exact agreed boundary, after checking the old BFT state and new validator-set hash.

The BFT engine rejects activation without the exact committed anchor, rejects a mismatching new validator-set hash, and refuses activation if it has already committed old-epoch state at or beyond the boundary. A node removed from the next validator set advances its verification context but cannot vote. A newly admitted validator can synchronize the chain before creating its BFT engine, then call `attach_consensus_engine(engine, at_height)`; the engine membership is checked against the independently verified set and every activated epoch must have a stored BFT anchor.

## Implementation

- `node/src/ocw_node/epoch_transition.py`: canonical validator-set hashes, transition construction, old-set quorum approvals, new-key proof-of-possession, sequential persistent chain, and verified commit-anchor storage.
- `node/src/ocw_node/bft.py`: guarded validator-set activation.
- `node/src/ocw_node/commit_sync.py`: historical-epoch commit-certificate verification and archival support for transition anchors.
- `node/src/ocw_node/p2p.py`: epoch transition exchange, synchronization, broadcast, and activation APIs.
- `node/tests/test_epoch_transition.py` and `node/tests/test_p2p.py`: quorum, key possession, replay, restart, network sync, BFT anchor, and activation tests.

## Important limits

Validator admission remains permissioned. This mechanism authenticates a change authorized by the previous validator quorum; it does not prove that the new membership was selected through constitutional or democratic OCW governance, nor provide open/Sybil-resistant admission. The genesis validator set remains an explicit local trust anchor. Peer transport still requires operator-pinned keys and production TLS. Independent security review, rollback-resistant storage, automatic activation scheduling, timeout/retransmission, and multi-process partition testing remain necessary before production use.
