# OCW 0.1 — ONE ID Distributed Consensus

Status: proposed protocol baseline and implementation foundation. The reference code currently provides signed PREPARE/COMMIT votes, quorum-certificate verification, and durable per-round anti-equivocation. It does NOT yet implement a complete networked BFT state machine, view change, checkpointing, or production finality.

## 1. Purpose and safety objective

Independent Registry replicas must agree on one ordered sequence of accepted ONE ID state transitions. A valid self-signature proves control of a key; it does not prove that a transition is the unique globally accepted transition. P2P delivery and local SQLite transactions do not provide distributed agreement.

For each identity, conflicting candidates based on the same prior state MUST NOT be resolved by timestamp, arrival order, node reputation alone, or last-write-wins. A candidate becomes globally accepted only after the consensus protocol commits its deterministic state-machine operation.

## 2. Initial fault model and validator membership

The first interoperable deployment uses a permissioned, explicitly configured validator set. Each validator has a stable validator_id and an Ed25519 public key. Membership is fixed for an epoch and authenticated out of band or by a separately finalized membership change.

For N validators and a configured maximum of f Byzantine validators:

- N MUST be at least 3f + 1.
- A quorum certificate MUST contain at least 2f + 1 valid signatures from distinct active validators.
- Every vote MUST be bound to the epoch, height, round, phase, and value hash.
- A validator MUST persist its vote lock before acknowledging a vote to the network.
- Duplicate validator identities or duplicate public keys in one validator set are invalid.

The threshold is a deployment assumption, not a way to discover honest validators. If more than f validators are compromised, safety is not guaranteed. Validator independence, operational diversity, and key custody require external governance and audit.

The permissioned bootstrap is temporary. A later open validator admission process must define Sybil resistance, transparent eligibility, appeal, removal, and epoch transition. Open network participation does not automatically grant consensus voting power.

## 3. Consensus log and deterministic value

The consensus log is an ordered sequence indexed by (epoch, height). A proposed value is the SHA-256 digest of the RFC 8785 JCS bytes of a complete deterministic command envelope. The command envelope MUST include at least:

- protocol and protocol version;
- epoch and height;
- previous committed block/state hash;
- operation type;
- ONE ID and expected prior revision/hash where applicable;
- complete candidate signed identity document or genesis document;
- recovery request identifier when applicable.

All replicas MUST validate the command against the same deterministic state-machine rules before voting. External network state, local wall-clock time, filesystem contents, or non-deterministic policy lookups MUST NOT influence state-machine execution. Time-sensitive authorization is validated as a signed command with deterministic bounds anchored to consensus configuration; nodes must not independently choose different outcomes from local clocks.

A block/state hash commits to the previous hash, epoch, height, and ordered command list. One height has one committed value.

## 4. Vote phases and quorum certificates

The implementation foundation defines two signed phases:

1. PREPARE — validator attests that it has validated and is prepared to accept a value for a particular epoch/height/round.
2. COMMIT — validator attests that it is committing the same value after observing the required prepare certificate.

A phase quorum certificate (QC) is a set of at least 2f+1 valid, distinct validator signatures over exactly the same tuple (epoch, height, round, phase, value_hash). Mixed tuples, duplicate signers, inactive validators, stale epochs, malformed signatures, and under-threshold certificates MUST be rejected.

The first code increment implements vote encoding/verification and QC validation. A full protocol MUST add authenticated proposal delivery, PREPARE/COMMIT state transitions, commit certificates, timeouts, view changes, safe leader replacement, and recovery of locked values before it can claim BFT finality. These are not implied by the vote primitives.

## 5. Anti-equivocation and durable locks

A validator MUST NOT sign two different value hashes for the same (epoch, height, round, phase). The local reference implementation enforces this with a durable SQLite uniqueness constraint and transaction. A repeated request for the same value returns the previously persisted vote; a conflicting value is rejected.

This local lock is necessary but not sufficient for full PBFT safety. The complete protocol must define cross-round locking and view-change proofs so that a new leader cannot replace a value that may already be committed. Database rollback, disk cloning, key compromise, or restoring stale snapshots can defeat local anti-equivocation; production validators need protected durable storage, backups with rollback detection, and operational controls.

## 6. Network partitions and liveness

- Only a valid quorum may finalize a value.
- A minority partition MUST NOT finalize new state.
- Nodes without a quorum may exchange evidence and serve explicitly marked stale reads, but MUST NOT claim new finality.
- When connectivity returns, replicas exchange committed certificates and missing log entries; they MUST verify the full chain and certificates before applying them.
- Conflicting certificates or impossible safety evidence trigger a halt/quarantine and an auditable incident record, not automatic winner selection.

Safety takes precedence over liveness during partitions. The protocol does not promise progress when fewer than 2f+1 validators can communicate.

## 7. ONE ID state-machine rules

A committed transition MUST satisfy the ONE ID Core transition proof and Registry rules:

- genesis is accepted once;
- revisions advance exactly by one;
- prior document hash matches the current committed state;
- identity identity/type and creation metadata remain stable under existing ONE ID rules;
- recovery approvals satisfy the identity's pinned threshold policy;
- recovery request IDs are consumed exactly once;
- two competing valid candidates for one prior revision are retained as evidence and only the committed consensus value advances the identity.

The state machine MUST be deterministic and atomic. A node MUST NOT update its public current identity state before verifying a commit certificate.

## 8. Validator membership changes

Membership changes are themselves consensus commands. A new validator set takes effect only at a committed epoch boundary. The transition records the prior and next validator-set hashes and the activation height. No validator may unilaterally add, remove, or replace a validator. Old-epoch votes cannot authorize new-epoch values.

The bootstrap validator set is configured explicitly. The network's constitutional governance must later define the open, Sybil-resistant process for selecting and rotating validators without granting any single owner unilateral control.

## 9. Security and operational requirements

- Use Ed25519 with domain-separated signatures and RFC 8785 canonical JSON.
- Use authenticated encrypted transport in production; application signatures remain mandatory.
- Enforce strict message schemas, bounded frames, timeouts, rate limits, and durable replay protection.
- Keep validator private keys separate from participant and guardian keys.
- Do not let a Guardian Node's recovery authority imply validator authority, or vice versa.
- Publish validator-set changes, commit certificates, and auditable state checkpoints.
- Independently review cryptographic code, deterministic execution, key custody, and the complete view-change protocol before production use.

## 10. Current reference implementation

- `node/src/ocw_node/consensus.py`: validator-set constraints, signed PREPARE/COMMIT votes, vote verification, QC verification, and durable per-round anti-equivocation.
- `node/tests/test_consensus.py`: membership bounds, vote signatures, quorum threshold, duplicate/mixed vote rejection, and persistent lock behavior.

This is a foundation, not a complete consensus engine. The next required increment is the full proposal/prepare/commit state machine with safe view change and checkpoint/recovery, followed by P2P integration and multi-process partition tests.

## 11. Non-goals and explicit limitations

This baseline does not claim permissionless validator membership, global consensus, censorship resistance, production availability, or resistance to compromise of more than f validators. It does not change ONE ID lifecycle rules or the ONE token economy. Basic social participation remains independent of token balances and transaction fees.
