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

The reference state machine now implements authenticated PROPOSE/PREPARE/COMMIT messages and view changes. Each outer BFT message is signed by the sender; PREPARE and COMMIT additionally carry the corresponding signed vote primitive. The inner vote validator identity MUST match the outer message sender.

A replica becomes prepared only after a valid PREPARE QC. It may emit COMMIT only after that prepared lock is durably stored. A height is finalized only after a valid COMMIT QC for the same value. COMMIT messages received before the local PREPARE QC are retained and checked after the prepared lock is established; they do not independently finalize a value.

## 5. View change and safe leader replacement

The reference uses deterministic round-robin leaders over the sorted validator IDs: leader(view) = validators[view mod N]. A deployment MUST use the same canonical validator ordering on every replica.

A VIEW_CHANGE message targets a strictly higher view and carries either no prepared proof or the highest locally prepared value together with its PREPARE QC. A new leader may send NEW_VIEW only after collecting at least 2f+1 distinct, valid VIEW_CHANGE messages for the target view.

Every receiver independently verifies every included VIEW_CHANGE message and every embedded PREPARE QC. The new leader MUST select the value with the highest prepared view represented in the quorum. If two valid proofs claim different values at the same highest prepared view, the receiver MUST reject the NEW_VIEW and halt/quarantine that height. If no prepared proof exists in the quorum, the leader may propose a new value. Otherwise, the new proposal MUST carry exactly the selected value and digest.

The quorum intersection between a PREPARE certificate and a VIEW_CHANGE quorum is at least f+1 validators; under the configured bound, at least one is honest. An honest prepared validator reports its durable prepared proof, preventing a valid new-view quorum from discarding that lock. A replica MUST persist the accepted view and selected prepared lock before voting in the new view.

A validator MUST NOT vote for a conflicting value in the same view/height/phase. A view change does not erase prior vote locks. If fewer than 2f+1 validators can provide view-change messages, the node MUST remain in the old view and stop progress rather than appointing an unproven leader.

This is a PBFT-style reference protocol and still requires independent formal review, especially for crash recovery, message reordering, retransmission, and interactions between committed and prepared state.

## 6. Anti-equivocation and durable locks

A validator MUST NOT sign two different value hashes for the same (epoch, height, round, phase). The local reference implementation enforces this with a durable SQLite uniqueness constraint and transaction. A repeated request for the same value returns the previously persisted vote; a conflicting value is rejected.

This local lock is necessary but not sufficient for full PBFT safety. The complete protocol must define cross-round locking and view-change proofs so that a new leader cannot replace a value that may already be committed. Database rollback, disk cloning, key compromise, or restoring stale snapshots can defeat local anti-equivocation; production validators need protected durable storage, backups with rollback detection, and operational controls.

## 7. Network partitions and liveness

- Only a valid quorum may finalize a value.
- A minority partition MUST NOT finalize new state.
- Nodes without a quorum may exchange evidence and serve explicitly marked stale reads, but MUST NOT claim new finality.
- When connectivity returns, replicas exchange committed certificates and missing log entries; they MUST verify the full chain and certificates before applying them.
- Conflicting certificates or impossible safety evidence trigger a halt/quarantine and an auditable incident record, not automatic winner selection.

Safety takes precedence over liveness during partitions. The protocol does not promise progress when fewer than 2f+1 validators can communicate.

## 8. ONE ID state-machine rules

A committed transition MUST satisfy the ONE ID Core transition proof and Registry rules:

- genesis is accepted once;
- revisions advance exactly by one;
- prior document hash matches the current committed state;
- identity identity/type and creation metadata remain stable under existing ONE ID rules;
- recovery approvals satisfy the identity's pinned threshold policy;
- recovery request IDs are consumed exactly once;
- two competing valid candidates for one prior revision are retained as evidence and only the committed consensus value advances the identity.

The state machine MUST be deterministic and atomic. A node MUST NOT update its public current identity state before verifying a commit certificate.

## 9. Validator membership changes

Membership changes are themselves consensus commands. A new validator set takes effect only at a committed epoch boundary. The transition records the prior and next validator-set hashes and the activation height. No validator may unilaterally add, remove, or replace a validator. Old-epoch votes cannot authorize new-epoch values.

The bootstrap validator set is configured explicitly. The network's constitutional governance must later define the open, Sybil-resistant process for selecting and rotating validators without granting any single owner unilateral control.

## 10. Security and operational requirements

- Use Ed25519 with domain-separated signatures and RFC 8785 canonical JSON.
- Use authenticated encrypted transport in production; application signatures remain mandatory.
- Enforce strict message schemas, bounded frames, timeouts, rate limits, and durable replay protection.
- Keep validator private keys separate from participant and guardian keys.
- Do not let a Guardian Node's recovery authority imply validator authority, or vice versa.
- Publish validator-set changes, commit certificates, and auditable state checkpoints.
- Independently review cryptographic code, deterministic execution, key custody, and the complete view-change protocol before production use.

## 11. Deterministic Registry application

The reference `SQLiteRegistry.apply_consensus_command(epoch, height, command, value_hash)` is the application boundary for finalized BFT values. Accepted commands are strictly typed as `identity.genesis` or `identity.transition`; they carry the full signed ONE ID document and, for threshold recovery, the request ID.

The applier recomputes the canonical command digest, revalidates the genesis document or adjacent transition against the current Registry head, and applies the identity update plus a `consensus_applied` ledger row in the same SQLite transaction. The ledger key is (epoch, height): an exact replay is a no-op, while a different digest at the same slot is rejected. Recovery request consumption is part of that same transaction.

Each P2P node configured with a BFT engine automatically binds the engine's finality callback to its local Registry applier. Direct `identity.publish` is disabled in this configuration. Thus a replica does not expose a new current ONE ID revision until its local BFT engine has verified a COMMIT quorum.

This is still a per-node SQLite application adapter, not proof that all nodes are globally synchronized: message delivery, commit-certificate archival, rollback-resistant storage, and recovery of lagging replicas remain operational requirements.

## 12. Current reference implementation

- `node/src/ocw_node/consensus.py`: validator-set constraints, signed vote primitives, QC verification, and durable per-round anti-equivocation.
- `node/src/ocw_node/bft.py`: signed proposal/prepare/commit/view-change/new-view messages, prepared-lock proofs, safe leader rotation, durable state, and commit callback.
- `node/src/ocw_node/p2p.py`: `consensus.propose` and `consensus.message` transport integration; finality callback binding; direct identity publishing disabled when BFT is configured.
- `node/src/ocw_node/distributed_one_id.py`: atomic, idempotent consensus command application to the local Registry.
- `node/tests/test_bft.py`: commit finality, view-change lock preservation, rejection of conflicting proposals, quorum requirements, and restart persistence.
- `node/tests/test_distributed_one_id.py` and `node/tests/test_p2p.py`: command replay/conflict protection and replicated Registry application after BFT finality.

The implementation is a reference engine with a deterministic Registry adapter; it is not yet a production registry or a permissionless consensus network.

## 13. Non-goals and explicit limitations

This baseline does not claim permissionless validator membership, global consensus, censorship resistance, production availability, or resistance to compromise of more than f validators. It does not change ONE ID lifecycle rules or the ONE token economy. Basic social participation remains independent of token balances and transaction fees.


## 14. Commit certificate archive and anti-entropy synchronization

The reference implementation now adds `node/src/ocw_node/commit_sync.py`.

A commit certificate contains the validator epoch, log height, view, complete command,
canonical command hash, PREPARE QC, and COMMIT QC. Each QC is independently checked
against the locally configured validator set and must contain at least 2f+1 distinct
valid Ed25519 votes for the exact same epoch/height/view/phase/hash tuple.

Every BFT-enabled P2P node creates a durable SQLite certificate archive. On local
finality it constructs and verifies the certificate, archives it, and then applies
the command to its Registry. Imported certificates are verified and archived before
Registry application. Replays are idempotent; a different certified value at an
occupied (epoch,height) is recorded in a quarantine table and rejected.

P2P anti-entropy uses the authenticated `consensus.sync.request` message. A node
requests a bounded range (maximum 100 certificates), then verifies and applies every
certificate in ascending contiguous-height order. It never accepts a peer's claimed
head hash as proof. Call `await node.synchronize_from_peer(peer_id, host, port)`
to pull from a configured/pinned peer. A node can also serve certificates it imported
from another peer.

Historical recovery approvals are revalidated cryptographically during replay, but
their submission-time freshness window is not re-applied: otherwise a valid finalized
transition would become unreplayable merely because it is old. Freshness remains a
submission-time validation rule.

Important limits: the initial sync anchor/checkpoint must be trusted or obtained from
a separately verified genesis history; the current protocol does not yet provide
validator-set transition certificates, snapshot proofs, automatic peer scheduling,
or cryptographic state roots. Validator membership remains permissioned per epoch.
A node must not infer that a later isolated certificate proves all earlier history.
Conflicting certificates are quarantined; there is no automatic fork winner.


## 15. Quorum-certified state checkpoints and snapshots

The reference implementation adds `node/src/ocw_node/state_checkpoint.py`.

A checkpoint commits to a deterministic Merkle root over the Registry tables
(`identities`, `transitions`, `consumed_requests`, and `consensus_applied`).
Node-local audit timestamps are normalized because they are not consensus state.
A checkpoint certificate contains at least 2f+1 distinct Ed25519 signatures from
the configured validator set over the exact (epoch, height, state_root) tuple.

A validator can issue a checkpoint vote only after verifying every commit certificate
from genesis or from its previously installed certified checkpoint through the
requested height, and confirming that its Registry has a contiguous consensus-applied
ledger prefix. A persistent per-height vote lock prevents signing a second state root
for the same epoch and height.

A checkpoint package carries the quorum certificate, snapshot, and final commit
certificate at the checkpoint height. Import verifies the quorum signatures, snapshot
Merkle root, table layout, and final commit certificate. Snapshot installation is
allowed only into an empty Registry. The joining node records the checkpoint anchor,
then resumes ordinary commit-certificate anti-entropy at height + 1.

P2P supports `consensus.checkpoint.get`; application APIs include
`node.create_checkpoint_vote(height)`,
`node.assemble_checkpoint_certificate(votes)`,
`node.export_checkpoint_package(certificate)`,
`node.import_checkpoint_package(package)`, and
`await node.synchronize_checkpoint_from_peer(peer_id, host, port, epoch, height)`.

The checkpoint is not a trustless shortcut: the validator set and epoch must already
be trusted, and a quorum is assumed to have verified the full history before signing.
Validator-set transition proofs, succinct proofs for partial snapshot downloads,
snapshot size streaming/chunking, automatic checkpoint scheduling, and rollback-resistant
storage are not yet implemented. Current snapshot transfer is bounded by the P2P frame
limit; large production registries need chunked transfer and resumable verification.


Checkpoint certificates also commit to a hash of the exact sorted validator IDs and
public keys, not only the numeric epoch. Snapshot import independently validates
ONE ID genesis documents, every adjacent transition and document hash, current
identity heads, recovery-request bindings, and the contiguous consensus ledger
before installation. Node-local audit timestamps are normalized and are not treated
as consensus state. The current unchunked P2P checkpoint package is capped at
900,000 canonical JSON bytes; larger registries require chunked/resumable transfer.
